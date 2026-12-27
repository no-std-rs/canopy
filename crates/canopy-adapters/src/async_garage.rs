//! `#![no_std]` async garage telemetry polling and parked-safe comfort customization helpers.
//!
//! Works over any [`AsyncDiagnosticBus`] (`AsyncElm327Client`, `AsyncBleGattElm327`,
//! `AsyncIsoTp`, or `AsyncVehicleEmulatorBus`) with:
//! - Automatic per-cycle PDU deduplication (e.g. Leaf ZE1 `0x79B -> 0x7BB 21 01` is queried
//!   **once** and decoded for every signal sharing that block)
//! - Strict read-only enforcement via [`canopy_proto::check_read_only_uds`] on all garage polls
//! - Parked safety gate + `0x10` session + `0x3B` write + `extra_write_lids` + `commit_pdu`
//!   + `0x21` readback verification for comfort settings (including Toyota `A8 03` RMW!)

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};

use canopy_db::{
    ComfortSettingSpec, ComfortWriteStyle, CustomizeMode, GarageSignalSpec, GarageVehicle,
    SignalRequest, comfort_settings_for, find_toyota_a8_mask, garage_signals_for,
    lookup_comfort_setting, lookup_leaf_ze1_dtc, lookup_standard_dtc, toyota_a8_supports_bitfield,
    toyota_expand_for_a8_mask,
};
use canopy_proto::{
    AsyncDiagnosticBus, CanId, DtcStatusMask, ReadOnlyViolation, UdsDtc, UdsDtcReply,
    check_read_only_uds, classify_uds_dtc_reply, iter_kwp_18_dtcs,
};

// =============================================================================
// 1. Async Garage Telemetry Polling (Per-Cycle PDU Deduplication)
// =============================================================================

/// One decoded read-only telemetry reading produced by [`poll_garage_signals`].
#[derive(Debug, Clone, PartialEq)]
pub struct GarageReading {
    pub ecu_name: &'static str,
    pub tx_id: u16,
    pub rx_id: u16,
    pub key: &'static str,
    pub label: &'static str,
    pub unit: &'static str,
    /// Exact fixed-point value × 1000 (`#![no_std]` integer math).
    pub value_milli: i64,
    /// Convenience floating-point value (`value_milli as f32 / 1000.0`).
    pub value_f32: f32,
}

/// Complete output of one garage telemetry poll cycle.
#[derive(Debug, Clone)]
pub struct GaragePollReport {
    pub vehicle: GarageVehicle,
    pub readings: Vec<GarageReading>,
    /// Number of actual deduplicated diagnostic PDU exchanges issued on the bus.
    pub pdu_exchanges: usize,
    /// Number of signals that could not be decoded (when `continue_on_ecu_error` is enabled).
    pub failed_signals: usize,
}

/// Behavior options for [`poll_garage_signals_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GaragePollOptions {
    /// When `true` (recommended for live vehicles), sleeping/unfitted ECUs are skipped after
    /// `max_empty_strikes_per_ecu` consecutive misses instead of aborting the whole poll cycle.
    pub continue_on_ecu_error: bool,
    /// Consecutive misses on an unanswered ECU before skipping remaining requests to that ECU.
    pub max_empty_strikes_per_ecu: u8,
}

impl Default for GaragePollOptions {
    fn default() -> Self {
        Self {
            continue_on_ecu_error: false,
            max_empty_strikes_per_ecu: 2,
        }
    }
}

impl GaragePollOptions {
    /// Strict mode: every signal in the catalog must return a valid reply (ideal for emulators/CI).
    pub const fn strict() -> Self {
        Self {
            continue_on_ecu_error: false,
            max_empty_strikes_per_ecu: 2,
        }
    }

    /// Live-vehicle mode: gracefully skip sleeping/unfitted ECUs without aborting the cycle.
    pub const fn live_best_effort() -> Self {
        Self {
            continue_on_ecu_error: true,
            max_empty_strikes_per_ecu: 2,
        }
    }
}

/// Errors returned by [`poll_garage_signals`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncGarageError<E> {
    ReadOnlyBlocked(ReadOnlyViolation),
    Transport(E),
    UnexpectedReply {
        ecu_name: &'static str,
        tx_id: u16,
        signal_key: &'static str,
        reply: Vec<u8>,
    },
    FormulaEvalFailed {
        signal_key: &'static str,
    },
}

/// Asynchronously poll all verified deep telemetry signals for `vehicle`, automatically
/// deduplicating identical `(tx_id, rx_id, request)` PDUs within the cycle.
///
/// Uses strict mode (`GaragePollOptions::strict()`); for live cars with optional/sleeping ECUs,
/// use [`poll_garage_signals_with_options`] with [`GaragePollOptions::live_best_effort`].
pub async fn poll_garage_signals<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: GarageVehicle,
) -> Result<GaragePollReport, AsyncGarageError<B::Error>> {
    poll_garage_signals_with_options(bus, vehicle, GaragePollOptions::strict()).await
}

/// Asynchronously poll all garage signals for `vehicle` with explicit [`GaragePollOptions`].
pub async fn poll_garage_signals_with_options<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: GarageVehicle,
    options: GaragePollOptions,
) -> Result<GaragePollReport, AsyncGarageError<B::Error>> {
    let specs: Vec<GarageSignalSpec> = garage_signals_for(vehicle).copied().collect();
    poll_garage_signals_slice(bus, vehicle, &specs, options).await
}

/// Asynchronously poll an explicit slice of [`GarageSignalSpec`]s with per-cycle PDU deduplication.
///
/// Every signal sharing `(tx_id, rx_id, SignalRequest)` (for example Nissan Leaf ZE1
/// `0x79B -> 0x7BB 21 01` across multiple BMS signals) issues strictly **one** bus exchange
/// per call and decodes all dependent signals from the cached response body.
pub async fn poll_garage_signals_slice<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: GarageVehicle,
    specs: &[GarageSignalSpec],
    options: GaragePollOptions,
) -> Result<GaragePollReport, AsyncGarageError<B::Error>> {
    let mut readings = Vec::with_capacity(specs.len());
    let mut pdu_exchanges = 0usize;
    let mut failed_signals = 0usize;

    // Cache key: (tx_id, rx_id, sid, id_u16) -> response data body (header already stripped).
    let mut cache: BTreeMap<(u16, u16, u8, u16), Vec<u8>> = BTreeMap::new();
    let mut failed_reqs: BTreeSet<(u16, u16, u8, u16)> = BTreeSet::new();
    let mut ecu_answered: BTreeSet<u16> = BTreeSet::new();
    let mut ecu_empty_strikes: BTreeMap<u16, u8> = BTreeMap::new();

    for spec in specs {
        let (sid, id_key, req_buf, req_len, hdr_len, pos_sid) = match spec.request {
            SignalRequest::UdsDid(did) => (
                0x22u8,
                did,
                [0x22, (did >> 8) as u8, did as u8],
                3usize,
                3usize,
                0x62u8,
            ),
            SignalRequest::KwpLocal(lid) => {
                (0x21u8, lid as u16, [0x21, lid, 0], 2usize, 2usize, 0x61u8)
            }
        };
        let req_bytes = &req_buf[..req_len];
        check_read_only_uds(req_bytes).map_err(AsyncGarageError::ReadOnlyBlocked)?;

        let cache_key = (spec.tx_id, spec.rx_id, sid, id_key);
        let body: Vec<u8> = if let Some(cached) = cache.get(&cache_key) {
            cached.clone()
        } else if failed_reqs.contains(&cache_key)
            || (options.continue_on_ecu_error
                && !ecu_answered.contains(&spec.tx_id)
                && ecu_empty_strikes.get(&spec.tx_id).copied().unwrap_or(0)
                    >= options.max_empty_strikes_per_ecu)
        {
            failed_signals += 1;
            continue;
        } else {
            pdu_exchanges += 1;
            let resp = match bus
                .exchange_pdu(
                    CanId::Standard(spec.tx_id),
                    Some(CanId::Standard(spec.rx_id)),
                    req_bytes,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    if options.continue_on_ecu_error {
                        *ecu_empty_strikes.entry(spec.tx_id).or_insert(0) += 1;
                        failed_reqs.insert(cache_key);
                        failed_signals += 1;
                        continue;
                    }
                    return Err(AsyncGarageError::Transport(e));
                }
            };

            let valid_header = match spec.request {
                SignalRequest::UdsDid(did) => {
                    resp.len() > hdr_len
                        && resp[0] == pos_sid
                        && resp[1] == (did >> 8) as u8
                        && resp[2] == (did & 0xFF) as u8
                }
                SignalRequest::KwpLocal(lid) => {
                    resp.len() > hdr_len && resp[0] == pos_sid && resp[1] == lid
                }
            };

            if !valid_header {
                if options.continue_on_ecu_error {
                    *ecu_empty_strikes.entry(spec.tx_id).or_insert(0) += 1;
                    failed_reqs.insert(cache_key);
                    failed_signals += 1;
                    continue;
                }
                return Err(AsyncGarageError::UnexpectedReply {
                    ecu_name: spec.ecu_name,
                    tx_id: spec.tx_id,
                    signal_key: spec.key,
                    reply: resp,
                });
            }

            ecu_answered.insert(spec.tx_id);
            let extracted = resp[hdr_len..].to_vec();
            cache.insert(cache_key, extracted.clone());
            extracted
        };

        let Some(value_milli) = spec.formula.evaluate_milli(&body) else {
            if options.continue_on_ecu_error {
                failed_signals += 1;
                continue;
            }
            return Err(AsyncGarageError::FormulaEvalFailed {
                signal_key: spec.key,
            });
        };

        readings.push(GarageReading {
            ecu_name: spec.ecu_name,
            tx_id: spec.tx_id,
            rx_id: spec.rx_id,
            key: spec.key,
            label: spec.label,
            unit: spec.unit,
            value_milli,
            value_f32: value_milli as f32 / 1000.0,
        });
    }

    Ok(GaragePollReport {
        vehicle,
        readings,
        pdu_exchanges,
        failed_signals,
    })
}

// =============================================================================
// 2. Async Comfort Customization (Parked Safety + Session + Write + Verify)
// =============================================================================

/// Decoded state of one comfort customization setting returned by [`read_comfort_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComfortReading {
    pub spec: &'static ComfortSettingSpec,
    pub raw_value: Option<u8>,
    pub mode: Option<&'static CustomizeMode>,
    pub supported: bool,
}

/// Telemetry snapshot captured by [`verify_parked_safety_async`].
#[derive(Debug, Clone, PartialEq)]
pub struct AsyncSafetySnapshot {
    pub mode: &'static str,
    pub speed_kmh: Option<f32>,
    pub secondary_speed_kmh: Option<f32>,
    pub motor_rpm: Option<u16>,
    pub gear_label: &'static str,
    pub aux_12v: Option<f32>,
    pub warnings: Vec<String>,
}

/// Result of applying and verifying one comfort customization setting.
#[derive(Debug, Clone, PartialEq)]
pub struct ComfortApplyResult {
    pub spec: &'static ComfortSettingSpec,
    pub target_mode: &'static CustomizeMode,
    pub before_mode: Option<&'static CustomizeMode>,
    pub after_mode: Option<&'static CustomizeMode>,
    pub verified: bool,
    pub safety: AsyncSafetySnapshot,
}

/// Errors returned by [`read_comfort_all`] and [`apply_comfort_setting`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncComfortError<E> {
    Transport(E),
    SafetyAbort(String),
    SettingNotFound(String),
    ModeNotFound {
        setting: &'static str,
        query: String,
    },
    UnsupportedByEcu(&'static str),
    NegativeResponse {
        sid: u8,
        nrc: u8,
    },
    UnexpectedReply(Vec<u8>),
    NoResponse,
    VerificationMismatch {
        expected: &'static str,
        got: Option<String>,
    },
}

fn leaf_gear_label(raw: u8) -> &'static str {
    match raw {
        0 => "IG-ON/Off",
        1 => "P",
        2 => "R",
        3 => "N",
        4 => "D",
        7 => "B/Eco",
        _ => "Unknown",
    }
}

async fn exchange_maybe_ext<B: AsyncDiagnosticBus>(
    bus: &mut B,
    tx: u16,
    rx: u16,
    ext_addr: Option<u8>,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, B::Error> {
    match ext_addr {
        Some(ext) => bus.exchange_extended_pdu(tx, rx, ext, payload).await,
        None => bus
            .exchange_pdu(CanId::Standard(tx), Some(CanId::Standard(rx)), payload)
            .await
            .map(Some),
    }
}

async fn read_uds_did_opt<B: AsyncDiagnosticBus>(
    bus: &mut B,
    tx: u16,
    rx: u16,
    did: u16,
) -> Option<Vec<u8>> {
    let req = [0x22, (did >> 8) as u8, did as u8];
    let resp = bus
        .exchange_pdu(CanId::Standard(tx), Some(CanId::Standard(rx)), &req)
        .await
        .ok()?;
    if resp.len() >= 3
        && resp[0] == 0x62
        && resp[1] == (did >> 8) as u8
        && resp[2] == (did & 0xFF) as u8
    {
        Some(resp[3..].to_vec())
    } else {
        None
    }
}

/// Async parked safety gate: aborts on confirmed vehicle motion (`> 2 km/h` or motor RPM `> 50`),
/// active driving gear (`R`/`D`/`B`), or critical 12V brownout (`< 11.0 V`).
pub async fn verify_parked_safety_async<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: GarageVehicle,
) -> Result<AsyncSafetySnapshot, AsyncComfortError<B::Error>> {
    let mut warnings = Vec::new();
    match vehicle {
        GarageVehicle::LeafZe1 => {
            let speed_kmh = match read_uds_did_opt(bus, 0x797, 0x79A, 0x121A).await {
                Some(raw) if raw.len() >= 2 => {
                    let v = u16::from_be_bytes([raw[0], raw[1]]) as f32 / 100.0;
                    if v > 2.0 {
                        return Err(AsyncComfortError::SafetyAbort(format!(
                            "VCM speed is {v:.2} km/h (vehicle is moving)"
                        )));
                    }
                    Some(v)
                }
                _ => {
                    warnings.push(String::from("VCM speed (22 121A) unavailable"));
                    None
                }
            };

            let secondary_speed_kmh = match read_uds_did_opt(bus, 0x743, 0x763, 0x0E00).await {
                Some(raw) if raw.len() >= 2 => {
                    let v = u16::from_be_bytes([raw[0], raw[1]]) as f32 / 100.0;
                    if v > 2.0 {
                        return Err(AsyncComfortError::SafetyAbort(format!(
                            "Cluster speed is {v:.2} km/h (vehicle is moving)"
                        )));
                    }
                    Some(v)
                }
                _ => {
                    warnings.push(String::from("Cluster speed (22 0E00) unavailable"));
                    None
                }
            };

            let motor_rpm = match read_uds_did_opt(bus, 0x797, 0x79A, 0x1255).await {
                Some(raw) if raw.len() >= 2 => {
                    let rpm = u16::from_be_bytes([raw[0], raw[1]]);
                    if rpm > 50 {
                        return Err(AsyncComfortError::SafetyAbort(format!(
                            "Traction motor RPM is {rpm} (drivetrain active)"
                        )));
                    }
                    Some(rpm)
                }
                _ => None,
            };

            let gear_label = match read_uds_did_opt(bus, 0x797, 0x79A, 0x1156).await {
                Some(raw) if !raw.is_empty() => {
                    let g = raw[0];
                    let label = leaf_gear_label(g);
                    if matches!(g, 2 | 4 | 7) {
                        return Err(AsyncComfortError::SafetyAbort(format!(
                            "Shifter gear is {label} (raw=0x{g:02X}), shift to Park before writing"
                        )));
                    }
                    if g == 3 {
                        warnings.push(String::from("Shifter is in Neutral (N)"));
                    }
                    label
                }
                _ => {
                    warnings.push(String::from("VCM gear (22 1156) unavailable"));
                    "N/A"
                }
            };

            let aux_12v = match read_uds_did_opt(bus, 0x797, 0x79A, 0x1103).await {
                Some(raw) if !raw.is_empty() => {
                    let v = raw[0] as f32 / 12.5;
                    if v < 11.0 {
                        return Err(AsyncComfortError::SafetyAbort(format!(
                            "12V battery is {v:.2} V (critical brownout < 11.0 V)"
                        )));
                    }
                    if v < 11.8 {
                        warnings.push(format!("Low 12V battery ({v:.2} V)"));
                    }
                    Some(v)
                }
                _ => None,
            };

            Ok(AsyncSafetySnapshot {
                mode: "leaf-ze1",
                speed_kmh,
                secondary_speed_kmh,
                motor_rpm,
                gear_label,
                aux_12v,
                warnings,
            })
        }
        GarageVehicle::Lr4 | GarageVehicle::PriusPlus => {
            let mut speed_kmh = None;
            if let Ok(resp) = bus
                .exchange_pdu(CanId::OBD_FUNCTIONAL_11, None, &[0x01, 0x0D])
                .await
                && resp.len() >= 3
                && resp[0] == 0x41
                && resp[1] == 0x0D
            {
                let v = resp[2] as f32;
                if v > 2.0 {
                    return Err(AsyncComfortError::SafetyAbort(format!(
                        "Vehicle speed is {v:.1} km/h (vehicle is moving)"
                    )));
                }
                speed_kmh = Some(v);
            } else {
                warnings.push(String::from("OBD-II 01 0D speed unavailable"));
            }

            let mut aux_12v = None;
            if let Ok(resp) = bus
                .exchange_pdu(CanId::OBD_FUNCTIONAL_11, None, &[0x01, 0x42])
                .await
                && resp.len() >= 4
                && resp[0] == 0x41
                && resp[1] == 0x42
            {
                let v = u16::from_be_bytes([resp[2], resp[3]]) as f32 / 1000.0;
                if v < 11.0 {
                    return Err(AsyncComfortError::SafetyAbort(format!(
                        "12V battery is {v:.2} V (critical brownout < 11.0 V)"
                    )));
                }
                if v < 11.8 {
                    warnings.push(format!("Low 12V battery ({v:.2} V)"));
                }
                aux_12v = Some(v);
            } else {
                warnings.push(String::from("OBD-II 01 42 voltage unavailable"));
            }

            let mut gear_label = "N/A";
            if vehicle == GarageVehicle::Lr4
                && let Some(gear_bytes) = read_uds_did_opt(bus, 0x7E1, 0x7E9, 0x1E1F).await
                && let Some(&g) = gear_bytes.first()
            {
                if g >= 0x02 {
                    return Err(AsyncComfortError::SafetyAbort(format!(
                        "JLR TCM engaged gear is 0x{g:02X}, shift to Park before writing"
                    )));
                }
                gear_label = if g == 0x01 { "N" } else { "P" };
            }

            Ok(AsyncSafetySnapshot {
                mode: "obd2-generic",
                speed_kmh,
                secondary_speed_kmh: None,
                motor_rpm: None,
                gear_label,
                aux_12v,
                warnings,
            })
        }
    }
}

/// Asynchronously read and decode all comfort customization settings for `vehicle`.
///
/// Deduplicates KWP `0x21 <read_lid>` (and Toyota `A8 03` mask) requests per ECU so multi-bitfield
/// blocks like Leaf ZE1 BCM `0x745 21 01` are read strictly **once** per call.
pub async fn read_comfort_all<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: GarageVehicle,
) -> Result<Vec<ComfortReading>, AsyncComfortError<B::Error>> {
    let mut a8_cache: BTreeMap<(u16, Option<u8>), Vec<u8>> = BTreeMap::new();
    let mut block_cache: BTreeMap<(u16, Option<u8>, u8), Vec<u8>> = BTreeMap::new();
    let mut a8_attempted: BTreeSet<(u16, Option<u8>)> = BTreeSet::new();
    let mut block_attempted: BTreeSet<(u16, Option<u8>, u8)> = BTreeSet::new();

    let mut out = Vec::new();
    for spec in comfort_settings_for(vehicle) {
        let Some(rd) = spec.read else {
            out.push(ComfortReading {
                spec,
                raw_value: None,
                mode: None,
                supported: true,
            });
            continue;
        };

        let ecu_key = (spec.tx_id, spec.ext_addr);
        if spec.write_style == ComfortWriteStyle::ToyotaA8Rmw
            && a8_attempted.insert(ecu_key)
            && let Ok(Some(resp)) =
                exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &[0xA8, 0x03]).await
            && resp.len() >= 2
            && resp[0] == 0xE8
            && resp[1] == 0x03
        {
            a8_cache.insert(ecu_key, resp);
        }

        let supported = if spec.write_style == ComfortWriteStyle::ToyotaA8Rmw {
            match a8_cache.get(&ecu_key) {
                Some(a8) => find_toyota_a8_mask(a8, rd.read_lid)
                    .is_some_and(|mask| toyota_a8_supports_bitfield(mask, &rd)),
                None => true,
            }
        } else {
            true
        };

        if !supported {
            out.push(ComfortReading {
                spec,
                raw_value: None,
                mode: None,
                supported: false,
            });
            continue;
        }

        let block_key = (spec.tx_id, spec.ext_addr, rd.read_lid);
        if block_attempted.insert(block_key)
            && let Ok(Some(resp)) = exchange_maybe_ext(
                bus,
                spec.tx_id,
                spec.rx_id,
                spec.ext_addr,
                &[0x21, rd.read_lid],
            )
            .await
            && resp.len() >= 2
            && resp[0] == 0x61
            && resp[1] == rd.read_lid
        {
            let wire = &resp[2..];
            let body = if spec.write_style == ComfortWriteStyle::ToyotaA8Rmw
                && let Some(a8) = a8_cache.get(&ecu_key)
                && let Some(mask) = find_toyota_a8_mask(a8, rd.read_lid)
            {
                let mut exp = vec![0u8; mask.len()];
                if toyota_expand_for_a8_mask(wire, mask, &mut exp).is_some() {
                    exp
                } else {
                    wire.to_vec()
                }
            } else {
                wire.to_vec()
            };
            block_cache.insert(block_key, body);
        }

        let (raw_value, mode) = match block_cache.get(&block_key) {
            Some(body) => (spec.decode_raw(body), spec.decode_mode(body)),
            None => (None, None),
        };
        out.push(ComfortReading {
            spec,
            raw_value,
            mode,
            supported: true,
        });
    }
    Ok(out)
}

/// Asynchronously apply a comfort customization setting by key and mode slug/value.
pub async fn apply_comfort_setting_by_name<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: GarageVehicle,
    setting_key: &str,
    mode_query: &str,
) -> Result<ComfortApplyResult, AsyncComfortError<B::Error>> {
    let spec = lookup_comfort_setting(vehicle, setting_key)
        .ok_or_else(|| AsyncComfortError::SettingNotFound(String::from(setting_key)))?;
    let mode = spec
        .find_mode(mode_query)
        .ok_or_else(|| AsyncComfortError::ModeNotFound {
            setting: spec.key,
            query: String::from(mode_query),
        })?;
    apply_comfort_setting(bus, spec, mode).await
}

/// Asynchronously apply one verified comfort customization setting with:
/// 1. Parked safety check ([`verify_parked_safety_async`])
/// 2. Best-effort pre-write `0x21` readback capture
/// 3. `0x10` diagnostic session open (when `session_subfunction != 0`)
/// 4. `0x3B` write (+ `extra_write_lids` + optional `commit_pdu`, or Toyota `A8 03` RMW)
/// 5. Best-effort `0x10 0x81` session close + `0x21` readback verification
pub async fn apply_comfort_setting<B: AsyncDiagnosticBus>(
    bus: &mut B,
    spec: &'static ComfortSettingSpec,
    mode: &'static CustomizeMode,
) -> Result<ComfortApplyResult, AsyncComfortError<B::Error>> {
    // 1. Parked safety gate
    let mut safety = verify_parked_safety_async(bus, spec.vehicle).await?;

    match spec.write_style {
        ComfortWriteStyle::SingleByte => {
            // 2. Best-effort before read
            let before_mode = if let Some(rd) = spec.read {
                match exchange_maybe_ext(
                    bus,
                    spec.tx_id,
                    spec.rx_id,
                    spec.ext_addr,
                    &[0x21, rd.read_lid],
                )
                .await
                {
                    Ok(Some(r)) if r.len() >= 2 && r[0] == 0x61 && r[1] == rd.read_lid => {
                        spec.decode_mode(&r[2..])
                    }
                    _ => None,
                }
            } else {
                None
            };

            // 3. Open KWP/UDS diagnostic session if required
            let mut session_opened = false;
            if spec.session_subfunction != 0 {
                let sreq = [0x10, spec.session_subfunction];
                let sresp = exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &sreq)
                    .await
                    .map_err(AsyncComfortError::Transport)?;
                let accepted = sresp.as_ref().is_some_and(|r| r.len() >= 2 && r[0] == 0x50);
                if !accepted && spec.session_subfunction != 0x03 {
                    let fb = exchange_maybe_ext(
                        bus,
                        spec.tx_id,
                        spec.rx_id,
                        spec.ext_addr,
                        &[0x10, 0x03],
                    )
                    .await
                    .map_err(AsyncComfortError::Transport)?;
                    if fb.as_ref().is_some_and(|r| r.len() >= 2 && r[0] == 0x50) {
                        session_opened = true;
                    } else {
                        safety.warnings.push(format!(
                            "ECU {} did not accept session 10 {:02X}; attempting write directly",
                            spec.ecu_name, spec.session_subfunction
                        ));
                    }
                } else if accepted {
                    session_opened = true;
                }
            }

            // 4. Write primary 0x3B PDU + extra_write_lids + optional commit_pdu
            let mut frames: Vec<[u8; 3]> = vec![spec.build_write_pdu(mode)];
            for &extra_lid in spec.extra_write_lids {
                frames.push([0x3B, extra_lid, mode.write_val]);
            }
            if let Some(commit) = spec.commit_pdu {
                frames.push(commit);
            }

            for frame in frames {
                let mut resp =
                    exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &frame)
                        .await
                        .map_err(AsyncComfortError::Transport)?;

                // Retry session open once if KWP P3 timeout caused NRC 0x7F
                if spec.session_subfunction != 0
                    && resp
                        .as_ref()
                        .is_some_and(|r| r.len() >= 3 && r[0] == 0x7F && r[2] == 0x7F)
                {
                    let _ = exchange_maybe_ext(
                        bus,
                        spec.tx_id,
                        spec.rx_id,
                        spec.ext_addr,
                        &[0x10, spec.session_subfunction],
                    )
                    .await;
                    resp = exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &frame)
                        .await
                        .map_err(AsyncComfortError::Transport)?;
                }

                match resp {
                    Some(r) if r.len() >= 2 && r[0] == 0x7B && r[1] == frame[1] => {}
                    Some(r) if r.len() >= 3 && r[0] == 0x7F => {
                        if session_opened {
                            let _ = exchange_maybe_ext(
                                bus,
                                spec.tx_id,
                                spec.rx_id,
                                spec.ext_addr,
                                &[0x10, 0x81],
                            )
                            .await;
                        }
                        return Err(AsyncComfortError::NegativeResponse {
                            sid: r[1],
                            nrc: r[2],
                        });
                    }
                    Some(r) => return Err(AsyncComfortError::UnexpectedReply(r)),
                    None => return Err(AsyncComfortError::NoResponse),
                }
            }

            // 5. Return to default session best-effort & verify via 0x21 readback
            if session_opened {
                let _ =
                    exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &[0x10, 0x81])
                        .await;
            }

            let (after_mode, verified) = if let Some(rd) = spec.read {
                let r = exchange_maybe_ext(
                    bus,
                    spec.tx_id,
                    spec.rx_id,
                    spec.ext_addr,
                    &[0x21, rd.read_lid],
                )
                .await
                .map_err(AsyncComfortError::Transport)?;
                let decoded = r
                    .as_ref()
                    .filter(|b| b.len() >= 2 && b[0] == 0x61 && b[1] == rd.read_lid)
                    .and_then(|b| spec.decode_mode(&b[2..]));
                let ok = decoded.is_some_and(|m| m.slug == mode.slug);
                (decoded, ok)
            } else {
                (None, true)
            };

            Ok(ComfortApplyResult {
                spec,
                target_mode: mode,
                before_mode,
                after_mode,
                verified,
                safety,
            })
        }
        ComfortWriteStyle::ToyotaA8Rmw => {
            let rd = spec
                .read
                .ok_or(AsyncComfortError::UnsupportedByEcu(spec.key))?;
            let a8_resp =
                exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &[0xA8, 0x03])
                    .await
                    .map_err(AsyncComfortError::Transport)?;
            let a8_mask: Option<Vec<u8>> = a8_resp
                .as_ref()
                .filter(|r| r.len() >= 2 && r[0] == 0xE8 && r[1] == 0x03)
                .and_then(|r| find_toyota_a8_mask(r, rd.read_lid).map(|m| m.to_vec()));

            if let Some(ref mask) = a8_mask
                && !toyota_a8_supports_bitfield(mask, &rd)
            {
                return Err(AsyncComfortError::UnsupportedByEcu(spec.key));
            }

            let read_resp = exchange_maybe_ext(
                bus,
                spec.tx_id,
                spec.rx_id,
                spec.ext_addr,
                &[0x21, rd.read_lid],
            )
            .await
            .map_err(AsyncComfortError::Transport)?
            .ok_or(AsyncComfortError::NoResponse)?;
            if read_resp.len() < 2 || read_resp[0] != 0x61 || read_resp[1] != rd.read_lid {
                return Err(AsyncComfortError::UnexpectedReply(read_resp));
            }
            let wire = &read_resp[2..];
            let mut expanded = if let Some(ref mask) = a8_mask {
                let mut exp = vec![0u8; mask.len()];
                toyota_expand_for_a8_mask(wire, mask, &mut exp);
                exp
            } else {
                wire.to_vec()
            };
            let before_mode = spec.decode_mode(&expanded);
            rd.apply(&mut expanded, mode.write_val);

            let mut wpdu = Vec::with_capacity(2 + expanded.len());
            wpdu.push(0x3B);
            wpdu.push(spec.write_lid);
            wpdu.extend_from_slice(&expanded);

            let wresp = exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &wpdu)
                .await
                .map_err(AsyncComfortError::Transport)?;
            match wresp {
                Some(r) if r.len() >= 2 && r[0] == 0x7B && r[1] == spec.write_lid => {}
                Some(r) if r.len() >= 3 && r[0] == 0x7F => {
                    return Err(AsyncComfortError::NegativeResponse {
                        sid: r[1],
                        nrc: r[2],
                    });
                }
                Some(r) => return Err(AsyncComfortError::UnexpectedReply(r)),
                None => return Err(AsyncComfortError::NoResponse),
            }

            // Read back & verify
            let verify_resp = exchange_maybe_ext(
                bus,
                spec.tx_id,
                spec.rx_id,
                spec.ext_addr,
                &[0x21, rd.read_lid],
            )
            .await
            .map_err(AsyncComfortError::Transport)?;
            let after_mode = verify_resp
                .as_ref()
                .filter(|r| r.len() >= 2 && r[0] == 0x61 && r[1] == rd.read_lid)
                .and_then(|r| {
                    let wire2 = &r[2..];
                    if let Some(ref mask) = a8_mask {
                        let mut exp2 = vec![0u8; mask.len()];
                        toyota_expand_for_a8_mask(wire2, mask, &mut exp2)?;
                        spec.decode_mode(&exp2)
                    } else {
                        spec.decode_mode(wire2)
                    }
                });
            let verified = after_mode.is_some_and(|m| m.slug == mode.slug);
            Ok(ComfortApplyResult {
                spec,
                target_mode: mode,
                before_mode,
                after_mode,
                verified,
                safety,
            })
        }
    }
}

// =============================================================================
// 3. Async Multi-ECU DTC Scanning (UDS 0x19 0x02 0xFF -> KWP 0x18 0x00 0xFF 0x00)
// =============================================================================

/// Target ECU descriptor for [`scan_dtcs_async`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtcScanTarget<'a> {
    pub name: &'a str,
    pub tx_id: CanId,
    pub rx_id: CanId,
    /// Optional ISO 15765-2 extended address byte (e.g. Toyota `0x750:40`).
    pub ext_addr: Option<u8>,
}

impl<'a> DtcScanTarget<'a> {
    pub const fn normal_11(name: &'a str, tx_id: u16, rx_id: u16) -> Self {
        Self {
            name,
            tx_id: CanId::Standard(tx_id),
            rx_id: CanId::Standard(rx_id),
            ext_addr: None,
        }
    }

    pub const fn extended_11(name: &'a str, tx_id: u16, rx_id: u16, ext_addr: u8) -> Self {
        Self {
            name,
            tx_id: CanId::Standard(tx_id),
            rx_id: CanId::Standard(rx_id),
            ext_addr: Some(ext_addr),
        }
    }

    pub const fn normal_29(name: &'a str, tx_id: u32, rx_id: u32) -> Self {
        Self {
            name,
            tx_id: CanId::Extended(tx_id),
            rx_id: CanId::Extended(rx_id),
            ext_addr: None,
        }
    }
}

/// Diagnostic protocol that successfully answered the DTC query on an ECU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtcProtocolUsed {
    /// ISO 14229 UDS `0x19 0x02 0xFF` (`0x59 0x02`).
    Uds19,
    /// ISO 14230-3 KWP2000 `0x18 0x00 0xFF 0x00` (`0x58`).
    Kwp18,
}

/// One decoded Diagnostic Trouble Code with SAE J2012 code string and optional description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDtcEntry {
    pub dtc: UdsDtc,
    pub code: String,
    pub status: DtcStatusMask,
    pub description: Option<&'static str>,
}

impl DecodedDtcEntry {
    fn from_uds_dtc(dtc: UdsDtc, vehicle: Option<GarageVehicle>) -> Self {
        let ascii = dtc.base.to_ascii();
        let code = String::from(core::str::from_utf8(&ascii).unwrap_or("?????"));
        let description = lookup_standard_dtc(dtc.base).or_else(|| match vehicle {
            Some(GarageVehicle::LeafZe1) => lookup_leaf_ze1_dtc(dtc.base).map(|s| s.description),
            _ => None,
        });
        Self {
            dtc,
            code,
            status: dtc.status,
            description,
        }
    }
}

/// Per-ECU outcome produced by [`scan_dtcs_async`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcuDtcScanResult {
    pub ecu_name: String,
    pub tx_id: CanId,
    pub rx_id: CanId,
    /// `true` when the ECU responded on the bus (positive reply or valid UDS/KWP NRC).
    pub online: bool,
    pub protocol: Option<DtcProtocolUsed>,
    pub dtcs: Vec<DecodedDtcEntry>,
    /// Final negative response `(sid, nrc)` when the ECU was online but rejected both UDS and KWP.
    pub negative_response: Option<(u8, u8)>,
}

impl EcuDtcScanResult {
    /// Returns `true` when the ECU returned a verified positive DTC read (`0x59 0x02` or `0x58`).
    pub const fn read_succeeded(&self) -> bool {
        self.online && self.protocol.is_some()
    }

    /// Returns `true` when the ECU confirmed CAN presence via a negative response (`0x7F`)
    /// without completing a verified DTC read.
    pub const fn read_rejected(&self) -> bool {
        self.online && self.protocol.is_none()
    }
}

/// Multi-ECU DTC scan report returned by [`scan_dtcs_async`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcScanReport {
    pub ecus: Vec<EcuDtcScanResult>,
    pub online_ecus: usize,
    pub total_dtcs: usize,
}

/// Errors returned by [`scan_dtcs_async`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncDtcScanError<E> {
    ReadOnlyBlocked(ReadOnlyViolation),
    Transport(E),
}

async fn exchange_dtc_pdu<B: AsyncDiagnosticBus>(
    bus: &mut B,
    target: &DtcScanTarget<'_>,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, AsyncDtcScanError<B::Error>> {
    check_read_only_uds(payload).map_err(AsyncDtcScanError::ReadOnlyBlocked)?;
    let res = match target.ext_addr {
        Some(ext) => {
            let (CanId::Standard(tx), CanId::Standard(rx)) = (target.tx_id, target.rx_id) else {
                return Ok(None);
            };
            bus.exchange_extended_pdu(tx, rx, ext, payload).await
        }
        None => bus
            .exchange_pdu(target.tx_id, Some(target.rx_id), payload)
            .await
            .map(Some),
    };
    match res {
        Ok(opt) => Ok(opt),
        Err(e) if bus.is_no_response_error(&e) => Ok(None),
        Err(e) => Err(AsyncDtcScanError::Transport(e)),
    }
}

/// Asynchronously scan multiple ECUs for DTCs using UDS `0x19 0x02 0xFF` with automatic
/// KWP2000 `0x18 0x00 0xFF 0x00` fallback on `NRC 0x11` (ServiceNotSupported) or `NRC 0x12`
/// (SubFunctionNotSupported).
///
/// Strictly enforces [`check_read_only_uds`] on every outgoing PDU, treats non-fatal
/// no-response errors as offline ECUs (`online: false`), and propagates fatal transport errors.
/// Uses generic SAE J2012 descriptions only; call [`scan_dtcs_for_vehicle_async`] to enable
/// vehicle-specific OEM DTC description enrichment (e.g. Nissan Leaf ZE1 ADAS codes).
pub async fn scan_dtcs_async<B: AsyncDiagnosticBus>(
    bus: &mut B,
    targets: &[DtcScanTarget<'_>],
) -> Result<DtcScanReport, AsyncDtcScanError<B::Error>> {
    scan_dtcs_inner(bus, None, targets).await
}

/// Asynchronously scan multiple ECUs for DTCs with vehicle-scoped OEM DTC description
/// enrichment (e.g. Nissan Leaf ZE1 ADAS/FEB/ABS/EV codes are applied only when
/// `vehicle == GarageVehicle::LeafZe1`).
pub async fn scan_dtcs_for_vehicle_async<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: GarageVehicle,
    targets: &[DtcScanTarget<'_>],
) -> Result<DtcScanReport, AsyncDtcScanError<B::Error>> {
    scan_dtcs_inner(bus, Some(vehicle), targets).await
}

async fn scan_dtcs_inner<B: AsyncDiagnosticBus>(
    bus: &mut B,
    vehicle: Option<GarageVehicle>,
    targets: &[DtcScanTarget<'_>],
) -> Result<DtcScanReport, AsyncDtcScanError<B::Error>> {
    const UDS_READ_DTC: &[u8] = &[0x19, 0x02, 0xFF];
    const KWP_READ_DTC: &[u8] = &[0x18, 0x00, 0xFF, 0x00];

    let mut ecus = Vec::with_capacity(targets.len());
    let mut online_ecus = 0usize;
    let mut total_dtcs = 0usize;

    for target in targets {
        let mut online = false;
        let mut protocol = None;
        let mut dtcs = Vec::new();
        let mut negative_response = None;

        if let Some(resp) = exchange_dtc_pdu(bus, target, UDS_READ_DTC).await? {
            let classified = classify_uds_dtc_reply(&resp);
            match classified {
                UdsDtcReply::Positive { .. } => {
                    online = true;
                    protocol = Some(DtcProtocolUsed::Uds19);
                    for u in classified.dtcs() {
                        dtcs.push(DecodedDtcEntry::from_uds_dtc(u, vehicle));
                    }
                }
                UdsDtcReply::NegativeResponse { sid, nrc } => {
                    online = true;
                    if classified.should_fallback_to_kwp() {
                        match exchange_dtc_pdu(bus, target, KWP_READ_DTC).await? {
                            Some(kresp) if kresp.len() >= 2 && kresp[0] == 0x58 => {
                                protocol = Some(DtcProtocolUsed::Kwp18);
                                for u in iter_kwp_18_dtcs(&kresp) {
                                    dtcs.push(DecodedDtcEntry::from_uds_dtc(u, vehicle));
                                }
                            }
                            Some(kresp) if kresp.len() >= 3 && kresp[0] == 0x7F => {
                                negative_response = Some((kresp[1], kresp[2]));
                            }
                            _ => {
                                negative_response = Some((sid, nrc));
                            }
                        }
                    } else {
                        negative_response = Some((sid, nrc));
                    }
                }
                UdsDtcReply::Unrecognized => {}
            }
        }

        if online {
            online_ecus += 1;
        }
        total_dtcs += dtcs.len();
        ecus.push(EcuDtcScanResult {
            ecu_name: String::from(target.name),
            tx_id: target.tx_id,
            rx_id: target.rx_id,
            online,
            protocol,
            dtcs,
            negative_response,
        });
    }

    Ok(DtcScanReport {
        ecus,
        online_ecus,
        total_dtcs,
    })
}

#[cfg(test)]
mod tests {
    use core::{
        future::Future,
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };

    use canopy_emu::{EmulatorMode, build_brand_vehicle};
    use canopy_proto::{Brand, Dtc};

    use super::*;
    use crate::async_emu::{AsyncEmuError, AsyncVehicleEmulatorBus};

    fn noop_waker() -> Waker {
        unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
            RawWaker::new(ptr, &VTABLE)
        }
        unsafe fn wake_fn(_ptr: *const ()) {}
        unsafe fn drop_fn(_ptr: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = core::pin::pin!(fut);
        for _ in 0..20_000 {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
        panic!("future stalled");
    }

    #[test]
    fn scan_dtcs_async_multi_ecu_over_emulator_bus_reports_online_offline_and_dtcs() {
        let emu = build_brand_vehicle(Brand::Jlr).with_mode(EmulatorMode::StrictReadOnly);
        let mut bus = AsyncVehicleEmulatorBus::new(emu).with_pending_polls(1);

        let targets = [
            DtcScanTarget::normal_11("ECM", 0x7E0, 0x7E8),
            DtcScanTarget::normal_11("BCM", 0x726, 0x72E),
            DtcScanTarget::normal_11("Unfitted-ECU", 0x7A0, 0x7A8),
        ];

        let report = block_on(scan_dtcs_async(&mut bus, &targets)).unwrap();
        assert_eq!(report.ecus.len(), 3);
        assert_eq!(report.online_ecus, 2);

        // ECM is online via UDS 0x19
        assert!(report.ecus[0].online);
        assert_eq!(report.ecus[0].protocol, Some(DtcProtocolUsed::Uds19));

        // JLR LR4 BCM has 4 seeded DTCs via UDS 0x19
        assert!(report.ecus[1].online);
        assert_eq!(report.ecus[1].protocol, Some(DtcProtocolUsed::Uds19));
        assert_eq!(report.ecus[1].dtcs.len(), 4);
        assert!(report.total_dtcs >= 4);

        // Unfitted ECU is marked offline without aborting the scan
        assert!(!report.ecus[2].online);
        assert_eq!(report.ecus[2].protocol, None);
        assert!(report.ecus[2].dtcs.is_empty());
    }

    #[test]
    fn scan_dtcs_async_falls_back_to_kwp_18_00_on_nrc_11_and_12() {
        /// Wrapper around `AsyncVehicleEmulatorBus` that forces UDS 0x19 to reply with NRC 0x11
        /// on `0x79B` (simulating a KWP-only Nissan LBC) and NRC 0x12 on `0x745` (BCM),
        /// while forwarding KWP `0x18 0x00 0xFF 0x00` directly to the real Leaf ZE1 emulator!
        struct KwpFallbackBus {
            inner: AsyncVehicleEmulatorBus,
        }

        impl AsyncDiagnosticBus for KwpFallbackBus {
            type Error = AsyncEmuError;

            async fn exchange_pdu(
                &mut self,
                tx: CanId,
                rx: Option<CanId>,
                payload: &[u8],
            ) -> Result<Vec<u8>, Self::Error> {
                if payload == [0x19, 0x02, 0xFF] {
                    if tx == CanId::Standard(0x79B) {
                        return Ok(vec![0x7F, 0x19, 0x11]);
                    }
                    if tx == CanId::Standard(0x745) {
                        return Ok(vec![0x7F, 0x19, 0x12]);
                    }
                }
                self.inner.exchange_pdu(tx, rx, payload).await
            }

            fn is_no_response_error(&self, err: &Self::Error) -> bool {
                self.inner.is_no_response_error(err)
            }
        }

        let mut emu = build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::StrictReadOnly);
        // Inject a known DTC into Leaf ZE1 LBC (0x79B -> 0x7BB) and BCM (0x745 -> 0x765)
        let p31e7 = UdsDtc::new(Dtc::parse("P31E7").unwrap(), 0x00, DtcStatusMask(0x09));
        let b2562 = UdsDtc::new(Dtc::parse("B2562").unwrap(), 0x00, DtcStatusMask(0x08));
        assert!(emu.inject_dtc("LBC", p31e7));
        assert!(emu.inject_dtc("BCM", b2562));

        let mut bus = KwpFallbackBus {
            inner: AsyncVehicleEmulatorBus::new(emu).with_pending_polls(1),
        };
        let targets = [
            DtcScanTarget::normal_11("LBC", 0x79B, 0x7BB),
            DtcScanTarget::normal_11("BCM", 0x745, 0x765),
            DtcScanTarget::normal_11("Offline", 0x7F0, 0x7F8),
        ];

        let report = block_on(scan_dtcs_async(&mut bus, &targets)).unwrap();
        assert_eq!(report.online_ecus, 2);

        // LBC fell back on NRC 0x11 -> KWP 0x18 0x00 0xFF 0x00
        assert!(report.ecus[0].online);
        assert_eq!(report.ecus[0].protocol, Some(DtcProtocolUsed::Kwp18));
        assert!(report.ecus[0].dtcs.iter().any(|d| d.code == "P31E7"));

        // BCM fell back on NRC 0x12 -> KWP 0x18 0x00 0xFF 0x00
        assert!(report.ecus[1].online);
        assert_eq!(report.ecus[1].protocol, Some(DtcProtocolUsed::Kwp18));
        assert!(report.ecus[1].dtcs.iter().any(|d| d.code == "B2562"));

        // Offline ECU gracefully reported as offline
        assert!(!report.ecus[2].online);
    }

    #[test]
    fn scan_dtcs_async_distinguishes_rejected_reads_and_ignores_echo_noise() {
        struct ScriptedDtcBus;

        impl AsyncDiagnosticBus for ScriptedDtcBus {
            type Error = core::convert::Infallible;

            async fn exchange_pdu(
                &mut self,
                tx: CanId,
                _rx: Option<CanId>,
                _payload: &[u8],
            ) -> Result<Vec<u8>, Self::Error> {
                match tx {
                    // SecurityAccessDenied (`7F 19 33`) -> online, read_rejected
                    CanId::Standard(0x723) => Ok(vec![0x7F, 0x19, 0x33]),
                    // Positive UDS 59 02 with C1A16-00 (Leaf ZE1 radar blocked)
                    CanId::Standard(0x707) => {
                        let c1a16 = Dtc::parse("C1A16").unwrap().to_be_bytes();
                        Ok(vec![
                            0x59,
                            0x02,
                            0xFF,
                            c1a16[0],
                            c1a16[1],
                            0x00,
                            DtcStatusMask::TEST_FAILED | DtcStatusMask::CONFIRMED_DTC,
                        ])
                    }
                    // Echoed request bytes -> must NOT be falsely marked online
                    _ => Ok(vec![0x19, 0x02, 0xFF]),
                }
            }
        }

        let mut bus = ScriptedDtcBus;
        let targets = [
            DtcScanTarget::normal_11("RADAR", 0x723, 0x735),
            DtcScanTarget::normal_11("ADAS_CAM", 0x707, 0x727),
            DtcScanTarget::normal_11("ECHO_NOISE", 0x799, 0x79A),
        ];
        let report = block_on(scan_dtcs_async(&mut bus, &targets)).unwrap();
        assert_eq!(report.online_ecus, 2);
        assert!(report.ecus[0].online);
        assert!(report.ecus[0].read_rejected());
        assert!(!report.ecus[0].read_succeeded());
        assert_eq!(report.ecus[0].negative_response, Some((0x19, 0x33)));

        assert!(report.ecus[1].read_succeeded());
        assert_eq!(report.ecus[1].dtcs.len(), 1);
        assert_eq!(report.ecus[1].dtcs[0].code, "C1A16");
        // Generic scanner must NOT apply Leaf-specific OEM descriptions without vehicle context.
        assert_eq!(report.ecus[1].dtcs[0].description, None);

        assert!(!report.ecus[2].online);

        // Vehicle-scoped scanner applies Leaf ZE1 descriptions ONLY for LeafZe1.
        let leaf_report = block_on(scan_dtcs_for_vehicle_async(
            &mut bus,
            GarageVehicle::LeafZe1,
            &targets,
        ))
        .unwrap();
        assert!(
            leaf_report.ecus[1].dtcs[0]
                .description
                .unwrap_or("")
                .contains("Radar")
        );

        let lr4_report = block_on(scan_dtcs_for_vehicle_async(
            &mut bus,
            GarageVehicle::Lr4,
            &targets,
        ))
        .unwrap();
        assert_eq!(lr4_report.ecus[1].dtcs[0].description, None);
    }
}
