//! Parked-only generic vehicle comfort customization workflow (`canopy customize`).
//!
//! Supports:
//!   1. **Nissan Leaf ZE1 (`leaf-ze1`)**: 73 multi-mode KWP2000 comfort settings across
//!      `BCM`, `HVAC`, `SONAR_C`, `AVM`, and `VSP` with bitfield readback & commit framing.
//!   2. **All 28 brands (`lr4`/`jlr`, `prius-plus`/`toyota`, `bmw`, `vag`, `ford`, `generic`, ...)**:
//!      reads, backs up, toggles (`on`/`off`), verifies, and restores every verified
//!      `UDS 0x22/0x2E` and `KWP 0x21/0x3B` option in `canopy_db::FEATURE_OPTIONS`.
//!   3. **Generic Raw Comfort/Routine Writes (`--ecu-tx ... --set-raw kwp:LID=HEX | uds:DID=HEX | routine:RID[=HEX]`)**:
//!      works against any ECU on any vehicle using `0x3B`, `0x2E`, or `0x31` StartRoutine.
//!
//! Safety boundaries on every write:
//!   - Hard-aborts only on real hazards: confirmed movement (`speed > 2 km/h` or traction RPM > 50),
//!     active Drive/Reverse gear, or critical 12V brownout (`< 11.0 V`).
//!   - Missing OBD PIDs (`01 0D` / `01 42`), IG-ON resting voltage (`11.8–12.1 V`), and sleeping
//!     secondary ECUs warn instead of falsely blocking valid writes.
//!   - Automatic pre-write JSON snapshot backup + `--restore <BACKUP.json>` + optional `--dry-run`.
//!   - Never transmits `0x27` SecurityAccess or flash/memory-overwrite SIDs on live hardware.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use canopy_adapters::{SerialElm327Bus, TcpElm327Bus};
use canopy_db::{
    ComfortSettingSpec, CustomizeMode, FeatureOptionSpec, GarageVehicle, OptionStorage,
    comfort_settings_for, find_toyota_a8_mask, lookup_comfort_setting, options_for_brand,
    toyota_a8_supports_bitfield, toyota_expand_for_a8_mask,
};
use canopy_emu::{EmulatorMode, VehicleEmulator, build_brand_vehicle};
use canopy_proto::{Brand, CanId, LinkProtocol};

/// Minimal diagnostic transport trait supporting both read and gated write exchanges.
pub trait DiagBus {
    fn set_isotp_pair(&mut self, tx: CanId, rx: Option<CanId>) -> Result<(), String>;
    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String>;
    fn exchange_extended(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String>;
}

struct EmuDiagBus(VehicleEmulator);

impl DiagBus for EmuDiagBus {
    fn set_isotp_pair(&mut self, _tx: CanId, _rx: Option<CanId>) -> Result<(), String> {
        Ok(())
    }

    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        let replies = self.0.exchange_pdu(target, payload);
        Ok(replies
            .into_iter()
            .map(|r| (r.response_id, r.payload))
            .collect())
    }

    fn exchange_extended(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        let _ = rx;
        Ok(self
            .0
            .exchange_extended_pdu(CanId::Standard(tx), ext_addr, payload)
            .map(|r| r.payload))
    }
}

struct TcpDiagBus(TcpElm327Bus);

impl DiagBus for TcpDiagBus {
    fn set_isotp_pair(&mut self, tx: CanId, rx: Option<CanId>) -> Result<(), String> {
        self.0.set_isotp_pair(tx, rx)
    }

    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.0.exchange_pdu(target, payload)
    }

    fn exchange_extended(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        self.0.exchange_extended_isotp(tx, rx, ext_addr, payload)
    }
}

struct SerialDiagBus(SerialElm327Bus);

impl DiagBus for SerialDiagBus {
    fn set_isotp_pair(&mut self, tx: CanId, rx: Option<CanId>) -> Result<(), String> {
        self.0.set_isotp_pair(tx, rx)
    }

    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.0.exchange_pdu(target, payload)
    }

    fn exchange_extended(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        self.0.exchange_extended_isotp(tx, rx, ext_addr, payload)
    }
}

/// Target resolved from the CLI `<vehicle|brand|generic>` argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomizeTarget {
    /// Dedicated 5-ECU Nissan Leaf ZE1 comfort catalog (73 multi-mode KWP2000 settings).
    LeafZe1,
    /// Dedicated 4-ECU Toyota Prius+ (ZVW40) A8 03 catalog (29 hardware-verified settings
    /// across METER 0x7C0, AC 0x7C4, MAIN_BODY 0x750:40, and SMART_KEY 0x750:B5).
    PriusPlus,
    /// Generic multi-brand catalog backed by `canopy_db::FEATURE_OPTIONS` (+ `--set-raw`).
    Brand(Brand),
}

impl CustomizeTarget {
    pub fn parse(slug: &str) -> Option<Self> {
        match slug.to_ascii_lowercase().as_str() {
            "leaf-ze1" | "leaf" | "ze1" | "nissan" => Some(Self::LeafZe1),
            "prius-plus" | "prius+" | "priusv" | "zvw40" => Some(Self::PriusPlus),
            "lr4" | "disco4" | "discovery4" | "l319" => Some(Self::Brand(Brand::Jlr)),
            "generic" | "obd" | "generic-obd" => Some(Self::Brand(Brand::GenericObd)),
            other => Brand::from_slug(other).map(Self::Brand),
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::LeafZe1 => "leaf-ze1",
            Self::PriusPlus => "prius-plus",
            Self::Brand(b) => b.slug(),
        }
    }

    pub fn brand(self) -> Brand {
        match self {
            Self::LeafZe1 => Brand::Nissan,
            Self::PriusPlus => Brand::Toyota,
            Self::Brand(b) => b,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::LeafZe1 => GarageVehicle::LeafZe1.title(),
            Self::PriusPlus => GarageVehicle::PriusPlus.title(),
            Self::Brand(b) => b.display_name(),
        }
    }
}

/// Telemetry snapshot captured by the parked safety check.
#[derive(Debug, Clone)]
pub struct SafetySnapshot {
    pub mode: &'static str,
    pub speed_kmh: Option<f32>,
    pub secondary_speed_kmh: Option<f32>,
    pub motor_rpm: Option<u16>,
    pub gear_label: &'static str,
    pub aux_12v: Option<f32>,
    pub warnings: Vec<String>,
}

/// Result of attempting to apply one comfort customization write.
#[derive(Debug, Clone)]
pub struct WriteOutcome {
    pub ecu_name: String,
    pub key: String,
    pub write_pdu: Vec<u8>,
    pub target_slug: String,
    pub before_slug: Option<String>,
    pub after_slug: Option<String>,
    pub status: String,
    pub ok: bool,
}

/// One raw generic config/routine write (`0x3B` KWP, `0x2E` UDS, or `0x31 0x01` RoutineControl).
/// Flash/memory-overwrite and security-bypass SIDs (`0x27`, `0x34..0x37`, `0x3D`) are never permitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawWriteSpec {
    Kwp { lid: u8, data: Vec<u8> },
    Uds { did: u16, data: Vec<u8> },
    Routine { rid: u16, data: Vec<u8> },
}

impl RawWriteSpec {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let (kind, rest) = expr.split_once(':').ok_or_else(|| {
            format!(
                "Invalid --set-raw '{expr}': expected kwp:LID=HEX, uds:DID=HEX, or routine:RID[=HEX]"
            )
        })?;
        match kind.trim().to_ascii_lowercase().as_str() {
            "kwp" | "3b" => {
                let (id_s, data_s) = rest
                    .split_once('=')
                    .ok_or_else(|| format!("Invalid --set-raw '{expr}': missing '='"))?;
                let id_clean = id_s
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| id_s.trim().strip_prefix("0X"))
                    .unwrap_or(id_s.trim());
                let data = hex_to_bytes(data_s.trim())?;
                if data.is_empty() {
                    return Err(format!("Invalid --set-raw '{expr}': empty write payload"));
                }
                let lid = u8::from_str_radix(id_clean, 16)
                    .map_err(|_| format!("Invalid KWP LID '{id_s}' (expected 1-byte hex)"))?;
                Ok(Self::Kwp { lid, data })
            }
            "uds" | "2e" => {
                let (id_s, data_s) = rest
                    .split_once('=')
                    .ok_or_else(|| format!("Invalid --set-raw '{expr}': missing '='"))?;
                let id_clean = id_s
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| id_s.trim().strip_prefix("0X"))
                    .unwrap_or(id_s.trim());
                let data = hex_to_bytes(data_s.trim())?;
                if data.is_empty() {
                    return Err(format!("Invalid --set-raw '{expr}': empty write payload"));
                }
                let did = u16::from_str_radix(id_clean, 16)
                    .map_err(|_| format!("Invalid UDS DID '{id_s}' (expected 2-byte hex)"))?;
                Ok(Self::Uds { did, data })
            }
            "routine" | "31" => {
                let (id_s, data) = match rest.split_once('=') {
                    Some((id, hex)) => (id, hex_to_bytes(hex.trim())?),
                    None => (rest, Vec::new()),
                };
                let id_clean = id_s
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| id_s.trim().strip_prefix("0X"))
                    .unwrap_or(id_s.trim());
                let rid = u16::from_str_radix(id_clean, 16)
                    .map_err(|_| format!("Invalid Routine ID '{id_s}' (expected 2-byte hex)"))?;
                Ok(Self::Routine { rid, data })
            }
            other => Err(format!(
                "Unsupported --set-raw protocol '{other}': permitted protocols are 'kwp' (0x3B), 'uds' (0x2E), and 'routine' (0x31)"
            )),
        }
    }

    pub fn key_name(&self) -> String {
        match self {
            Self::Kwp { lid, .. } => format!("kwp:0x{lid:02X}"),
            Self::Uds { did, .. } => format!("uds:0x{did:04X}"),
            Self::Routine { rid, .. } => format!("routine:0x{rid:04X}"),
        }
    }

    pub fn read_pdu(&self) -> Option<Vec<u8>> {
        match self {
            Self::Kwp { lid, .. } => Some(vec![0x21, *lid]),
            Self::Uds { did, .. } => {
                let [hi, lo] = did.to_be_bytes();
                Some(vec![0x22, hi, lo])
            }
            Self::Routine { .. } => None,
        }
    }

    pub fn write_pdu(&self) -> Vec<u8> {
        match self {
            Self::Kwp { lid, data } => {
                let mut v = Vec::with_capacity(2 + data.len());
                v.push(0x3B);
                v.push(*lid);
                v.extend_from_slice(data);
                v
            }
            Self::Uds { did, data } => {
                let [hi, lo] = did.to_be_bytes();
                let mut v = Vec::with_capacity(3 + data.len());
                v.push(0x2E);
                v.push(hi);
                v.push(lo);
                v.extend_from_slice(data);
                v
            }
            Self::Routine { rid, data } => {
                let [hi, lo] = rid.to_be_bytes();
                let mut v = Vec::with_capacity(4 + data.len());
                v.push(0x31);
                v.push(0x01); // startRoutine
                v.push(hi);
                v.push(lo);
                v.extend_from_slice(data);
                v
            }
        }
    }

    pub fn expected_ack_prefix(&self) -> Vec<u8> {
        match self {
            Self::Kwp { lid, .. } => vec![0x7B, *lid],
            Self::Uds { did, .. } => {
                let [hi, lo] = did.to_be_bytes();
                vec![0x6E, hi, lo]
            }
            Self::Routine { rid, .. } => {
                let [hi, lo] = rid.to_be_bytes();
                vec![0x71, 0x01, hi, lo]
            }
        }
    }

    pub fn read_header_len(&self) -> usize {
        match self {
            Self::Kwp { .. } => 2,
            Self::Uds { .. } => 3,
            Self::Routine { .. } => 4,
        }
    }

    pub fn read_pos_sid(&self) -> u8 {
        match self {
            Self::Kwp { .. } => 0x61,
            Self::Uds { .. } => 0x62,
            Self::Routine { .. } => 0x71,
        }
    }
}

fn exchange_one_id(
    bus: &mut dyn DiagBus,
    tx: CanId,
    rx: Option<CanId>,
    req: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    bus.set_isotp_pair(tx, rx)?;
    let replies = bus.exchange(tx, req)?;
    Ok(replies.into_iter().next().map(|(_, p)| p))
}

fn exchange_one(
    bus: &mut dyn DiagBus,
    tx: u16,
    rx: u16,
    req: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    exchange_one_id(bus, CanId::Standard(tx), Some(CanId::Standard(rx)), req)
}

fn read_uds_did_id(
    bus: &mut dyn DiagBus,
    tx: CanId,
    rx: Option<CanId>,
    did: u16,
) -> Result<Vec<u8>, String> {
    let req = [0x22, (did >> 8) as u8, did as u8];
    let Some(resp) = exchange_one_id(bus, tx, rx, &req)? else {
        return Err(format!("No response from {tx:?} for DID 0x{did:04X}"));
    };
    if resp.len() >= 3
        && resp[0] == 0x62
        && resp[1] == (did >> 8) as u8
        && resp[2] == (did & 0xFF) as u8
    {
        Ok(resp[3..].to_vec())
    } else {
        Err(format!(
            "Unexpected reply from {tx:?} for DID 0x{did:04X}: {}",
            bytes_to_hex(&resp)
        ))
    }
}

fn read_uds_did(bus: &mut dyn DiagBus, tx: u16, rx: u16, did: u16) -> Result<Vec<u8>, String> {
    read_uds_did_id(bus, CanId::Standard(tx), Some(CanId::Standard(rx)), did)
}

fn read_kwp_local_id(
    bus: &mut dyn DiagBus,
    tx: CanId,
    rx: Option<CanId>,
    lid: u8,
) -> Result<Vec<u8>, String> {
    let req = [0x21, lid];
    let Some(resp) = exchange_one_id(bus, tx, rx, &req)? else {
        return Err(format!("No response from {tx:?} for KWP 21 {lid:02X}"));
    };
    if resp.len() >= 2 && resp[0] == 0x61 && resp[1] == lid {
        Ok(resp[2..].to_vec())
    } else {
        Err(format!(
            "Unexpected reply from {tx:?} for KWP 21 {lid:02X}: {}",
            bytes_to_hex(&resp)
        ))
    }
}

fn read_kwp_local(bus: &mut dyn DiagBus, tx: u16, rx: u16, lid: u8) -> Result<Vec<u8>, String> {
    read_kwp_local_id(bus, CanId::Standard(tx), Some(CanId::Standard(rx)), lid)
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

/// Smart parked safety check for Nissan Leaf ZE1.
///
/// Hard-aborts only on real hazards: confirmed vehicle movement (`> 2 km/h` or RPM `> 50`),
/// active driving gear (`R` / `D` / `B`), or critical 12V brownout (`< 11.0 V`).
/// Resting IG-ON voltage (`11.8–12.1 V`), Ready-OFF (`gear == 0`), and sleeping secondary
/// ECUs warn instead of falsely blocking valid writes.
pub fn verify_leaf_ze1_parked_safety_gate(bus: &mut dyn DiagBus) -> Result<SafetySnapshot, String> {
    let mut warnings = Vec::new();

    // 1. VCM vehicle speed (0x797 -> 0x79A, DID 0x121A, u16 BE / 100 km/h)
    let speed_kmh = match read_uds_did(bus, 0x797, 0x79A, 0x121A) {
        Ok(raw) if raw.len() >= 2 => {
            let v = u16::from_be_bytes([raw[0], raw[1]]) as f32 / 100.0;
            if v > 2.0 {
                return Err(format!(
                    "SAFETY ABORT: VCM speed is {v:.2} km/h (vehicle is moving)"
                ));
            }
            Some(v)
        }
        _ => {
            warnings.push("VCM speed (22 121A) unavailable".to_string());
            None
        }
    };

    // 2. Cluster/Meter vehicle speed (0x743 -> 0x763, DID 0x0E00, u16 BE / 100 km/h)
    let secondary_speed_kmh = match read_uds_did(bus, 0x743, 0x763, 0x0E00) {
        Ok(raw) if raw.len() >= 2 => {
            let v = u16::from_be_bytes([raw[0], raw[1]]) as f32 / 100.0;
            if v > 2.0 {
                return Err(format!(
                    "SAFETY ABORT: Cluster speed is {v:.2} km/h (vehicle is moving)"
                ));
            }
            Some(v)
        }
        _ => {
            warnings.push("Cluster speed (22 0E00) unavailable".to_string());
            None
        }
    };

    // 3. VCM traction motor RPM (0x797 -> 0x79A, DID 0x1255, u16 BE)
    let motor_rpm = match read_uds_did(bus, 0x797, 0x79A, 0x1255) {
        Ok(raw) if raw.len() >= 2 => {
            let rpm = u16::from_be_bytes([raw[0], raw[1]]);
            if rpm > 50 {
                return Err(format!(
                    "SAFETY ABORT: Traction motor RPM is {rpm} (drivetrain active)"
                ));
            }
            Some(rpm)
        }
        _ => None,
    };

    // 4. VCM gear position (0x797 -> 0x79A, DID 0x1156: 0=IG-ON/Off, 1=P, 2=R, 3=N, 4=D, 7=B)
    let gear_label = match read_uds_did(bus, 0x797, 0x79A, 0x1156) {
        Ok(raw) if !raw.is_empty() => {
            let g = raw[0];
            let label = leaf_gear_label(g);
            if matches!(g, 2 | 4 | 7) {
                return Err(format!(
                    "SAFETY ABORT: Shifter gear is {label} (raw=0x{g:02X}), shift to Park before writing"
                ));
            }
            if g == 3 {
                warnings.push("Shifter is in Neutral (N)".to_string());
            }
            label
        }
        _ => {
            warnings.push("VCM gear (22 1156) unavailable".to_string());
            "N/A"
        }
    };

    // 5. VCM 12V auxiliary battery voltage (0x797 -> 0x79A, DID 0x1103, u8 / 12.5 V)
    let aux_12v = match read_uds_did(bus, 0x797, 0x79A, 0x1103) {
        Ok(raw) if !raw.is_empty() => {
            let v = raw[0] as f32 / 12.5;
            if v < 11.0 {
                return Err(format!(
                    "SAFETY ABORT: 12V battery is {v:.2} V (critical brownout < 11.0 V)"
                ));
            }
            if v < 11.8 {
                warnings.push(format!("Low 12V battery ({v:.2} V)"));
            }
            Some(v)
        }
        _ => None,
    };

    Ok(SafetySnapshot {
        mode: "leaf-ze1",
        speed_kmh,
        secondary_speed_kmh,
        motor_rpm,
        gear_label,
        aux_12v,
        warnings,
    })
}

/// Smart SAE J1979 OBD-II parked safety check for all other brands (`lr4`, `prius-plus`, `vag`, `bmw`, `generic`, ...).
///
/// Hard-aborts only on confirmed movement (`01 0D > 2 km/h`), active Drive/Reverse gear, or
/// critical 12V brownout (`01 42 < 11.0 V`). Missing OBD PIDs (EVs or older ICE ECUs) and
/// IG-ON resting voltages (`11.8–12.1 V`) warn or pass cleanly instead of blocking writes.
pub fn verify_generic_parked_safety_gate(
    bus: &mut dyn DiagBus,
    brand: Brand,
    is_29bit: bool,
) -> Result<SafetySnapshot, String> {
    let func_id = if is_29bit {
        CanId::OBD_FUNCTIONAL_29
    } else {
        CanId::OBD_FUNCTIONAL_11
    };
    let mut warnings = Vec::new();

    // 1. OBD-II Mode 01 PID 0x0D: Vehicle speed (best-effort; EVs often don't answer J1979)
    let mut speed_kmh = None;
    if bus.set_isotp_pair(func_id, None).is_ok()
        && let Ok(spd_replies) = bus.exchange(func_id, &[0x01, 0x0D])
        && let Some((_, spd_resp)) = spd_replies
            .into_iter()
            .find(|(_, p)| p.len() >= 3 && p[0] == 0x41 && p[1] == 0x0D)
    {
        let v = spd_resp[2] as f32;
        if v > 2.0 {
            return Err(format!(
                "SAFETY ABORT: Vehicle speed is {v:.1} km/h (vehicle is moving)"
            ));
        }
        speed_kmh = Some(v);
    } else {
        warnings.push("OBD-II 01 0D speed unavailable (EV or ECU asleep)".to_string());
    }

    // 2. OBD-II Mode 01 PID 0x42: Control module voltage (best-effort; many older ICE cars lack PID 0x42)
    let mut aux_12v = None;
    if let Ok(v12_replies) = bus.exchange(func_id, &[0x01, 0x42])
        && let Some((_, v12_resp)) = v12_replies
            .into_iter()
            .find(|(_, p)| p.len() >= 4 && p[0] == 0x41 && p[1] == 0x42)
    {
        let v = u16::from_be_bytes([v12_resp[2], v12_resp[3]]) as f32 / 1000.0;
        if v < 11.0 {
            return Err(format!(
                "SAFETY ABORT: 12V battery is {v:.2} V (critical brownout < 11.0 V)"
            ));
        }
        if v < 11.8 {
            warnings.push(format!("Low 12V battery ({v:.2} V)"));
        }
        aux_12v = Some(v);
    } else {
        warnings.push("OBD-II 01 42 voltage unavailable".to_string());
    }

    // 3. Optional JLR TCM gear check (0x7E1 -> 0x7E9 DID 0x1E1F: 0x00=P, 0x01=N, >=0x02=R/D/S)
    let mut gear_label = "N/A";
    if brand == Brand::Jlr
        && let Ok(gear_bytes) = read_uds_did(bus, 0x7E1, 0x7E9, 0x1E1F)
        && let Some(&g) = gear_bytes.first()
    {
        if g >= 0x02 {
            return Err(format!(
                "SAFETY ABORT: JLR TCM engaged gear is 0x{g:02X}, shift to Park before writing"
            ));
        }
        if g == 0x01 {
            warnings.push("JLR TCM is in Neutral (N)".to_string());
            gear_label = "N";
        } else {
            gear_label = "P";
        }
    }

    Ok(SafetySnapshot {
        mode: "obd2-generic",
        speed_kmh,
        secondary_speed_kmh: None,
        motor_rpm: None,
        gear_label,
        aux_12v,
        warnings,
    })
}

/// Dispatch the appropriate parked safety gate for `target`.
pub fn verify_parked_safety_gate(
    bus: &mut dyn DiagBus,
    target: CustomizeTarget,
    is_29bit: bool,
) -> Result<SafetySnapshot, String> {
    match target {
        CustomizeTarget::LeafZe1 => verify_leaf_ze1_parked_safety_gate(bus),
        CustomizeTarget::PriusPlus => verify_generic_parked_safety_gate(bus, Brand::Toyota, false),
        CustomizeTarget::Brand(b) => verify_generic_parked_safety_gate(bus, b, is_29bit),
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("Odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        let b = u8::from_str_radix(s, 16).map_err(|e| format!("Invalid hex '{s}': {e}"))?;
        out.push(b);
    }
    Ok(out)
}

fn parse_can_id(s: &str) -> Result<CanId, String> {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    let val = u32::from_str_radix(clean, 16)
        .map_err(|_| format!("Invalid CAN ID '{s}' (expected hex like 0x745 or 0x18DA10F1)"))?;
    if val <= 0x7FF {
        Ok(CanId::Standard(val as u16))
    } else if val <= 0x1FFF_FFFF {
        Ok(CanId::Extended(val))
    } else {
        Err(format!("CAN ID 0x{val:X} exceeds 29-bit range"))
    }
}

fn format_can_id(id: CanId) -> String {
    match id {
        CanId::Standard(v) => format!("0x{v:03X}"),
        CanId::Extended(v) => format!("0x{v:08X}"),
    }
}

/// Write a pre-write Leaf ZE1 BCM `21 01` backup JSON file (`v1`).
pub fn write_backup_file(
    path: &Path,
    vehicle: GarageVehicle,
    bcm_2101: &[u8],
) -> Result<(), String> {
    let ts = unix_timestamp();
    let mut decoded_entries = Vec::new();
    for spec in comfort_settings_for(vehicle) {
        if let Some(m) = spec.decode_mode(bcm_2101) {
            decoded_entries.push(format!("    \"{}\": \"{}\"", spec.key, m.slug));
        }
    }
    let json = format!(
        "{{\n  \"schema\": \"canopy-customize-backup-v1\",\n  \"vehicle\": \"{}\",\n  \"ecu\": \"BCM\",\n  \"tx_id\": \"0x745\",\n  \"rx_id\": \"0x765\",\n  \"read_lid\": \"0x01\",\n  \"timestamp_unix\": {},\n  \"raw_len\": {},\n  \"raw_hex\": \"{}\",\n  \"decoded\": {{\n{}\n  }}\n}}\n",
        vehicle.slug(),
        ts,
        bcm_2101.len(),
        bytes_to_hex(bcm_2101),
        decoded_entries.join(",\n")
    );
    write_file_creating_dirs(path, &json)
}

/// One generic backed-up ECU config block (`v2` multi-brand backup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericBackupEntry {
    pub ecu_name: String,
    pub tx_id: CanId,
    pub rx_id: Option<CanId>,
    pub protocol: String, // "uds" or "kwp"
    pub id_hex: String,   // "DE00" or "11"
    pub raw_hex: String,
}

/// Write a generic multi-ECU backup JSON file (`canopy-customize-backup-v2`).
pub fn write_generic_backup_file(
    path: &Path,
    target_slug: &str,
    entries: &[GenericBackupEntry],
) -> Result<(), String> {
    let ts = unix_timestamp();
    let rows: Vec<String> = entries
        .iter()
        .map(|e| {
            let rx = e
                .rx_id
                .map(|id| format!("\"{}\"", format_can_id(id)))
                .unwrap_or_else(|| "null".to_string());
            format!(
                "    {{\"ecu\":\"{}\",\"tx_id\":\"{}\",\"rx_id\":{},\"protocol\":\"{}\",\"id\":\"{}\",\"raw_hex\":\"{}\"}}",
                e.ecu_name,
                format_can_id(e.tx_id),
                rx,
                e.protocol,
                e.id_hex,
                e.raw_hex
            )
        })
        .collect();
    let json = format!(
        "{{\n  \"schema\": \"canopy-customize-backup-v2\",\n  \"target\": \"{target_slug}\",\n  \"timestamp_unix\": {ts},\n  \"entries\": [\n{}\n  ]\n}}\n",
        rows.join(",\n")
    );
    write_file_creating_dirs(path, &json)
}

fn write_file_creating_dirs(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    std::fs::write(path, content).map_err(|e| format!("write backup {}: {e}", path.display()))
}

fn extract_json_str(obj: &str, field: &str) -> Option<String> {
    let marker = format!("\"{field}\"");
    let start = obj.find(&marker)?;
    let after = &obj[start + marker.len()..];
    let colon = after.find(':')?;
    let rest = after[colon + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end_quote = rest.find('"')?;
    Some(rest[..end_quote].to_string())
}

/// Extract the `raw_hex` payload from a `canopy-customize-backup-v1` JSON file.
pub fn read_backup_raw_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read backup {}: {e}", path.display()))?;
    let hex = extract_json_str(&text, "raw_hex")
        .ok_or_else(|| format!("Backup file {} missing \"raw_hex\" field", path.display()))?;
    hex_to_bytes(&hex)
}

/// Parse all `GenericBackupEntry` rows from a `canopy-customize-backup-v2` JSON file.
pub fn read_generic_backup_entries(path: &Path) -> Result<Vec<GenericBackupEntry>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read backup {}: {e}", path.display()))?;
    if !text.contains("canopy-customize-backup-v2") {
        return Err(format!(
            "Backup file {} is not a canopy-customize-backup-v2 file",
            path.display()
        ));
    }
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') || !trimmed.contains("\"raw_hex\"") {
            continue;
        }
        let ecu_name = extract_json_str(trimmed, "ecu").unwrap_or_else(|| "ECU".to_string());
        let tx_s = extract_json_str(trimmed, "tx_id")
            .ok_or_else(|| format!("Malformed backup line missing tx_id: {trimmed}"))?;
        let tx_id = parse_can_id(&tx_s)?;
        let rx_id = extract_json_str(trimmed, "rx_id").and_then(|s| parse_can_id(&s).ok());
        let protocol = extract_json_str(trimmed, "protocol")
            .ok_or_else(|| format!("Malformed backup line missing protocol: {trimmed}"))?;
        let id_hex = extract_json_str(trimmed, "id")
            .ok_or_else(|| format!("Malformed backup line missing id: {trimmed}"))?;
        let raw_hex = extract_json_str(trimmed, "raw_hex")
            .ok_or_else(|| format!("Malformed backup line missing raw_hex: {trimmed}"))?;
        entries.push(GenericBackupEntry {
            ecu_name,
            tx_id,
            rx_id,
            protocol,
            id_hex,
            raw_hex,
        });
    }
    Ok(entries)
}

fn nrc_name(code: u8) -> &'static str {
    match code {
        0x11 => "ServiceNotSupported",
        0x12 => "SubFunctionNotSupported",
        0x13 => "IncorrectMessageLengthOrInvalidFormat",
        0x22 => "ConditionsNotCorrect",
        0x24 => "RequestSequenceError",
        0x31 => "RequestOutOfRange (unsupported on this ECU variant)",
        0x33 => "SecurityAccessDenied",
        0x78 => "ResponsePending",
        0x7E => "SubFunctionNotSupportedInActiveSession",
        0x7F => "ServiceNotSupportedInActiveSession",
        _ => "NegativeResponse",
    }
}

/// Read all distinct `(tx_id, rx_id, read_lid)` blocks referenced by `vehicle`'s catalog.
fn read_all_setting_blocks(
    bus: &mut dyn DiagBus,
    vehicle: GarageVehicle,
) -> BTreeMap<(u16, u8), Vec<u8>> {
    let mut cache = BTreeMap::new();
    for spec in comfort_settings_for(vehicle) {
        let Some(rd) = spec.read else { continue };
        let key = (spec.tx_id, rd.read_lid);
        if let std::collections::btree_map::Entry::Vacant(e) = cache.entry(key)
            && let Ok(body) = read_kwp_local(bus, spec.tx_id, spec.rx_id, rd.read_lid)
        {
            e.insert(body);
        }
    }
    cache
}

fn decode_from_cache(
    spec: &ComfortSettingSpec,
    cache: &BTreeMap<(u16, u8), Vec<u8>>,
) -> Option<String> {
    let rd = spec.read?;
    let body = cache.get(&(spec.tx_id, rd.read_lid))?;
    spec.decode_mode(body)
        .map(|m| m.slug.to_string())
        .or_else(|| spec.decode_raw(body).map(|r| format!("0x{r:02X}")))
}

/// Execute a batch of validated Leaf ZE1 comfort writes with safety check, best-effort backup, session `10 C0`, and readback verify.
pub fn execute_comfort_writes(
    bus: &mut dyn DiagBus,
    vehicle: GarageVehicle,
    requests: &[(&'static ComfortSettingSpec, &'static CustomizeMode)],
    backup_path: &Path,
) -> Result<(SafetySnapshot, Vec<WriteOutcome>), String> {
    // 1. Parked safety check (aborts on movement / active gear / critical brownout)
    let mut safety = verify_leaf_ze1_parked_safety_gate(bus)?;

    // 2. Best-effort pre-write snapshot of BCM 21 01 (and other readable ECU blocks)
    let mut before_cache = read_all_setting_blocks(bus, vehicle);
    if let Ok(before_2101) = read_kwp_local(bus, 0x745, 0x765, 0x01) {
        let _ = write_backup_file(backup_path, vehicle, &before_2101);
        before_cache.insert((0x745, 0x01), before_2101);
    } else {
        safety
            .warnings
            .push("BCM 21 01 unreadable; skipped pre-write backup".to_string());
    }

    // 3 & 4. Send each 0x3B <lid> <val> write, opening/refreshing session `10 <subfunction>`
    // right before talking to each ECU (prevents 5-second KWP P3 timeout across multi-ECU batches).
    let mut sessions_opened: BTreeMap<(u16, u16), u8> = BTreeMap::new();
    let mut active_ecu: Option<(u16, u16)> = None;
    let mut outcomes = Vec::with_capacity(requests.len());
    for &(spec, mode) in requests {
        let pair = (spec.tx_id, spec.rx_id);
        if active_ecu != Some(pair) {
            if let Some((prev_tx, prev_rx)) = active_ecu {
                let _ = exchange_one(bus, prev_tx, prev_rx, &[0x10, 0x81]);
            }
            let sreq = [0x10, spec.session_subfunction];
            let resp = exchange_one(bus, spec.tx_id, spec.rx_id, &sreq)?;
            let accepted = resp.as_ref().is_some_and(|r| r.len() >= 2 && r[0] == 0x50);
            if !accepted && spec.session_subfunction != 0x03 {
                let fb = exchange_one(bus, spec.tx_id, spec.rx_id, &[0x10, 0x03])?;
                if fb.as_ref().is_some_and(|r| r.len() >= 2 && r[0] == 0x50) {
                    sessions_opened.insert(pair, 0x03);
                } else {
                    safety.warnings.push(format!(
                        "ECU {} did not accept session 10 {:02X}; attempting write directly",
                        spec.ecu_name, spec.session_subfunction
                    ));
                    sessions_opened.insert(pair, spec.session_subfunction);
                }
            } else {
                if !accepted {
                    safety.warnings.push(format!(
                        "ECU {} did not accept session 10 {:02X}; attempting write directly",
                        spec.ecu_name, spec.session_subfunction
                    ));
                }
                sessions_opened.insert(pair, spec.session_subfunction);
            }
            active_ecu = Some(pair);
        }

        let before_slug = decode_from_cache(spec, &before_cache);
        let pdu = spec.build_write_pdu(mode);
        let mut frames: Vec<[u8; 3]> = vec![pdu];
        for &extra_lid in spec.extra_write_lids {
            frames.push([0x3B, extra_lid, mode.write_val]);
        }
        if let Some(commit) = spec.commit_pdu {
            frames.push(commit);
        }

        let mut ok = true;
        let mut status = format!("OK (7B {:02X})", spec.write_lid);
        for frame in frames {
            let mut resp = exchange_one(bus, spec.tx_id, spec.rx_id, &frame)?;
            // If a slow transport caused KWP P3 session timeout (NRC 0x7F), re-open session once and retry
            if resp
                .as_ref()
                .is_some_and(|r| r.len() >= 3 && r[0] == 0x7F && r[2] == 0x7F)
            {
                let _ = exchange_one(
                    bus,
                    spec.tx_id,
                    spec.rx_id,
                    &[0x10, spec.session_subfunction],
                );
                resp = exchange_one(bus, spec.tx_id, spec.rx_id, &frame)?;
            }
            match resp {
                Some(r) if r.len() >= 2 && r[0] == 0x7B && r[1] == frame[1] => {}
                Some(r) if r.len() >= 3 && r[0] == 0x7F => {
                    let nrc = r[2];
                    ok = false;
                    status = format!(
                        "NRC 0x{nrc:02X} on {} ({})",
                        bytes_to_hex(&frame),
                        nrc_name(nrc)
                    );
                    break;
                }
                Some(r) => {
                    ok = false;
                    status = format!(
                        "Unexpected reply on {}: {}",
                        bytes_to_hex(&frame),
                        bytes_to_hex(&r)
                    );
                    break;
                }
                None => {
                    ok = false;
                    status = format!("No response on {} (timeout)", bytes_to_hex(&frame));
                    break;
                }
            }
        }
        outcomes.push(WriteOutcome {
            ecu_name: spec.ecu_name.to_string(),
            key: spec.key.to_string(),
            write_pdu: pdu.to_vec(),
            target_slug: mode.slug.to_string(),
            before_slug,
            after_slug: None,
            status,
            ok,
        });
    }

    // 5. Return to KWP default session (0x10 0x81) best-effort and verify readback on all affected ECUs
    for &(tx, rx) in sessions_opened.keys() {
        let _ = exchange_one(bus, tx, rx, &[0x10, 0x81]);
    }
    let after_cache = read_all_setting_blocks(bus, vehicle);
    for (idx, &(spec, mode)) in requests.iter().enumerate() {
        let after_slug = decode_from_cache(spec, &after_cache);
        if let Some(rd) = spec.read {
            if outcomes[idx].ok && after_slug.as_deref() == Some(mode.slug) {
                outcomes[idx].status =
                    format!("OK (verified 21 {:02X} = {})", rd.read_lid, mode.slug);
            } else if outcomes[idx].ok
                && let Some(ref got) = after_slug
            {
                outcomes[idx].status = format!("ACK 7B {:02X} (readback={got})", spec.write_lid);
            }
        }
        outcomes[idx].after_slug = after_slug;
    }

    Ok((safety, outcomes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StorageKey {
    Uds(u16),
    Kwp(u8),
}

/// Resolve an ECU's `(tx_id, rx_id)` pair from a brand's reference topology.
fn resolve_brand_ecu_map(brand: Brand) -> (bool, BTreeMap<String, (CanId, CanId)>) {
    let emu = build_brand_vehicle(brand);
    let is_29bit = emu.default_link.protocol == LinkProtocol::Iso15765Can29;
    let mut map = BTreeMap::new();
    for ecu in &emu.ecus {
        map.insert(
            ecu.cfg.short_name.clone(),
            (ecu.cfg.request_id, ecu.cfg.response_id),
        );
    }
    (is_29bit, map)
}

fn read_storage_block(
    bus: &mut dyn DiagBus,
    tx: CanId,
    rx: CanId,
    storage: OptionStorage,
) -> Result<Vec<u8>, String> {
    match storage {
        OptionStorage::UdsDidBit { did, .. } => read_uds_did_id(bus, tx, Some(rx), did),
        OptionStorage::KwpLocalBit { lid, .. } => read_kwp_local_id(bus, tx, Some(rx), lid),
    }
}

fn storage_key(storage: OptionStorage) -> StorageKey {
    match storage {
        OptionStorage::UdsDidBit { did, .. } => StorageKey::Uds(did),
        OptionStorage::KwpLocalBit { lid, .. } => StorageKey::Kwp(lid),
    }
}

fn storage_bit_enabled(storage: OptionStorage, body: &[u8]) -> Option<bool> {
    let (off, mask) = match storage {
        OptionStorage::UdsDidBit {
            byte_offset,
            bit_mask,
            ..
        }
        | OptionStorage::KwpLocalBit {
            byte_offset,
            bit_mask,
            ..
        } => (byte_offset as usize, bit_mask),
    };
    body.get(off).map(|&b| (b & mask) != 0)
}

fn apply_storage_bit(storage: OptionStorage, body: &mut Vec<u8>, enable: bool) {
    let (buf_len, off, mask) = match storage {
        OptionStorage::UdsDidBit {
            buf_len,
            byte_offset,
            bit_mask,
            ..
        }
        | OptionStorage::KwpLocalBit {
            buf_len,
            byte_offset,
            bit_mask,
            ..
        } => (buf_len as usize, byte_offset as usize, bit_mask),
    };
    if body.len() < buf_len.max(off + 1) {
        body.resize(buf_len.max(off + 1), 0);
    }
    if enable {
        body[off] |= mask;
    } else {
        body[off] &= !mask;
    }
}

/// Execute generic multi-brand `FEATURE_OPTIONS` toggles (read-modify-write `0x2E`/`0x3B`).
///
/// On live hardware (`allow_emulator_sandbox_sec == false`), NEVER sends `0x27` SecurityAccess.
pub fn execute_brand_option_writes(
    bus: &mut dyn DiagBus,
    brand: Brand,
    requests: &[(&'static FeatureOptionSpec, bool)],
    backup_path: &Path,
    allow_emulator_sandbox_sec: bool,
) -> Result<(SafetySnapshot, Vec<WriteOutcome>), String> {
    let (is_29bit, ecu_map) = resolve_brand_ecu_map(brand);
    let safety = verify_generic_parked_safety_gate(bus, brand, is_29bit)?;

    // 1. Read every touched `(ecu_name, StorageKey)` and persist pre-write v2 backup BEFORE mutation
    let mut blocks: BTreeMap<(String, StorageKey), (CanId, CanId, Vec<u8>)> = BTreeMap::new();
    let mut backup_entries = Vec::new();
    for &(opt, _) in requests {
        let Some(&(tx, rx)) = ecu_map.get(opt.ecu_name) else {
            return Err(format!(
                "ECU '{}' not found in {} topology",
                opt.ecu_name,
                brand.display_name()
            ));
        };
        let sk = storage_key(opt.storage);
        let bkey = (opt.ecu_name.to_string(), sk);
        if let std::collections::btree_map::Entry::Vacant(e) = blocks.entry(bkey) {
            let body = match read_storage_block(bus, tx, rx, opt.storage) {
                Ok(b) => b,
                Err(_) => {
                    let _ = exchange_one_id(bus, tx, Some(rx), &[0x10, 0x03]);
                    read_storage_block(bus, tx, rx, opt.storage)?
                }
            };
            let (proto, id_hex) = match sk {
                StorageKey::Uds(did) => ("uds".to_string(), format!("{did:04X}")),
                StorageKey::Kwp(lid) => ("kwp".to_string(), format!("{lid:02X}")),
            };
            backup_entries.push(GenericBackupEntry {
                ecu_name: opt.ecu_name.to_string(),
                tx_id: tx,
                rx_id: Some(rx),
                protocol: proto,
                id_hex,
                raw_hex: bytes_to_hex(&body),
            });
            e.insert((tx, rx, body));
        }
    }
    write_generic_backup_file(backup_path, brand.slug(), &backup_entries)?;

    // 2. Apply each requested bit toggle via Extended Session (`10 03`) + read-modify-write
    let mut outcomes = Vec::with_capacity(requests.len());
    for &(opt, want_on) in requests {
        let sk = storage_key(opt.storage);
        let bkey = (opt.ecu_name.to_string(), sk);
        let (tx, rx, mut body) = blocks.get(&bkey).cloned().unwrap();
        let before_slug = storage_bit_enabled(opt.storage, &body)
            .map(|b| if b { "on" } else { "off" }.to_string());
        apply_storage_bit(opt.storage, &mut body, want_on);

        // Enter UDS Extended Session (`10 03`)
        let _ = exchange_one_id(bus, tx, Some(rx), &[0x10, 0x03]);
        // Only unlock the deterministic sandbox key when running against the offline emulator!
        if allow_emulator_sandbox_sec && opt.requires_security {
            let _ = exchange_one_id(bus, tx, Some(rx), &[0x27, opt.security_level]);
            let _ = exchange_one_id(
                bus,
                tx,
                Some(rx),
                &[
                    0x27,
                    opt.security_level.wrapping_add(1),
                    0x48,
                    0x6E,
                    0x0C,
                    0x22,
                ],
            );
        }

        let (write_pdu, pos_sid) = match opt.storage {
            OptionStorage::UdsDidBit { did, .. } => {
                let [hi, lo] = did.to_be_bytes();
                let mut v = Vec::with_capacity(3 + body.len());
                v.extend_from_slice(&[0x2E, hi, lo]);
                v.extend_from_slice(&body);
                (v, 0x6Eu8)
            }
            OptionStorage::KwpLocalBit { lid, .. } => {
                let mut v = Vec::with_capacity(2 + body.len());
                v.extend_from_slice(&[0x3B, lid]);
                v.extend_from_slice(&body);
                (v, 0x7Bu8)
            }
        };

        let resp = exchange_one_id(bus, tx, Some(rx), &write_pdu)?;
        let (ok, mut status) = match resp {
            Some(r) if !r.is_empty() && r[0] == pos_sid => (true, format!("OK ({pos_sid:02X})")),
            Some(r) if r.len() >= 3 && r[0] == 0x7F => {
                let nrc = r[2];
                (false, format!("NRC 0x{nrc:02X} ({})", nrc_name(nrc)))
            }
            Some(r) => (false, format!("Unexpected reply {}", bytes_to_hex(&r))),
            None => (false, "No response (timeout)".to_string()),
        };

        let mut after_slug = None;
        if ok {
            blocks.insert(bkey, (tx, rx, body));
            if let Ok(verify_body) = read_storage_block(bus, tx, rx, opt.storage) {
                let got_on = storage_bit_enabled(opt.storage, &verify_body);
                after_slug = got_on.map(|b| if b { "on" } else { "off" }.to_string());
                if got_on == Some(want_on) {
                    status = format!("OK (verified = {})", if want_on { "on" } else { "off" });
                }
            }
        }
        let _ = exchange_one_id(bus, tx, Some(rx), &[0x10, 0x01]);

        outcomes.push(WriteOutcome {
            ecu_name: opt.ecu_name.to_string(),
            key: opt.key.to_string(),
            write_pdu,
            target_slug: if want_on { "on" } else { "off" }.to_string(),
            before_slug,
            after_slug,
            status,
            ok,
        });
    }

    Ok((safety, outcomes))
}

fn exchange_maybe_ext(
    bus: &mut dyn DiagBus,
    tx: u16,
    rx: u16,
    ext_addr: Option<u8>,
    req: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    match ext_addr {
        Some(ext) => bus.exchange_extended(tx, rx, ext, req),
        None => exchange_one(bus, tx, rx, req),
    }
}

type ToyotaA8Cache = BTreeMap<(u16, Option<u8>), Vec<u8>>;
type ToyotaBlockCache = BTreeMap<(u16, Option<u8>, u8), Vec<u8>>;

fn read_toyota_a803_and_blocks(
    bus: &mut dyn DiagBus,
    vehicle: GarageVehicle,
) -> (ToyotaA8Cache, ToyotaBlockCache) {
    let mut a8_cache: BTreeMap<(u16, Option<u8>), Vec<u8>> = BTreeMap::new();
    let mut expanded_cache: BTreeMap<(u16, Option<u8>, u8), Vec<u8>> = BTreeMap::new();
    for spec in comfort_settings_for(vehicle) {
        let Some(rd) = spec.read else { continue };
        let ecu_key = (spec.tx_id, spec.ext_addr);
        if let std::collections::btree_map::Entry::Vacant(e) = a8_cache.entry(ecu_key)
            && let Ok(Some(resp)) =
                exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &[0xA8, 0x03])
            && resp.len() >= 2
            && resp[0] == 0xE8
            && resp[1] == 0x03
        {
            e.insert(resp);
        }
        let block_key = (spec.tx_id, spec.ext_addr, rd.read_lid);
        if let std::collections::btree_map::Entry::Vacant(e) = expanded_cache.entry(block_key)
            && let Ok(Some(resp)) = exchange_maybe_ext(
                bus,
                spec.tx_id,
                spec.rx_id,
                spec.ext_addr,
                &[0x21, rd.read_lid],
            )
            && resp.len() >= 2
            && resp[0] == 0x61
            && resp[1] == rd.read_lid
        {
            let wire = &resp[2..];
            if let Some(a8_pdu) = a8_cache.get(&ecu_key)
                && let Some(mask) = find_toyota_a8_mask(a8_pdu, rd.read_lid)
            {
                let mut exp = vec![0u8; mask.len()];
                if toyota_expand_for_a8_mask(wire, mask, &mut exp).is_some() {
                    e.insert(exp);
                    continue;
                }
            }
            e.insert(wire.to_vec());
        }
    }
    (a8_cache, expanded_cache)
}

fn toyota_setting_supported(
    spec: &ComfortSettingSpec,
    a8_cache: &BTreeMap<(u16, Option<u8>), Vec<u8>>,
) -> bool {
    let Some(rd) = spec.read else { return false };
    let Some(a8_pdu) = a8_cache.get(&(spec.tx_id, spec.ext_addr)) else {
        return true; // If A8 03 unavailable, don't falsely hide readable blocks
    };
    let Some(mask) = find_toyota_a8_mask(a8_pdu, rd.read_lid) else {
        return false;
    };
    toyota_a8_supports_bitfield(mask, &rd)
}

fn decode_toyota_from_cache(
    spec: &ComfortSettingSpec,
    a8_cache: &BTreeMap<(u16, Option<u8>), Vec<u8>>,
    expanded_cache: &BTreeMap<(u16, Option<u8>, u8), Vec<u8>>,
) -> Option<String> {
    if !toyota_setting_supported(spec, a8_cache) {
        return Some("(unsupported)".to_string());
    }
    let rd = spec.read?;
    let body = expanded_cache.get(&(spec.tx_id, spec.ext_addr, rd.read_lid))?;
    spec.decode_mode(body)
        .map(|m| m.slug.to_string())
        .or_else(|| spec.decode_raw(body).map(|r| format!("0x{r:02X}")))
}

/// Execute Toyota `A8 03` Read-Modify-Write comfort updates (Prius+ ZVW40) across both standard
/// 11-bit ECUs (`0x7C0` Meter, `0x7C4` AC) and extended ISO-TP Body ECUs (`0x750:40`, `0x750:B5`).
pub fn execute_toyota_a8_writes(
    bus: &mut dyn DiagBus,
    vehicle: GarageVehicle,
    requests: &[(&'static ComfortSettingSpec, &'static CustomizeMode)],
    backup_path: &Path,
) -> Result<(SafetySnapshot, Vec<WriteOutcome>), String> {
    let safety = verify_generic_parked_safety_gate(bus, Brand::Toyota, false)?;

    // 1. Read A8 03 masks and current 21 <lid> blocks, and persist a v2 pre-write backup
    let (a8_cache, mut expanded_cache) = read_toyota_a803_and_blocks(bus, vehicle);
    let mut backup_entries = Vec::new();
    let mut seen_blocks: BTreeMap<(u16, Option<u8>, u8), bool> = BTreeMap::new();
    for &(spec, _) in requests {
        let Some(rd) = spec.read else { continue };
        let bkey = (spec.tx_id, spec.ext_addr, rd.read_lid);
        if seen_blocks.insert(bkey, true).is_none()
            && let Some(exp) = expanded_cache.get(&bkey)
        {
            let id_hex = match spec.ext_addr {
                Some(ext) => format!("{ext:02X}:{:02X}", rd.read_lid),
                None => format!("{:02X}", rd.read_lid),
            };
            backup_entries.push(GenericBackupEntry {
                ecu_name: spec.ecu_name.to_string(),
                tx_id: CanId::Standard(spec.tx_id),
                rx_id: Some(CanId::Standard(spec.rx_id)),
                protocol: "toyota-a8".to_string(),
                id_hex,
                raw_hex: bytes_to_hex(exp),
            });
        }
    }
    if !backup_entries.is_empty() {
        write_generic_backup_file(backup_path, vehicle.slug(), &backup_entries)?;
    }

    // 2. Patch and write each requested setting (preserving earlier mutations in the same block)
    let mut outcomes = Vec::with_capacity(requests.len());
    for &(spec, mode) in requests {
        let Some(rd) = spec.read else {
            outcomes.push(WriteOutcome {
                ecu_name: spec.ecu_name.to_string(),
                key: spec.key.to_string(),
                write_pdu: Vec::new(),
                target_slug: mode.slug.to_string(),
                before_slug: None,
                after_slug: None,
                status: "Missing read/bitfield descriptor".to_string(),
                ok: false,
            });
            continue;
        };
        let bkey = (spec.tx_id, spec.ext_addr, rd.read_lid);
        let before_slug = decode_toyota_from_cache(spec, &a8_cache, &expanded_cache);
        if !toyota_setting_supported(spec, &a8_cache) {
            outcomes.push(WriteOutcome {
                ecu_name: spec.ecu_name.to_string(),
                key: spec.key.to_string(),
                write_pdu: Vec::new(),
                target_slug: mode.slug.to_string(),
                before_slug,
                after_slug: None,
                status: "Unsupported by ECU A8 03 mask".to_string(),
                ok: false,
            });
            continue;
        }
        let Some(mut expanded) = expanded_cache.get(&bkey).cloned() else {
            outcomes.push(WriteOutcome {
                ecu_name: spec.ecu_name.to_string(),
                key: spec.key.to_string(),
                write_pdu: Vec::new(),
                target_slug: mode.slug.to_string(),
                before_slug,
                after_slug: None,
                status: format!("Could not read 21 {:02X} from {}", rd.read_lid, spec.ecu_name),
                ok: false,
            });
            continue;
        };
        rd.apply(&mut expanded, mode.write_val);

        let mut wpdu = Vec::with_capacity(2 + expanded.len());
        wpdu.push(0x3B);
        wpdu.push(spec.write_lid);
        wpdu.extend_from_slice(&expanded);

        let resp = exchange_maybe_ext(bus, spec.tx_id, spec.rx_id, spec.ext_addr, &wpdu)?;
        let (ok, mut status) = match resp {
            Some(r) if r.len() >= 2 && r[0] == 0x7B && r[1] == spec.write_lid => {
                expanded_cache.insert(bkey, expanded.clone());
                (true, format!("OK (7B {:02X})", spec.write_lid))
            }
            Some(r) if r.len() >= 3 && r[0] == 0x7F => {
                let nrc = r[2];
                (false, format!("NRC 0x{nrc:02X} ({})", nrc_name(nrc)))
            }
            Some(r) => (false, format!("Unexpected reply {}", bytes_to_hex(&r))),
            None => (false, "No response (timeout)".to_string()),
        };

        // Read back and verify against expanded A8 03 mask
        let after_slug = if ok {
            if let Ok(Some(rb)) = exchange_maybe_ext(
                bus,
                spec.tx_id,
                spec.rx_id,
                spec.ext_addr,
                &[0x21, rd.read_lid],
            ) && rb.len() >= 2
                && rb[0] == 0x61
                && rb[1] == rd.read_lid
            {
                let wire = &rb[2..];
                let verified_exp = if let Some(a8_pdu) = a8_cache.get(&(spec.tx_id, spec.ext_addr))
                    && let Some(mask) = find_toyota_a8_mask(a8_pdu, rd.read_lid)
                {
                    let mut v = vec![0u8; mask.len()];
                    let _ = toyota_expand_for_a8_mask(wire, mask, &mut v);
                    v
                } else {
                    wire.to_vec()
                };
                expanded_cache.insert(bkey, verified_exp.clone());
                let decoded = spec
                    .decode_mode(&verified_exp)
                    .map(|m| m.slug.to_string())
                    .or_else(|| spec.decode_raw(&verified_exp).map(|r| format!("0x{r:02X}")));
                if decoded.as_deref() == Some(mode.slug) {
                    status = format!("OK (verified 21 {:02X} = {})", rd.read_lid, mode.slug);
                } else if let Some(ref got) = decoded {
                    status = format!("ACK 7B {:02X} (readback={got})", spec.write_lid);
                }
                decoded
            } else {
                None
            }
        } else {
            None
        };

        outcomes.push(WriteOutcome {
            ecu_name: spec.ecu_name.to_string(),
            key: spec.key.to_string(),
            write_pdu: wpdu,
            target_slug: mode.slug.to_string(),
            before_slug,
            after_slug,
            status,
            ok,
        });
    }

    Ok((safety, outcomes))
}

/// Execute generic raw comfort/routine writes (`0x3B`, `0x2E`, `0x31 0x01`) to an explicit `(tx, rx, session)` ECU.
#[allow(clippy::too_many_arguments)]
pub fn execute_raw_writes(
    bus: &mut dyn DiagBus,
    target: CustomizeTarget,
    ecu_tx: CanId,
    ecu_rx: Option<CanId>,
    ext_addr: Option<u8>,
    session_sub: u8,
    writes: &[RawWriteSpec],
    backup_path: &Path,
) -> Result<(SafetySnapshot, Vec<WriteOutcome>), String> {
    let is_29bit = matches!(ecu_tx, CanId::Extended(_));
    let mut safety = verify_parked_safety_gate(bus, target, is_29bit)?;
    let send_raw_pdu = |bus: &mut dyn DiagBus, req: &[u8]| -> Result<Option<Vec<u8>>, String> {
        if let Some(ext) = ext_addr {
            let CanId::Standard(tx11) = ecu_tx else {
                return Err("--ext-addr is only supported with 11-bit standard CAN IDs".to_string());
            };
            let rx11 = match ecu_rx {
                Some(CanId::Standard(r)) => r,
                _ => tx11.wrapping_add(8),
            };
            bus.exchange_extended(tx11, rx11, ext, req)
        } else {
            exchange_one_id(bus, ecu_tx, ecu_rx, req)
        }
    };

    // 1. Best-effort snapshot read of every target DID/LID before mutating
    let mut backup_entries = Vec::new();
    let mut before_map: Vec<Option<String>> = Vec::with_capacity(writes.len());
    for w in writes {
        let before = if let Some(r_pdu) = w.read_pdu() {
            send_raw_pdu(bus, &r_pdu)?
                .filter(|r| r.len() > w.read_header_len() && r[0] == w.read_pos_sid())
                .map(|r| bytes_to_hex(&r[w.read_header_len()..]))
        } else {
            None
        };
        if let Some(ref hex) = before {
            let (proto, id_hex) = match w {
                RawWriteSpec::Kwp { lid, .. } => ("kwp".to_string(), format!("{lid:02X}")),
                RawWriteSpec::Uds { did, .. } => ("uds".to_string(), format!("{did:04X}")),
                RawWriteSpec::Routine { rid, .. } => ("routine".to_string(), format!("{rid:04X}")),
            };
            backup_entries.push(GenericBackupEntry {
                ecu_name: format_can_id(ecu_tx),
                tx_id: ecu_tx,
                rx_id: ecu_rx,
                protocol: proto,
                id_hex,
                raw_hex: hex.clone(),
            });
        }
        before_map.push(before);
    }
    if !backup_entries.is_empty() {
        write_generic_backup_file(backup_path, target.slug(), &backup_entries)?;
    }

    // 2. Best-effort diagnostic session switch (pass `--session 0x00` to skip)
    if session_sub != 0x00
        && let Some(resp) = send_raw_pdu(bus, &[0x10, session_sub])?
        && (resp.len() < 2 || resp[0] != 0x50)
    {
        safety.warnings.push(format!(
            "ECU {} rejected session 10 {session_sub:02X} ({}); continuing directly",
            format_can_id(ecu_tx),
            bytes_to_hex(&resp)
        ));
    }

    // 3. Send each validated 0x3B / 0x2E / 0x31 request
    let mut outcomes = Vec::with_capacity(writes.len());
    for (idx, w) in writes.iter().enumerate() {
        let wpdu = w.write_pdu();
        let ack = w.expected_ack_prefix();
        let resp = send_raw_pdu(bus, &wpdu)?;
        let (ok, mut status) = match resp {
            Some(r) if r.starts_with(&ack) => (true, format!("OK ({})", bytes_to_hex(&r))),
            Some(r) if r.len() >= 3 && r[0] == 0x7F => {
                let nrc = r[2];
                (false, format!("NRC 0x{nrc:02X} ({})", nrc_name(nrc)))
            }
            Some(r) => (false, format!("Unexpected reply {}", bytes_to_hex(&r))),
            None => (false, "No response (timeout)".to_string()),
        };

        let after = if ok && let Some(r_pdu) = w.read_pdu() {
            send_raw_pdu(bus, &r_pdu)?
                .filter(|r| r.len() > w.read_header_len() && r[0] == w.read_pos_sid())
                .map(|r| bytes_to_hex(&r[w.read_header_len()..]))
        } else {
            None
        };
        let target_hex = match w {
            RawWriteSpec::Kwp { data, .. } | RawWriteSpec::Uds { data, .. } => bytes_to_hex(data),
            RawWriteSpec::Routine { data, .. } => {
                if data.is_empty() {
                    "start".to_string()
                } else {
                    bytes_to_hex(data)
                }
            }
        };
        if ok && after.as_deref() == Some(target_hex.as_str()) {
            status = format!("OK (verified = {target_hex})");
        }
        outcomes.push(WriteOutcome {
            ecu_name: match ext_addr {
                Some(ext) => format!("{}:{ext:02X}", format_can_id(ecu_tx)),
                None => format_can_id(ecu_tx),
            },
            key: w.key_name(),
            write_pdu: wpdu,
            target_slug: target_hex,
            before_slug: before_map[idx].clone(),
            after_slug: after,
            status,
            ok,
        });
    }

    if session_sub != 0x00 {
        let default_sess = if session_sub == 0xC0 { 0x81 } else { 0x01 };
        let _ = send_raw_pdu(bus, &[0x10, default_sess]);
    }

    Ok((safety, outcomes))
}

fn print_customize_usage() {
    println!("Usage:");
    println!(
        "  canopy customize <leaf-ze1|lr4|prius-plus|generic|<brand>> [--category CAT] [--ecu ECU] [--elm-tcp ADDR | --elm-serial PATH [--baud 115200]] [--json]"
    );
    println!(
        "  canopy customize <target> --set <key=mode|on|off> [--set ...] [--backup FILE] [--dry-run] [--elm-tcp ADDR | --elm-serial PATH] [--json]"
    );
    println!(
        "  canopy customize <target> --ecu-tx 0x745 [--ecu-rx 0x765] [--ext-addr 0x40] [--session 0xC0|0x03|0x00] --set-raw <kwp:LID=HEX|uds:DID=HEX|routine:RID[=HEX]> [--backup FILE] [--dry-run] [--elm-tcp ADDR]"
    );
    println!(
        "  canopy customize <target> --restore <BACKUP.json> [--backup FILE] [--dry-run] [--elm-tcp ADDR | --elm-serial PATH] [--json]"
    );
    println!();
    println!("Targets:");
    println!("  leaf-ze1   73 multi-mode settings across BCM, HVAC, SONAR_C, AVM, VSP");
    println!(
        "  prius-plus 29 A8 03 settings across METER (7C0), AC (7C4), MAIN_BODY (750:40), SMART_KEY (750:B5)"
    );
    println!("  <brand>    Any of all 28 brands (lr4/jlr, toyota, bmw, vag, ford, generic, ...)");
    println!();
    println!("Safety:");
    println!("  - Without --elm-tcp / --elm-serial, runs against the built-in brand emulator.");
    println!(
        "  - Pass --dry-run to preview write frames without transmitting; otherwise --set/--set-raw/--restore execute directly."
    );
    println!(
        "  - Hard-blocks only confirmed movement (>2 km/h), active Drive/Reverse gear, or brownout (<11.0V); saves a pre-write backup when readable."
    );
    println!(
        "  - Never transmits 0x27 SecurityAccess or flash/memory-overwrite SIDs on live hardware."
    );
}

fn print_outcomes(
    title: &str,
    target_slug: &str,
    is_live: bool,
    bpath: &Path,
    safety: &SafetySnapshot,
    outcomes: &[WriteOutcome],
    as_json: bool,
) -> ExitCode {
    let all_ok = outcomes.iter().all(|o| o.ok);
    if as_json {
        let rows: Vec<String> = outcomes
            .iter()
            .map(|o| {
                format!(
                    "{{\"ecu\":\"{}\",\"key\":\"{}\",\"pdu\":\"{}\",\"before\":{},\"target\":\"{}\",\"after\":{},\"ok\":{},\"status\":\"{}\"}}",
                    o.ecu_name,
                    o.key,
                    bytes_to_hex(&o.write_pdu),
                    o.before_slug
                        .as_ref()
                        .map(|s| format!("\"{s}\""))
                        .unwrap_or_else(|| "null".to_string()),
                    o.target_slug,
                    o.after_slug
                        .as_ref()
                        .map(|s| format!("\"{s}\""))
                        .unwrap_or_else(|| "null".to_string()),
                    o.ok,
                    o.status
                )
            })
            .collect();
        let spd_j = safety
            .speed_kmh
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "null".to_string());
        let v12_j = safety
            .aux_12v
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "null".to_string());
        let warn_j: Vec<String> = safety.warnings.iter().map(|w| format!("\"{w}\"")).collect();
        println!(
            "{{\"target\":\"{target_slug}\",\"live\":{is_live},\"backup\":\"{}\",\"safety\":{{\"mode\":\"{}\",\"speed_kmh\":{spd_j},\"gear\":\"{}\",\"aux_12v\":{v12_j},\"warnings\":[{}]}},\"all_ok\":{all_ok},\"results\":[{}]}}",
            bpath.display(),
            safety.mode,
            safety.gear_label,
            warn_j.join(","),
            rows.join(",")
        );
    } else {
        println!(
            "=== CANopy Customize Applied: {title} ({}) ===",
            if is_live { "LIVE" } else { "EMULATOR" }
        );
        let spd_s = safety
            .speed_kmh
            .map(|v| format!("{v:.1} km/h"))
            .unwrap_or_else(|| "N/A".to_string());
        let extra_spd = safety
            .secondary_speed_kmh
            .map(|v| format!(", Cluster={v:.1} km/h"))
            .unwrap_or_default();
        let extra_rpm = safety
            .motor_rpm
            .map(|r| format!(", RPM={r}"))
            .unwrap_or_default();
        let v12_s = safety
            .aux_12v
            .map(|v| format!("{v:.2} V"))
            .unwrap_or_else(|| "N/A".to_string());
        println!(
            "  Safety Check: PASS [{}] (Speed={spd_s}{extra_spd}{extra_rpm}, Gear={}, 12V={v12_s})",
            safety.mode, safety.gear_label
        );
        for w in &safety.warnings {
            println!("  Warning     : {w}");
        }
        if bpath.exists() {
            println!("  Backup Saved: {}", bpath.display());
        }
        for o in outcomes {
            println!(
                "  {:<8} {:<24} : {:<12} -> {:<12} [{}] {}",
                o.ecu_name,
                o.key,
                o.before_slug.as_deref().unwrap_or("(wo)"),
                o.target_slug,
                bytes_to_hex(&o.write_pdu),
                o.status
            );
        }
    }
    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub fn cmd_customize(args: &[String]) -> ExitCode {
    let Some(first) = args.first() else {
        print_customize_usage();
        return ExitCode::FAILURE;
    };
    if matches!(first.as_str(), "-h" | "--help" | "help") {
        print_customize_usage();
        return ExitCode::SUCCESS;
    }
    let Some(target) = CustomizeTarget::parse(first) else {
        eprintln!(
            "Unknown customize target '{first}'. Use leaf-ze1, lr4, prius-plus, generic, or any slug from `canopy brands`."
        );
        return ExitCode::FAILURE;
    };

    let mut elm_tcp: Option<String> = None;
    let mut elm_serial: Option<String> = None;
    let mut baud: u32 = 115_200;
    let mut category_filter: Option<String> = None;
    let mut ecu_filter: Option<String> = None;
    let mut sets: Vec<String> = Vec::new();
    let mut raw_sets: Vec<String> = Vec::new();
    let mut ecu_tx_arg: Option<String> = None;
    let mut ecu_rx_arg: Option<String> = None;
    let mut ext_addr_arg: Option<u8> = None;
    let mut session_arg: Option<u8> = None;
    let mut backup_path: Option<PathBuf> = None;
    let mut restore_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--elm-tcp" if i + 1 < args.len() => {
                elm_tcp = Some(args[i + 1].clone());
                i += 2;
            }
            "--elm-serial" if i + 1 < args.len() => {
                elm_serial = Some(args[i + 1].clone());
                i += 2;
            }
            "--baud" if i + 1 < args.len() => {
                baud = args[i + 1].parse().unwrap_or(115_200);
                i += 2;
            }
            "--category" if i + 1 < args.len() => {
                category_filter = Some(args[i + 1].to_ascii_lowercase());
                i += 2;
            }
            "--ecu" if i + 1 < args.len() => {
                ecu_filter = Some(args[i + 1].to_ascii_uppercase());
                i += 2;
            }
            "--set" if i + 1 < args.len() => {
                sets.push(args[i + 1].clone());
                i += 2;
            }
            "--set-raw" if i + 1 < args.len() => {
                raw_sets.push(args[i + 1].clone());
                i += 2;
            }
            "--ecu-tx" if i + 1 < args.len() => {
                ecu_tx_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--ecu-rx" if i + 1 < args.len() => {
                ecu_rx_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--ext-addr" if i + 1 < args.len() => {
                let s = args[i + 1]
                    .strip_prefix("0x")
                    .or_else(|| args[i + 1].strip_prefix("0X"))
                    .unwrap_or(&args[i + 1]);
                match u8::from_str_radix(s, 16) {
                    Ok(v) => ext_addr_arg = Some(v),
                    Err(_) => {
                        eprintln!(
                            "Invalid --ext-addr '{}': expected hex byte (e.g. 0x40 or 0xB5)",
                            args[i + 1]
                        );
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--session" if i + 1 < args.len() => {
                let s = args[i + 1]
                    .strip_prefix("0x")
                    .or_else(|| args[i + 1].strip_prefix("0X"))
                    .unwrap_or(&args[i + 1]);
                match u8::from_str_radix(s, 16) {
                    Ok(v) => session_arg = Some(v),
                    Err(_) => {
                        eprintln!(
                            "Invalid --session '{}': expected hex byte (e.g. 0x03 or 0xC0)",
                            args[i + 1]
                        );
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--backup" if i + 1 < args.len() => {
                backup_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--restore" if i + 1 < args.len() => {
                restore_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--list" | "--yes" => {
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "-h" | "--help" => {
                print_customize_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option: {other}");
                print_customize_usage();
                return ExitCode::FAILURE;
            }
        }
    }

    let mode_count = usize::from(!sets.is_empty())
        + usize::from(!raw_sets.is_empty())
        + usize::from(restore_path.is_some());
    if mode_count > 1 {
        eprintln!("Cannot combine --set, --set-raw, and --restore in the same invocation.");
        return ExitCode::FAILURE;
    }

    let is_live = elm_tcp.is_some() || elm_serial.is_some();
    let mut bus: Box<dyn DiagBus> = if let Some(ref addr) = elm_tcp {
        match TcpElm327Bus::connect(addr) {
            Ok(b) => Box::new(TcpDiagBus(b)),
            Err(e) => {
                eprintln!("TCP ELM327 connect failed ({addr}): {e}");
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(ref dev) = elm_serial {
        match SerialElm327Bus::open(dev, baud) {
            Ok(b) => Box::new(SerialDiagBus(b)),
            Err(e) => {
                eprintln!("Serial ELM327 open failed ({dev}): {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        Box::new(EmuDiagBus(
            build_brand_vehicle(target.brand()).with_mode(EmulatorMode::OracleFullActions),
        ))
    };

    // === Mode 1: Generic Raw Config Write (`--set-raw kwp:LID=HEX | uds:DID=HEX`) ===
    if !raw_sets.is_empty() {
        let Some(ref tx_s) = ecu_tx_arg else {
            eprintln!(
                "--set-raw requires --ecu-tx <HEX_CAN_ID> (e.g. --ecu-tx 0x745 --ecu-rx 0x765)"
            );
            return ExitCode::FAILURE;
        };
        let ecu_tx = match parse_can_id(tx_s) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        };
        let ecu_rx = match ecu_rx_arg {
            Some(ref rx_s) => match parse_can_id(rx_s) {
                Ok(id) => Some(id),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            },
            None => None,
        };
        let mut parsed = Vec::with_capacity(raw_sets.len());
        for expr in &raw_sets {
            match RawWriteSpec::parse(expr) {
                Ok(w) => parsed.push(w),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        let default_sess = match parsed.first() {
            Some(RawWriteSpec::Kwp { .. }) if target == CustomizeTarget::LeafZe1 => 0xC0,
            Some(RawWriteSpec::Kwp { .. }) if target == CustomizeTarget::PriusPlus => 0x00,
            _ => 0x03,
        };
        let session_sub = session_arg.unwrap_or(default_sess);

        if dry_run {
            println!(
                "=== DRY-RUN RAW PLAN for {} [ECU {}] (NO WRITES SENT) ===",
                target.title(),
                format_can_id(ecu_tx)
            );
            for w in &parsed {
                println!(
                    "  {:<14} -> [{} 10 {:02X} -> {}]",
                    w.key_name(),
                    format_can_id(ecu_tx),
                    session_sub,
                    bytes_to_hex(&w.write_pdu())
                );
            }
            return ExitCode::SUCCESS;
        }
        let bpath = backup_path.unwrap_or_else(|| {
            PathBuf::from(format!(
                "canopy-backup-{}-raw-{}.json",
                target.slug(),
                unix_timestamp()
            ))
        });
        return match execute_raw_writes(
            &mut *bus,
            target,
            ecu_tx,
            ecu_rx,
            ext_addr_arg,
            session_sub,
            &parsed,
            &bpath,
        ) {
            Ok((safety, outcomes)) => print_outcomes(
                target.title(),
                target.slug(),
                is_live,
                &bpath,
                &safety,
                &outcomes,
                as_json,
            ),
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }

    // === Mode 2: Dedicated 5-ECU Nissan Leaf ZE1 Catalog ===
    if target == CustomizeTarget::LeafZe1 {
        return run_leaf_ze1_customize(
            &mut *bus,
            is_live,
            category_filter.as_deref(),
            ecu_filter.as_deref(),
            &sets,
            backup_path,
            restore_path,
            dry_run,
            as_json,
        );
    }

    // === Mode 2b: Dedicated 4-ECU Toyota Prius+ (ZVW40) A8 03 Catalog ===
    if target == CustomizeTarget::PriusPlus {
        return run_prius_plus_customize(
            &mut *bus,
            is_live,
            category_filter.as_deref(),
            ecu_filter.as_deref(),
            &sets,
            backup_path,
            restore_path,
            dry_run,
            as_json,
        );
    }

    // === Mode 3: Generic Multi-Brand Catalog (all 28 brands via `FEATURE_OPTIONS`) ===
    let brand = target.brand();
    run_generic_brand_customize(
        &mut *bus,
        brand,
        is_live,
        category_filter.as_deref(),
        ecu_filter.as_deref(),
        &sets,
        backup_path,
        restore_path,
        dry_run,
        as_json,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_leaf_ze1_customize(
    bus: &mut dyn DiagBus,
    is_live: bool,
    category_filter: Option<&str>,
    ecu_filter: Option<&str>,
    sets: &[String],
    backup_path: Option<PathBuf>,
    restore_path: Option<PathBuf>,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
    let vehicle = GarageVehicle::LeafZe1;
    let current_2101 = read_kwp_local(bus, 0x745, 0x765, 0x01).ok();
    let mut current_cache = read_all_setting_blocks(bus, vehicle);
    if let Some(ref b) = current_2101 {
        current_cache.insert((0x745, 0x01), b.clone());
    }

    if sets.is_empty() && restore_path.is_none() {
        if let Some(ref out_p) = backup_path {
            let Some(ref b) = current_2101 else {
                eprintln!("Backup write failed: BCM 21 01 did not respond");
                return ExitCode::FAILURE;
            };
            if let Err(e) = write_backup_file(out_p, vehicle, b) {
                eprintln!("Backup write failed: {e}");
                return ExitCode::FAILURE;
            }
        }
        let specs: Vec<&ComfortSettingSpec> = comfort_settings_for(vehicle)
            .filter(|s| category_filter.map(|c| s.category == c).unwrap_or(true))
            .filter(|s| {
                ecu_filter
                    .map(|e| s.ecu_name.eq_ignore_ascii_case(e))
                    .unwrap_or(true)
            })
            .collect();
        if as_json {
            let rows: Vec<String> = specs
                .iter()
                .map(|s| {
                    let cur = decode_from_cache(s, &current_cache)
                        .map(|v| format!("\"{v}\""))
                        .unwrap_or_else(|| "null".to_string());
                    let modes_j: Vec<String> =
                        s.modes.iter().map(|m| format!("\"{}\"", m.slug)).collect();
                    format!(
                        "{{\"category\":\"{}\",\"ecu\":\"{}\",\"tx_id\":\"0x{:03X}\",\"key\":\"{}\",\"label\":\"{}\",\"write_lid\":\"0x{:02X}\",\"current\":{},\"modes\":[{}]}}",
                        s.category,
                        s.ecu_name,
                        s.tx_id,
                        s.key,
                        s.label,
                        s.write_lid,
                        cur,
                        modes_j.join(",")
                    )
                })
                .collect();
            println!(
                "{{\"vehicle\":\"{}\",\"live\":{},\"bcm_2101_len\":{},\"settings\":[{}]}}",
                vehicle.slug(),
                is_live,
                current_2101.as_ref().map_or(0, Vec::len),
                rows.join(",")
            );
        } else {
            println!(
                "=== CANopy Comfort Customizations: {} ({}) ===",
                vehicle.title(),
                if is_live { "LIVE" } else { "EMULATOR" }
            );
            println!(
                "  {:<8} {:<8} {:<24} {:<12} {:<8} OPTIONS",
                "CAT", "ECU", "KEY", "CURRENT", "LID"
            );
            for s in specs {
                let cur = decode_from_cache(s, &current_cache)
                    .unwrap_or_else(|| "(write-only)".to_string());
                let opts: Vec<&str> = s.modes.iter().map(|m| m.slug).collect();
                println!(
                    "  {:<8} {:<8} {:<24} {:<12} 3B {:02X}    {}",
                    s.category,
                    s.ecu_name,
                    s.key,
                    cur,
                    s.write_lid,
                    opts.join("|")
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    let mut plan: Vec<(&'static ComfortSettingSpec, &'static CustomizeMode)> = Vec::new();
    if let Some(ref rpath) = restore_path {
        let backup_bytes = match read_backup_raw_bytes(rpath) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        };
        for spec in comfort_settings_for(vehicle) {
            let Some(orig_mode) = spec.decode_mode(&backup_bytes) else {
                continue;
            };
            let cur_mode = current_2101.as_deref().and_then(|b| spec.decode_mode(b));
            if cur_mode.map(|m| m.slug) != Some(orig_mode.slug) {
                plan.push((spec, orig_mode));
            }
        }
        if plan.is_empty() {
            println!(
                "All readable BCM settings already match backup {}. Nothing to restore.",
                rpath.display()
            );
            return ExitCode::SUCCESS;
        }
    } else {
        for kv in sets {
            let Some((k, v)) = kv.split_once('=') else {
                eprintln!("Invalid --set '{kv}': expected key=mode (e.g. selective-unlock=off)");
                return ExitCode::FAILURE;
            };
            let Some(spec) = lookup_comfort_setting(vehicle, k.trim()) else {
                eprintln!(
                    "Unknown setting key '{}'. Run `canopy customize {}` to list all keys.",
                    k.trim(),
                    vehicle.slug()
                );
                return ExitCode::FAILURE;
            };
            let Some(mode) = spec.find_mode(v.trim()) else {
                let valid: Vec<&str> = spec.modes.iter().map(|m| m.slug).collect();
                eprintln!(
                    "Invalid value '{}' for '{}'. Allowed: {}",
                    v.trim(),
                    spec.key,
                    valid.join(", ")
                );
                return ExitCode::FAILURE;
            };
            plan.push((spec, mode));
        }
    }

    if dry_run {
        println!(
            "=== DRY-RUN PLAN for {} (NO WRITES SENT) ===",
            vehicle.title()
        );
        for &(spec, mode) in &plan {
            let cur = decode_from_cache(spec, &current_cache)
                .unwrap_or_else(|| "(write-only)".to_string());
            let mut frames = vec![bytes_to_hex(&spec.build_write_pdu(mode))];
            for &extra in spec.extra_write_lids {
                frames.push(bytes_to_hex(&[0x3B, extra, mode.write_val]));
            }
            if let Some(commit) = spec.commit_pdu {
                frames.push(bytes_to_hex(&commit));
            }
            println!(
                "  {:<8} {:<24} : {:<12} -> {:<12} [0x{:03X} 10 {:02X} -> {}]",
                spec.ecu_name,
                spec.key,
                cur,
                mode.slug,
                spec.tx_id,
                spec.session_subfunction,
                frames.join(" + ")
            );
        }
        return ExitCode::SUCCESS;
    }

    let bpath = backup_path.unwrap_or_else(|| {
        PathBuf::from(format!(
            "canopy-backup-{}-bcm-{}.json",
            vehicle.slug(),
            unix_timestamp()
        ))
    });
    match execute_comfort_writes(bus, vehicle, &plan, &bpath) {
        Ok((safety, outcomes)) => print_outcomes(
            vehicle.title(),
            vehicle.slug(),
            is_live,
            &bpath,
            &safety,
            &outcomes,
            as_json,
        ),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_prius_plus_customize(
    bus: &mut dyn DiagBus,
    is_live: bool,
    category_filter: Option<&str>,
    ecu_filter: Option<&str>,
    sets: &[String],
    backup_path: Option<PathBuf>,
    restore_path: Option<PathBuf>,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
    let vehicle = GarageVehicle::PriusPlus;
    let (a8_cache, expanded_cache) = read_toyota_a803_and_blocks(bus, vehicle);

    if sets.is_empty() && restore_path.is_none() {
        if let Some(ref out_p) = backup_path {
            let mut entries = Vec::new();
            for (&(tx, ext, lid), exp) in &expanded_cache {
                let ecu_name = comfort_settings_for(vehicle)
                    .find(|s| s.tx_id == tx && s.ext_addr == ext)
                    .map(|s| s.ecu_name)
                    .unwrap_or("ECU");
                let rx = comfort_settings_for(vehicle)
                    .find(|s| s.tx_id == tx && s.ext_addr == ext)
                    .map(|s| s.rx_id)
                    .unwrap_or(tx + 8);
                let id_hex = match ext {
                    Some(e) => format!("{e:02X}:{lid:02X}"),
                    None => format!("{lid:02X}"),
                };
                entries.push(GenericBackupEntry {
                    ecu_name: ecu_name.to_string(),
                    tx_id: CanId::Standard(tx),
                    rx_id: Some(CanId::Standard(rx)),
                    protocol: "toyota-a8".to_string(),
                    id_hex,
                    raw_hex: bytes_to_hex(exp),
                });
            }
            if let Err(e) = write_generic_backup_file(out_p, vehicle.slug(), &entries) {
                eprintln!("Backup write failed: {e}");
                return ExitCode::FAILURE;
            }
        }
        let specs: Vec<&ComfortSettingSpec> = comfort_settings_for(vehicle)
            .filter(|s| category_filter.map(|c| s.category == c).unwrap_or(true))
            .filter(|s| {
                ecu_filter
                    .map(|e| s.ecu_name.eq_ignore_ascii_case(e))
                    .unwrap_or(true)
            })
            .collect();
        if as_json {
            let rows: Vec<String> = specs
                .iter()
                .map(|s| {
                    let cur = decode_toyota_from_cache(s, &a8_cache, &expanded_cache)
                        .map(|v| format!("\"{v}\""))
                        .unwrap_or_else(|| "null".to_string());
                    let modes_j: Vec<String> =
                        s.modes.iter().map(|m| format!("\"{}\"", m.slug)).collect();
                    let ext_j = s
                        .ext_addr
                        .map(|e| format!("\"0x{e:02X}\""))
                        .unwrap_or_else(|| "null".to_string());
                    format!(
                        "{{\"category\":\"{}\",\"ecu\":\"{}\",\"tx_id\":\"0x{:03X}\",\"ext_addr\":{},\"key\":\"{}\",\"label\":\"{}\",\"write_lid\":\"0x{:02X}\",\"current\":{},\"modes\":[{}]}}",
                        s.category,
                        s.ecu_name,
                        s.tx_id,
                        ext_j,
                        s.key,
                        s.label,
                        s.write_lid,
                        cur,
                        modes_j.join(",")
                    )
                })
                .collect();
            println!(
                "{{\"vehicle\":\"{}\",\"live\":{},\"settings\":[{}]}}",
                vehicle.slug(),
                is_live,
                rows.join(",")
            );
        } else {
            println!(
                "=== CANopy Comfort Customizations: {} ({}) ===",
                vehicle.title(),
                if is_live { "LIVE" } else { "EMULATOR" }
            );
            println!(
                "  {:<8} {:<10} {:<24} {:<14} {:<11} OPTIONS",
                "CAT", "ECU", "KEY", "CURRENT", "ADDR/LID"
            );
            for s in specs {
                let cur = decode_toyota_from_cache(s, &a8_cache, &expanded_cache)
                    .unwrap_or_else(|| "(unreadable)".to_string());
                let opts: Vec<&str> = s.modes.iter().map(|m| m.slug).collect();
                let addr_s = match s.ext_addr {
                    Some(e) => format!("{:03X}:{e:02X}/{:02X}", s.tx_id, s.write_lid),
                    None => format!("{:03X}/{:02X}", s.tx_id, s.write_lid),
                };
                println!(
                    "  {:<8} {:<10} {:<24} {:<14} {:<11} {}",
                    s.category,
                    s.ecu_name,
                    s.key,
                    cur,
                    addr_s,
                    opts.join("|")
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    let mut plan: Vec<(&'static ComfortSettingSpec, &'static CustomizeMode)> = Vec::new();
    if let Some(ref rpath) = restore_path {
        let entries = match read_generic_backup_entries(rpath) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        };
        for spec in comfort_settings_for(vehicle) {
            let Some(rd) = spec.read else { continue };
            let want_id = match spec.ext_addr {
                Some(e) => format!("{e:02X}:{:02X}", rd.read_lid),
                None => format!("{:02X}", rd.read_lid),
            };
            let Some(entry) = entries.iter().find(|e| {
                e.tx_id == CanId::Standard(spec.tx_id) && e.id_hex.eq_ignore_ascii_case(&want_id)
            }) else {
                continue;
            };
            let Ok(orig_exp) = hex_to_bytes(&entry.raw_hex) else {
                continue;
            };
            let Some(orig_mode) = spec.decode_mode(&orig_exp) else {
                continue;
            };
            let cur_slug = decode_toyota_from_cache(spec, &a8_cache, &expanded_cache);
            if cur_slug.as_deref() != Some(orig_mode.slug) {
                plan.push((spec, orig_mode));
            }
        }
        if plan.is_empty() {
            println!(
                "All readable {} settings already match backup {}. Nothing to restore.",
                vehicle.title(),
                rpath.display()
            );
            return ExitCode::SUCCESS;
        }
    } else {
        for kv in sets {
            let Some((k, v)) = kv.split_once('=') else {
                eprintln!(
                    "Invalid --set '{kv}': expected key=mode (e.g. passenger-seatbelt-beep=off)"
                );
                return ExitCode::FAILURE;
            };
            let Some(spec) = lookup_comfort_setting(vehicle, k.trim()) else {
                eprintln!(
                    "Unknown setting key '{}'. Run `canopy customize {}` to list all keys.",
                    k.trim(),
                    vehicle.slug()
                );
                return ExitCode::FAILURE;
            };
            let Some(mode) = spec.find_mode(v.trim()) else {
                let valid: Vec<&str> = spec.modes.iter().map(|m| m.slug).collect();
                eprintln!(
                    "Invalid value '{}' for '{}'. Allowed: {}",
                    v.trim(),
                    spec.key,
                    valid.join(", ")
                );
                return ExitCode::FAILURE;
            };
            plan.push((spec, mode));
        }
    }

    if dry_run {
        println!(
            "=== DRY-RUN PLAN for {} (NO WRITES SENT) ===",
            vehicle.title()
        );
        for &(spec, mode) in &plan {
            let cur = decode_toyota_from_cache(spec, &a8_cache, &expanded_cache)
                .unwrap_or_else(|| "(unreadable)".to_string());
            let addr_s = match spec.ext_addr {
                Some(e) => format!("0x{:03X}:{e:02X}", spec.tx_id),
                None => format!("0x{:03X}", spec.tx_id),
            };
            println!(
                "  {:<10} {:<24} : {:<12} -> {:<12} [{} 3B {:02X} RMW]",
                spec.ecu_name, spec.key, cur, mode.slug, addr_s, spec.write_lid
            );
        }
        return ExitCode::SUCCESS;
    }

    let bpath = backup_path.unwrap_or_else(|| {
        PathBuf::from(format!(
            "canopy-backup-{}-{}.json",
            vehicle.slug(),
            unix_timestamp()
        ))
    });
    match execute_toyota_a8_writes(bus, vehicle, &plan, &bpath) {
        Ok((safety, outcomes)) => print_outcomes(
            vehicle.title(),
            vehicle.slug(),
            is_live,
            &bpath,
            &safety,
            &outcomes,
            as_json,
        ),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_generic_brand_customize(
    bus: &mut dyn DiagBus,
    brand: Brand,
    is_live: bool,
    category_filter: Option<&str>,
    ecu_filter: Option<&str>,
    sets: &[String],
    backup_path: Option<PathBuf>,
    restore_path: Option<PathBuf>,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
    let (_, ecu_map) = resolve_brand_ecu_map(brand);
    let all_opts: Vec<&'static FeatureOptionSpec> = options_for_brand(brand).collect();

    // Read current state of every storage block for this brand (best-effort)
    let mut cache: BTreeMap<(String, StorageKey), Vec<u8>> = BTreeMap::new();
    for &opt in &all_opts {
        let Some(&(tx, rx)) = ecu_map.get(opt.ecu_name) else {
            continue;
        };
        let sk = storage_key(opt.storage);
        let ckey = (opt.ecu_name.to_string(), sk);
        if let std::collections::btree_map::Entry::Vacant(e) = cache.entry(ckey)
            && let Ok(body) = read_storage_block(bus, tx, rx, opt.storage)
        {
            e.insert(body);
        }
    }

    // List mode
    if sets.is_empty() && restore_path.is_none() {
        if let Some(ref out_p) = backup_path {
            let mut b_entries = Vec::new();
            for ((ecu_name, sk), body) in &cache {
                if let Some(&(tx, rx)) = ecu_map.get(ecu_name) {
                    let (proto, id_hex) = match *sk {
                        StorageKey::Uds(did) => ("uds".to_string(), format!("{did:04X}")),
                        StorageKey::Kwp(lid) => ("kwp".to_string(), format!("{lid:02X}")),
                    };
                    b_entries.push(GenericBackupEntry {
                        ecu_name: ecu_name.clone(),
                        tx_id: tx,
                        rx_id: Some(rx),
                        protocol: proto,
                        id_hex,
                        raw_hex: bytes_to_hex(body),
                    });
                }
            }
            if let Err(e) = write_generic_backup_file(out_p, brand.slug(), &b_entries) {
                eprintln!("Backup write failed: {e}");
                return ExitCode::FAILURE;
            }
        }

        let filtered: Vec<&FeatureOptionSpec> = all_opts
            .into_iter()
            .filter(|o| category_filter.map(|c| o.category == c).unwrap_or(true))
            .filter(|o| {
                ecu_filter
                    .map(|e| o.ecu_name.eq_ignore_ascii_case(e))
                    .unwrap_or(true)
            })
            .collect();

        if as_json {
            let rows: Vec<String> = filtered
                .iter()
                .map(|o| {
                    let sk = storage_key(o.storage);
                    let cur = cache
                        .get(&(o.ecu_name.to_string(), sk))
                        .and_then(|b| storage_bit_enabled(o.storage, b))
                        .map(|v| if v { "\"on\"" } else { "\"off\"" })
                        .unwrap_or("null");
                    let storage_s = match o.storage {
                        OptionStorage::UdsDidBit {
                            did,
                            byte_offset,
                            bit_mask,
                            ..
                        } => format!("2E {did:04X}[{byte_offset}]&0x{bit_mask:02X}"),
                        OptionStorage::KwpLocalBit {
                            lid,
                            byte_offset,
                            bit_mask,
                            ..
                        } => format!("3B {lid:02X}[{byte_offset}]&0x{bit_mask:02X}"),
                    };
                    format!(
                        "{{\"category\":\"{}\",\"ecu\":\"{}\",\"key\":\"{}\",\"title\":\"{}\",\"storage\":\"{}\",\"current\":{},\"modes\":[\"on\",\"off\"]}}",
                        o.category, o.ecu_name, o.key, o.title, storage_s, cur
                    )
                })
                .collect();
            println!(
                "{{\"brand\":\"{}\",\"live\":{},\"options\":[{}]}}",
                brand.slug(),
                is_live,
                rows.join(",")
            );
        } else {
            println!(
                "=== CANopy Generic Customizations: {} ({}) ===",
                brand.display_name(),
                if is_live { "LIVE" } else { "EMULATOR" }
            );
            println!(
                "  {:<10} {:<8} {:<24} {:<10} {:<18} TITLE",
                "CAT", "ECU", "KEY", "CURRENT", "STORAGE"
            );
            for o in filtered {
                let sk = storage_key(o.storage);
                let cur = cache
                    .get(&(o.ecu_name.to_string(), sk))
                    .and_then(|b| storage_bit_enabled(o.storage, b))
                    .map(|v| if v { "on" } else { "off" })
                    .unwrap_or("(unreadable)");
                let storage_s = match o.storage {
                    OptionStorage::UdsDidBit {
                        did,
                        byte_offset,
                        bit_mask,
                        ..
                    } => format!("2E {did:04X}[{byte_offset}]&{bit_mask:02X}"),
                    OptionStorage::KwpLocalBit {
                        lid,
                        byte_offset,
                        bit_mask,
                        ..
                    } => format!("3B {lid:02X}[{byte_offset}]&{bit_mask:02X}"),
                };
                println!(
                    "  {:<10} {:<8} {:<24} {:<10} {:<18} {}",
                    o.category, o.ecu_name, o.key, cur, storage_s, o.title
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    // Restore v2 backup mode
    if let Some(ref rpath) = restore_path {
        let entries = match read_generic_backup_entries(rpath) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        };
        let mut plan = Vec::new();
        for &opt in &all_opts {
            let sk = storage_key(opt.storage);
            let (want_proto, want_id) = match sk {
                StorageKey::Uds(did) => ("uds", format!("{did:04X}")),
                StorageKey::Kwp(lid) => ("kwp", format!("{lid:02X}")),
            };
            let Some(entry) = entries.iter().find(|e| {
                e.ecu_name.eq_ignore_ascii_case(opt.ecu_name)
                    && e.protocol.eq_ignore_ascii_case(want_proto)
                    && e.id_hex.eq_ignore_ascii_case(&want_id)
            }) else {
                continue;
            };
            let Ok(orig_bytes) = hex_to_bytes(&entry.raw_hex) else {
                continue;
            };
            let Some(orig_on) = storage_bit_enabled(opt.storage, &orig_bytes) else {
                continue;
            };
            let cur_on = cache
                .get(&(opt.ecu_name.to_string(), sk))
                .and_then(|b| storage_bit_enabled(opt.storage, b));
            if cur_on != Some(orig_on) {
                plan.push((opt, orig_on));
            }
        }
        if plan.is_empty() {
            println!(
                "All readable {} options already match backup {}. Nothing to restore.",
                brand.display_name(),
                rpath.display()
            );
            return ExitCode::SUCCESS;
        }
        if dry_run {
            println!(
                "=== DRY-RUN RESTORE PLAN for {} (NO WRITES SENT) ===",
                brand.display_name()
            );
            for &(opt, want_on) in &plan {
                println!(
                    "  {:<8} {:<24} -> {}",
                    opt.ecu_name,
                    opt.key,
                    if want_on { "on" } else { "off" }
                );
            }
            return ExitCode::SUCCESS;
        }
        let bpath = backup_path.unwrap_or_else(|| {
            PathBuf::from(format!(
                "canopy-backup-{}-pre-restore-{}.json",
                brand.slug(),
                unix_timestamp()
            ))
        });
        return match execute_brand_option_writes(bus, brand, &plan, &bpath, !is_live) {
            Ok((safety, outcomes)) => print_outcomes(
                brand.display_name(),
                brand.slug(),
                is_live,
                &bpath,
                &safety,
                &outcomes,
                as_json,
            ),
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }

    // Parse `--set key=on|off`
    let mut plan: Vec<(&'static FeatureOptionSpec, bool)> = Vec::new();
    for kv in sets {
        let Some((k, v)) = kv.split_once('=') else {
            eprintln!("Invalid --set '{kv}': expected key=on|off");
            return ExitCode::FAILURE;
        };
        let Some(&opt) = all_opts
            .iter()
            .find(|o| o.key.eq_ignore_ascii_case(k.trim()))
        else {
            eprintln!(
                "Unknown option '{}' for {}. Run `canopy customize {}` to list all keys.",
                k.trim(),
                brand.display_name(),
                brand.slug()
            );
            return ExitCode::FAILURE;
        };
        let want_on = match v.trim().to_ascii_lowercase().as_str() {
            "on" | "1" | "true" | "enable" | "enabled" => true,
            "off" | "0" | "false" | "disable" | "disabled" => false,
            other => {
                eprintln!("Invalid value '{other}' for '{}': use on or off", opt.key);
                return ExitCode::FAILURE;
            }
        };
        plan.push((opt, want_on));
    }

    if dry_run {
        println!(
            "=== DRY-RUN PLAN for {} (NO WRITES SENT) ===",
            brand.display_name()
        );
        for &(opt, want_on) in &plan {
            let sk = storage_key(opt.storage);
            let cur = cache
                .get(&(opt.ecu_name.to_string(), sk))
                .and_then(|b| storage_bit_enabled(opt.storage, b))
                .map(|v| if v { "on" } else { "off" })
                .unwrap_or("(unreadable)");
            println!(
                "  {:<8} {:<24} : {:<8} -> {}",
                opt.ecu_name,
                opt.key,
                cur,
                if want_on { "on" } else { "off" }
            );
        }
        return ExitCode::SUCCESS;
    }

    let bpath = backup_path.unwrap_or_else(|| {
        PathBuf::from(format!(
            "canopy-backup-{}-{}.json",
            brand.slug(),
            unix_timestamp()
        ))
    });
    match execute_brand_option_writes(bus, brand, &plan, &bpath, !is_live) {
        Ok((safety, outcomes)) => print_outcomes(
            brand.display_name(),
            brand.slug(),
            is_live,
            &bpath,
            &safety,
            &outcomes,
            as_json,
        ),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parked_emu_bus() -> EmuDiagBus {
        EmuDiagBus(
            build_brand_vehicle(GarageVehicle::LeafZe1.brand())
                .with_mode(EmulatorMode::OracleFullActions),
        )
    }

    fn brand_emu_bus(brand: Brand) -> EmuDiagBus {
        EmuDiagBus(build_brand_vehicle(brand).with_mode(EmulatorMode::OracleFullActions))
    }

    #[test]
    fn safety_gate_passes_on_parked_and_ig_on_leaf_ze1() {
        let mut bus = parked_emu_bus();
        let snap = verify_leaf_ze1_parked_safety_gate(&mut bus).unwrap();
        assert_eq!(snap.gear_label, "P");
        assert_eq!(snap.motor_rpm, Some(0));
        assert!(snap.aux_12v.unwrap() >= 11.8);
        assert!(snap.warnings.is_empty());

        // IG-ON resting 12.0V and Ready-OFF (gear=0) must NOT be blocked
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "CHARGER")
            .unwrap()
            .dids
            .insert(0x1103, vec![150]); // 12.0 V
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "CHARGER")
            .unwrap()
            .dids
            .insert(0x1156, vec![0x00]); // IG-ON / Ready-OFF
        let snap_ig = verify_leaf_ze1_parked_safety_gate(&mut bus).unwrap();
        assert_eq!(snap_ig.gear_label, "IG-ON/Off");
        assert!(snap_ig.warnings.is_empty());
    }

    #[test]
    fn safety_gate_blocks_moving_active_gear_or_brownout() {
        let mut bus = parked_emu_bus();
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "CHARGER")
            .unwrap()
            .dids
            .insert(0x121A, 1500u16.to_be_bytes().to_vec());
        let err = verify_leaf_ze1_parked_safety_gate(&mut bus).unwrap_err();
        assert!(err.contains("VCM speed"), "got {err}");

        let mut bus = parked_emu_bus();
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "METER")
            .unwrap()
            .dids
            .insert(0x0E00, 500u16.to_be_bytes().to_vec());
        let err = verify_leaf_ze1_parked_safety_gate(&mut bus).unwrap_err();
        assert!(err.contains("Cluster speed"), "got {err}");

        let mut bus = parked_emu_bus();
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "CHARGER")
            .unwrap()
            .dids
            .insert(0x1255, 250u16.to_be_bytes().to_vec());
        let err = verify_leaf_ze1_parked_safety_gate(&mut bus).unwrap_err();
        assert!(err.contains("RPM"), "got {err}");

        let mut bus = parked_emu_bus();
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "CHARGER")
            .unwrap()
            .dids
            .insert(0x1156, vec![0x04]); // Drive
        let err = verify_leaf_ze1_parked_safety_gate(&mut bus).unwrap_err();
        assert!(err.contains("Park"), "got {err}");

        let mut bus = parked_emu_bus();
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "CHARGER")
            .unwrap()
            .dids
            .insert(0x1103, vec![130]); // 10.4 V brownout
        let err = verify_leaf_ze1_parked_safety_gate(&mut bus).unwrap_err();
        assert!(err.contains("12V"), "got {err}");
    }

    #[test]
    fn generic_safety_gate_handles_ig_on_missing_pids_and_blocks_real_hazards() {
        // Passes on parked LR4 (including TCM Park check)
        let mut bus = brand_emu_bus(Brand::Jlr);
        let snap = verify_generic_parked_safety_gate(&mut bus, Brand::Jlr, false).unwrap();
        assert_eq!(snap.gear_label, "P");
        assert!(snap.aux_12v.unwrap() >= 11.8);

        // Passes in IG-ON (engine off, 12.0 V)
        let mut bus = brand_emu_bus(Brand::GenericObd);
        for ecu in &mut bus.0.ecus {
            if ecu.mode01.contains_key(&0x42) {
                ecu.mode01.insert(0x42, 12_000u16.to_be_bytes().to_vec());
            }
        }
        let snap = verify_generic_parked_safety_gate(&mut bus, Brand::GenericObd, false).unwrap();
        assert!(snap.warnings.is_empty());

        // Missing OBD-II 01 0D / 01 42 (e.g. EVs or older ICE) warns instead of blocking
        let mut bus = brand_emu_bus(Brand::GenericObd);
        for ecu in &mut bus.0.ecus {
            ecu.mode01.remove(&0x0D);
            ecu.mode01.remove(&0x42);
        }
        let snap = verify_generic_parked_safety_gate(&mut bus, Brand::GenericObd, false).unwrap();
        assert_eq!(snap.speed_kmh, None);
        assert_eq!(snap.aux_12v, None);
        assert_eq!(snap.warnings.len(), 2);

        // Blocks when OBD-II 01 0D speed > 2 km/h
        let mut bus = brand_emu_bus(Brand::Toyota);
        for ecu in &mut bus.0.ecus {
            if ecu.mode01.contains_key(&0x0D) {
                ecu.mode01.insert(0x0D, vec![25]);
            }
        }
        let err = verify_generic_parked_safety_gate(&mut bus, Brand::Toyota, false).unwrap_err();
        assert!(err.contains("Vehicle speed"), "got {err}");

        // Blocks on critical 12V brownout (< 11.0 V)
        let mut bus = brand_emu_bus(Brand::GenericObd);
        for ecu in &mut bus.0.ecus {
            if ecu.mode01.contains_key(&0x42) {
                ecu.mode01.insert(0x42, 10_500u16.to_be_bytes().to_vec());
            }
        }
        let err =
            verify_generic_parked_safety_gate(&mut bus, Brand::GenericObd, false).unwrap_err();
        assert!(err.contains("12V"), "got {err}");

        // Blocks when JLR TCM gear is Drive (0x03)
        let mut bus = brand_emu_bus(Brand::Jlr);
        bus.0
            .ecus
            .iter_mut()
            .find(|e| e.cfg.short_name == "TCM")
            .unwrap()
            .dids
            .insert(0x1E1F, vec![0x03]); // Drive
        let err = verify_generic_parked_safety_gate(&mut bus, Brand::Jlr, false).unwrap_err();
        assert!(err.contains("Park"), "got {err}");
    }

    #[test]
    fn customize_backup_write_verify_and_restore_roundtrip() {
        let mut bus = parked_emu_bus();
        let tmp =
            std::env::temp_dir().join(format!("canopy-customize-test-{}.json", std::process::id()));
        let tmp_restore_bak = std::env::temp_dir().join(format!(
            "canopy-customize-restore-bak-{}.json",
            std::process::id()
        ));

        let orig = read_kwp_local(&mut bus, 0x745, 0x765, 0x01).unwrap();
        let s_sel = lookup_comfort_setting(GarageVehicle::LeafZe1, "selective-unlock").unwrap();
        let s_al = lookup_comfort_setting(GarageVehicle::LeafZe1, "auto-lock-mode").unwrap();
        let s_trig = lookup_comfort_setting(GarageVehicle::LeafZe1, "auto-lock-trigger").unwrap();
        let s_light =
            lookup_comfort_setting(GarageVehicle::LeafZe1, "auto-light-sensitivity").unwrap();

        let plan = vec![
            (s_sel, s_sel.find_mode("off").unwrap()),
            (s_al, s_al.find_mode("lock-unlock").unwrap()),
            (s_trig, s_trig.find_mode("vh-speed").unwrap()),
            (s_light, s_light.find_mode("mode3").unwrap()),
        ];
        let (_, outcomes) =
            execute_comfort_writes(&mut bus, GarageVehicle::LeafZe1, &plan, &tmp).unwrap();
        assert!(outcomes.iter().all(|o| o.ok));

        let backup_bytes = read_backup_raw_bytes(&tmp).unwrap();
        assert_eq!(backup_bytes, orig);
        let after_write = read_kwp_local(&mut bus, 0x745, 0x765, 0x01).unwrap();
        let mut restore_plan = Vec::new();
        for spec in comfort_settings_for(GarageVehicle::LeafZe1) {
            if let Some(orig_m) = spec.decode_mode(&backup_bytes)
                && spec.decode_mode(&after_write).map(|m| m.slug) != Some(orig_m.slug)
            {
                restore_plan.push((spec, orig_m));
            }
        }
        assert_eq!(restore_plan.len(), 4);
        let (_, r_outcomes) = execute_comfort_writes(
            &mut bus,
            GarageVehicle::LeafZe1,
            &restore_plan,
            &tmp_restore_bak,
        )
        .unwrap();
        assert!(r_outcomes.iter().all(|o| o.ok));
        assert_eq!(read_kwp_local(&mut bus, 0x745, 0x765, 0x01).unwrap(), orig);

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&tmp_restore_bak);
    }

    #[test]
    fn customize_multi_ecu_bcm_hvac_sonar_avm_vsp() {
        let mut bus = parked_emu_bus();
        let tmp = std::env::temp_dir().join(format!(
            "canopy-customize-multi-ecu-{}.json",
            std::process::id()
        ));
        let keys = [
            ("drl-setting", "on"),
            ("answer-horn", "off"),
            ("auto-fold-mirror", "on"),
            ("hvac-rec-memory", "on"),
            ("hvac-evap-temp-limit", "low"),
            ("sonar-distance", "near"),
            ("sonar-front-distance", "far"),
            ("sonar-volume", "low"),
            ("avm-mod", "off"),
            ("avm-predictive-lines", "on"),
            ("vsp-volume", "+1db"),
        ];
        let plan: Vec<_> = keys
            .iter()
            .map(|&(k, v)| {
                let s = lookup_comfort_setting(GarageVehicle::LeafZe1, k).unwrap();
                let m = s.find_mode(v).unwrap();
                (s, m)
            })
            .collect();
        let (_, outcomes) =
            execute_comfort_writes(&mut bus, GarageVehicle::LeafZe1, &plan, &tmp).unwrap();
        assert_eq!(outcomes.len(), keys.len());
        assert!(outcomes.iter().all(|o| o.ok), "{outcomes:?}");
        let ah_out = outcomes.iter().find(|o| o.key == "answer-horn").unwrap();
        assert_eq!(ah_out.before_slug.as_deref(), Some("on"));
        assert_eq!(ah_out.after_slug.as_deref(), Some("off"));
        let avm_out = outcomes.iter().find(|o| o.key == "avm-mod").unwrap();
        assert_eq!(avm_out.before_slug.as_deref(), Some("on"));
        assert_eq!(avm_out.after_slug.as_deref(), Some("off"));
        let vsp_out = outcomes.iter().find(|o| o.key == "vsp-volume").unwrap();
        assert_eq!(vsp_out.before_slug.as_deref(), Some("default"));
        assert_eq!(vsp_out.after_slug.as_deref(), Some("+1db"));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn generic_brand_customize_roundtrip_across_multiple_brands() {
        for brand in [
            Brand::Jlr,
            Brand::Toyota,
            Brand::Vag,
            Brand::Bmw,
            Brand::Honda,
            Brand::GenericObd,
        ] {
            let mut bus = brand_emu_bus(brand);
            let opt = options_for_brand(brand).next().unwrap();
            let target_on = !opt.default_enabled;
            let tmp = std::env::temp_dir().join(format!(
                "canopy-generic-{}-{}.json",
                brand.slug(),
                std::process::id()
            ));
            let (_, outcomes) =
                execute_brand_option_writes(&mut bus, brand, &[(opt, target_on)], &tmp, true)
                    .unwrap();
            assert_eq!(outcomes.len(), 1);
            assert!(
                outcomes[0].ok,
                "brand {} opt {} failed: {:?}",
                brand.slug(),
                opt.key,
                outcomes[0]
            );
            assert_eq!(
                outcomes[0].after_slug.as_deref(),
                Some(if target_on { "on" } else { "off" })
            );
            // Verify v2 backup parses back cleanly
            let entries = read_generic_backup_entries(&tmp).unwrap();
            assert_eq!(entries.len(), 1);
            let _ = std::fs::remove_file(&tmp);
        }
    }

    #[test]
    fn generic_raw_kwp_and_uds_write_with_safety_gate_and_backup() {
        let mut bus = parked_emu_bus();
        let tmp = std::env::temp_dir().join(format!("canopy-raw-kwp-{}.json", std::process::id()));
        let w = RawWriteSpec::parse("kwp:02=00").unwrap();
        let (_, outs) = execute_raw_writes(
            &mut bus,
            CustomizeTarget::LeafZe1,
            CanId::Standard(0x745),
            Some(CanId::Standard(0x765)),
            None,
            0xC0,
            &[w],
            &tmp,
        )
        .unwrap();
        assert_eq!(outs.len(), 1);
        assert!(outs[0].ok, "{outs:?}");
        let _ = std::fs::remove_file(&tmp);

        // Verify RoutineControl (0x31 0x01) parses cleanly alongside kwp/uds
        let r_no_args = RawWriteSpec::parse("routine:0301").unwrap();
        assert_eq!(r_no_args.write_pdu(), vec![0x31, 0x01, 0x03, 0x01]);
        let r_args = RawWriteSpec::parse("31:FF00=0102").unwrap();
        assert_eq!(r_args.write_pdu(), vec![0x31, 0x01, 0xFF, 0x00, 0x01, 0x02]);

        // Verify disallowed protocol fails parse cleanly
        assert!(RawWriteSpec::parse("flash:01=00").is_err());
        assert!(RawWriteSpec::parse("27:01=00").is_err());
    }

    #[test]
    fn prius_plus_a8_customize_write_verify_and_restore_roundtrip() {
        let mut bus = brand_emu_bus(Brand::Toyota);
        let tmp = std::env::temp_dir().join(format!(
            "canopy-prius-plus-a8-{}.json",
            std::process::id()
        ));
        let keys = [
            ("passenger-seatbelt-beep", "off"), // 7C0 3B A7 20
            ("interior-light-timer", "15s"),    // 750:40 3B 12 38 60 00 00
            ("auto-relock-timer", "60s"),       // 750:40 3B 14 8A 01 00 00
            ("smart-relock-delay", "1.5s"),     // 750:B5 3B 11 14 00 00 00 00 00
            ("ac-auto-recirc", "off"),          // 7C4 3B 81 80 00 04 08
        ];
        let plan: Vec<_> = keys
            .iter()
            .map(|&(k, v)| {
                let s = lookup_comfort_setting(GarageVehicle::PriusPlus, k).unwrap();
                let m = s.find_mode(v).unwrap();
                (s, m)
            })
            .collect();
        let (_, outcomes) =
            execute_toyota_a8_writes(&mut bus, GarageVehicle::PriusPlus, &plan, &tmp).unwrap();
        assert_eq!(outcomes.len(), keys.len());
        assert!(outcomes.iter().all(|o| o.ok), "{outcomes:?}");
        assert_eq!(outcomes[0].write_pdu, vec![0x3B, 0xA7, 0x20]);
        assert_eq!(outcomes[0].after_slug.as_deref(), Some("off"));
        assert_eq!(
            outcomes[1].write_pdu,
            vec![0x3B, 0x12, 0x38, 0x60, 0x00, 0x00]
        );
        assert_eq!(outcomes[1].after_slug.as_deref(), Some("15s"));
        assert_eq!(
            outcomes[2].write_pdu,
            vec![0x3B, 0x14, 0x8A, 0x01, 0x00, 0x00]
        );
        assert_eq!(outcomes[2].after_slug.as_deref(), Some("60s"));
        assert_eq!(
            outcomes[3].write_pdu,
            vec![0x3B, 0x11, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(outcomes[3].after_slug.as_deref(), Some("1.5s"));
        assert_eq!(
            outcomes[4].write_pdu,
            vec![0x3B, 0x81, 0x80, 0x00, 0x04, 0x08]
        );
        assert_eq!(outcomes[4].after_slug.as_deref(), Some("off"));

        // Verify v2 backup captured all 5 touched blocks and raw extended write rejects short A8 length
        let entries = read_generic_backup_entries(&tmp).unwrap();
        assert_eq!(entries.len(), 5);
        let short_bad = bus
            .exchange_extended(0x750, 0x758, 0x40, &[0x3B, 0x12, 0x38, 0x60])
            .unwrap()
            .unwrap();
        assert_eq!(short_bad, vec![0x7F, 0x3B, 0x12]);

        let _ = std::fs::remove_file(&tmp);
    }
}
