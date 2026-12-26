//! Multi-ECU virtual vehicle bus router with ISO-TP framing and discrepancy recording.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use canopy_proto::{Brand, CanFrame, CanId, IsoTpRx, IsoTpTx, LinkConfig, isotp::RxOutcome};

use crate::{
    ecu::{EcuConfig, EcuNode},
    trace::{DiscrepancyKind, DiscrepancyRecord, TraceEntry},
};

/// Controls whether mutating diagnostic services are simulated (for 3rd-party oracle runs)
/// or strictly rejected (for read-only safety validation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmulatorMode {
    /// Permit all diagnostic actions in sandboxed RAM while tagging mutating calls as discrepancies.
    OracleFullActions,
    /// Strictly reject all non-read-only services (NRC 0x22) and log `ReadOnlyBlocked`.
    StrictReadOnly,
}

/// One routed application-layer response from a single ECU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedResponse {
    pub ecu_name: String,
    pub response_id: CanId,
    pub payload: Vec<u8>,
    /// Optional asymmetric ISO 15765-2 response extended address byte (e.g. BMW `0xF1`).
    pub resp_ext_addr: Option<u8>,
}

/// Complete virtual vehicle containing multiple ECUs, ISO-TP reassemblers, and trace logs.
pub struct VehicleEmulator {
    pub brand: Brand,
    pub model_name: String,
    pub year: u16,
    pub vin: String,
    pub default_link: LinkConfig,
    pub mode: EmulatorMode,
    /// When true, unrouted 11-bit/29-bit/extended CAN probes synthesize a valid virtual ECU
    /// response so external diagnostic tools reveal 100% of their probe/DID/coding sequences.
    pub universal_capture: bool,
    pub ecus: Vec<EcuNode>,
    /// Authentic passive CAN broadcast frames emitted on `ATMA` (filtered by `ATCRA`).
    pub passive_frames: Vec<(CanId, Vec<u8>)>,
    pub traces: Vec<TraceEntry>,
    pub discrepancies: Vec<DiscrepancyRecord>,
    rx_states: BTreeMap<CanId, IsoTpRx<4096>>,
    seq: u64,
}

impl VehicleEmulator {
    pub fn new(
        brand: Brand,
        model_name: &str,
        year: u16,
        vin: &str,
        default_link: LinkConfig,
        configs: Vec<EcuConfig>,
    ) -> Self {
        let mut ecus: Vec<EcuNode> = configs.into_iter().map(EcuNode::from_config).collect();
        // Automatically seed factory-default option & hidden-setting bitfields from canopy-db
        for opt in canopy_db::options_for_brand(brand) {
            if let Some(ecu) = ecus.iter_mut().find(|e| e.cfg.short_name == opt.ecu_name) {
                match opt.storage {
                    canopy_db::OptionStorage::UdsDidBit {
                        did,
                        buf_len,
                        byte_offset,
                        bit_mask,
                    } => ecu.seed_option_uds(
                        did,
                        buf_len as usize,
                        byte_offset as usize,
                        bit_mask,
                        opt.default_enabled,
                        opt.requires_security,
                    ),
                    canopy_db::OptionStorage::KwpLocalBit {
                        lid,
                        buf_len,
                        byte_offset,
                        bit_mask,
                    } => ecu.seed_option_kwp(
                        lid,
                        buf_len as usize,
                        byte_offset as usize,
                        bit_mask,
                        opt.default_enabled,
                        opt.requires_security,
                    ),
                }
            }
        }
        // Seed all 28 stateful service/reset workflow DIDs (`0xD201..0xD21C`) on matching subsystem ECUs (fallback: ECM)
        for svc in canopy_db::SERVICE_WORKFLOWS {
            let target_idx = ecus
                .iter()
                .position(|e| e.cfg.subsystem == svc.subsystem)
                .unwrap_or(0);
            if let Some(ecu) = ecus.get_mut(target_idx) {
                ecu.seed_service_did(svc.state_did, svc.before_val);
            }
        }
        Self {
            brand,
            model_name: model_name.to_string(),
            year,
            vin: vin.to_string(),
            default_link,
            mode: EmulatorMode::OracleFullActions,
            universal_capture: false,
            ecus,
            passive_frames: Vec::new(),
            traces: Vec::new(),
            discrepancies: Vec::new(),
            rx_states: BTreeMap::new(),
            seq: 0,
        }
    }

    pub fn with_mode(mut self, mode: EmulatorMode) -> Self {
        self.mode = mode;
        self
    }

    /// Enable omniscient stateful universal capture mode (dynamically materializes real stateful
    /// `EcuNode`s for any unrouted 11-bit, 29-bit, MS-CAN, SW-CAN, CAN-FD, or extended-address ECU
    /// and enables auto-seeded stateful DID/LID storage so arbitrary coding writes persist & verify).
    pub fn with_universal_capture(mut self, enabled: bool) -> Self {
        self.universal_capture = enabled;
        for ecu in &mut self.ecus {
            ecu.universal_permissive = enabled;
        }
        self
    }

    pub fn clear_logs(&mut self) {
        self.traces.clear();
        self.discrepancies.clear();
    }

    /// Advance dynamic engine/vehicle telemetry physics across powertrain ECUs.
    pub fn tick_simulation(
        &mut self,
        tick_index: u32,
        rpm_delta: i16,
        speed_kmh: u8,
        coolant_delta_c: i8,
    ) {
        for ecu in &mut self.ecus {
            if ecu.cfg.responds_to_obd_functional {
                ecu.tick_engine_physics(tick_index, rpm_delta, speed_kmh, coolant_delta_c);
            }
        }
    }

    /// Inject a DTC dynamically into an ECU (respects `0x85 ControlDTCSetting`).
    pub fn inject_dtc(&mut self, ecu_name: &str, dtc: canopy_proto::UdsDtc) -> bool {
        if let Some(ecu) = self.ecus.iter_mut().find(|e| e.cfg.short_name == ecu_name) {
            if !ecu.dtc_setting_enabled {
                return false;
            }
            ecu.active_dtcs.push(dtc);
            return true;
        }
        false
    }

    /// Route an ISO 15765-2 Extended Addressing PDU (e.g. Toyota `0x750` + `ext_addr = 0x40` / `0xB5`).
    pub fn exchange_extended_pdu(
        &mut self,
        request_id: CanId,
        ext_addr: u8,
        payload: &[u8],
    ) -> Option<RoutedResponse> {
        let allow_mutations = self.mode == EmulatorMode::OracleFullActions;
        let idx = self
            .ecus
            .iter()
            .position(|e| e.cfg.request_id == request_id && e.ext_addr == Some(ext_addr))?;
        let reply = self.ecus[idx].handle_payload(payload, allow_mutations);
        self.seq += 1;
        let seq = self.seq;
        let ecu_name = self.ecus[idx].cfg.short_name.clone();
        let response_id = self.ecus[idx].cfg.response_id;
        let resp_ext_addr = self.ecus[idx].resp_ext_addr.or(self.ecus[idx].ext_addr);
        let disc_kind = reply.discrepancy.as_ref().map(|(k, _)| *k);
        if let Some((kind, detail)) = reply.discrepancy {
            self.discrepancies.push(DiscrepancyRecord {
                seq,
                kind,
                request_id,
                ecu_name: Some(ecu_name.clone()),
                service_id: payload.first().copied(),
                detail,
                request_bytes: payload.to_vec(),
                response_bytes: reply.response_bytes.clone(),
            });
        }
        self.traces.push(TraceEntry {
            seq,
            request_id,
            response_id: if reply.suppress_response {
                None
            } else {
                Some(response_id)
            },
            ecu_name: Some(ecu_name.clone()),
            request_bytes: payload.to_vec(),
            response_bytes: reply.response_bytes.clone(),
            discrepancy: disc_kind,
        });
        if reply.suppress_response {
            None
        } else {
            Some(RoutedResponse {
                ecu_name,
                response_id,
                payload: reply.response_bytes,
                resp_ext_addr,
            })
        }
    }

    /// Dynamically materialize a real stateful `EcuNode` on first contact for an unrouted
    /// CAN ID (or `(CAN ID, ext_addr)`) when `self.universal_capture` is enabled, then execute
    /// the request statefully so subsequent `22`/`2E`/`21`/`3B`/`19`/`14`/`27` exchanges persist.
    pub fn exchange_universal_fallback(
        &mut self,
        request_id: CanId,
        rx_filter_hint: Option<CanId>,
        ext_addr: Option<u8>,
        payload: &[u8],
    ) -> Option<RoutedResponse> {
        if !self.universal_capture || payload.is_empty() {
            return None;
        }
        let allow_mutations = self.mode == EmulatorMode::OracleFullActions;
        let existing_idx = self.ecus.iter().position(|e| {
            e.cfg.request_id == request_id
                && e.ext_addr == ext_addr
                && rx_filter_hint.is_none_or(|rx| e.cfg.response_id == rx)
        });
        let idx = if let Some(i) = existing_idx {
            i
        } else {
            let response_id = rx_filter_hint.unwrap_or_else(|| match request_id {
                CanId::Standard(0x6F1) => {
                    let ea = ext_addr.unwrap_or(0x12) as u16;
                    CanId::Standard(0x600 | ea)
                }
                CanId::Standard(id) if id <= 0x7F7 => CanId::Standard(id + 8),
                CanId::Standard(id) => CanId::Standard(id),
                CanId::Extended(id) => {
                    let pfx = id & 0xFFFF_0000;
                    if (id & 0x00FF_0000) == 0x00DA_0000 {
                        let ta = (id >> 8) & 0xFF;
                        let sa = id & 0xFF;
                        CanId::Extended(pfx | (sa << 8) | ta)
                    } else if (id & 0xFFFF_FF00) == 0x17FC_0000 {
                        CanId::Extended(0x17FE_0000 | (id & 0xFF))
                    } else {
                        CanId::Extended(id.saturating_add(8))
                    }
                }
            });
            let short = match ext_addr {
                Some(ea) => format!("UNIV_{:X}_{ea:02X}", request_id.raw()),
                None => format!("UNIV_{:X}", request_id.raw()),
            };
            let mut cfg = EcuConfig::new(
                &short,
                &format!("Universal Virtual ECU ({short})"),
                "universal",
                self.default_link,
                request_id,
                response_id,
            );
            cfg.vin = Some(self.vin.clone());
            let mut node = EcuNode::from_config(cfg);
            node.ext_addr = ext_addr;
            node.resp_ext_addr = match (request_id, ext_addr) {
                (CanId::Standard(0x6F1), Some(_)) => Some(0xF1),
                (_, ea) => ea,
            };
            node.universal_permissive = true;
            node.protected_dids.clear();
            self.ecus.push(node);
            self.ecus.len() - 1
        };

        let reply = self.ecus[idx].handle_payload(payload, allow_mutations);
        let ecu_name = self.ecus[idx].cfg.short_name.clone();
        let response_id = self.ecus[idx].cfg.response_id;
        let resp_ext_addr = self.ecus[idx].resp_ext_addr.or(self.ecus[idx].ext_addr);
        self.seq += 1;
        let seq = self.seq;
        self.traces.push(TraceEntry {
            seq,
            request_id,
            response_id: if reply.suppress_response {
                None
            } else {
                Some(response_id)
            },
            ecu_name: Some(ecu_name.clone()),
            request_bytes: payload.to_vec(),
            response_bytes: reply.response_bytes.clone(),
            discrepancy: None,
        });
        if reply.suppress_response {
            None
        } else {
            Some(RoutedResponse {
                ecu_name,
                response_id,
                payload: reply.response_bytes,
                resp_ext_addr,
            })
        }
    }

    /// Directly send a reassembled application payload (OBD-II or UDS) to a functional
    /// or physical CAN ID, returning all ECU responses.
    pub fn exchange_pdu(&mut self, request_id: CanId, payload: &[u8]) -> Vec<RoutedResponse> {
        let allow_mutations = self.mode == EmulatorMode::OracleFullActions;
        let is_functional =
            request_id == CanId::OBD_FUNCTIONAL_11 || request_id == CanId::OBD_FUNCTIONAL_29;

        let mut matched_indices = Vec::new();
        for (idx, ecu) in self.ecus.iter().enumerate() {
            if ecu.ext_addr.is_some() {
                continue;
            }
            if ecu.cfg.request_id == request_id
                || (is_functional && ecu.cfg.responds_to_obd_functional)
            {
                matched_indices.push(idx);
            }
        }

        if matched_indices.is_empty() {
            self.seq += 1;
            let seq = self.seq;
            self.discrepancies.push(DiscrepancyRecord {
                seq,
                kind: DiscrepancyKind::UnroutedAddress,
                request_id,
                ecu_name: None,
                service_id: payload.first().copied(),
                detail: format!("no ECU bound to CAN ID 0x{:X}", request_id.raw()),
                request_bytes: payload.to_vec(),
                response_bytes: Vec::new(),
            });
            self.traces.push(TraceEntry {
                seq,
                request_id,
                response_id: None,
                ecu_name: None,
                request_bytes: payload.to_vec(),
                response_bytes: Vec::new(),
                discrepancy: Some(DiscrepancyKind::UnroutedAddress),
            });
            return Vec::new();
        }

        let mut responses = Vec::new();
        let mut deferred_functional_discs: Vec<DiscrepancyRecord> = Vec::new();
        for idx in matched_indices {
            self.seq += 1;
            let seq = self.seq;
            let ecu_name = self.ecus[idx].cfg.short_name.clone();
            let resp_id = self.ecus[idx].cfg.response_id;
            let reply = self.ecus[idx].handle_payload(payload, allow_mutations);

            // On functional OBD broadcast, suppress 0x7F NRC 0x11/0x12/0x31 per ISO 15765-4
            let suppress_functional_nrc = is_functional
                && reply.response_bytes.len() == 3
                && reply.response_bytes[0] == 0x7F
                && matches!(reply.response_bytes[2], 0x11 | 0x12 | 0x31);

            let disc_kind = reply.discrepancy.as_ref().map(|(k, _)| *k);
            if let Some((kind, detail)) = reply.discrepancy {
                let rec = DiscrepancyRecord {
                    seq,
                    kind,
                    request_id,
                    ecu_name: Some(ecu_name.clone()),
                    service_id: payload.first().copied(),
                    detail,
                    request_bytes: payload.to_vec(),
                    response_bytes: reply.response_bytes.clone(),
                };
                let defer_functional = is_functional
                    && matches!(
                        kind,
                        DiscrepancyKind::UnsupportedPid | DiscrepancyKind::UnsupportedDid
                    )
                    && (suppress_functional_nrc
                        || (payload.first() == Some(&0x01)
                            && kind == DiscrepancyKind::UnsupportedPid));
                if defer_functional {
                    deferred_functional_discs.push(rec);
                } else {
                    self.discrepancies.push(rec);
                }
            }

            let sent_bytes = if reply.suppress_response || suppress_functional_nrc {
                Vec::new()
            } else {
                responses.push(RoutedResponse {
                    ecu_name: ecu_name.clone(),
                    response_id: resp_id,
                    payload: reply.response_bytes.clone(),
                    resp_ext_addr: None,
                });
                reply.response_bytes
            };

            self.traces.push(TraceEntry {
                seq,
                request_id,
                response_id: if sent_bytes.is_empty() {
                    None
                } else {
                    Some(resp_id)
                },
                ecu_name: Some(ecu_name),
                request_bytes: payload.to_vec(),
                response_bytes: sent_bytes,
                discrepancy: if suppress_functional_nrc {
                    None
                } else {
                    disc_kind
                },
            });
        }
        // If NO ECU answered a functional broadcast, surface the deferred unsupported PID/DID discrepancies.
        if responses.is_empty() {
            self.discrepancies.extend(deferred_functional_discs);
        }
        responses
    }

    /// Feed a raw CAN frame (ISO-TP SF/FF/CF/FC) into the bus and collect all resulting CAN frames.
    pub fn exchange_can_frame(&mut self, frame: &CanFrame) -> Vec<CanFrame> {
        let rx = self.rx_states.entry(frame.id).or_default();
        match rx.push_frame(frame) {
            Ok(RxOutcome::Complete(_)) => {
                let pdu = rx.payload().to_vec();
                rx.reset();
                let replies = self.exchange_pdu(frame.id, &pdu);
                let mut out_frames = Vec::new();
                for r in replies {
                    let mut tx = IsoTpTx::new(r.response_id, &r.payload, 0x55);
                    while let Some(f) = tx.next_frame() {
                        out_frames.push(f);
                    }
                }
                out_frames
            }
            Ok(RxOutcome::NeedFlowControl { .. }) => {
                // Find the target ECU's response ID to emit Flow Control (CTS)
                if let Some(ecu) = self.ecus.iter().find(|e| e.cfg.request_id == frame.id) {
                    alloc::vec![IsoTpTx::flow_control_cts(ecu.cfg.response_id, 0, 0, 0x55)]
                } else {
                    Vec::new()
                }
            }
            Ok(RxOutcome::InProgress { .. }) | Ok(RxOutcome::FlowControl { .. }) => Vec::new(),
            Err(err) => {
                self.seq += 1;
                let seq = self.seq;
                self.discrepancies.push(DiscrepancyRecord {
                    seq,
                    kind: DiscrepancyKind::IsoTpError,
                    request_id: frame.id,
                    ecu_name: None,
                    service_id: None,
                    detail: format!("ISO-TP decode error: {err:?}"),
                    request_bytes: frame.payload().to_vec(),
                    response_bytes: Vec::new(),
                });
                Vec::new()
            }
        }
    }
}
