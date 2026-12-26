//! Single emulated ECU node supporting SAE J1979 OBD-II and ISO 14229 UDS.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use canopy_proto::{
    CanId, Dtc, DtcStatusMask, LinkConfig, NegativeResponseCode, UdsDtc, check_read_only_uds,
    uds::did,
};

use crate::trace::DiscrepancyKind;

/// Active UDS diagnostic session state of an emulated ECU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EcuSession {
    Default = 0x01,
    Programming = 0x02,
    Extended = 0x03,
}

/// Static + initial state configuration for one ECU on a vehicle bus.
#[derive(Debug, Clone)]
pub struct EcuConfig {
    pub short_name: String,
    pub long_name: String,
    pub subsystem: String,
    pub link: LinkConfig,
    pub request_id: CanId,
    pub response_id: CanId,
    pub responds_to_obd_functional: bool,
    pub vin: Option<String>,
    pub part_number: String,
    pub sw_version: String,
    pub hw_version: String,
    pub dtcs: Vec<UdsDtc>,
    pub mode01_pids: BTreeMap<u8, Vec<u8>>,
    pub uds_dids: BTreeMap<u16, Vec<u8>>,
}

impl EcuConfig {
    pub fn new(
        short_name: &str,
        long_name: &str,
        subsystem: &str,
        link: LinkConfig,
        request_id: CanId,
        response_id: CanId,
    ) -> Self {
        Self {
            short_name: short_name.to_string(),
            long_name: long_name.to_string(),
            subsystem: subsystem.to_string(),
            link,
            request_id,
            response_id,
            responds_to_obd_functional: false,
            vin: None,
            part_number: format!("{}-PART-001", short_name),
            sw_version: format!("{}-SW-1.0.0", short_name),
            hw_version: format!("{}-HW-A1", short_name),
            dtcs: Vec::new(),
            mode01_pids: BTreeMap::new(),
            uds_dids: BTreeMap::new(),
        }
    }
}

/// Result of handling a single diagnostic application-layer payload in an ECU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcuReply {
    pub response_bytes: Vec<u8>,
    pub suppress_response: bool,
    pub discrepancy: Option<(DiscrepancyKind, String)>,
}

/// Live stateful emulated ECU node.
#[derive(Debug, Clone)]
pub struct EcuNode {
    pub cfg: EcuConfig,
    pub session: EcuSession,
    pub security_unlocked: bool,
    pub dtc_setting_enabled: bool,
    pub comm_control_state: u8,
    pub active_dtcs: Vec<UdsDtc>,
    pub dids: BTreeMap<u16, Vec<u8>>,
    pub kwp_locals: BTreeMap<u8, Vec<u8>>,
    pub dynamic_dids: BTreeMap<u16, Vec<u16>>,
    pub io_overrides: BTreeMap<u16, Vec<u8>>,
    pub active_routines: BTreeMap<u16, u8>,
    pub protected_dids: Vec<u16>,
    pub protected_lids: Vec<u8>,
    pub memory: Vec<u8>,
    pub transfer_active: bool,
    pub transfer_is_upload: bool,
    pub transfer_expected: usize,
    pub transfer_seq: u8,
    pub transfer_buf: Vec<u8>,
    pub mode01: BTreeMap<u8, Vec<u8>>,
    pub freeze_frame: BTreeMap<u8, Vec<u8>>,
    pub status_availability_mask: u8,
    /// Whether `0x21 0x81 / 0xB0` falls back to returning ASCII VIN (false on Toyota ECM where 0x7DF 21 81 belongs to HV_ECU).
    pub kwp_vin_fallback: bool,
    /// Toyota KWP-over-CAN Service `0xA8 <subfunc>` TLV support tables (`0x01` LDS, `0x02` Active Test, `0x03` Customize).
    pub toyota_a8: BTreeMap<u8, Vec<u8>>,
    /// Optional ISO 15765-2 Extended Addressing target byte (e.g. Toyota `0x750`: `Some(0x40)` Main Body, `Some(0xB5)` Smart Key).
    pub ext_addr: Option<u8>,
    /// Optional asymmetric response extended address byte (e.g. BMW `0x6F1` gateway replies with `Some(0xF1)` on `0x6xx`).
    /// When `None`, replies echo `ext_addr`.
    pub resp_ext_addr: Option<u8>,
    /// When true (used by `--universal` capture mode), unknown `22` DIDs / `21` LIDs auto-seed
    /// stateful 4-byte RAM buffers so arbitrary coding writes (`2E`/`3B`/`3D`) persist and verify.
    pub universal_permissive: bool,
}

impl EcuNode {
    pub fn from_config(cfg: EcuConfig) -> Self {
        let mut dids = cfg.uds_dids.clone();
        if let Some(vin) = &cfg.vin {
            dids.entry(did::VIN)
                .or_insert_with(|| vin.as_bytes().to_vec());
        }
        dids.entry(did::DIAGNOSTIC_ID_INFO)
            .or_insert_with(|| vec![0x01, 0x00]);
        dids.entry(did::ECU_CORE_ASSEMBLY)
            .or_insert_with(|| cfg.part_number.as_bytes().to_vec());
        dids.entry(did::ECU_DELIVERY_ASSEMBLY)
            .or_insert_with(|| cfg.part_number.as_bytes().to_vec());
        dids.entry(did::SPARE_PART_NUMBER)
            .or_insert_with(|| cfg.part_number.as_bytes().to_vec());
        dids.entry(did::ECU_SOFTWARE_NUMBER)
            .or_insert_with(|| cfg.sw_version.as_bytes().to_vec());
        dids.entry(did::ECU_SOFTWARE_VERSION)
            .or_insert_with(|| cfg.sw_version.as_bytes().to_vec());
        dids.entry(did::ECU_SERIAL_NUMBER)
            .or_insert_with(|| format!("SN-{}-0001", cfg.short_name).into_bytes());
        dids.entry(did::ECU_HARDWARE_NUMBER)
            .or_insert_with(|| cfg.hw_version.as_bytes().to_vec());
        dids.entry(did::SUPPLIER_HW_NUMBER)
            .or_insert_with(|| cfg.hw_version.as_bytes().to_vec());
        dids.entry(did::SUPPLIER_SW_NUMBER)
            .or_insert_with(|| cfg.sw_version.as_bytes().to_vec());
        dids.entry(did::SUPPLIER_SW_VERSION)
            .or_insert_with(|| cfg.sw_version.as_bytes().to_vec());
        dids.entry(did::SYSTEM_NAME_OR_ENGINE_TYPE)
            .or_insert_with(|| cfg.long_name.as_bytes().to_vec());
        dids.entry(did::BOOT_SOFTWARE_ID)
            .or_insert_with(|| format!("{}-BOOT-1.0", cfg.short_name).into_bytes());
        dids.entry(did::VEHICLE_CONFIG_ID)
            .or_insert_with(|| format!("CFG-{}", cfg.short_name).into_bytes());
        dids.entry(did::ACTIVE_DIAGNOSTIC_SESSION)
            .or_insert_with(|| vec![EcuSession::Default as u8]);
        // Mirror SAE J1979 live engine PIDs into ISO 14229-1 OBD-over-UDS 0xF4xx DIDs
        for (pid, uds_did) in [
            (0x05u8, did::OBD_COOLANT_TEMP),
            (0x0Cu8, did::OBD_ENGINE_RPM),
            (0x0Du8, did::OBD_VEHICLE_SPEED),
            (0x42u8, did::OBD_CONTROL_MODULE_VOLTAGE),
        ] {
            if let Some(val) = cfg.mode01_pids.get(&pid) {
                dids.entry(uds_did).or_insert_with(|| val.clone());
            }
        }

        let active_dtcs = cfg.dtcs.clone();
        let mode01 = cfg.mode01_pids.clone();
        let mut freeze_frame = mode01.clone();
        if let Some(first_dtc) = active_dtcs.first() {
            freeze_frame.insert(0x02, first_dtc.base.to_be_bytes().to_vec());
        } else {
            freeze_frame.insert(0x02, vec![0x00, 0x00]);
        }

        // Seed 256-byte multi-frame CCF / Long Coding block (`0xDE02`, security-protected)
        let mut ccf = alloc::vec![0u8; 256];
        for (i, b) in ccf.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(7)) ^ 0xA5;
        }
        dids.entry(0xDE02).or_insert(ccf);
        // Seed 1 KiB sandboxed calibration RAM (`0x23`/`0x3D`/`0xA8` SSM)
        let mut memory = alloc::vec![0u8; 1024];
        for (i, b) in memory.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        if let Some(vin) = &cfg.vin {
            let vb = vin.as_bytes();
            let n = vb.len().min(memory.len());
            memory[..n].copy_from_slice(&vb[..n]);
        }

        Self {
            cfg,
            session: EcuSession::Default,
            security_unlocked: false,
            dtc_setting_enabled: true,
            comm_control_state: 0x00,
            active_dtcs,
            dids,
            kwp_locals: BTreeMap::new(),
            dynamic_dids: BTreeMap::new(),
            io_overrides: BTreeMap::new(),
            active_routines: BTreeMap::new(),
            protected_dids: alloc::vec![0xDE02],
            protected_lids: Vec::new(),
            memory,
            transfer_active: false,
            transfer_is_upload: false,
            transfer_expected: 0,
            transfer_seq: 1,
            transfer_buf: Vec::new(),
            mode01,
            freeze_frame,
            status_availability_mask: 0xFF,
            kwp_vin_fallback: true,
            toyota_a8: BTreeMap::new(),
            ext_addr: None,
            resp_ext_addr: None,
            universal_permissive: false,
        }
    }

    /// Seed an initial service-workflow state DID (`0xD201..0xD21C`) from `canopy_db::services`.
    pub fn seed_service_did(&mut self, did_id: u16, initial: &[u8]) {
        self.dids.entry(did_id).or_insert_with(|| initial.to_vec());
    }

    /// Seed an initial feature-option bitfield byte/bit on this ECU (from `canopy-db::options`).
    pub fn seed_option_uds(
        &mut self,
        did_id: u16,
        buf_len: usize,
        byte_offset: usize,
        bit_mask: u8,
        enabled: bool,
        requires_security: bool,
    ) {
        let entry = self
            .dids
            .entry(did_id)
            .or_insert_with(|| alloc::vec![0u8; buf_len]);
        if entry.len() < buf_len {
            entry.resize(buf_len, 0);
        }
        if byte_offset < entry.len() {
            if enabled {
                entry[byte_offset] |= bit_mask;
            } else {
                entry[byte_offset] &= !bit_mask;
            }
        }
        if requires_security && !self.protected_dids.contains(&did_id) {
            self.protected_dids.push(did_id);
        }
    }

    /// Seed an initial KWP2000 local-ID (`0x21`/`0x3B`) feature-option bitfield on this ECU.
    pub fn seed_option_kwp(
        &mut self,
        lid: u8,
        buf_len: usize,
        byte_offset: usize,
        bit_mask: u8,
        enabled: bool,
        requires_security: bool,
    ) {
        let entry = self
            .kwp_locals
            .entry(lid)
            .or_insert_with(|| alloc::vec![0u8; buf_len]);
        if entry.len() < buf_len {
            entry.resize(buf_len, 0);
        }
        if byte_offset < entry.len() {
            if enabled {
                entry[byte_offset] |= bit_mask;
            } else {
                entry[byte_offset] &= !bit_mask;
            }
        }
        if requires_security && !self.protected_lids.contains(&lid) {
            self.protected_lids.push(lid);
        }
    }

    /// Process an OBD-II or UDS application payload.
    ///
    /// When `allow_mutations` is `true` (3rd-party oracle mode), mutating services succeed
    /// in sandboxed emulator RAM AND return a `DiscrepancyKind::MutatingServiceObserved` tag.
    /// When `allow_mutations` is `false` (strict read-only mode), they are rejected with NRC 0x22.
    pub fn handle_payload(&mut self, req: &[u8], allow_mutations: bool) -> EcuReply {
        if req.is_empty() {
            return Self::nrc(
                0x00,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "empty request payload",
            );
        }
        let sid = req[0];
        let ro_check = check_read_only_uds(req);
        if ro_check.is_err() && !allow_mutations {
            return Self::nrc(
                sid,
                NegativeResponseCode::ConditionsNotCorrect,
                DiscrepancyKind::ReadOnlyBlocked,
                &format!("mutating service 0x{sid:02X} blocked in strict read-only mode"),
            );
        }

        match sid {
            // === SAE J1979 OBD-II ===
            0x01 => self.handle_obd_mode01(req),
            0x02 => self.handle_obd_mode02(req),
            0x03 => {
                self.handle_obd_dtc_list(0x43, |d| d.status.is_confirmed() || d.status.is_active())
            }
            0x04 => {
                self.active_dtcs.clear();
                EcuReply {
                    response_bytes: vec![0x44],
                    suppress_response: false,
                    discrepancy: Some((
                        DiscrepancyKind::MutatingServiceObserved,
                        "OBD Mode 04 Clear DTCs executed in sandbox".to_string(),
                    )),
                }
            }
            0x06 => self.handle_obd_mode06(req),
            0x07 => self.handle_obd_dtc_list(0x47, |d| d.status.is_pending()),
            0x09 => self.handle_obd_mode09(req),
            0x0A => {
                self.handle_obd_dtc_list(0x4A, |d| d.status.is_confirmed() && d.status.is_active())
            }

            // === ISO 14229 UDS ===
            0x10 => self.handle_uds_session(req),
            0x11 => {
                if req.len() < 2 {
                    return Self::nrc(
                        sid,
                        NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                        DiscrepancyKind::MalformedRequest,
                        "UDS 0x11 missing reset type",
                    );
                }
                let sub = req[1] & 0x7F;
                self.session = EcuSession::Default;
                self.security_unlocked = false;
                self.dids.insert(did::ACTIVE_DIAGNOSTIC_SESSION, vec![0x01]);
                EcuReply {
                    response_bytes: vec![0x51, sub],
                    suppress_response: (req[1] & 0x80) != 0,
                    discrepancy: Some((
                        DiscrepancyKind::MutatingServiceObserved,
                        format!("UDS 0x11 EcuReset(0x{sub:02X}) executed in sandbox"),
                    )),
                }
            }
            0x14 => {
                if req.len() < 4 {
                    return Self::nrc(
                        sid,
                        NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                        DiscrepancyKind::MalformedRequest,
                        "UDS 0x14 requires 3-byte groupOfDTC",
                    );
                }
                self.active_dtcs.clear();
                EcuReply {
                    response_bytes: vec![0x54],
                    suppress_response: false,
                    discrepancy: Some((
                        DiscrepancyKind::MutatingServiceObserved,
                        "UDS 0x14 ClearDiagnosticInformation executed in sandbox".to_string(),
                    )),
                }
            }
            0x13 => self.handle_kwp_read_dtc_13(),
            0x17 => self.handle_kwp_read_dtc(req),
            0x18 => self.handle_kwp_read_dtc(req),
            0x19 => self.handle_uds_read_dtc(req),
            0x1A => self.handle_kwp_read_ecu_id(req),
            0x21 => self.handle_kwp_read_local_id(req),
            0x22 => self.handle_uds_read_did(req),
            0x23 => self.handle_uds_read_memory(req),
            0x27 => self.handle_uds_security_access(req),
            0x28 => self.handle_uds_comm_control(req),
            0x2A => self.handle_uds_read_periodic(req),
            0x2C => self.handle_uds_dynamic_did(req),
            0x2E => self.handle_uds_write_did(req),
            0x2F => self.handle_uds_io_control_stateful(req),
            0x30 => self.handle_kwp_io_control(req),
            0x31 => self.handle_uds_routine_control_stateful(req),
            0x34 => self.handle_uds_request_download(req),
            0x35 => self.handle_uds_request_upload(req),
            0x36 => self.handle_uds_transfer_data(req),
            0x37 => self.handle_uds_transfer_exit(req),
            0x3B => self.handle_kwp_write_local_id(req),
            0x3D => self.handle_uds_write_memory(req),
            0x3E => self.handle_uds_tester_present(req),
            0x81 => self.ok_reply(vec![0xC1, 0xD0, 0x8F]),
            0x82 => {
                self.session = EcuSession::Default;
                self.security_unlocked = false;
                self.ok_reply(vec![0xC2])
            }
            0x83 => self.ok_reply(vec![
                0xC3,
                req.get(1).copied().unwrap_or(0x01),
                0x00,
                0x32,
                0x01,
                0xF4,
            ]),
            0x85 => self.handle_uds_control_dtc_setting(req),
            0xA8 => self.handle_subaru_ssm_read(req),
            0xA9 => self.handle_gmlan_read_diag(req),
            0xAA => self.handle_gmlan_read_dpid(req),
            0xAE => self.handle_gmlan_device_control(req),
            0xB1 => self.handle_ford_service_b1(req),

            _ => Self::nrc(
                sid,
                NegativeResponseCode::ServiceNotSupported,
                DiscrepancyKind::UnsupportedService,
                &format!("unsupported SID 0x{sid:02X}"),
            ),
        }
    }

    fn compute_pid_mask(map: &BTreeMap<u8, Vec<u8>>, base: u8) -> [u8; 4] {
        let mut word: u32 = 0;
        for &pid in map.keys() {
            if pid > base && pid <= base.saturating_add(0x20) {
                let bit = 32 - (pid - base);
                word |= 1u32 << bit;
            }
        }
        // Set continuation bit (base + 0x20) if any higher PIDs exist
        let next_base = base.saturating_add(0x20);
        if next_base <= 0xE0 && map.keys().any(|&p| p > next_base) {
            word |= 1u32;
        }
        word.to_be_bytes()
    }

    fn handle_obd_mode01(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x01,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "Mode 01 missing PID",
            );
        }
        let mut out = vec![0x41];
        let mut missing = Vec::new();
        for &pid in &req[1..] {
            match pid {
                0x00 | 0x20 | 0x40 | 0x60 => {
                    out.push(pid);
                    let mut mask = Self::compute_pid_mask(&self.mode01, pid);
                    // Mode 01 PID 0x01 (Monitor status) is always synthesized
                    if pid == 0x00 {
                        mask[0] |= 0x80;
                    }
                    out.extend_from_slice(&mask);
                }
                0x01 => {
                    // Synthesize MIL + DTC count byte + readiness
                    let dtc_count = self.active_dtcs.len().min(0x7F) as u8;
                    let mil_bit = if self.active_dtcs.iter().any(|d| d.status.is_mil_requested()) {
                        0x80
                    } else {
                        0x00
                    };
                    out.push(0x01);
                    out.extend_from_slice(&[mil_bit | dtc_count, 0x07, 0x65, 0x00]);
                }
                _ => {
                    if let Some(val) = self.mode01.get(&pid) {
                        out.push(pid);
                        out.extend_from_slice(val);
                    } else {
                        missing.push(pid);
                    }
                }
            }
        }
        if out.len() == 1 {
            return Self::nrc(
                0x01,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedPid,
                &format!("Mode 01 unsupported PID(s): {:02X?}", missing),
            );
        }
        let disc = if missing.is_empty() {
            None
        } else {
            Some((
                DiscrepancyKind::UnsupportedPid,
                format!("Mode 01 partially unsupported PID(s): {:02X?}", missing),
            ))
        };
        EcuReply {
            response_bytes: out,
            suppress_response: false,
            discrepancy: disc,
        }
    }

    fn handle_obd_mode02(&self, req: &[u8]) -> EcuReply {
        if req.len() < 3 {
            return Self::nrc(
                0x02,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "Mode 02 requires PID and frame number",
            );
        }
        let pid = req[1];
        let frame = req[2];
        if frame != 0 {
            return Self::nrc(
                0x02,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedPid,
                &format!("Mode 02 frame {frame} unavailable"),
            );
        }
        if matches!(pid, 0x00 | 0x20 | 0x40 | 0x60) {
            let mut out = vec![0x42, pid, frame];
            out.extend_from_slice(&Self::compute_pid_mask(&self.freeze_frame, pid));
            return EcuReply {
                response_bytes: out,
                suppress_response: false,
                discrepancy: None,
            };
        }
        if let Some(val) = self.freeze_frame.get(&pid) {
            let mut out = vec![0x42, pid, frame];
            out.extend_from_slice(val);
            EcuReply {
                response_bytes: out,
                suppress_response: false,
                discrepancy: None,
            }
        } else {
            Self::nrc(
                0x02,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedPid,
                &format!("Mode 02 unsupported PID 0x{pid:02X}"),
            )
        }
    }

    fn handle_obd_dtc_list<F: Fn(&UdsDtc) -> bool>(&self, resp_sid: u8, pred: F) -> EcuReply {
        let matched: Vec<Dtc> = self
            .active_dtcs
            .iter()
            .filter(|d| pred(d))
            .map(|d| d.base)
            .collect();
        let mut out = vec![resp_sid, matched.len() as u8];
        for dtc in matched {
            out.extend_from_slice(&dtc.to_be_bytes());
        }
        EcuReply {
            response_bytes: out,
            suppress_response: false,
            discrepancy: None,
        }
    }

    fn handle_obd_mode06(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x06,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "Mode 06 missing MID",
            );
        }
        let mid = req[1];
        match mid {
            0x00 => EcuReply {
                // Support MID 0x01 (O2 Sensor Bank 1 Sensor 1) & 0x02 (Bank 1 Sensor 2)
                response_bytes: vec![0x46, 0x00, 0xC0, 0x00, 0x00, 0x00],
                suppress_response: false,
                discrepancy: None,
            },
            0x01 | 0x02 => EcuReply {
                // Standard 9-byte OBD-II Mode 06 CAN record: MID, TID, UASID, val(2), min(2), max(2)
                response_bytes: vec![0x46, mid, 0x01, 0x0B, 0x01, 0x90, 0x00, 0x64, 0x03, 0xE8],
                suppress_response: false,
                discrepancy: None,
            },
            _ => Self::nrc(
                0x06,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedPid,
                &format!("Mode 06 unsupported MID 0x{mid:02X}"),
            ),
        }
    }

    fn handle_obd_mode09(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x09,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "Mode 09 missing InfoType",
            );
        }
        let pid = req[1];
        match pid {
            0x00 => EcuReply {
                // Supported: 0x02 (VIN), 0x04 (CalID), 0x06 (CVN), 0x0A (ECU Name)
                response_bytes: vec![0x49, 0x00, 0x54, 0x40, 0x00, 0x00],
                suppress_response: false,
                discrepancy: None,
            },
            0x02 => {
                // On real multi-ECU CAN vehicles (Toyota Prius+, JLR LR4), secondary powertrain ECUs
                // (TCM/HV_ECU) do not duplicate ECM's Mode 09 PID 02 VIN on functional 0x7DF broadcasts.
                let is_secondary_obd = self.cfg.responds_to_obd_functional
                    && matches!(
                        self.cfg.short_name.as_str(),
                        "TCM" | "EGS" | "HV_ECU" | "GS"
                    );
                if !is_secondary_obd && let Some(vin) = &self.cfg.vin {
                    let mut out = vec![0x49, 0x02, 0x01];
                    out.extend_from_slice(vin.as_bytes());
                    EcuReply {
                        response_bytes: out,
                        suppress_response: false,
                        discrepancy: None,
                    }
                } else {
                    Self::nrc(
                        0x09,
                        NegativeResponseCode::RequestOutOfRange,
                        DiscrepancyKind::UnsupportedPid,
                        "Mode 09 VIN not configured on ECU",
                    )
                }
            }
            0x04 => {
                let mut cal = [b' '; 16];
                let src = self.cfg.sw_version.as_bytes();
                let n = src.len().min(16);
                cal[..n].copy_from_slice(&src[..n]);
                let mut out = vec![0x49, 0x04, 0x01];
                out.extend_from_slice(&cal);
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            0x06 => EcuReply {
                response_bytes: vec![0x49, 0x06, 0x01, 0xCA, 0xFE, 0xBA, 0xBE],
                suppress_response: false,
                discrepancy: None,
            },
            0x0A => {
                let mut name = [b' '; 20];
                let src = self.cfg.long_name.as_bytes();
                let n = src.len().min(20);
                name[..n].copy_from_slice(&src[..n]);
                let mut out = vec![0x49, 0x0A, 0x01];
                out.extend_from_slice(&name);
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            _ => Self::nrc(
                0x09,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedPid,
                &format!("Mode 09 unsupported InfoType 0x{pid:02X}"),
            ),
        }
    }

    fn handle_uds_session(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x10,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x10 missing session type",
            );
        }
        // KWP2000-on-CAN diagnostic sessions (no suppress-positive-response bit):
        // 0x81 (Standard), 0x89 (VAG/Porsche Extended), 0x92 (Mercedes/FCA), 0xC0 (Nissan/Renault/PSA), 0xFA (Nissan Cluster).
        if matches!(req[1], 0x81 | 0x89 | 0x92 | 0xC0 | 0xFA) {
            self.session = if req[1] == 0x81 {
                self.security_unlocked = false;
                EcuSession::Default
            } else {
                EcuSession::Extended
            };
            self.dids
                .insert(did::ACTIVE_DIAGNOSTIC_SESSION, vec![req[1]]);
            return EcuReply {
                response_bytes: vec![0x50, req[1]],
                suppress_response: false,
                discrepancy: None,
            };
        }
        if self.universal_permissive && !matches!(req[1] & 0x7F, 0x01..=0x03) {
            self.session = EcuSession::Extended;
            self.dids
                .insert(did::ACTIVE_DIAGNOSTIC_SESSION, vec![req[1]]);
            return EcuReply {
                response_bytes: vec![0x50, req[1], 0x00, 0x32, 0x01, 0xF4],
                suppress_response: false,
                discrepancy: None,
            };
        }
        let suppress = (req[1] & 0x80) != 0;
        let sub = req[1] & 0x7F;
        let (session, disc) = match sub {
            0x01 => (EcuSession::Default, None),
            0x02 => (
                EcuSession::Programming,
                Some((
                    DiscrepancyKind::MutatingServiceObserved,
                    "UDS 0x10 ProgrammingSession(0x02) entered in sandbox".to_string(),
                )),
            ),
            0x03 => (EcuSession::Extended, None),
            _ => {
                return Self::nrc(
                    0x10,
                    NegativeResponseCode::SubFunctionNotSupported,
                    DiscrepancyKind::UnsupportedSubFunction,
                    &format!("UDS 0x10 unsupported session 0x{sub:02X}"),
                );
            }
        };
        self.session = session;
        if session == EcuSession::Default {
            self.security_unlocked = false;
        }
        self.dids.insert(did::ACTIVE_DIAGNOSTIC_SESSION, vec![sub]);
        // P2 = 50 ms (0x0032), P2* = 5000 ms = 500 * 10ms (0x01F4)
        EcuReply {
            response_bytes: vec![0x50, sub, 0x00, 0x32, 0x01, 0xF4],
            suppress_response: suppress,
            discrepancy: disc,
        }
    }

    fn handle_uds_read_dtc(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x19,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x19 missing subfunction",
            );
        }
        let sub = req[1] & 0x7F;
        match sub {
            0x01 => {
                let mask = req.get(2).copied().unwrap_or(0xFF);
                let count = self
                    .active_dtcs
                    .iter()
                    .filter(|d| (d.status.0 & mask) != 0)
                    .count() as u16;
                let [hi, lo] = count.to_be_bytes();
                // ISO 14229-1 format identifier 0x01 = ISO_14229-1_DTCFormat
                EcuReply {
                    response_bytes: vec![0x59, 0x01, self.status_availability_mask, 0x01, hi, lo],
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            0x02 | 0x0F => {
                let mask = req.get(2).copied().unwrap_or(0xFF);
                let mut out = vec![0x59, sub, self.status_availability_mask];
                for dtc in &self.active_dtcs {
                    if (dtc.status.0 & mask) != 0 {
                        out.extend_from_slice(&dtc.to_bytes());
                    }
                }
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            0x04 => {
                // reportDTCSnapshotRecordByDTCNumber
                if req.len() < 6 {
                    return Self::nrc(
                        0x19,
                        NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                        DiscrepancyKind::MalformedRequest,
                        "UDS 0x19 0x04 requires 3-byte DTC + record#",
                    );
                }
                let dtc_base = Dtc::from_be_bytes(req[2], req[3]);
                let ftb = req[4];
                if let Some(found) = self
                    .active_dtcs
                    .iter()
                    .find(|d| d.base == dtc_base && d.failure_type == ftb)
                {
                    let mut out = vec![0x59, 0x04];
                    out.extend_from_slice(&found.to_bytes());
                    // Snapshot record 0x01 with 1 DID (0xF186 active session)
                    out.extend_from_slice(&[0x01, 0x01, 0xF1, 0x86, self.session as u8]);
                    EcuReply {
                        response_bytes: out,
                        suppress_response: false,
                        discrepancy: None,
                    }
                } else {
                    Self::nrc(
                        0x19,
                        NegativeResponseCode::RequestOutOfRange,
                        DiscrepancyKind::UnsupportedDid,
                        "DTC snapshot not found",
                    )
                }
            }
            0x06 => {
                // reportDTCExtendedDataRecordByDTCNumber
                if req.len() < 6 {
                    return Self::nrc(
                        0x19,
                        NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                        DiscrepancyKind::MalformedRequest,
                        "UDS 0x19 0x06 requires 3-byte DTC + record#",
                    );
                }
                let dtc_base = Dtc::from_be_bytes(req[2], req[3]);
                let ftb = req[4];
                if let Some(found) = self
                    .active_dtcs
                    .iter()
                    .find(|d| d.base == dtc_base && d.failure_type == ftb)
                {
                    let mut out = vec![0x59, 0x06];
                    out.extend_from_slice(&found.to_bytes());
                    // Extended data record 0x01: occurrence count = 3, aging = 1
                    out.extend_from_slice(&[0x01, 0x03, 0x01]);
                    EcuReply {
                        response_bytes: out,
                        suppress_response: false,
                        discrepancy: None,
                    }
                } else {
                    Self::nrc(
                        0x19,
                        NegativeResponseCode::RequestOutOfRange,
                        DiscrepancyKind::UnsupportedDid,
                        "DTC extended data not found",
                    )
                }
            }
            0x0A => {
                let mut out = vec![0x59, 0x0A, self.status_availability_mask];
                for dtc in &self.active_dtcs {
                    out.extend_from_slice(&dtc.to_bytes());
                }
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            _ => self.handle_uds_read_dtc_ext(sub, req),
        }
    }

    fn handle_kwp_read_dtc_13(&self) -> EcuReply {
        // ISO 14230-3 KWP2000 ReadDiagnosticTroubleCodes (0x13 -> 0x53 <count> <hi> <lo>...)
        let mut out = vec![0x53, self.active_dtcs.len() as u8];
        for dtc in &self.active_dtcs {
            let [hi, lo] = dtc.base.to_be_bytes();
            out.push(hi);
            out.push(lo);
        }
        EcuReply {
            response_bytes: out,
            suppress_response: false,
            discrepancy: None,
        }
    }

    fn handle_kwp_read_dtc(&self, req: &[u8]) -> EcuReply {
        // ISO 14230-3 KWP2000 ReadDiagnosticTroubleCodesByStatus (e.g. `18 00 FF 00`, `18 02 FF 00`)
        if req.len() < 2 {
            return Self::nrc(
                0x18,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "KWP 0x18 missing statusOfDTC",
            );
        }
        let mut out = vec![0x58, self.active_dtcs.len() as u8];
        for dtc in &self.active_dtcs {
            let [hi, lo] = dtc.base.to_be_bytes();
            out.push(hi);
            out.push(lo);
            out.push(dtc.status.0);
        }
        EcuReply {
            response_bytes: out,
            suppress_response: false,
            discrepancy: None,
        }
    }

    fn handle_kwp_read_ecu_id(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x1A,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "KWP 0x1A missing identificationOption",
            );
        }
        let opt = req[1];
        match opt {
            // 0x90 (GM/Opel/Mitsubishi/Mercedes/Fiat VIN) and 0x88 (Mercedes/Fiat alternate VIN)
            0x90 | 0x88 => {
                if let Some(vin) = &self.cfg.vin {
                    let mut out = vec![0x5A, opt];
                    out.extend_from_slice(vin.as_bytes());
                    EcuReply {
                        response_bytes: out,
                        suppress_response: false,
                        discrepancy: None,
                    }
                } else {
                    Self::nrc(
                        0x1A,
                        NegativeResponseCode::RequestOutOfRange,
                        DiscrepancyKind::UnsupportedDid,
                        "KWP 0x1A VIN not configured on ECU",
                    )
                }
            }
            0x87 => {
                let mut out = vec![0x5A, opt];
                out.extend_from_slice(self.cfg.part_number.as_bytes());
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            0x91 | 0x92 => {
                let mut out = vec![0x5A, opt];
                out.extend_from_slice(self.cfg.hw_version.as_bytes());
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            0x97 => {
                let mut out = vec![0x5A, opt];
                out.extend_from_slice(self.cfg.long_name.as_bytes());
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            0x80 | 0x86 | 0x9A | 0x9B | 0x9C => {
                let mut out = vec![0x5A, opt];
                out.extend_from_slice(self.cfg.sw_version.as_bytes());
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            _ => Self::nrc(
                0x1A,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedDid,
                &format!("KWP 0x1A unknown option 0x{opt:02X}"),
            ),
        }
    }

    fn handle_kwp_read_local_id(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x21,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "KWP 0x21 missing recordLocalIdentifier",
            );
        }
        let lid = req[1];
        if let Some(val) = self.kwp_locals.get(&lid) {
            let mut out = vec![0x61, lid];
            out.extend_from_slice(val);
            return EcuReply {
                response_bytes: out,
                suppress_response: false,
                discrepancy: None,
            };
        }
        match lid {
            // 0x81 = Nissan/Renault KWP VIN; 0xB0 = PSA BSI KWP VIN
            0x81 | 0xB0 if self.kwp_vin_fallback => {
                if let Some(vin) = &self.cfg.vin {
                    let mut out = vec![0x61, lid];
                    out.extend_from_slice(vin.as_bytes());
                    EcuReply {
                        response_bytes: out,
                        suppress_response: false,
                        discrepancy: None,
                    }
                } else {
                    Self::nrc(
                        0x21,
                        NegativeResponseCode::RequestOutOfRange,
                        DiscrepancyKind::UnsupportedDid,
                        "KWP 0x21 VIN not configured",
                    )
                }
            }
            _ if self.universal_permissive => {
                let seeded = vec![0x00u8; 4];
                self.kwp_locals.insert(lid, seeded.clone());
                let mut out = vec![0x61, lid];
                out.extend_from_slice(&seeded);
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            // 0x01 = Generic KWP powertrain live telemetry block (RPM, coolant, battery)
            0x01 => {
                let mut out = vec![0x61, 0x01];
                out.extend_from_slice(
                    self.mode01
                        .get(&0x0C)
                        .map(|v| v.as_slice())
                        .unwrap_or(&[0, 0]),
                );
                out.extend_from_slice(
                    self.mode01
                        .get(&0x05)
                        .map(|v| v.as_slice())
                        .unwrap_or(&[130]),
                );
                out.extend_from_slice(
                    self.mode01
                        .get(&0x42)
                        .map(|v| v.as_slice())
                        .unwrap_or(&[0x37, 0x78]),
                );
                EcuReply {
                    response_bytes: out,
                    suppress_response: false,
                    discrepancy: None,
                }
            }
            _ => Self::nrc(
                0x21,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedDid,
                &format!("KWP 0x21 unknown local ID 0x{lid:02X}"),
            ),
        }
    }

    fn handle_uds_read_did(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 3 || !(req.len() - 1).is_multiple_of(2) {
            return Self::nrc(
                0x22,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x22 requires one or more 2-byte DIDs",
            );
        }
        let mut out = vec![0x62];
        let mut missing = Vec::new();
        for &[hi, lo] in req[1..].as_chunks::<2>().0 {
            let id = u16::from_be_bytes([hi, lo]);
            if let Some(val) = self.resolve_did_bytes(id) {
                out.push(hi);
                out.push(lo);
                out.extend_from_slice(&val);
            } else if self.universal_permissive {
                let seeded = vec![0x00u8; 4];
                self.dids.insert(id, seeded.clone());
                out.push(hi);
                out.push(lo);
                out.extend_from_slice(&seeded);
            } else {
                missing.push(id);
            }
        }
        if out.len() == 1 {
            return Self::nrc(
                0x22,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedDid,
                &format!("UDS 0x22 unknown DID(s): {:04X?}", missing),
            );
        }
        let disc = if missing.is_empty() {
            None
        } else {
            Some((
                DiscrepancyKind::UnsupportedDid,
                format!("UDS 0x22 partial unknown DID(s): {:04X?}", missing),
            ))
        };
        EcuReply {
            response_bytes: out,
            suppress_response: false,
            discrepancy: disc,
        }
    }

    fn handle_uds_security_access(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x27,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x27 missing subfunction",
            );
        }
        // Preserve full subfunction byte (e.g., PSA uses 0x81/0x82 without suppress-bit semantics)
        let sub = req[1];
        if sub % 2 == 1 {
            // RequestSeed
            let seed = if self.security_unlocked {
                [0x00, 0x00, 0x00, 0x00]
            } else {
                [0x12, 0x34, 0x56, 0x78]
            };
            let mut out = vec![0x67, sub];
            out.extend_from_slice(&seed);
            EcuReply {
                response_bytes: out,
                suppress_response: false,
                discrepancy: Some((
                    DiscrepancyKind::MutatingServiceObserved,
                    format!("UDS 0x27 RequestSeed(0x{sub:02X})"),
                )),
            }
        } else {
            // SendKey (accept in sandbox)
            self.security_unlocked = true;
            EcuReply {
                response_bytes: vec![0x67, sub],
                suppress_response: false,
                discrepancy: Some((
                    DiscrepancyKind::MutatingServiceObserved,
                    format!("UDS 0x27 SendKey(0x{sub:02X}) unlocked in sandbox"),
                )),
            }
        }
    }

    fn handle_uds_write_did(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 4 {
            return Self::nrc(
                0x2E,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x2E requires DID + data",
            );
        }
        let id = u16::from_be_bytes([req[1], req[2]]);
        if self.protected_dids.contains(&id) && !self.security_unlocked {
            return Self::nrc(
                0x2E,
                NegativeResponseCode::SecurityAccessDenied,
                DiscrepancyKind::MutatingServiceObserved,
                &format!("UDS 0x2E WriteDID(0x{id:04X}) denied: SecurityAccess(0x27) required"),
            );
        }
        let old_val = self.dids.insert(id, req[3..].to_vec());
        EcuReply {
            response_bytes: vec![0x6E, req[1], req[2]],
            suppress_response: false,
            discrepancy: Some((
                DiscrepancyKind::MutatingServiceObserved,
                format!(
                    "UDS 0x2E WriteDataByIdentifier(0x{id:04X}) {:02X?} -> {:02X?} in sandbox",
                    old_val.as_deref().unwrap_or(&[]),
                    &req[3..]
                ),
            )),
        }
    }

    fn handle_kwp_write_local_id(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 3 {
            return Self::nrc(
                0x3B,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "KWP 0x3B requires localId + data",
            );
        }
        let lid = req[1];
        if self.protected_lids.contains(&lid) && !self.security_unlocked {
            return Self::nrc(
                0x3B,
                NegativeResponseCode::SecurityAccessDenied,
                DiscrepancyKind::MutatingServiceObserved,
                &format!(
                    "KWP 0x3B WriteLocalId(0x{lid:02X}) denied: SecurityAccess(0x27) required"
                ),
            );
        }
        // Toyota A8 03 Customize enforcement (hardware-verified on 2014 ZVW40):
        // - 0x3B <lid> payload MUST match the full A8 03 mask length (including zero-mask bytes),
        //   else real ECUs reject with NRC 0x12.
        // - Unmasked bits are silently preserved (written &= mask) and stored compressed back into
        //   0x21 <lid> (zero-mask bytes omitted on wire).
        if let Some(a8_tlv) = self.toyota_a8.get(&0x03)
            && let Some(mask) = canopy_db::find_toyota_a8_mask(a8_tlv, lid)
        {
            let written = &req[2..];
            if written.len() != mask.len() {
                return Self::nrc(
                    0x3B,
                    NegativeResponseCode::SubFunctionNotSupported,
                    DiscrepancyKind::MalformedRequest,
                    &format!(
                        "Toyota A8 03 0x3B(0x{lid:02X}) expects {} expanded bytes, got {}",
                        mask.len(),
                        written.len()
                    ),
                );
            }
            let prev_wire = self.kwp_locals.get(&lid).cloned().unwrap_or_default();
            let mut merged = alloc::vec![0u8; mask.len()];
            let _ = canopy_db::toyota_expand_for_a8_mask(&prev_wire, mask, &mut merged);
            for i in 0..mask.len() {
                merged[i] = (merged[i] & !mask[i]) | (written[i] & mask[i]);
            }
            let mut next_wire = alloc::vec![0u8; mask.len()];
            let wn = canopy_db::toyota_compress_for_a8_mask(&merged, mask, &mut next_wire)
                .unwrap_or(0);
            next_wire.truncate(wn);
            let old_val = self.kwp_locals.insert(lid, next_wire.clone());
            return EcuReply {
                response_bytes: vec![0x7B, lid],
                suppress_response: false,
                discrepancy: Some((
                    DiscrepancyKind::MutatingServiceObserved,
                    format!(
                        "Toyota A8 03 0x3B(0x{lid:02X}) {:02X?} -> {:02X?} in sandbox",
                        old_val.as_deref().unwrap_or(&[]),
                        next_wire
                    ),
                )),
            };
        }
        let old_val = self.kwp_locals.insert(lid, req[2..].to_vec());
        // Mirror single-byte KWP2000 comfort work-support writes (e.g. Nissan BCM 0x3B <lid> <val>)
        // into their corresponding 0x21 <read_lid> configuration bitmap so readback matches real hardware.
        if req.len() == 3 {
            let val = req[2];
            for spec in canopy_db::COMFORT_SETTINGS {
                if spec.write_style == canopy_db::ComfortWriteStyle::SingleByte
                    && self.cfg.request_id == CanId::Standard(spec.tx_id)
                    && spec.write_lid == lid
                    && let Some(rd) = spec.read
                    && let Some(mode) = spec.modes.iter().find(|m| m.write_val == val)
                    && let Some(rv) = mode.read_val
                    && let Some(body) = self.kwp_locals.get_mut(&rd.read_lid)
                {
                    rd.apply(body, rv);
                }
            }
        }
        EcuReply {
            response_bytes: vec![0x7B, lid],
            suppress_response: false,
            discrepancy: Some((
                DiscrepancyKind::MutatingServiceObserved,
                format!(
                    "KWP 0x3B WriteDataByLocalId(0x{lid:02X}) {:02X?} -> {:02X?} in sandbox",
                    old_val.as_deref().unwrap_or(&[]),
                    &req[2..]
                ),
            )),
        }
    }

    fn handle_kwp_io_control(&self, req: &[u8]) -> EcuReply {
        if req.len() < 3 {
            return Self::nrc(
                0x30,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "KWP 0x30 requires localId + controlParam",
            );
        }
        let lid = req[1];
        let mut out = vec![0x70, lid];
        out.extend_from_slice(&req[2..]);
        EcuReply {
            response_bytes: out,
            suppress_response: false,
            discrepancy: Some((
                DiscrepancyKind::MutatingServiceObserved,
                format!("KWP 0x30 IOControlByLocalId(0x{lid:02X}) simulated in sandbox"),
            )),
        }
    }

    fn handle_gmlan_device_control(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0xAE,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "GMLAN 0xAE requires CPID",
            );
        }
        let cpid = req[1];
        EcuReply {
            response_bytes: vec![0xEE, cpid],
            suppress_response: false,
            discrepancy: Some((
                DiscrepancyKind::MutatingServiceObserved,
                format!("GMLAN 0xAE DeviceControl(cpid=0x{cpid:02X}) simulated in sandbox"),
            )),
        }
    }

    fn handle_uds_tester_present(&self, req: &[u8]) -> EcuReply {
        // KWP2000 / GMLAN 1-byte TesterPresent (`0x3E` -> `0x7E`)
        if req.len() == 1 {
            return EcuReply {
                response_bytes: vec![0x7E],
                suppress_response: false,
                discrepancy: None,
            };
        }
        let sub = req[1];
        let suppress = (sub & 0x80) != 0;
        if (sub & 0x7F) != 0x00 {
            return Self::nrc(
                0x3E,
                NegativeResponseCode::SubFunctionNotSupported,
                DiscrepancyKind::UnsupportedSubFunction,
                &format!("UDS 0x3E invalid subfunction 0x{sub:02X}"),
            );
        }
        EcuReply {
            response_bytes: vec![0x7E, 0x00],
            suppress_response: suppress,
            discrepancy: None,
        }
    }

    pub(crate) fn nrc(
        sid: u8,
        code: NegativeResponseCode,
        kind: DiscrepancyKind,
        detail: &str,
    ) -> EcuReply {
        EcuReply {
            response_bytes: vec![0x7F, sid, code as u8],
            suppress_response: false,
            discrepancy: Some((kind, detail.to_string())),
        }
    }
}

/// Helper to build a standard `UdsDtc` from `"P0137"`, `ftb`, and status byte.
pub fn make_dtc(code: &str, failure_type: u8, status: u8) -> UdsDtc {
    UdsDtc::new(
        Dtc::parse(code).expect("valid DTC literal"),
        failure_type,
        DtcStatusMask(status),
    )
}
