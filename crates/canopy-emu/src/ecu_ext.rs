//! Extended ISO 14229-1 UDS, KWP2000, GMLAN, Subaru SSM, Ford 0xB1, Flash Transfer,
//! Dynamic DID, 28-Workflow Service Routine, and Dynamic Physics handlers for `EcuNode`.

use alloc::{format, string::ToString, vec, vec::Vec};
use canopy_db::lookup_service_by_routine;
use canopy_proto::{NegativeResponseCode, uds::did};

use crate::{
    ecu::{EcuNode, EcuReply},
    trace::DiscrepancyKind,
};

impl EcuNode {
    pub(crate) fn ok_reply(&self, response_bytes: Vec<u8>) -> EcuReply {
        EcuReply {
            response_bytes,
            suppress_response: false,
            discrepancy: None,
        }
    }

    pub(crate) fn mut_reply(
        &self,
        response_bytes: Vec<u8>,
        suppress: bool,
        detail: alloc::string::String,
    ) -> EcuReply {
        EcuReply {
            response_bytes,
            suppress_response: suppress,
            discrepancy: Some((DiscrepancyKind::MutatingServiceObserved, detail)),
        }
    }

    /// Extended `0x19` ReadDTCInformation subfunctions (`0x03`, `0x07`, `0x0B..0x0E`).
    pub(crate) fn handle_uds_read_dtc_ext(&self, sub: u8, req: &[u8]) -> EcuReply {
        match sub {
            // 0x03 reportDTCSnapshotIdentification: [DTC(3), recordNum(1)] per DTC
            0x03 => {
                let mut out = vec![0x59, 0x03];
                for dtc in &self.active_dtcs {
                    let b = dtc.to_bytes();
                    out.extend_from_slice(&[b[0], b[1], b[2], 0x01]);
                }
                self.ok_reply(out)
            }
            // 0x07 reportNumberOfDTCBySeverityMaskRecord
            0x07 => {
                let mask = req.get(3).copied().unwrap_or(0xFF);
                let count = self
                    .active_dtcs
                    .iter()
                    .filter(|d| (d.status.0 & mask) != 0)
                    .count() as u16;
                let [hi, lo] = count.to_be_bytes();
                self.ok_reply(vec![
                    0x59,
                    0x07,
                    self.status_availability_mask,
                    0x01,
                    hi,
                    lo,
                ])
            }
            // 0x0B firstTestFailed, 0x0C firstConfirmed, 0x0D mostRecentTestFailed, 0x0E mostRecentConfirmed
            0x0B..=0x0E => {
                let mut out = vec![0x59, sub, self.status_availability_mask];
                let picked = match sub {
                    0x0B => self
                        .active_dtcs
                        .iter()
                        .find(|d| d.status.is_active())
                        .or_else(|| self.active_dtcs.first()),
                    0x0C => self
                        .active_dtcs
                        .iter()
                        .find(|d| d.status.is_confirmed())
                        .or_else(|| self.active_dtcs.first()),
                    0x0D => self
                        .active_dtcs
                        .iter()
                        .rev()
                        .find(|d| d.status.is_active())
                        .or_else(|| self.active_dtcs.last()),
                    0x0E => self
                        .active_dtcs
                        .iter()
                        .rev()
                        .find(|d| d.status.is_confirmed())
                        .or_else(|| self.active_dtcs.last()),
                    _ => None,
                };
                if let Some(d) = picked {
                    out.extend_from_slice(&d.to_bytes());
                }
                self.ok_reply(out)
            }
            _ => Self::nrc(
                0x19,
                NegativeResponseCode::SubFunctionNotSupported,
                DiscrepancyKind::UnsupportedSubFunction,
                &format!("UDS 0x19 unsupported subfunction 0x{sub:02X}"),
            ),
        }
    }

    /// Resolve a `0x22` DID, supporting static DIDs, `0x2C`-defined Dynamic DIDs (`0xF200..0xF2FF`),
    /// and ISO 14229-1 Annex C.1 OBD-over-UDS Mode 01 PIDs (`0xF400..0xF4FF`).
    pub(crate) fn resolve_did_bytes(&self, id: u16) -> Option<Vec<u8>> {
        if let Some(val) = self.dids.get(&id) {
            return Some(val.clone());
        }
        if (0xF400..=0xF4FF).contains(&id) {
            let pid = (id & 0xFF) as u8;
            if let Some(val) = self.mode01.get(&pid) {
                return Some(val.clone());
            }
        }
        if let Some(sources) = self.dynamic_dids.get(&id) {
            let mut combined = Vec::new();
            for &src_did in sources {
                if let Some(v) = self.dids.get(&src_did) {
                    combined.extend_from_slice(v);
                }
            }
            return Some(combined);
        }
        None
    }

    /// `0x23` ReadMemoryByAddress (ISO 14229-1).
    pub(crate) fn handle_uds_read_memory(&self, req: &[u8]) -> EcuReply {
        if req.len() < 4 {
            return Self::nrc(
                0x23,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x23 requires ALFID + address + size",
            );
        }
        let alfid = req[1];
        let addr_len = (alfid & 0x0F) as usize;
        let size_len = ((alfid >> 4) & 0x0F) as usize;
        // KWP2000 / Nissan 0x23 <4-byte addr> <2-byte size> (no ALFID byte, e.g. Leaf cluster 23 04 00 02 3E 00 04)
        let (addr, size) = if size_len == 0 && req.len() >= 6 {
            let a = Self::parse_be_uint(&req[1..5]) as usize;
            let s = Self::parse_be_uint(&req[5..]) as usize;
            (a, s)
        } else {
            if addr_len == 0 || size_len == 0 || req.len() < 2 + addr_len + size_len {
                return Self::nrc(
                    0x23,
                    NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                    DiscrepancyKind::MalformedRequest,
                    "UDS 0x23 invalid ALFID length",
                );
            }
            let a = Self::parse_be_uint(&req[2..2 + addr_len]) as usize;
            let s = Self::parse_be_uint(&req[2 + addr_len..2 + addr_len + size_len]) as usize;
            (a, s)
        };
        let start = addr % self.memory.len();
        if size == 0 || start + size > self.memory.len() {
            return Self::nrc(
                0x23,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedDid,
                "UDS 0x23 address/size out of range",
            );
        }
        let mut out = vec![0x63];
        out.extend_from_slice(&self.memory[start..start + size]);
        self.ok_reply(out)
    }

    /// `0x3D` WriteMemoryByAddress (ISO 14229-1, requires SecurityAccess unlock).
    pub(crate) fn handle_uds_write_memory(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 5 {
            return Self::nrc(
                0x3D,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x3D requires ALFID + address + size + data",
            );
        }
        if !self.security_unlocked && !self.universal_permissive {
            return Self::nrc(
                0x3D,
                NegativeResponseCode::SecurityAccessDenied,
                DiscrepancyKind::MutatingServiceObserved,
                "UDS 0x3D denied: SecurityAccess(0x27) required",
            );
        }
        let alfid = req[1];
        let addr_len = (alfid & 0x0F) as usize;
        let size_len = ((alfid >> 4) & 0x0F) as usize;
        // KWP2000 / Nissan 0x3D <4-byte addr> <data...> (no ALFID byte, e.g. Leaf cluster 3D 04 00 02 3E ...)
        if size_len == 0 && req.len() >= 6 {
            let addr = Self::parse_be_uint(&req[1..5]) as usize;
            let data = &req[5..];
            let start = addr % self.memory.len();
            if data.is_empty() || start + data.len() > self.memory.len() {
                return Self::nrc(
                    0x3D,
                    NegativeResponseCode::RequestOutOfRange,
                    DiscrepancyKind::MalformedRequest,
                    "KWP 0x3D range out of bounds",
                );
            }
            self.memory[start..start + data.len()].copy_from_slice(data);
            let mut out = vec![0x7D];
            out.extend_from_slice(&req[1..5]);
            return self.mut_reply(
                out,
                false,
                format!(
                    "KWP 0x3D WriteMemory(addr=0x{addr:X}, len={}) in sandbox",
                    data.len()
                ),
            );
        }
        let hdr = 2 + addr_len + size_len;
        if addr_len == 0 || size_len == 0 || req.len() < hdr {
            return Self::nrc(
                0x3D,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x3D invalid ALFID",
            );
        }
        let addr = Self::parse_be_uint(&req[2..2 + addr_len]) as usize;
        let size = Self::parse_be_uint(&req[2 + addr_len..hdr]) as usize;
        let data = &req[hdr..];
        let start = addr % self.memory.len();
        if size == 0 || data.len() != size || start + size > self.memory.len() {
            return Self::nrc(
                0x3D,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x3D range/length mismatch",
            );
        }
        self.memory[start..start + size].copy_from_slice(data);
        let mut out = vec![0x7D];
        out.extend_from_slice(&req[1..hdr]);
        self.mut_reply(
            out,
            false,
            format!("UDS 0x3D WriteMemory(addr=0x{addr:X}, len={size}) in sandbox"),
        )
    }

    /// `0x28` CommunicationControl (ISO 14229-1).
    pub(crate) fn handle_uds_comm_control(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 3 {
            return Self::nrc(
                0x28,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x28 requires controlType + commType",
            );
        }
        let suppress = (req[1] & 0x80) != 0;
        let sub = req[1] & 0x7F;
        if sub > 0x03 {
            return Self::nrc(
                0x28,
                NegativeResponseCode::SubFunctionNotSupported,
                DiscrepancyKind::UnsupportedSubFunction,
                &format!("UDS 0x28 unsupported controlType 0x{sub:02X}"),
            );
        }
        self.comm_control_state = sub;
        self.mut_reply(
            vec![0x68, sub],
            suppress,
            format!(
                "UDS 0x28 CommunicationControl(sub=0x{sub:02X}, comm=0x{:02X}) in sandbox",
                req[2]
            ),
        )
    }

    /// `0x2A` ReadDataByPeriodicIdentifier (ISO 14229-1).
    pub(crate) fn handle_uds_read_periodic(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x2A,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x2A requires transmissionMode",
            );
        }
        let mode = req[1];
        if mode == 0x04 {
            return self.ok_reply(vec![0x6A]);
        }
        if !matches!(mode, 0x01..=0x03) || req.len() < 3 {
            return Self::nrc(
                0x2A,
                NegativeResponseCode::RequestOutOfRange,
                DiscrepancyKind::UnsupportedSubFunction,
                &format!("UDS 0x2A invalid mode 0x{mode:02X}"),
            );
        }
        // Return positive response `0x6A` followed by first requested periodic DID (`0xF200 | pid`) bytes
        let mut out = vec![0x6A];
        for &p in &req[2..] {
            let full_did = 0xF200 | (p as u16);
            out.push(p);
            if let Some(val) = self.resolve_did_bytes(full_did) {
                out.extend_from_slice(&val);
            } else {
                // Default to live RPM + coolant snapshot when PDID wasn't dynamically defined yet
                out.extend_from_slice(
                    self.mode01
                        .get(&0x0C)
                        .map(|v| v.as_slice())
                        .unwrap_or(&[0x0B, 0xB8]),
                );
            }
        }
        self.ok_reply(out)
    }

    /// `0x2C` DynamicallyDefineDataIdentifier (ISO 14229-1, heavily used on GM/Opel/Isuzu/Saab/Suzuki).
    pub(crate) fn handle_uds_dynamic_did(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x2C,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x2C missing subfunction",
            );
        }
        let sub = req[1] & 0x7F;
        match sub {
            // 0x01 defineByIdentifier: [2C, 01, ddid_hi, ddid_lo, (src_did_hi, src_did_lo, pos, len)...]
            0x01 => {
                if req.len() < 8 {
                    return Self::nrc(
                        0x2C,
                        NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                        DiscrepancyKind::MalformedRequest,
                        "UDS 0x2C 0x01 requires ddid + source records",
                    );
                }
                let ddid = u16::from_be_bytes([req[2], req[3]]);
                let mut srcs = Vec::new();
                for &[a, b, _, _] in req[4..].as_chunks::<4>().0 {
                    srcs.push(u16::from_be_bytes([a, b]));
                }
                self.dynamic_dids.insert(ddid, srcs);
                self.mut_reply(
                    vec![0x6C, 0x01, req[2], req[3]],
                    false,
                    format!("UDS 0x2C defineByIdentifier(0x{ddid:04X}) in sandbox"),
                )
            }
            // 0x03 clearDynamicallyDefinedDataIdentifier
            0x03 => {
                if req.len() >= 4 {
                    let ddid = u16::from_be_bytes([req[2], req[3]]);
                    self.dynamic_dids.remove(&ddid);
                    self.mut_reply(
                        vec![0x6C, 0x03, req[2], req[3]],
                        false,
                        format!("UDS 0x2C clear(0x{ddid:04X})"),
                    )
                } else {
                    self.dynamic_dids.clear();
                    self.mut_reply(vec![0x6C, 0x03], false, "UDS 0x2C clearAll".to_string())
                }
            }
            _ => Self::nrc(
                0x2C,
                NegativeResponseCode::SubFunctionNotSupported,
                DiscrepancyKind::UnsupportedSubFunction,
                &format!("UDS 0x2C unsupported sub 0x{sub:02X}"),
            ),
        }
    }

    /// Stateful `0x2F` InputOutputControlByIdentifier.
    pub(crate) fn handle_uds_io_control_stateful(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 4 {
            return Self::nrc(
                0x2F,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x2F requires DID + control param",
            );
        }
        let id = u16::from_be_bytes([req[1], req[2]]);
        let ctrl = req[3];
        match ctrl {
            0x00 | 0x01 => {
                self.io_overrides.remove(&id);
            }
            0x02 | 0x03 => {
                self.io_overrides.insert(id, req[4..].to_vec());
            }
            _ => {
                return Self::nrc(
                    0x2F,
                    NegativeResponseCode::RequestOutOfRange,
                    DiscrepancyKind::UnsupportedSubFunction,
                    &format!("UDS 0x2F invalid ctrl 0x{ctrl:02X}"),
                );
            }
        }
        let mut out = vec![0x6F, req[1], req[2], ctrl];
        if req.len() > 4 {
            out.extend_from_slice(&req[4..]);
        }
        self.mut_reply(
            out,
            false,
            format!("UDS 0x2F IOControl(0x{id:04X}, ctrl=0x{ctrl:02X}) simulated in sandbox"),
        )
    }

    /// Stateful `0x31` RoutineControl engine covering ALL 28 service/reset workflows.
    pub(crate) fn handle_uds_routine_control_stateful(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 4 {
            return Self::nrc(
                0x31,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x31 requires subfunction + routineId",
            );
        }
        let suppress = (req[1] & 0x80) != 0;
        let sub = req[1] & 0x7F;
        let rid = u16::from_be_bytes([req[2], req[3]]);

        if let Some(svc) = lookup_service_by_routine(rid) {
            if svc.requires_security && !self.security_unlocked {
                return Self::nrc(
                    0x31,
                    NegativeResponseCode::SecurityAccessDenied,
                    DiscrepancyKind::MutatingServiceObserved,
                    &format!(
                        "UDS 0x31 service '{}' (0x{rid:04X}) denied: SecurityAccess(0x27) required",
                        svc.code
                    ),
                );
            }
            match sub {
                // StartRoutine -> apply state transition to observable DID
                0x01 => {
                    self.active_routines.insert(rid, 0x01);
                    self.dids.insert(svc.state_did, svc.after_val.to_vec());
                    let mut out = vec![0x71, 0x01, req[2], req[3], 0x00];
                    if svc.emits_response_pending {
                        // Flag byte 0x78 in routine status info record indicates busy->complete transition
                        out.push(0x78);
                    }
                    return self.mut_reply(
                        out,
                        suppress,
                        format!(
                            "UDS 0x31 StartRoutine '{}' (0x{rid:04X}) updated DID 0x{:04X} (nrc78={})",
                            svc.code, svc.state_did, svc.emits_response_pending
                        ),
                    );
                }
                // StopRoutine
                0x02 => {
                    self.active_routines.insert(rid, 0x00);
                    return self.mut_reply(
                        vec![0x71, 0x02, req[2], req[3], 0x00],
                        suppress,
                        format!("UDS 0x31 StopRoutine '{}' (0x{rid:04X})", svc.code),
                    );
                }
                // RequestRoutineResults -> return completion status + new state DID bytes
                0x03 => {
                    self.active_routines.insert(rid, 0x02);
                    let mut out = vec![0x71, 0x03, req[2], req[3], 0x00];
                    if let Some(val) = self.dids.get(&svc.state_did) {
                        out.extend_from_slice(val);
                    }
                    return self.mut_reply(
                        out,
                        suppress,
                        format!(
                            "UDS 0x31 RoutineResults '{}' (0x{rid:04X}) completed",
                            svc.code
                        ),
                    );
                }
                _ => {
                    return Self::nrc(
                        0x31,
                        NegativeResponseCode::SubFunctionNotSupported,
                        DiscrepancyKind::UnsupportedSubFunction,
                        &format!("UDS 0x31 invalid sub 0x{sub:02X}"),
                    );
                }
            }
        }

        // Generic routine fallback for uncataloged OEM routine IDs
        self.active_routines.insert(rid, sub);
        self.mut_reply(
            vec![0x71, sub, req[2], req[3], 0x00],
            suppress,
            format!(
                "UDS 0x31 RoutineControl(sub=0x{sub:02X}, rid=0x{rid:04X}) simulated in sandbox"
            ),
        )
    }

    /// `0x34` RequestDownload (ISO 14229-1 sandboxed flash simulation).
    pub(crate) fn handle_uds_request_download(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 5 {
            return Self::nrc(
                0x34,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x34 malformed",
            );
        }
        if !self.security_unlocked {
            return Self::nrc(
                0x34,
                NegativeResponseCode::SecurityAccessDenied,
                DiscrepancyKind::MutatingServiceObserved,
                "UDS 0x34 denied: SecurityAccess required",
            );
        }
        let alfid = req[2];
        let alen = (alfid & 0x0F) as usize;
        let slen = ((alfid >> 4) & 0x0F) as usize;
        if alen == 0 || slen == 0 || req.len() < 3 + alen + slen {
            return Self::nrc(
                0x34,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x34 invalid ALFID",
            );
        }
        let size = Self::parse_be_uint(&req[3 + alen..3 + alen + slen]) as usize;
        self.transfer_active = true;
        self.transfer_is_upload = false;
        self.transfer_expected = size;
        self.transfer_seq = 1;
        self.transfer_buf.clear();
        // lengthFormatIdentifier = 0x20 (2-byte maxNumberOfBlockLength = 0x0102 = 258 bytes)
        self.mut_reply(
            vec![0x74, 0x20, 0x01, 0x02],
            false,
            format!("UDS 0x34 RequestDownload(size={size}) started in sandbox"),
        )
    }

    /// `0x35` RequestUpload (ISO 14229-1 sandboxed flash readback simulation).
    pub(crate) fn handle_uds_request_upload(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 5 {
            return Self::nrc(
                0x35,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x35 malformed",
            );
        }
        if !self.security_unlocked {
            return Self::nrc(
                0x35,
                NegativeResponseCode::SecurityAccessDenied,
                DiscrepancyKind::MutatingServiceObserved,
                "UDS 0x35 denied: SecurityAccess required",
            );
        }
        let alfid = req[2];
        let alen = (alfid & 0x0F) as usize;
        let slen = ((alfid >> 4) & 0x0F) as usize;
        if alen == 0 || slen == 0 || req.len() < 3 + alen + slen {
            return Self::nrc(
                0x35,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x35 invalid ALFID",
            );
        }
        let size = Self::parse_be_uint(&req[3 + alen..3 + alen + slen]) as usize;
        self.transfer_active = true;
        self.transfer_is_upload = true;
        self.transfer_expected = size.min(self.memory.len());
        self.transfer_seq = 1;
        self.transfer_buf = self.memory[..self.transfer_expected].to_vec();
        self.mut_reply(
            vec![0x75, 0x20, 0x01, 0x02],
            false,
            format!(
                "UDS 0x35 RequestUpload(size={}) started in sandbox",
                self.transfer_expected
            ),
        )
    }

    /// `0x36` TransferData (verifies blockSequenceCounter).
    pub(crate) fn handle_uds_transfer_data(&mut self, req: &[u8]) -> EcuReply {
        if !self.transfer_active || req.len() < 2 {
            return Self::nrc(
                0x36,
                NegativeResponseCode::RequestSequenceError,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x36 without active 0x34/0x35",
            );
        }
        let seq = req[1];
        if seq != self.transfer_seq {
            return Self::nrc(
                0x36,
                NegativeResponseCode::RequestSequenceError,
                DiscrepancyKind::MalformedRequest,
                &format!("UDS 0x36 expected seq {} got {}", self.transfer_seq, seq),
            );
        }
        self.transfer_seq = self.transfer_seq.wrapping_add(1);
        if self.transfer_is_upload {
            let mut out = vec![0x76, seq];
            out.extend_from_slice(&self.transfer_buf);
            self.mut_reply(
                out,
                false,
                format!("UDS 0x36 TransferData upload seq={seq}"),
            )
        } else {
            self.transfer_buf.extend_from_slice(&req[2..]);
            self.mut_reply(
                vec![0x76, seq],
                false,
                format!(
                    "UDS 0x36 TransferData download seq={seq} ({}B total)",
                    self.transfer_buf.len()
                ),
            )
        }
    }

    /// `0x37` RequestTransferExit.
    pub(crate) fn handle_uds_transfer_exit(&mut self, _req: &[u8]) -> EcuReply {
        if !self.transfer_active {
            return Self::nrc(
                0x37,
                NegativeResponseCode::RequestSequenceError,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x37 without active transfer",
            );
        }
        let total = self.transfer_buf.len() as u16;
        let cksum = self
            .transfer_buf
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        self.transfer_active = false;
        let [hi, lo] = total.to_be_bytes();
        self.mut_reply(
            vec![0x77, hi, lo, cksum],
            false,
            format!("UDS 0x37 RequestTransferExit({total}B, cksum=0x{cksum:02X}) in sandbox"),
        )
    }

    /// `0x85` ControlDTCSetting (ISO 14229-1).
    pub(crate) fn handle_uds_control_dtc_setting(&mut self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0x85,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "UDS 0x85 missing DTCSettingType",
            );
        }
        let suppress = (req[1] & 0x80) != 0;
        let sub = req[1] & 0x7F;
        match sub {
            0x01 => self.dtc_setting_enabled = true,
            0x02 => self.dtc_setting_enabled = false,
            _ => {
                return Self::nrc(
                    0x85,
                    NegativeResponseCode::SubFunctionNotSupported,
                    DiscrepancyKind::UnsupportedSubFunction,
                    &format!("UDS 0x85 unsupported sub 0x{sub:02X}"),
                );
            }
        }
        self.mut_reply(
            vec![0xC5, sub],
            suppress,
            format!(
                "UDS 0x85 ControlDTCSetting(enabled={}) in sandbox",
                self.dtc_setting_enabled
            ),
        )
    }

    /// `0xA8` Subaru Select Monitor (SSM) ReadSingleAddress (`[A8, pad, addr24...]`).
    pub(crate) fn handle_subaru_ssm_read(&self, req: &[u8]) -> EcuReply {
        // Toyota KWP-over-CAN Service 0xA8 <subfunc> (`0x01` LDS, `0x02` Active Test, `0x03` Customize):
        // Positive response is `0xE8 <subfunc> [TLV: <pid: u8> <len: u8> <mask: [u8; len]> ...]`.
        if req.len() == 2
            && let Some(tlv) = self.toyota_a8.get(&req[1])
        {
            let mut out = Vec::with_capacity(2 + tlv.len());
            out.push(0xE8);
            out.push(req[1]);
            out.extend_from_slice(tlv);
            return self.ok_reply(out);
        }
        if req.len() < 5 {
            return Self::nrc(
                0xA8,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "SSM 0xA8 requires pad + 3-byte address",
            );
        }
        let mut out = vec![0xE8];
        for &[a, b, c] in req[2..].as_chunks::<3>().0 {
            let addr =
                (((a as usize) << 16) | ((b as usize) << 8) | (c as usize)) % self.memory.len();
            out.push(self.memory[addr]);
        }
        self.ok_reply(out)
    }

    /// `0xA9` GMLAN ReadDiagnosticInformation (`[A9, 81, statusMask]`).
    pub(crate) fn handle_gmlan_read_diag(&self, req: &[u8]) -> EcuReply {
        if req.len() < 2 {
            return Self::nrc(
                0xA9,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "GMLAN 0xA9 missing subfunction",
            );
        }
        let sub = req[1];
        let mut out = vec![0xE9, sub];
        for dtc in &self.active_dtcs {
            let [hi, lo] = dtc.base.to_be_bytes();
            out.extend_from_slice(&[hi, lo, dtc.failure_type, dtc.status.0]);
        }
        self.ok_reply(out)
    }

    /// `0xAA` GMLAN ReadDataByPacketIdentifier (`[AA, mode, dpid...]`).
    pub(crate) fn handle_gmlan_read_dpid(&self, req: &[u8]) -> EcuReply {
        if req.len() < 3 {
            return Self::nrc(
                0xAA,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "GMLAN 0xAA requires mode + DPID",
            );
        }
        let mut out = vec![0xEA, req[2]];
        out.extend_from_slice(
            self.mode01
                .get(&0x0C)
                .map(|v| v.as_slice())
                .unwrap_or(&[0x0B, 0x00]),
        );
        out.extend_from_slice(
            self.mode01
                .get(&0x05)
                .map(|v| v.as_slice())
                .unwrap_or(&[130]),
        );
        self.ok_reply(out)
    }

    /// `0xB1` Ford/Mazda Service & Config Routine (`[B1, rid_hi, rid_lo, ...]`).
    pub(crate) fn handle_ford_service_b1(&self, req: &[u8]) -> EcuReply {
        if req.len() < 3 {
            return Self::nrc(
                0xB1,
                NegativeResponseCode::IncorrectMessageLengthOrInvalidFormat,
                DiscrepancyKind::MalformedRequest,
                "Ford 0xB1 requires 2-byte ID",
            );
        }
        self.mut_reply(
            vec![0xF1, req[1], req[2], 0x00],
            false,
            format!(
                "Ford/Mazda 0xB1 routine 0x{:02X}{:02X} simulated in sandbox",
                req[1], req[2]
            ),
        )
    }

    /// Update live engine telemetry physics for dynamic driving/idle simulation.
    pub fn tick_engine_physics(
        &mut self,
        tick_index: u32,
        rpm_delta: i16,
        speed_kmh: u8,
        coolant_delta_c: i8,
    ) {
        if let Some(rpm_bytes) = self.mode01.get(&0x0C)
            && rpm_bytes.len() == 2
        {
            let cur_rpm = (u16::from_be_bytes([rpm_bytes[0], rpm_bytes[1]]) / 4) as i32;
            let wave = match tick_index % 4 {
                0 => 0,
                1 => 12,
                2 => 0,
                _ => -10,
            };
            let new_rpm = (cur_rpm + rpm_delta as i32 + wave).clamp(550, 6500) as u16;
            let raw = new_rpm.saturating_mul(4).to_be_bytes().to_vec();
            self.mode01.insert(0x0C, raw.clone());
            self.dids.insert(did::OBD_ENGINE_RPM, raw);
        }
        if let Some(vss) = self.mode01.get_mut(&0x0D) {
            *vss = vec![speed_kmh];
            self.dids.insert(did::OBD_VEHICLE_SPEED, vec![speed_kmh]);
        }
        if let Some(ect) = self.mode01.get(&0x05)
            && let Some(&raw_c) = ect.first()
        {
            let new_c = (raw_c as i16 + coolant_delta_c as i16).clamp(40, 155) as u8;
            self.mode01.insert(0x05, vec![new_c]);
            self.dids.insert(did::OBD_COOLANT_TEMP, vec![new_c]);
        }
    }

    fn parse_be_uint(bytes: &[u8]) -> u64 {
        let mut v = 0u64;
        for &b in bytes {
            v = (v << 8) | (b as u64);
        }
        v
    }
}
