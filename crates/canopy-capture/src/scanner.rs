//! Clean-room `#![no_std]` read-only diagnostic scanner enforcing `check_read_only_uds`.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use canopy_db::brand_protocol_profile;
use canopy_proto::{
    Brand, CanId, Dtc, DtcStatusMask, ObdReadRequest, ReadOnlyViolation, UdsDtc, UdsReadRequest,
    check_read_only_uds,
    obd::{decode_mode01_pid, pid_supported_in_mask},
    uds::did,
};

use crate::snapshot::{EcuSnapshot, PidSample, VehicleSnapshot};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    ReadOnlyBlocked(ReadOnlyViolation),
    Transport(String),
}

/// Abstract diagnostic transport implemented by ELM327, SocketCAN, DoIP, or direct emulator adapters.
pub trait ReadOnlyBus {
    /// Send a validated read-only OBD-II or UDS PDU to `target` and return all `(response_id, payload)` replies.
    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String>;

    /// Optionally configure an explicit ISO-TP TX/RX CAN ID pair for physical ELM327/STN hardware
    /// (required when an ECU uses a non-standard offset such as Nissan's `+0x20` `0x79B -> 0x7BB`).
    fn set_isotp_pair(&mut self, _tx: CanId, _rx: Option<CanId>) -> Result<(), String> {
        Ok(())
    }
}

/// ECU address entry supplied by a brand catalog / `canopy-db`.
#[derive(Debug, Clone)]
pub struct EcuTarget {
    pub name: String,
    pub subsystem: String,
    pub request_id: CanId,
    pub response_id: CanId,
}

/// Clean-room `#![no_std]` read-only diagnostic scanner.
pub struct CanopyScanner<B: ReadOnlyBus> {
    bus: B,
}

impl<B: ReadOnlyBus> CanopyScanner<B> {
    pub fn new(bus: B) -> Self {
        Self { bus }
    }

    pub fn into_inner(self) -> B {
        self.bus
    }

    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    /// Guarded read-only exchange: rejects any non-read-only payload before touching the bus.
    pub fn send_read_only(
        &mut self,
        target: CanId,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, ScanError> {
        check_read_only_uds(payload).map_err(ScanError::ReadOnlyBlocked)?;
        self.bus
            .exchange(target, payload)
            .map_err(ScanError::Transport)
    }

    /// Perform a full read-only vehicle scan:
    /// 1. Functional OBD-II VIN (Mode 09 PID 02)
    /// 2. Functional OBD-II Mode 01 supported-PID discovery + live sensor reads
    /// 3. Physical UDS scan per ECU (DIDs 0xF187/0xF189/0xF191 + 0x19 0x02 0xFF DTCs)
    pub fn full_read_only_scan(
        &mut self,
        brand: Brand,
        functional_id: CanId,
        targets: &[EcuTarget],
    ) -> Result<VehicleSnapshot, ScanError> {
        let mut req_buf = [0u8; 4];

        // 1. Read VIN via Mode 09 PID 02
        let n = ObdReadRequest::VehicleInfoPid(0x02).encode(&mut req_buf);
        let vin = self
            .send_read_only(functional_id, &req_buf[..n])?
            .into_iter()
            .find_map(|(_, resp)| {
                if resp.len() >= 20 && resp[0] == 0x49 && resp[1] == 0x02 {
                    core::str::from_utf8(&resp[3..20])
                        .ok()
                        .map(|s| s.to_string())
                } else {
                    None
                }
            });

        // 2. Discover supported Mode 01 PIDs (0x00, 0x20, 0x40) and sample known live PIDs
        let mut live_pids: Vec<PidSample> = Vec::new();
        let probe_bases: [u8; 3] = [0x00, 0x20, 0x40];
        let interesting: &[u8] = &[
            0x04, 0x05, 0x06, 0x07, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x1F, 0x2F, 0x33,
            0x42, 0x46, 0x5C,
        ];

        for base in probe_bases {
            let n = ObdReadRequest::CurrentPid(base).encode(&mut req_buf);
            let replies = self.send_read_only(functional_id, &req_buf[..n])?;
            let Some((_, first)) = replies
                .into_iter()
                .find(|(_, r)| r.len() >= 6 && r[0] == 0x41 && r[1] == base)
            else {
                break;
            };
            let mask = [first[2], first[3], first[4], first[5]];
            for &pid in interesting {
                if pid > base && pid <= base + 0x20 && pid_supported_in_mask(base, mask, pid) {
                    let pn = ObdReadRequest::CurrentPid(pid).encode(&mut req_buf);
                    let pid_replies = self.send_read_only(functional_id, &req_buf[..pn])?;
                    if let Some((_, pr)) = pid_replies
                        .into_iter()
                        .find(|(_, r)| r.len() >= 3 && r[0] == 0x41 && r[1] == pid)
                        && let Some(decoded) = decode_mode01_pid(pid, &pr[2..])
                    {
                        live_pids.push(decoded.into());
                    }
                }
            }
            // Stop probing higher PID banks if continuation bit (LSB) is 0
            if (mask[3] & 1) == 0 {
                break;
            }
        }

        // 3. Per-ECU UDS identification + ReadDTCInformation (with brand-profile KWP 0x18 fallback)
        let profile = brand_protocol_profile(brand);
        let mut ecus = Vec::new();
        for target in targets {
            let _ = self
                .bus
                .set_isotp_pair(target.request_id, Some(target.response_id));
            let part_number = self.read_ascii_did(target.request_id, did::SPARE_PART_NUMBER)?;
            let sw_version = self.read_ascii_did(target.request_id, did::ECU_SOFTWARE_VERSION)?;
            let hw_version = self.read_ascii_did(target.request_id, did::ECU_HARDWARE_NUMBER)?;

            let dn = UdsReadRequest::ReadDtcByStatusMask(0xFF).encode(&mut req_buf);
            let dtc_replies = self.send_read_only(target.request_id, &req_buf[..dn])?;
            let mut dtcs = Vec::new();
            let mut got_uds_dtc_reply = false;
            for (_, resp) in dtc_replies {
                if resp.len() >= 3 && resp[0] == 0x59 && resp[1] == 0x02 {
                    got_uds_dtc_reply = true;
                    for chunk in resp[3..].as_chunks::<4>().0 {
                        dtcs.push(UdsDtc::from_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                    }
                }
            }
            if !got_uds_dtc_reply && profile.supports_kwp_18_dtc {
                dtcs = self.read_kwp_dtcs(target.request_id)?;
            }

            ecus.push(EcuSnapshot {
                name: target.name.clone(),
                subsystem: target.subsystem.clone(),
                request_id: target.request_id,
                response_id: target.response_id,
                part_number,
                sw_version,
                hw_version,
                dtcs,
            });
        }

        Ok(VehicleSnapshot {
            brand,
            vin,
            live_pids,
            ecus,
        })
    }

    /// Read DTCs via ISO 14230-3 KWP2000 `0x18 0x00 0xFF 0x00` (strictly read-only).
    pub fn read_kwp_dtcs(&mut self, target: CanId) -> Result<Vec<UdsDtc>, ScanError> {
        let replies = self.send_read_only(target, &[0x18, 0x00, 0xFF, 0x00])?;
        let mut dtcs = Vec::new();
        for (_, resp) in replies {
            if resp.len() >= 2 && resp[0] == 0x58 {
                for chunk in resp[2..].as_chunks::<3>().0 {
                    dtcs.push(UdsDtc::new(
                        Dtc::from_be_bytes(chunk[0], chunk[1]),
                        0x00,
                        DtcStatusMask(chunk[2]),
                    ));
                }
            }
        }
        Ok(dtcs)
    }

    /// Read DTCs using the brand's primary OEM status mask from `canopy_db::brand_protocol_profile`.
    pub fn read_brand_masked_dtcs(
        &mut self,
        brand: Brand,
        target: CanId,
    ) -> Result<Vec<UdsDtc>, ScanError> {
        let profile = brand_protocol_profile(brand);
        let mut req_buf = [0u8; 4];
        let n =
            UdsReadRequest::ReadDtcByStatusMask(profile.uds_dtc_status_mask).encode(&mut req_buf);
        let replies = self.send_read_only(target, &req_buf[..n])?;
        let mut dtcs = Vec::new();
        for (_, resp) in replies {
            if resp.len() >= 3 && resp[0] == 0x59 && resp[1] == 0x02 {
                for chunk in resp[3..].as_chunks::<4>().0 {
                    dtcs.push(UdsDtc::from_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
        }
        Ok(dtcs)
    }

    fn read_ascii_did(&mut self, target: CanId, did_id: u16) -> Result<Option<String>, ScanError> {
        let mut req_buf = [0u8; 4];
        let n = UdsReadRequest::ReadDataByIdentifier(did_id).encode(&mut req_buf);
        let replies = self.send_read_only(target, &req_buf[..n])?;
        let [hi, lo] = did_id.to_be_bytes();
        for (_, resp) in replies {
            if resp.len() > 3
                && resp[0] == 0x62
                && resp[1] == hi
                && resp[2] == lo
                && let Ok(s) = core::str::from_utf8(&resp[3..])
            {
                return Ok(Some(s.trim().to_string()));
            }
        }
        Ok(None)
    }
}
