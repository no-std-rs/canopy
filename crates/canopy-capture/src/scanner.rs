//! Clean-room `#![no_std]` read-only diagnostic scanner enforcing `check_read_only_uds`
//! and automatically handling per-brand protocol quirks (VIN fallbacks, KWP/UDS DTC chains,
//! extended addressing, bus switching, and ECU ASCII padding).

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use canopy_db::brand_protocol_profile;
use canopy_proto::{
    AddressingMode, Brand, CanId, Dtc, DtcStatusMask, EcuAddress, LinkConfig, ObdReadRequest,
    ReadOnlyViolation, UdsDtc, UdsReadRequest, UdsResponse, check_read_only_uds,
    is_session_timeout_nrc,
    obd::{decode_mode01_pid, pid_supported_in_mask},
    parse_uds_response, sanitize_ascii_ident,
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

    /// Optionally switch physical bus / link protocol (HS-CAN, MS-CAN 125k, SW-CAN 33.3k, 29-bit).
    fn set_link_config(&mut self, _link: LinkConfig) -> Result<(), String> {
        Ok(())
    }

    /// Optionally configure an explicit ISO-TP TX/RX CAN ID pair for physical ELM327/STN hardware
    /// (required when an ECU uses a non-standard offset such as Nissan's `+0x20` `0x79B -> 0x7BB`).
    fn set_isotp_pair(&mut self, _tx: CanId, _rx: Option<CanId>) -> Result<(), String> {
        Ok(())
    }

    /// Optionally exchange an ISO 15765-2 Extended Addressing PDU (Toyota `0x750` or BMW `0x6F1`).
    fn exchange_extended(
        &mut self,
        _tx: u16,
        _rx: u16,
        _tx_ext: u8,
        _rx_ext: u8,
        _payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }

    /// Universal quirk-free exchange using a complete [`EcuAddress`].
    fn exchange_addressed(
        &mut self,
        addr: &EcuAddress,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.set_link_config(addr.link)?;
        match addr.addressing {
            AddressingMode::Normal => {
                self.set_isotp_pair(addr.tx_id, Some(addr.rx_id))?;
                self.exchange(addr.tx_id, payload)
            }
            AddressingMode::Extended { tx_ext, rx_ext } => {
                let (CanId::Standard(tx), CanId::Standard(rx)) = (addr.tx_id, addr.rx_id) else {
                    return Err("Extended ISO-TP addressing requires 11-bit CAN IDs".to_string());
                };
                Ok(self
                    .exchange_extended(tx, rx, tx_ext, rx_ext, payload)?
                    .into_iter()
                    .map(|p| (addr.rx_id, p))
                    .collect())
            }
        }
    }
}

/// ECU address entry supplied by a brand catalog / `canopy-db`.
#[derive(Debug, Clone)]
pub struct EcuTarget {
    pub name: String,
    pub subsystem: String,
    pub request_id: CanId,
    pub response_id: CanId,
    pub addressing: AddressingMode,
    pub link: LinkConfig,
}

impl EcuTarget {
    /// Standard HS-CAN normal-addressed ECU target.
    pub fn normal(
        name: impl Into<String>,
        subsystem: impl Into<String>,
        request_id: CanId,
        response_id: CanId,
    ) -> Self {
        let link = if request_id.is_extended() {
            LinkConfig::EXT_CAN_500K
        } else {
            LinkConfig::STANDARD_HS_CAN_500K
        };
        Self {
            name: name.into(),
            subsystem: subsystem.into(),
            request_id,
            response_id,
            addressing: AddressingMode::Normal,
            link,
        }
    }

    /// Build from a complete [`EcuAddress`] (preserves extended addressing and physical bus link).
    pub fn from_address(
        name: impl Into<String>,
        subsystem: impl Into<String>,
        addr: EcuAddress,
    ) -> Self {
        Self {
            name: name.into(),
            subsystem: subsystem.into(),
            request_id: addr.tx_id,
            response_id: addr.rx_id,
            addressing: addr.addressing,
            link: addr.link,
        }
    }

    /// Return this target's complete [`EcuAddress`].
    pub fn address(&self) -> EcuAddress {
        EcuAddress {
            tx_id: self.request_id,
            rx_id: self.response_id,
            addressing: self.addressing,
            link: self.link,
        }
    }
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

    /// Guarded read-only exchange using a complete [`EcuAddress`] (handles bus switch, RX filter,
    /// 29-bit headers, and Toyota/BMW extended ISO-TP automatically).
    pub fn send_addressed_read_only(
        &mut self,
        addr: &EcuAddress,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, ScanError> {
        check_read_only_uds(payload).map_err(ScanError::ReadOnlyBlocked)?;
        self.bus
            .exchange_addressed(addr, payload)
            .map_err(ScanError::Transport)
    }

    /// Perform a full read-only vehicle scan:
    /// 1. VIN discovery with automatic protocol fallback (OBD Mode 09 -> UDS `0xF190` -> KWP `0x1A`/`0x21`)
    /// 2. Functional OBD-II Mode 01 supported-PID discovery + live sensor reads
    /// 3. Per-ECU identification (`0xF187`/`0xF189`/`0xF191`) & DTC read across normal, 29-bit,
    ///    MS-CAN, and Toyota/BMW extended-addressed ECUs with automatic KWP/OEM-mask fallbacks
    pub fn full_read_only_scan(
        &mut self,
        brand: Brand,
        functional_id: CanId,
        targets: &[EcuTarget],
    ) -> Result<VehicleSnapshot, ScanError> {
        let profile = brand_protocol_profile(brand);
        let mut req_buf = [0u8; 4];

        let _ = self.bus.set_link_config(profile.default_link());
        let _ = self.bus.set_isotp_pair(functional_id, None);

        // 1. Read VIN via Mode 09 PID 02 (with UDS/KWP fallback if Mode 09 yields nothing)
        let vin = self.read_vin(brand, functional_id, targets)?;

        // 2. Discover supported Mode 01 PIDs (0x00, 0x20, 0x40) and sample known live PIDs
        let _ = self.bus.set_link_config(profile.default_link());
        let _ = self.bus.set_isotp_pair(functional_id, None);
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

        // 3. Per-ECU identification + quirk-free DTC scan
        let mut ecus = Vec::new();
        for target in targets {
            let addr = target.address();
            let part_number = self.read_ascii_did_addressed(&addr, did::SPARE_PART_NUMBER)?;
            let sw_version = self.read_ascii_did_addressed(&addr, did::ECU_SOFTWARE_VERSION)?;
            let hw_version = self.read_ascii_did_addressed(&addr, did::ECU_HARDWARE_NUMBER)?;
            let dtcs = self.read_ecu_dtcs(brand, &addr)?;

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

    /// Read VIN using the brand-aware fallback chain:
    /// 1. OBD-II Mode `0x09 0x02`
    /// 2. UDS `0x22 0xF190` on primary ECU
    /// 3. KWP `0x1A <kwp_vin_1a_opt>` (if defined for brand)
    /// 4. KWP `0x21 <kwp_vin_21_lid>` (if defined for brand)
    pub fn read_vin(
        &mut self,
        brand: Brand,
        functional_id: CanId,
        targets: &[EcuTarget],
    ) -> Result<Option<String>, ScanError> {
        let mut req_buf = [0u8; 4];
        let n = ObdReadRequest::VehicleInfoPid(0x02).encode(&mut req_buf);
        if let Some(vin) = self
            .send_read_only(functional_id, &req_buf[..n])?
            .into_iter()
            .find_map(|(_, resp)| {
                if resp.len() >= 20 && resp[0] == 0x49 && resp[1] == 0x02 {
                    sanitize_ascii_ident(&resp[3..20]).map(str::to_string)
                } else {
                    None
                }
            })
        {
            return Ok(Some(vin));
        }

        let Some(primary) = targets.first() else {
            return Ok(None);
        };
        let addr = primary.address();
        if let Some(vin) = self.read_ascii_did_addressed(&addr, did::VIN)?
            && vin.len() >= 11
        {
            return Ok(Some(vin));
        }
        let profile = brand_protocol_profile(brand);
        if let Some(opt) = profile.kwp_vin_1a_opt {
            for (_, resp) in self.send_addressed_read_only(&addr, &[0x1A, opt])? {
                if resp.len() >= 19
                    && resp[0] == 0x5A
                    && resp[1] == opt
                    && let Some(v) = sanitize_ascii_ident(&resp[2..])
                    && v.len() >= 11
                {
                    return Ok(Some(v.to_string()));
                }
            }
        }
        if let Some(lid) = profile.kwp_vin_21_lid {
            for (_, resp) in self.send_addressed_read_only(&addr, &[0x21, lid])? {
                if resp.len() >= 19
                    && resp[0] == 0x61
                    && resp[1] == lid
                    && let Some(v) = sanitize_ascii_ident(&resp[2..])
                    && v.len() >= 11
                {
                    return Ok(Some(v.to_string()));
                }
            }
        }
        Ok(None)
    }

    /// Read DTCs from any ECU using automatic brand-aware fallbacks:
    /// UDS `0x19 0x02 0xFF` -> session retry on `NRC 0x7E`/`0x7F` -> OEM mask retry on `NRC 0x12`/`0x31`
    /// -> KWP `0x18 <brand_subfunc>` -> KWP `0x18 0x00` -> KWP `0x13`.
    pub fn read_ecu_dtcs(
        &mut self,
        brand: Brand,
        addr: &EcuAddress,
    ) -> Result<Vec<UdsDtc>, ScanError> {
        let profile = brand_protocol_profile(brand);
        let mut req_buf = [0u8; 4];
        let dn = UdsReadRequest::ReadDtcByStatusMask(0xFF).encode(&mut req_buf);
        let mut replies = self.send_addressed_read_only(addr, &req_buf[..dn])?;

        // If ECU requires extended session for 0x19 (NRC 0x7E/0x7F), enter read-only session & retry once.
        if replies
            .first()
            .is_some_and(|(_, r)| is_session_timeout_nrc(r))
        {
            let _ =
                self.send_addressed_read_only(addr, &[0x10, profile.extended_session_subfunc()]);
            replies = self.send_addressed_read_only(addr, &req_buf[..dn])?;
        }

        // If ECU rejects 0xFF status mask (NRC 0x12/0x31), retry with brand's verified OEM mask.
        if replies.first().is_some_and(|(_, r)| {
            matches!(
                parse_uds_response(r),
                UdsResponse::Negative {
                    raw_nrc: 0x12 | 0x31,
                    ..
                }
            )
        }) && profile.uds_dtc_status_mask != 0xFF
        {
            let mn = UdsReadRequest::ReadDtcByStatusMask(profile.uds_dtc_status_mask)
                .encode(&mut req_buf);
            replies = self.send_addressed_read_only(addr, &req_buf[..mn])?;
        }

        let mut dtcs = Vec::new();
        let mut got_uds = false;
        for (_, resp) in replies {
            if resp.len() >= 3 && resp[0] == 0x59 && resp[1] == 0x02 {
                got_uds = true;
                for chunk in resp[3..].as_chunks::<4>().0 {
                    dtcs.push(UdsDtc::from_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
        }
        if got_uds {
            return Ok(dtcs);
        }

        if profile.supports_kwp_18_dtc {
            if let Some(kwp_dtcs) = self.try_read_kwp18_dtcs(addr, profile.kwp_dtc_18_subfunc)? {
                return Ok(kwp_dtcs);
            }
            if profile.kwp_dtc_18_subfunc != 0x00
                && let Some(kwp_dtcs) = self.try_read_kwp18_dtcs(addr, 0x00)?
            {
                return Ok(kwp_dtcs);
            }
        }
        if profile.supports_kwp_13_dtc {
            for (_, resp) in self.send_addressed_read_only(addr, &[0x13])? {
                if resp.len() >= 2 && resp[0] == 0x53 {
                    for chunk in resp[2..].as_chunks::<2>().0 {
                        dtcs.push(UdsDtc::new(
                            Dtc::from_be_bytes(chunk[0], chunk[1]),
                            0x00,
                            DtcStatusMask(0x08),
                        ));
                    }
                    return Ok(dtcs);
                }
            }
        }
        Ok(dtcs)
    }

    fn try_read_kwp18_dtcs(
        &mut self,
        addr: &EcuAddress,
        subfunc: u8,
    ) -> Result<Option<Vec<UdsDtc>>, ScanError> {
        let replies = self.send_addressed_read_only(addr, &[0x18, subfunc, 0xFF, 0x00])?;
        let mut dtcs = Vec::new();
        let mut got = false;
        for (_, resp) in replies {
            if resp.len() >= 2 && resp[0] == 0x58 {
                got = true;
                for chunk in resp[2..].as_chunks::<3>().0 {
                    dtcs.push(UdsDtc::new(
                        Dtc::from_be_bytes(chunk[0], chunk[1]),
                        0x00,
                        DtcStatusMask(chunk[2]),
                    ));
                }
            }
        }
        Ok(got.then_some(dtcs))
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

    fn read_ascii_did_addressed(
        &mut self,
        addr: &EcuAddress,
        did_id: u16,
    ) -> Result<Option<String>, ScanError> {
        let mut req_buf = [0u8; 4];
        let n = UdsReadRequest::ReadDataByIdentifier(did_id).encode(&mut req_buf);
        let replies = self.send_addressed_read_only(addr, &req_buf[..n])?;
        let [hi, lo] = did_id.to_be_bytes();
        for (_, resp) in replies {
            if resp.len() > 3
                && resp[0] == 0x62
                && resp[1] == hi
                && resp[2] == lo
                && let Some(s) = sanitize_ascii_ident(&resp[3..])
            {
                return Ok(Some(s.to_string()));
            }
        }
        Ok(None)
    }
}
