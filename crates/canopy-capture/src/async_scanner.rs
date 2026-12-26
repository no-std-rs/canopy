//! Clean-room `#![no_std]` async read-only diagnostic scanner over [`AsyncDiagnosticBus`].
//!
//! Mirrors [`crate::CanopyScanner`] with zero runtime lock-in (`core::future::Future` only)
//! while enforcing [`check_read_only_uds`] before touching any transport and handling per-brand
//! protocol quirks automatically:
//! - VIN discovery fallback chain: OBD Mode `0x09 0x02` -> UDS `0x22 0xF190` -> KWP `0x1A`/`0x21`
//! - OBD-II Mode `0x01` supported-PID discovery (`0x00`/`0x20`/`0x40`) + live sensor decoding
//! - Per-ECU ASCII identification (`0xF187`/`0xF189`/`0xF191`) with NUL/`0xFF` padding cleanup
//! - Brand-aware DTC read fallback chain: UDS `0x19 0x02 0xFF` -> read-only session retry on
//!   `NRC 0x7E`/`0x7F` -> OEM mask retry on `NRC 0x12`/`0x31` -> KWP `0x18 <subfunc> 0xFF 0x00`
//!   -> KWP `0x18 0x00 0xFF 0x00` -> KWP `0x13`
//! - Physical bus switching (`set_link_config`) and symmetric/asymmetric ISO 15765-2 extended
//!   addressing (`Toyota 0x750`, `BMW 0x6F1`)

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use canopy_db::brand_protocol_profile;
use canopy_proto::{
    AddressingMode, AsyncDiagnosticBus, Brand, CanId, Dtc, DtcStatusMask, EcuAddress,
    ObdReadRequest, ReadOnlyViolation, UdsDtc, UdsReadRequest, UdsResponse, check_read_only_uds,
    is_session_timeout_nrc,
    obd::{decode_mode01_pid, pid_supported_in_mask},
    parse_uds_response, sanitize_ascii_ident,
    uds::did,
};

use crate::{
    scanner::EcuTarget,
    snapshot::{EcuSnapshot, PidSample, VehicleSnapshot},
};

/// Errors returned by [`AsyncCanopyScanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncScanError<E> {
    /// Payload failed [`check_read_only_uds`] and was blocked before touching the bus.
    ReadOnlyBlocked(ReadOnlyViolation),
    /// Fatal underlying transport error (non-timeout / disconnect).
    Transport(E),
    /// Target requested an unsupported addressing combination (e.g. extended ISO-TP over 29-bit CAN).
    UnsupportedAddressing(String),
}

/// Clean-room `#![no_std]` async read-only diagnostic scanner over any [`AsyncDiagnosticBus`].
pub struct AsyncCanopyScanner<B> {
    bus: B,
}

impl<B> AsyncCanopyScanner<B> {
    pub fn new(bus: B) -> Self {
        Self { bus }
    }

    pub fn into_inner(self) -> B {
        self.bus
    }

    pub fn bus(&self) -> &B {
        &self.bus
    }

    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }
}

impl<B: AsyncDiagnosticBus> AsyncCanopyScanner<B> {
    /// Guarded read-only exchange: rejects any non-read-only payload before touching the bus.
    ///
    /// Returns `Ok(None)` when the transport reports a non-fatal "no ECU response" error
    /// ([`AsyncDiagnosticBus::is_no_response_error`]), and propagates fatal transport errors.
    pub async fn send_read_only(
        &mut self,
        target: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, AsyncScanError<B::Error>> {
        check_read_only_uds(payload).map_err(AsyncScanError::ReadOnlyBlocked)?;
        match self.bus.exchange_pdu(target, rx, payload).await {
            Ok(resp) => Ok(Some(resp)),
            Err(err) if self.bus.is_no_response_error(&err) => Ok(None),
            Err(err) => Err(AsyncScanError::Transport(err)),
        }
    }

    /// Guarded read-only exchange using a complete [`EcuAddress`] (handles physical bus switching,
    /// explicit RX filtering, 29-bit headers, and symmetric/asymmetric extended ISO-TP).
    pub async fn send_addressed_read_only(
        &mut self,
        addr: &EcuAddress,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, AsyncScanError<B::Error>> {
        check_read_only_uds(payload).map_err(AsyncScanError::ReadOnlyBlocked)?;
        self.bus
            .set_link_config(addr.link)
            .await
            .map_err(AsyncScanError::Transport)?;
        match addr.addressing {
            AddressingMode::Normal => {
                match self
                    .bus
                    .exchange_pdu(addr.tx_id, Some(addr.rx_id), payload)
                    .await
                {
                    Ok(resp) => Ok(Some(resp)),
                    Err(err) if self.bus.is_no_response_error(&err) => Ok(None),
                    Err(err) => Err(AsyncScanError::Transport(err)),
                }
            }
            AddressingMode::Extended { tx_ext, rx_ext } => {
                let (CanId::Standard(tx), CanId::Standard(rx)) = (addr.tx_id, addr.rx_id) else {
                    return Err(AsyncScanError::UnsupportedAddressing(
                        "Extended ISO-TP addressing requires 11-bit CAN IDs".to_string(),
                    ));
                };
                match self
                    .bus
                    .exchange_extended_pdu_asym(tx, rx, tx_ext, rx_ext, payload)
                    .await
                {
                    Ok(resp) => Ok(resp),
                    Err(err) if self.bus.is_no_response_error(&err) => Ok(None),
                    Err(err) => Err(AsyncScanError::Transport(err)),
                }
            }
        }
    }

    /// Perform a full async read-only vehicle scan:
    /// 1. VIN discovery with automatic protocol fallback (OBD Mode 09 -> UDS `0xF190` -> KWP `0x1A`/`0x21`)
    /// 2. Functional OBD-II Mode 01 supported-PID discovery (`0x00`/`0x20`/`0x40`) + live sensor reads
    /// 3. Per-ECU identification (`0xF187`/`0xF189`/`0xF191`) & quirk-free DTC scan across normal,
    ///    29-bit, MS-CAN, and Toyota/BMW extended-addressed ECUs
    pub async fn scan_vehicle(
        &mut self,
        brand: Brand,
        functional_id: CanId,
        targets: &[EcuTarget],
    ) -> Result<VehicleSnapshot, AsyncScanError<B::Error>> {
        let profile = brand_protocol_profile(brand);
        let mut req_buf = [0u8; 4];

        let _ = self.bus.set_link_config(profile.default_link()).await;

        // 1. Read VIN via Mode 09 PID 02 (with UDS/KWP fallback if Mode 09 yields nothing)
        let vin = self.read_vin(brand, functional_id, targets).await?;

        // 2. Discover supported Mode 01 PIDs (0x00, 0x20, 0x40) and sample known live PIDs
        let _ = self.bus.set_link_config(profile.default_link()).await;
        let mut live_pids: Vec<PidSample> = Vec::new();
        let probe_bases: [u8; 3] = [0x00, 0x20, 0x40];
        let interesting: &[u8] = &[
            0x04, 0x05, 0x06, 0x07, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x1F, 0x2F, 0x33,
            0x42, 0x46, 0x5C,
        ];

        for base in probe_bases {
            let n = ObdReadRequest::CurrentPid(base).encode(&mut req_buf);
            let Some(first) = self
                .send_read_only(functional_id, None, &req_buf[..n])
                .await?
                .filter(|r| r.len() >= 6 && r[0] == 0x41 && r[1] == base)
            else {
                break;
            };
            let mask = [first[2], first[3], first[4], first[5]];
            for &pid in interesting {
                if pid > base && pid <= base + 0x20 && pid_supported_in_mask(base, mask, pid) {
                    let pn = ObdReadRequest::CurrentPid(pid).encode(&mut req_buf);
                    if let Some(pr) = self
                        .send_read_only(functional_id, None, &req_buf[..pn])
                        .await?
                        .filter(|r| r.len() >= 3 && r[0] == 0x41 && r[1] == pid)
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
        let mut ecus = Vec::with_capacity(targets.len());
        for target in targets {
            ecus.push(self.scan_ecu(brand, target).await?);
        }

        Ok(VehicleSnapshot {
            brand,
            vin,
            live_pids,
            ecus,
        })
    }

    /// Alias for [`Self::scan_vehicle`] matching [`crate::CanopyScanner::full_read_only_scan`].
    pub async fn full_read_only_scan(
        &mut self,
        brand: Brand,
        functional_id: CanId,
        targets: &[EcuTarget],
    ) -> Result<VehicleSnapshot, AsyncScanError<B::Error>> {
        self.scan_vehicle(brand, functional_id, targets).await
    }

    /// Scan a single ECU for ASCII identification DIDs (`0xF187`/`0xF189`/`0xF191`) and DTCs.
    pub async fn scan_ecu(
        &mut self,
        brand: Brand,
        target: &EcuTarget,
    ) -> Result<EcuSnapshot, AsyncScanError<B::Error>> {
        let addr = target.address();
        let part_number = self.read_ascii_did(&addr, did::SPARE_PART_NUMBER).await?;
        let sw_version = self
            .read_ascii_did(&addr, did::ECU_SOFTWARE_VERSION)
            .await?;
        let hw_version = self.read_ascii_did(&addr, did::ECU_HARDWARE_NUMBER).await?;
        let dtcs = self.scan_dtcs(brand, &addr).await?;

        Ok(EcuSnapshot {
            name: target.name.clone(),
            subsystem: target.subsystem.clone(),
            request_id: target.request_id,
            response_id: target.response_id,
            part_number,
            sw_version,
            hw_version,
            dtcs,
        })
    }

    /// Read VIN using the brand-aware fallback chain:
    /// 1. OBD-II Mode `0x09 0x02`
    /// 2. UDS `0x22 0xF190` on primary ECU
    /// 3. KWP `0x1A <kwp_vin_1a_opt>` (if defined for brand)
    /// 4. KWP `0x21 <kwp_vin_21_lid>` (if defined for brand)
    pub async fn read_vin(
        &mut self,
        brand: Brand,
        functional_id: CanId,
        targets: &[EcuTarget],
    ) -> Result<Option<String>, AsyncScanError<B::Error>> {
        let mut req_buf = [0u8; 4];
        let n = ObdReadRequest::VehicleInfoPid(0x02).encode(&mut req_buf);
        if let Some(resp) = self
            .send_read_only(functional_id, None, &req_buf[..n])
            .await?
            && resp.len() >= 20
            && resp[0] == 0x49
            && resp[1] == 0x02
            && let Some(vin) = sanitize_ascii_ident(&resp[3..20])
        {
            return Ok(Some(vin.to_string()));
        }

        let Some(primary) = targets.first() else {
            return Ok(None);
        };
        let addr = primary.address();
        if let Some(vin) = self.read_ascii_did(&addr, did::VIN).await?
            && vin.len() >= 11
        {
            return Ok(Some(vin));
        }
        let profile = brand_protocol_profile(brand);
        if let Some(opt) = profile.kwp_vin_1a_opt
            && let Some(resp) = self.send_addressed_read_only(&addr, &[0x1A, opt]).await?
            && resp.len() >= 19
            && resp[0] == 0x5A
            && resp[1] == opt
            && let Some(v) = sanitize_ascii_ident(&resp[2..])
            && v.len() >= 11
        {
            return Ok(Some(v.to_string()));
        }
        if let Some(lid) = profile.kwp_vin_21_lid
            && let Some(resp) = self.send_addressed_read_only(&addr, &[0x21, lid]).await?
            && resp.len() >= 19
            && resp[0] == 0x61
            && resp[1] == lid
            && let Some(v) = sanitize_ascii_ident(&resp[2..])
            && v.len() >= 11
        {
            return Ok(Some(v.to_string()));
        }
        Ok(None)
    }

    /// Read DTCs from any ECU using automatic brand-aware fallbacks:
    /// UDS `0x19 0x02 0xFF` -> read-only session retry on `NRC 0x7E`/`0x7F` -> OEM mask retry on
    /// `NRC 0x12`/`0x31` -> KWP `0x18 <brand_subfunc> 0xFF 0x00` -> KWP `0x18 0x00 0xFF 0x00`
    /// -> KWP `0x13`.
    pub async fn scan_dtcs(
        &mut self,
        brand: Brand,
        addr: &EcuAddress,
    ) -> Result<Vec<UdsDtc>, AsyncScanError<B::Error>> {
        let profile = brand_protocol_profile(brand);
        let mut req_buf = [0u8; 4];
        let dn = UdsReadRequest::ReadDtcByStatusMask(0xFF).encode(&mut req_buf);
        let mut reply = self.send_addressed_read_only(addr, &req_buf[..dn]).await?;

        // If ECU requires extended session for 0x19 (NRC 0x7E/0x7F), enter read-only session & retry once.
        if reply.as_deref().is_some_and(is_session_timeout_nrc) {
            let _ = self
                .send_addressed_read_only(addr, &[0x10, profile.extended_session_subfunc()])
                .await;
            reply = self.send_addressed_read_only(addr, &req_buf[..dn]).await?;
        }

        // If ECU rejects 0xFF status mask (NRC 0x12/0x31), retry with brand's verified OEM mask.
        if reply.as_deref().is_some_and(|r| {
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
            reply = self.send_addressed_read_only(addr, &req_buf[..mn]).await?;
        }

        if let Some(resp) = reply
            && resp.len() >= 3
            && resp[0] == 0x59
            && resp[1] == 0x02
        {
            let mut dtcs = Vec::new();
            for chunk in resp[3..].as_chunks::<4>().0 {
                dtcs.push(UdsDtc::from_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            return Ok(dtcs);
        }

        if profile.supports_kwp_18_dtc {
            if let Some(kwp_dtcs) = self
                .try_read_kwp18_dtcs(addr, profile.kwp_dtc_18_subfunc)
                .await?
            {
                return Ok(kwp_dtcs);
            }
            if profile.kwp_dtc_18_subfunc != 0x00
                && let Some(kwp_dtcs) = self.try_read_kwp18_dtcs(addr, 0x00).await?
            {
                return Ok(kwp_dtcs);
            }
        }
        if profile.supports_kwp_13_dtc
            && let Some(resp) = self.send_addressed_read_only(addr, &[0x13]).await?
            && resp.len() >= 2
            && resp[0] == 0x53
        {
            let mut dtcs = Vec::new();
            for chunk in resp[2..].as_chunks::<2>().0 {
                dtcs.push(UdsDtc::new(
                    Dtc::from_be_bytes(chunk[0], chunk[1]),
                    0x00,
                    DtcStatusMask(0x08),
                ));
            }
            return Ok(dtcs);
        }
        Ok(Vec::new())
    }

    /// Alias for [`Self::scan_dtcs`] matching [`crate::CanopyScanner::read_ecu_dtcs`].
    pub async fn read_ecu_dtcs(
        &mut self,
        brand: Brand,
        addr: &EcuAddress,
    ) -> Result<Vec<UdsDtc>, AsyncScanError<B::Error>> {
        self.scan_dtcs(brand, addr).await
    }

    async fn try_read_kwp18_dtcs(
        &mut self,
        addr: &EcuAddress,
        subfunc: u8,
    ) -> Result<Option<Vec<UdsDtc>>, AsyncScanError<B::Error>> {
        let Some(resp) = self
            .send_addressed_read_only(addr, &[0x18, subfunc, 0xFF, 0x00])
            .await?
        else {
            return Ok(None);
        };
        if resp.len() >= 2 && resp[0] == 0x58 {
            let mut dtcs = Vec::new();
            for chunk in resp[2..].as_chunks::<3>().0 {
                dtcs.push(UdsDtc::new(
                    Dtc::from_be_bytes(chunk[0], chunk[1]),
                    0x00,
                    DtcStatusMask(chunk[2]),
                ));
            }
            Ok(Some(dtcs))
        } else {
            Ok(None)
        }
    }

    /// Read DTCs via ISO 14230-3 KWP2000 `0x18 0x00 0xFF 0x00` (strictly read-only).
    pub async fn read_kwp_dtcs(
        &mut self,
        target: CanId,
        rx: Option<CanId>,
    ) -> Result<Vec<UdsDtc>, AsyncScanError<B::Error>> {
        let mut dtcs = Vec::new();
        if let Some(resp) = self
            .send_read_only(target, rx, &[0x18, 0x00, 0xFF, 0x00])
            .await?
            && resp.len() >= 2
            && resp[0] == 0x58
        {
            for chunk in resp[2..].as_chunks::<3>().0 {
                dtcs.push(UdsDtc::new(
                    Dtc::from_be_bytes(chunk[0], chunk[1]),
                    0x00,
                    DtcStatusMask(chunk[2]),
                ));
            }
        }
        Ok(dtcs)
    }

    /// Read DTCs using the brand's primary OEM status mask from [`brand_protocol_profile`].
    pub async fn read_brand_masked_dtcs(
        &mut self,
        brand: Brand,
        target: CanId,
        rx: Option<CanId>,
    ) -> Result<Vec<UdsDtc>, AsyncScanError<B::Error>> {
        let profile = brand_protocol_profile(brand);
        let mut req_buf = [0u8; 4];
        let n =
            UdsReadRequest::ReadDtcByStatusMask(profile.uds_dtc_status_mask).encode(&mut req_buf);
        let mut dtcs = Vec::new();
        if let Some(resp) = self.send_read_only(target, rx, &req_buf[..n]).await?
            && resp.len() >= 3
            && resp[0] == 0x59
            && resp[1] == 0x02
        {
            for chunk in resp[3..].as_chunks::<4>().0 {
                dtcs.push(UdsDtc::from_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
        Ok(dtcs)
    }

    /// Read an ASCII identification DID (`0x22 <hi> <lo>`) and strip trailing/leading NUL/`0xFF` padding.
    pub async fn read_ascii_did(
        &mut self,
        addr: &EcuAddress,
        did_id: u16,
    ) -> Result<Option<String>, AsyncScanError<B::Error>> {
        let mut req_buf = [0u8; 4];
        let n = UdsReadRequest::ReadDataByIdentifier(did_id).encode(&mut req_buf);
        let [hi, lo] = did_id.to_be_bytes();
        if let Some(resp) = self.send_addressed_read_only(addr, &req_buf[..n]).await?
            && resp.len() > 3
            && resp[0] == 0x62
            && resp[1] == hi
            && resp[2] == lo
            && let Some(s) = sanitize_ascii_ident(&resp[3..])
        {
            return Ok(Some(s.to_string()));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::{
        future::{Future, poll_fn},
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };

    use canopy_proto::LinkConfig;

    use super::*;

    struct WakeCounter(AtomicUsize);

    impl WakeCounter {
        const fn new() -> Self {
            Self(AtomicUsize::new(0))
        }

        fn reset(&self) {
            self.0.store(0, Ordering::SeqCst);
        }

        fn wakes(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }

        fn waker(&'static self) -> Waker {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                RawWaker::new(ptr, &VTABLE)
            }
            unsafe fn wake_fn(ptr: *const ()) {
                unsafe {
                    (*(ptr as *const WakeCounter))
                        .0
                        .fetch_add(1, Ordering::SeqCst);
                }
            }
            unsafe fn drop_fn(_ptr: *const ()) {}
            static VTABLE: RawWakerVTable =
                RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
            unsafe {
                Waker::from_raw(RawWaker::new(
                    self as *const WakeCounter as *const (),
                    &VTABLE,
                ))
            }
        }
    }

    fn poll_to_completion<F: Future>(
        fut: F,
        counter: &'static WakeCounter,
    ) -> (F::Output, usize, usize) {
        counter.reset();
        let waker = counter.waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = core::pin::pin!(fut);
        let mut total = 0usize;
        let mut pending = 0usize;
        loop {
            total += 1;
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(val) => return (val, total, pending),
                Poll::Pending => {
                    pending += 1;
                    assert!(total < 10_000, "future stalled");
                }
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MockBusErr {
        NoResponse,
        Disconnected,
    }

    struct MockAsyncQuirkBus {
        session_open: bool,
        kwp_only: bool,
        kwp_00_only: bool,
        reject_ff_mask: bool,
        no_mode09: bool,
        no_uds_vin: bool,
        links_seen: Vec<LinkConfig>,
        ext_calls: Vec<(u16, u16, u8, u8, Vec<u8>)>,
        bus_calls: usize,
    }

    impl MockAsyncQuirkBus {
        fn new() -> Self {
            Self {
                session_open: false,
                kwp_only: false,
                kwp_00_only: false,
                reject_ff_mask: false,
                no_mode09: false,
                no_uds_vin: false,
                links_seen: Vec::new(),
                ext_calls: Vec::new(),
                bus_calls: 0,
            }
        }

        async fn yield_once() {
            let mut yielded = false;
            poll_fn(move |cx| {
                if !yielded {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        }

        fn handle(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
            match payload {
                [0x09, 0x02] => {
                    if self.no_mode09 {
                        None
                    } else {
                        let mut r = vec![0x49, 0x02, 0x01];
                        r.extend_from_slice(b"JTDBR32E120054321");
                        Some(r)
                    }
                }
                [0x01, 0x00] => {
                    // Support PID 0x05 (coolant, bit 27 = 0x08 in byte 0) and PID 0x0C (RPM, bit 20 = 0x10 in byte 1), continuation=0
                    Some(vec![0x41, 0x00, 0x08, 0x10, 0x00, 0x00])
                }
                [0x01, 0x05] => Some(vec![0x41, 0x05, 130]), // 90 C
                [0x01, 0x0C] => Some(vec![0x41, 0x0C, 0x0C, 0x80]), // 800 RPM
                [0x22, 0xF1, 0x90] => {
                    if self.no_uds_vin {
                        Some(vec![0x7F, 0x22, 0x31])
                    } else {
                        Some(b"\x62\xF1\x90\x00SJNFAAZE1U0123456\xFF".to_vec())
                    }
                }
                [0x21, 0x81] => Some(b"\x61\x81  1N4AZ1CP0JC300001\x00\xFF".to_vec()),
                [0x22, 0xF1, 0x87] => Some(b"\x62\xF1\x87\x0023710-5SH0A\xFF\xFF".to_vec()),
                [0x22, 0xF1, 0x89] => Some(b"\x62\xF1\x89SW-2.4.1  \x00".to_vec()),
                [0x22, 0xF1, 0x91] => Some(b"\x62\xF1\x91HW-REV3\xFF".to_vec()),
                [0x10, sub] => {
                    self.session_open = true;
                    Some(vec![0x50, *sub])
                }
                [0x19, 0x02, 0xFF] => {
                    if self.kwp_only {
                        Some(vec![0x7F, 0x19, 0x11])
                    } else if !self.session_open {
                        Some(vec![0x7F, 0x19, 0x7F])
                    } else if self.reject_ff_mask {
                        Some(vec![0x7F, 0x19, 0x12])
                    } else {
                        Some(vec![0x59, 0x02, 0xFF, 0x01, 0x23, 0x00, 0x09])
                    }
                }
                [0x19, 0x02, 0x0D] => Some(vec![0x59, 0x02, 0x0D, 0x04, 0x20, 0x00, 0x08]),
                [0x18, 0x02, 0xFF, 0x00] => {
                    if self.kwp_00_only {
                        Some(vec![0x7F, 0x18, 0x12])
                    } else {
                        Some(vec![0x58, 0x01, 0x12, 0x34, 0x08])
                    }
                }
                [0x18, 0x00, 0xFF, 0x00] => Some(vec![0x58, 0x01, 0x31, 0xE7, 0x09]),
                _ => None,
            }
        }
    }

    impl AsyncDiagnosticBus for MockAsyncQuirkBus {
        type Error = MockBusErr;

        async fn exchange_pdu(
            &mut self,
            _tx: CanId,
            _rx: Option<CanId>,
            payload: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Self::yield_once().await;
            self.bus_calls += 1;
            self.handle(payload).ok_or(MockBusErr::NoResponse)
        }

        async fn exchange_extended_pdu_asym(
            &mut self,
            tx: u16,
            rx: u16,
            tx_ext: u8,
            rx_ext: u8,
            payload: &[u8],
        ) -> Result<Option<Vec<u8>>, Self::Error> {
            Self::yield_once().await;
            self.bus_calls += 1;
            self.ext_calls
                .push((tx, rx, tx_ext, rx_ext, payload.to_vec()));
            Ok(self.handle(payload))
        }

        async fn set_link_config(&mut self, link: LinkConfig) -> Result<(), Self::Error> {
            Self::yield_once().await;
            self.links_seen.push(link);
            Ok(())
        }

        fn is_no_response_error(&self, err: &Self::Error) -> bool {
            matches!(err, MockBusErr::NoResponse)
        }
    }

    #[test]
    fn async_scanner_full_scan_handles_pids_padding_bus_switch_and_extended_addressing() {
        static WAKER: WakeCounter = WakeCounter::new();

        let mut bus = MockAsyncQuirkBus::new();
        bus.no_mode09 = true;
        bus.reject_ff_mask = true;

        let mut scanner = AsyncCanopyScanner::new(bus);
        let targets = [
            EcuTarget::from_address(
                "BCM",
                "Body",
                EcuAddress {
                    tx_id: CanId::Standard(0x726),
                    rx_id: CanId::Standard(0x72E),
                    addressing: AddressingMode::Normal,
                    link: LinkConfig::MS_CAN_125K,
                },
            ),
            EcuTarget::from_address(
                "MainBody",
                "Body",
                EcuAddress::toyota_gateway(0x750, 0x758, 0x40),
            ),
            EcuTarget::from_address("CAS", "Body", EcuAddress::bmw_gateway(0x40)),
        ];

        let (snap_res, _, pending) = poll_to_completion(
            scanner.scan_vehicle(Brand::Toyota, CanId::OBD_FUNCTIONAL_11, &targets),
            &WAKER,
        );
        let snap = snap_res.unwrap();
        assert!(pending > 10, "expected async Poll::Pending cycles");
        assert_eq!(WAKER.wakes(), pending);

        // VIN fell back from Mode 09 -> UDS F190 with NUL/0xFF stripped
        assert_eq!(snap.vin.as_deref(), Some("SJNFAAZE1U0123456"));
        // Mode 01 supported PIDs decoded (Coolant 90 C + RPM 800)
        assert_eq!(snap.live_pids.len(), 2);
        assert_eq!(snap.live_pids[0].pid, 0x05);
        assert_eq!(snap.live_pids[0].value, 90.0);
        assert_eq!(snap.live_pids[1].pid, 0x0C);
        assert_eq!(snap.live_pids[1].value, 800.0);

        // All 3 ECUs scanned with ASCII padding stripped + Toyota 0x0D OEM mask DTC fallback
        assert_eq!(snap.ecus.len(), 3);
        assert_eq!(snap.ecus[0].part_number.as_deref(), Some("23710-5SH0A"));
        assert_eq!(snap.ecus[0].sw_version.as_deref(), Some("SW-2.4.1"));
        assert_eq!(snap.ecus[0].hw_version.as_deref(), Some("HW-REV3"));
        assert_eq!(snap.ecus[0].dtcs.len(), 1);
        assert_eq!(snap.ecus[0].dtcs[0].base.to_be_bytes(), [0x04, 0x20]);

        // Bus switching saw MS-CAN 125k and HS-CAN 500k
        let inner = scanner.into_inner();
        assert!(inner.links_seen.contains(&LinkConfig::MS_CAN_125K));
        assert!(inner.links_seen.contains(&LinkConfig::STANDARD_HS_CAN_500K));
        // Extended addressing routed both Toyota symmetric (0x40->0x40) and BMW asymmetric (0x40->0xF1)
        assert!(
            inner
                .ext_calls
                .iter()
                .any(|c| c.0 == 0x750 && c.1 == 0x758 && c.2 == 0x40 && c.3 == 0x40)
        );
        assert!(
            inner
                .ext_calls
                .iter()
                .any(|c| c.0 == 0x6F1 && c.1 == 0x640 && c.2 == 0x40 && c.3 == 0xF1)
        );
    }

    #[test]
    fn async_scanner_nissan_kwp_18_00_and_kwp_vin_fallbacks() {
        static WAKER: WakeCounter = WakeCounter::new();

        let mut bus = MockAsyncQuirkBus::new();
        bus.no_mode09 = true;
        bus.no_uds_vin = true;
        bus.kwp_only = true;
        bus.kwp_00_only = true;

        let addr = EcuAddress::normal_11(0x745, 0x765);
        let targets = [EcuTarget::from_address("BCM", "Body", addr)];
        let mut scanner = AsyncCanopyScanner::new(bus);

        // VIN fallback: Mode 09 missing -> UDS F190 NRC -> Nissan KWP 21 81
        let (vin_res, _, _) = poll_to_completion(
            scanner.read_vin(Brand::Nissan, CanId::OBD_FUNCTIONAL_11, &targets),
            &WAKER,
        );
        assert_eq!(vin_res.unwrap().as_deref(), Some("1N4AZ1CP0JC300001"));

        // DTC fallback: UDS 19 02 FF (NRC 0x11) -> KWP 18 02 FF 00 (NRC 0x12) -> KWP 18 00 FF 00 (0x58)
        let (dtc_res, _, _) = poll_to_completion(scanner.scan_dtcs(Brand::Nissan, &addr), &WAKER);
        let dtcs = dtc_res.unwrap();
        assert_eq!(dtcs.len(), 1);
        assert_eq!(dtcs[0].base.to_be_bytes(), [0x31, 0xE7]);
        assert_eq!(dtcs[0].status.0, 0x09);
    }

    #[test]
    fn async_scanner_strictly_blocks_mutating_uds_before_bus_access() {
        static WAKER: WakeCounter = WakeCounter::new();

        let mut scanner = AsyncCanopyScanner::new(MockAsyncQuirkBus::new());
        let addr = EcuAddress::normal_11(0x7E0, 0x7E8);
        let forbidden: &[&[u8]] = &[
            &[0x14, 0xFF, 0xFF, 0xFF], // ClearDiagnosticInformation
            &[0x2E, 0xF1, 0x90, 0x41], // WriteDataByIdentifier
            &[0x3B, 0x18, 0x01],       // KWP WriteDataByLocalIdentifier
            &[0x11, 0x01],             // ECUReset
            &[0x31, 0x01, 0x02, 0x03], // RoutineControl
            &[0x04],                   // OBD Clear DTCs
        ];

        for pdu in forbidden {
            let (r1, _, _) = poll_to_completion(
                scanner.send_read_only(CanId::Standard(0x7E0), Some(CanId::Standard(0x7E8)), pdu),
                &WAKER,
            );
            assert!(matches!(r1, Err(AsyncScanError::ReadOnlyBlocked(_))));

            let (r2, _, _) =
                poll_to_completion(scanner.send_addressed_read_only(&addr, pdu), &WAKER);
            assert!(matches!(r2, Err(AsyncScanError::ReadOnlyBlocked(_))));
        }

        // Zero calls ever reached the underlying transport!
        assert_eq!(scanner.bus().bus_calls, 0);
        assert!(scanner.bus().links_seen.is_empty());
    }

    #[test]
    fn async_scanner_propagates_fatal_transport_errors() {
        static WAKER: WakeCounter = WakeCounter::new();

        struct DisconnectedBus;
        impl AsyncDiagnosticBus for DisconnectedBus {
            type Error = MockBusErr;
            async fn exchange_pdu(
                &mut self,
                _tx: CanId,
                _rx: Option<CanId>,
                _payload: &[u8],
            ) -> Result<Vec<u8>, Self::Error> {
                Err(MockBusErr::Disconnected)
            }
            fn is_no_response_error(&self, err: &Self::Error) -> bool {
                matches!(err, MockBusErr::NoResponse)
            }
        }

        let mut scanner = AsyncCanopyScanner::new(DisconnectedBus);
        let (res, _, _) = poll_to_completion(
            scanner.send_read_only(
                CanId::Standard(0x7E0),
                Some(CanId::Standard(0x7E8)),
                &[0x22, 0xF1, 0x90],
            ),
            &WAKER,
        );
        assert_eq!(
            res,
            Err(AsyncScanError::Transport(MockBusErr::Disconnected))
        );
    }
}
