//! End-to-end async integration tests for CANopy's `#![no_std]` async stack.
//!
//! Uses a minimal manual `Waker` poller (`core::task` only — zero Tokio/std runtime) that
//! explicitly verifies `Poll::Pending` -> wakeup -> `Poll::Ready` across:
//! - Fragmented `AsyncByteStream` reads/writes (`AsyncElm327Client`)
//! - `AsyncIsoTp` multi-frame transfers over `AsyncVehicleEmulatorBus` (`AsyncCanBus`)
//! - `AsyncBleGattElm327` full ATT/GATT discovery & 20-byte notification chunking across
//!   Carista `0xFFF0`/`0xFFF1`/`0xFFF2`, OBDLink `0x18F0`/`0x2AF0`/`0x2AF1`, and HM-10 `0xFFE1`
//! - `poll_garage_signals` per-cycle PDU deduplication (Leaf ZE1 `79B->7BB 21 01` 6 signals = 1 PDU)
//! - `read_comfort_all` & `apply_comfort_setting` (parked safety gate, `0x10` session, `0x3B` write,
//!   commit PDU, `0x21` verify, and Toyota Prius+ `A8 03` RMW + extended ISO-TP `0x750:40`)

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use canopy_adapters::{
    AsyncBleGattElm327, AsyncBleGattStream, AsyncComfortError, AsyncElm327Client, AsyncElm327Error,
    AsyncVehicleEmulatorBus, AsyncVirtualElm327Stream, BleElm327Profile, BleGattError,
    BleGattHandles, GaragePollOptions, LengthPrefixedAttDatagram, VirtualElm327,
    apply_comfort_setting, apply_comfort_setting_by_name, async_ble_gatt::att, poll_garage_signals,
    poll_garage_signals_slice, read_comfort_all,
};
use canopy_db::{
    FormulaKind, FormulaRecord, GarageSignalSpec, GarageVehicle, SignalRequest,
    lookup_comfort_setting,
};
use canopy_emu::{EmulatorMode, build_brand_vehicle};
use canopy_proto::{AsyncByteStream, AsyncDatagram, AsyncDiagnosticBus, AsyncIsoTp, Brand, CanId};

// =============================================================================
// Minimal manual Waker poller (verifies explicit Poll::Pending -> wake -> Ready)
// =============================================================================

struct CountingWaker(AtomicUsize);

impl CountingWaker {
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn wakes(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    fn reset(&self) {
        self.0.store(0, Ordering::SeqCst);
    }

    fn waker(&'static self) -> Waker {
        unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
            RawWaker::new(ptr, &VTABLE)
        }
        unsafe fn wake_fn(ptr: *const ()) {
            unsafe {
                (*(ptr as *const CountingWaker))
                    .0
                    .fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe fn drop_fn(_ptr: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
        unsafe {
            Waker::from_raw(RawWaker::new(
                self as *const CountingWaker as *const (),
                &VTABLE,
            ))
        }
    }
}

/// Drive `fut` to completion with a counting `Waker`, returning `(output, total_polls, pending_polls)`.
fn poll_with_stats<F: Future>(
    fut: F,
    counter: &'static CountingWaker,
) -> (F::Output, usize, usize) {
    counter.reset();
    let waker = counter.waker();
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    let mut total_polls = 0usize;
    let mut pending_polls = 0usize;
    loop {
        total_polls += 1;
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return (out, total_polls, pending_polls),
            Poll::Pending => {
                pending_polls += 1;
                assert!(
                    total_polls < 100_000,
                    "future stalled after {total_polls} polls"
                );
            }
        }
    }
}

// =============================================================================
// Mock BLE GATT Peripheral (real ATT wire protocol + VirtualElm327 backend)
// =============================================================================

struct MockBleGattPeripheral {
    profile: BleElm327Profile,
    server_mtu: u16,
    write_without_response: bool,
    notify_enabled: bool,
    elm: VirtualElm327,
    cmd_buf: Vec<u8>,
    rx_pdus: VecDeque<Vec<u8>>,
    pending_per_op: usize,
    pending_rem: usize,
}

impl MockBleGattPeripheral {
    fn new(
        profile: BleElm327Profile,
        brand: Brand,
        server_mtu: u16,
        write_without_response: bool,
        pending_per_op: usize,
    ) -> Self {
        let emu = build_brand_vehicle(brand).with_mode(EmulatorMode::OracleFullActions);
        Self {
            profile,
            server_mtu,
            write_without_response,
            notify_enabled: false,
            elm: VirtualElm327::new(emu),
            cmd_buf: Vec::new(),
            rx_pdus: VecDeque::new(),
            pending_per_op,
            pending_rem: pending_per_op,
        }
    }

    const SVC_START: u16 = 0x0010;
    const SVC_END: u16 = 0x0018;
    const NTF_DECL: u16 = 0x0011;
    const NTF_VAL: u16 = 0x0012;
    const NTF_CCCD: u16 = 0x0013;
    const WR_DECL: u16 = 0x0014;
    const WR_VAL: u16 = 0x0015;

    fn write_handle(&self) -> u16 {
        if self.profile == BleElm327Profile::Hm10Ffe0 {
            Self::NTF_VAL
        } else {
            Self::WR_VAL
        }
    }

    fn handle_att_request(&mut self, pkt: &[u8]) {
        if pkt.is_empty() {
            return;
        }
        match pkt[0] {
            att::OP_EXCHANGE_MTU_REQ if pkt.len() >= 3 => {
                let [lo, hi] = self.server_mtu.to_le_bytes();
                self.rx_pdus
                    .push_back(vec![att::OP_EXCHANGE_MTU_RSP, lo, hi]);
            }
            att::OP_READ_BY_GROUP_TYPE_REQ if pkt.len() >= 7 => {
                let start = u16::from_le_bytes([pkt[1], pkt[2]]);
                if start <= Self::SVC_START {
                    let mut rsp = vec![att::OP_READ_BY_GROUP_TYPE_RSP, 6];
                    rsp.extend_from_slice(&Self::SVC_START.to_le_bytes());
                    rsp.extend_from_slice(&Self::SVC_END.to_le_bytes());
                    rsp.extend_from_slice(&self.profile.service_uuid().to_le_bytes());
                    self.rx_pdus.push_back(rsp);
                } else {
                    self.push_att_error(
                        att::OP_READ_BY_GROUP_TYPE_REQ,
                        start,
                        att::ERR_ATTRIBUTE_NOT_FOUND,
                    );
                }
            }
            att::OP_READ_BY_TYPE_REQ if pkt.len() >= 7 => {
                let start = u16::from_le_bytes([pkt[1], pkt[2]]);
                if self.profile == BleElm327Profile::Hm10Ffe0 {
                    if start <= Self::NTF_DECL {
                        let wprop = if self.write_without_response {
                            att::PROP_WRITE_NO_RSP | att::PROP_WRITE
                        } else {
                            att::PROP_WRITE
                        };
                        let mut rsp = vec![att::OP_READ_BY_TYPE_RSP, 7];
                        rsp.extend_from_slice(&Self::NTF_DECL.to_le_bytes());
                        rsp.push(att::PROP_NOTIFY | wprop);
                        rsp.extend_from_slice(&Self::NTF_VAL.to_le_bytes());
                        rsp.extend_from_slice(&self.profile.notify_uuid().to_le_bytes());
                        self.rx_pdus.push_back(rsp);
                    } else {
                        self.push_att_error(
                            att::OP_READ_BY_TYPE_REQ,
                            start,
                            att::ERR_ATTRIBUTE_NOT_FOUND,
                        );
                    }
                } else if start <= Self::NTF_DECL {
                    let mut rsp = vec![att::OP_READ_BY_TYPE_RSP, 7];
                    rsp.extend_from_slice(&Self::NTF_DECL.to_le_bytes());
                    rsp.push(att::PROP_NOTIFY);
                    rsp.extend_from_slice(&Self::NTF_VAL.to_le_bytes());
                    rsp.extend_from_slice(&self.profile.notify_uuid().to_le_bytes());
                    self.rx_pdus.push_back(rsp);
                } else if start <= Self::WR_DECL {
                    let wprop = if self.write_without_response {
                        att::PROP_WRITE_NO_RSP | att::PROP_WRITE
                    } else {
                        att::PROP_WRITE
                    };
                    let mut rsp = vec![att::OP_READ_BY_TYPE_RSP, 7];
                    rsp.extend_from_slice(&Self::WR_DECL.to_le_bytes());
                    rsp.push(wprop);
                    rsp.extend_from_slice(&Self::WR_VAL.to_le_bytes());
                    rsp.extend_from_slice(&self.profile.write_uuid().to_le_bytes());
                    self.rx_pdus.push_back(rsp);
                } else {
                    self.push_att_error(
                        att::OP_READ_BY_TYPE_REQ,
                        start,
                        att::ERR_ATTRIBUTE_NOT_FOUND,
                    );
                }
            }
            att::OP_FIND_INFO_REQ if pkt.len() >= 5 => {
                let start = u16::from_le_bytes([pkt[1], pkt[2]]);
                if start <= Self::NTF_CCCD {
                    let mut rsp = vec![att::OP_FIND_INFO_RSP, 0x01];
                    rsp.extend_from_slice(&Self::NTF_CCCD.to_le_bytes());
                    rsp.extend_from_slice(&att::UUID_CCCD.to_le_bytes());
                    self.rx_pdus.push_back(rsp);
                } else {
                    self.push_att_error(att::OP_FIND_INFO_REQ, start, att::ERR_ATTRIBUTE_NOT_FOUND);
                }
            }
            att::OP_WRITE_REQ if pkt.len() >= 3 => {
                let handle = u16::from_le_bytes([pkt[1], pkt[2]]);
                let val = &pkt[3..];
                if handle == Self::NTF_CCCD && val.len() >= 2 {
                    self.notify_enabled = (val[0] & 0x01) != 0;
                    self.rx_pdus.push_back(vec![att::OP_WRITE_RSP]);
                } else if handle == self.write_handle() {
                    // Deliberately emit notifications BEFORE the Write Response on HM-10 write-req
                    // to verify AsyncBleGattStream buffers interleaved notifications cleanly!
                    self.feed_elm_bytes(val);
                    self.rx_pdus.push_back(vec![att::OP_WRITE_RSP]);
                } else {
                    self.push_att_error(att::OP_WRITE_REQ, handle, att::ERR_ATTRIBUTE_NOT_FOUND);
                }
            }
            att::OP_WRITE_CMD if pkt.len() >= 3 => {
                let handle = u16::from_le_bytes([pkt[1], pkt[2]]);
                if handle == self.write_handle() {
                    self.feed_elm_bytes(&pkt[3..]);
                }
            }
            _ => {}
        }
    }

    fn feed_elm_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == b'\r' || b == b'\n' {
                if self.cmd_buf.is_empty() && b == b'\n' {
                    continue;
                }
                let cmd = String::from_utf8_lossy(&self.cmd_buf).into_owned();
                self.cmd_buf.clear();
                let resp = self.elm.handle_line(&cmd);
                if self.notify_enabled {
                    let chunk_cap = (self.server_mtu as usize).saturating_sub(3).max(20);
                    for chunk in resp.as_bytes().chunks(chunk_cap) {
                        let mut ntf = Vec::with_capacity(3 + chunk.len());
                        ntf.push(att::OP_HANDLE_VALUE_NTF);
                        ntf.extend_from_slice(&Self::NTF_VAL.to_le_bytes());
                        ntf.extend_from_slice(chunk);
                        self.rx_pdus.push_back(ntf);
                    }
                }
            } else {
                self.cmd_buf.push(b);
            }
        }
    }

    fn push_att_error(&mut self, req_op: u8, handle: u16, code: u8) {
        let [lo, hi] = handle.to_le_bytes();
        self.rx_pdus
            .push_back(vec![att::OP_ERROR_RSP, req_op, lo, hi, code]);
    }
}

impl AsyncDatagram for MockBleGattPeripheral {
    type Error = core::convert::Infallible;

    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pkt: &[u8],
    ) -> Poll<Result<(), Self::Error>> {
        if self.pending_rem > 0 {
            self.pending_rem -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending_rem = self.pending_per_op;
        self.handle_att_request(pkt);
        Poll::Ready(Ok(()))
    }

    fn poll_recv(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        if self.pending_rem > 0 {
            self.pending_rem -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending_rem = self.pending_per_op;
        if let Some(pkt) = self.rx_pdus.pop_front() {
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Poll::Ready(Ok(n))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Wraps `MockBleGattPeripheral` into a fragmented 2-byte length-prefixed `AsyncByteStream`
/// to test `LengthPrefixedAttDatagram<S>` end-to-end!
struct FramedAttByteStream {
    peripheral: MockBleGattPeripheral,
    tx_acc: Vec<u8>,
    rx_bytes: VecDeque<u8>,
    max_chunk: usize,
    pending_toggle: bool,
}

impl FramedAttByteStream {
    fn new(peripheral: MockBleGattPeripheral, max_chunk: usize) -> Self {
        Self {
            peripheral,
            tx_acc: Vec::new(),
            rx_bytes: VecDeque::new(),
            max_chunk: max_chunk.max(1),
            pending_toggle: false,
        }
    }

    fn drain_peripheral_pdus(&mut self) {
        while let Some(pkt) = self.peripheral.rx_pdus.pop_front() {
            self.rx_bytes.extend((pkt.len() as u16).to_le_bytes());
            self.rx_bytes.extend(pkt);
        }
    }
}

impl AsyncByteStream for FramedAttByteStream {
    type Error = core::convert::Infallible;

    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        self.drain_peripheral_pdus();
        self.pending_toggle = !self.pending_toggle;
        if self.pending_toggle || self.rx_bytes.is_empty() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = buf.len().min(self.max_chunk).min(self.rx_bytes.len());
        for b in &mut buf[..n] {
            *b = self.rx_bytes.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>> {
        self.pending_toggle = !self.pending_toggle;
        if self.pending_toggle {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let accept = buf.len().min(self.max_chunk);
        self.tx_acc.extend_from_slice(&buf[..accept]);
        while self.tx_acc.len() >= 2 {
            let len = u16::from_le_bytes([self.tx_acc[0], self.tx_acc[1]]) as usize;
            if self.tx_acc.len() < 2 + len {
                break;
            }
            let pdu: Vec<u8> = self.tx_acc.drain(..2 + len).skip(2).collect();
            self.peripheral.handle_att_request(&pdu);
            self.drain_peripheral_pdus();
        }
        Poll::Ready(Ok(accept))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

// =============================================================================
// Tests
// =============================================================================

#[test]
fn async_elm327_fragmented_1byte_stream_nissan_leaf_2101_and_jlr_451b_ccf() {
    static WAKER: CountingWaker = CountingWaker::new();

    // 1. Nissan Leaf ZE1: 1-byte read chunks, 3-byte write chunks, Poll::Pending before every I/O!
    let leaf_emu = build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::StrictReadOnly);
    let stream = AsyncVirtualElm327Stream::new(VirtualElm327::new(leaf_emu))
        .with_max_read_chunk(1)
        .with_max_write_chunk(3)
        .with_pending_per_io(1);

    let (client_res, polls, pending) = poll_with_stats(AsyncElm327Client::init(stream), &WAKER);
    let mut client = client_res.unwrap();
    assert!(
        pending > 50,
        "expected many Poll::Pending yields on 1-byte fragmented stream"
    );
    assert_eq!(WAKER.wakes(), pending);
    assert!(polls > pending);

    // Query Leaf ZE1 LBC 0x79B -> 0x7BB 21 01 (non-standard +0x20 offset requiring ATFCSH79B/ATFCSD300014/ATFCSM1!)
    let (pdu_res, _, pdu_pending) = poll_with_stats(
        client.exchange_pdu(
            CanId::Standard(0x79B),
            Some(CanId::Standard(0x7BB)),
            &[0x21, 0x01],
        ),
        &WAKER,
    );
    let pdu = pdu_res.unwrap();
    assert!(pdu_pending > 20);
    assert_eq!(&pdu[0..2], &[0x61, 0x01]);
    assert!(
        pdu.len() >= 32,
        "expected full Leaf ZE1 Group-1 LBC block, got {}",
        pdu.len()
    );

    // Verify AT flow-control commands were actually emitted to the ELM327 adapter
    let raw_cmds: Vec<&str> = client
        .stream()
        .elm()
        .elm_log
        .iter()
        .map(|e| e.command.as_str())
        .collect();
    assert!(raw_cmds.contains(&"ATSH79B"));
    assert!(raw_cmds.contains(&"ATCRA7BB"));
    assert!(raw_cmds.contains(&"ATFCSH79B"));
    assert!(raw_cmds.contains(&"ATFCSD300014"));
    assert!(raw_cmds.contains(&"ATFCSM1"));

    // 2. JLR Discovery 4 (LR4): 451-byte multi-frame CCF read (22 E3 0E) over fragmented stream!
    let jlr_emu = build_brand_vehicle(Brand::Jlr).with_mode(EmulatorMode::StrictReadOnly);
    let jlr_stream = AsyncVirtualElm327Stream::new(VirtualElm327::new(jlr_emu))
        .with_max_read_chunk(7)
        .with_pending_per_io(1);
    let (jlr_client, _, _) = poll_with_stats(AsyncElm327Client::init(jlr_stream), &WAKER);
    let mut jlr_client = jlr_client.unwrap();
    let (ccf_res, _, ccf_pending) = poll_with_stats(
        jlr_client.exchange_pdu(
            CanId::Standard(0x726),
            Some(CanId::Standard(0x72E)),
            &[0x22, 0xE3, 0x0E],
        ),
        &WAKER,
    );
    let ccf = ccf_res.unwrap();
    assert!(ccf_pending > 10);
    assert_eq!(&ccf[0..3], &[0x62, 0xE3, 0x0E]);
    assert_eq!(ccf.len(), 3 + 448);
}

#[test]
fn async_isotp_over_emulator_can_bus_multiframe_leaf_ze1() {
    static WAKER: CountingWaker = CountingWaker::new();

    let emu = build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::StrictReadOnly);
    let can_bus = AsyncVehicleEmulatorBus::new(emu).with_pending_polls(2);
    let mut iso = AsyncIsoTp::<_, _, 4096>::new(can_bus);

    let (res, _, pending) = poll_with_stats(
        iso.exchange_pdu(
            CanId::Standard(0x79B),
            Some(CanId::Standard(0x7BB)),
            &[0x21, 0x01],
        ),
        &WAKER,
    );
    let pdu = res.unwrap();
    assert!(pending >= 8, "expected Poll::Pending on TX + FF + FC + CFs");
    assert_eq!(WAKER.wakes(), pending);
    assert_eq!(&pdu[0..2], &[0x61, 0x01]);
    assert!(pdu.len() >= 32);
}

#[test]
fn async_ble_gatt_elm327_discovers_all_three_profiles_and_polls_leaf_ze1() {
    static WAKER: CountingWaker = CountingWaker::new();

    // Test all 3 profiles: Carista FFF0 (23B default MTU!), OBDLink 18F0 (185B MTU),
    // and HM-10 FFE0/FFE1 (write-with-response 0x12/0x13 + interleaved notifications!).
    let cases = [
        (BleElm327Profile::CaristaFff0, 23u16, true),
        (BleElm327Profile::ObdLink18f0, 185u16, true),
        (BleElm327Profile::Hm10Ffe0, 23u16, false),
    ];

    for (expected_profile, server_mtu, write_no_rsp) in cases {
        let periph = MockBleGattPeripheral::new(
            expected_profile,
            Brand::Nissan,
            server_mtu,
            write_no_rsp,
            1,
        );
        let (ble_res, _, init_pending) =
            poll_with_stats(AsyncBleGattElm327::connect_and_init(periph), &WAKER);
        let mut ble = ble_res.unwrap();
        assert!(init_pending > 10);
        assert_eq!(WAKER.wakes(), init_pending);
        assert_eq!(ble.profile(), expected_profile);
        assert_eq!(ble.mtu(), server_mtu);
        assert_eq!(ble.handles().write_without_response, write_no_rsp);
        assert!(ble.handles().cccd_handle.is_some());

        // Exchange Leaf ZE1 LBC multi-frame 21 01 over BLE GATT notifications!
        let (pdu_res, _, exch_pending) = poll_with_stats(
            ble.exchange_pdu(
                CanId::Standard(0x79B),
                Some(CanId::Standard(0x7BB)),
                &[0x21, 0x01],
            ),
            &WAKER,
        );
        let pdu = pdu_res.unwrap();
        assert!(exch_pending > 5);
        assert_eq!(&pdu[0..2], &[0x61, 0x01]);
        assert!(pdu.len() >= 32);
    }

    // Also verify LengthPrefixedAttDatagram over a fragmented 3-byte AsyncByteStream!
    let periph =
        MockBleGattPeripheral::new(BleElm327Profile::CaristaFff0, Brand::Nissan, 23, true, 0);
    let raw_stream = FramedAttByteStream::new(periph, 3);
    let dgram = LengthPrefixedAttDatagram::new(raw_stream);
    let (ble_res, _, pending) =
        poll_with_stats(AsyncBleGattElm327::connect_and_init(dgram), &WAKER);
    let mut ble = ble_res.unwrap();
    assert!(pending > 20);
    assert_eq!(ble.profile(), BleElm327Profile::CaristaFff0);

    let (pdu_res, _, _) = poll_with_stats(
        ble.exchange_pdu(
            CanId::Standard(0x79B),
            Some(CanId::Standard(0x7BB)),
            &[0x21, 0x01],
        ),
        &WAKER,
    );
    assert_eq!(&pdu_res.unwrap()[0..2], &[0x61, 0x01]);
}

#[test]
fn async_poll_garage_signals_deduplicates_leaf_ze1_2101_and_all_three_garage_vehicles() {
    static WAKER: CountingWaker = CountingWaker::new();

    // 1. Explicit 6-signal Leaf ZE1 `79B -> 7BB 21 01` slice MUST issue strictly 1 PDU!
    const fn f_u16(off: u8, num: i32, den: i32) -> FormulaRecord {
        FormulaRecord {
            kind: FormulaKind::LinearU16Be,
            byte_offset: off,
            bit_shift: 0,
            bit_mask: 0xFF,
            scale_num: num,
            scale_den: den,
            offset_milli: 0,
        }
    }
    const fn f_u24(off: u8, num: i32, den: i32) -> FormulaRecord {
        FormulaRecord {
            kind: FormulaKind::LinearU24Be,
            byte_offset: off,
            bit_shift: 0,
            bit_mask: 0xFF,
            scale_num: num,
            scale_den: den,
            offset_milli: 0,
        }
    }
    let six_signals = [
        GarageSignalSpec {
            vehicle: GarageVehicle::LeafZe1,
            ecu_name: "LBC",
            tx_id: 0x79B,
            rx_id: 0x7BB,
            request: SignalRequest::KwpLocal(0x01),
            key: "lbc_current_1",
            label: "HV Current 1",
            unit: "A",
            formula: f_u16(2, 1, 1024),
        },
        GarageSignalSpec {
            vehicle: GarageVehicle::LeafZe1,
            ecu_name: "LBC",
            tx_id: 0x79B,
            rx_id: 0x7BB,
            request: SignalRequest::KwpLocal(0x01),
            key: "lbc_current_2",
            label: "HV Current 2",
            unit: "A",
            formula: f_u16(8, 1, 1024),
        },
        GarageSignalSpec {
            vehicle: GarageVehicle::LeafZe1,
            ecu_name: "LBC",
            tx_id: 0x79B,
            rx_id: 0x7BB,
            request: SignalRequest::KwpLocal(0x01),
            key: "lbc_pack_v",
            label: "LBC Group-1 Pack Voltage",
            unit: "V",
            formula: f_u16(18, 1, 100),
        },
        GarageSignalSpec {
            vehicle: GarageVehicle::LeafZe1,
            ecu_name: "LBC",
            tx_id: 0x79B,
            rx_id: 0x7BB,
            request: SignalRequest::KwpLocal(0x01),
            key: "hv_hx_pct",
            label: "Battery Conductance Health (Hx)",
            unit: "%",
            formula: f_u16(28, 1, 100),
        },
        GarageSignalSpec {
            vehicle: GarageVehicle::LeafZe1,
            ecu_name: "LBC",
            tx_id: 0x79B,
            rx_id: 0x7BB,
            request: SignalRequest::KwpLocal(0x01),
            key: "hv_soc_pct",
            label: "HV Battery SOC",
            unit: "%",
            formula: f_u24(30, 1, 10_000),
        },
        GarageSignalSpec {
            vehicle: GarageVehicle::LeafZe1,
            ecu_name: "LBC",
            tx_id: 0x79B,
            rx_id: 0x7BB,
            request: SignalRequest::KwpLocal(0x01),
            key: "hv_ahr",
            label: "HV Battery Capacity",
            unit: "Ah",
            formula: f_u24(34, 1, 10_000),
        },
    ];

    let emu = build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::StrictReadOnly);
    let mut bus = AsyncVehicleEmulatorBus::new(emu).with_pending_polls(2);

    let (report_res, _, pending) = poll_with_stats(
        poll_garage_signals_slice(
            &mut bus,
            GarageVehicle::LeafZe1,
            &six_signals,
            GaragePollOptions::strict(),
        ),
        &WAKER,
    );
    let report = report_res.unwrap();
    assert_eq!(pending, 2, "only 1 PDU exchange with 2 pending polls");
    assert_eq!(WAKER.wakes(), 2);
    assert_eq!(report.readings.len(), 6);
    assert_eq!(report.pdu_exchanges, 1, "all 6 signals must share 1 PDU");
    assert_eq!(bus.exchange_count(), 1);
    assert_eq!(report.failed_signals, 0);

    // 2. Full garage poll across all 3 vehicles (Leaf ZE1, Prius+, LR4) with strict deduplication!
    for &vehicle in GarageVehicle::ALL {
        let v_emu = build_brand_vehicle(vehicle.brand()).with_mode(EmulatorMode::StrictReadOnly);
        let mut v_bus = AsyncVehicleEmulatorBus::new(v_emu).with_pending_polls(1);
        let (rep_res, _, v_pending) =
            poll_with_stats(poll_garage_signals(&mut v_bus, vehicle), &WAKER);
        let rep = rep_res.unwrap();
        assert_eq!(
            rep.failed_signals, 0,
            "vehicle {:?} had failed signals",
            vehicle
        );
        assert!(
            rep.readings.len() > rep.pdu_exchanges,
            "expected deduplication for {:?}",
            vehicle
        );
        assert_eq!(v_bus.exchange_count(), rep.pdu_exchanges);
        assert_eq!(v_pending, rep.pdu_exchanges);
    }

    // 3. Full Leaf ZE1 garage poll over fragmented AsyncElm327Client!
    let elm_emu = build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::StrictReadOnly);
    let elm_stream = AsyncVirtualElm327Stream::new(VirtualElm327::new(elm_emu))
        .with_max_read_chunk(5)
        .with_pending_per_io(1);
    let (elm_client, _, _) = poll_with_stats(AsyncElm327Client::init(elm_stream), &WAKER);
    let mut elm_client = elm_client.unwrap();
    let (elm_rep_res, _, elm_pending) = poll_with_stats(
        poll_garage_signals(&mut elm_client, GarageVehicle::LeafZe1),
        &WAKER,
    );
    let elm_rep = elm_rep_res.unwrap();
    assert!(elm_pending > 50);
    assert_eq!(elm_rep.failed_signals, 0);
    assert!(elm_rep.readings.iter().any(|r| r.key == "lbc_pack_v"));
    assert!(elm_rep.readings.iter().any(|r| r.key == "hv_hx_pct"));
}

#[test]
fn async_comfort_read_apply_verify_and_parked_safety_abort() {
    static WAKER: CountingWaker = CountingWaker::new();

    // 1. Nissan Leaf ZE1: read_comfort_all + apply_comfort_setting + verify!
    let emu = build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::OracleFullActions);
    let mut bus = AsyncVehicleEmulatorBus::new(emu).with_pending_polls(1);

    let (all_res, _, read_pending) =
        poll_with_stats(read_comfort_all(&mut bus, GarageVehicle::LeafZe1), &WAKER);
    let all = all_res.unwrap();
    assert!(read_pending > 0);
    assert_eq!(WAKER.wakes(), read_pending);
    // BCM 21 01 is shared across ~25+ BCM settings: total bus reads must be tiny (deduplicated!).
    let read_exchanges = bus.exchange_count();
    assert!(
        read_exchanges <= 4,
        "expected deduplicated comfort block reads, got {read_exchanges}"
    );
    let sel_before = all
        .iter()
        .find(|r| r.spec.key == "selective-unlock")
        .unwrap();
    assert!(sel_before.mode.is_some());

    // Flip selective-unlock to the opposite mode via apply_comfort_setting!
    let target_slug = if sel_before.mode.unwrap().slug == "on" {
        "off"
    } else {
        "on"
    };
    let (apply_res, _, apply_pending) = poll_with_stats(
        apply_comfort_setting_by_name(
            &mut bus,
            GarageVehicle::LeafZe1,
            "selective-unlock",
            target_slug,
        ),
        &WAKER,
    );
    let applied = apply_res.unwrap();
    assert!(apply_pending >= 8);
    assert!(applied.verified);
    assert_eq!(applied.target_mode.slug, target_slug);
    assert_eq!(applied.after_mode.unwrap().slug, target_slug);
    assert_eq!(applied.safety.mode, "leaf-ze1");

    // Also test a Leaf ZE1 Sonar setting with `commit_pdu = Some([0x3B, 0x01, 0x01])`!
    let sonar_spec =
        lookup_comfort_setting(GarageVehicle::LeafZe1, "sonar-front-distance").unwrap();
    assert_eq!(sonar_spec.commit_pdu, Some([0x3B, 0x01, 0x01]));
    let trace_before = bus.emulator().traces.len();
    let sonar_mode = sonar_spec.find_mode("near").unwrap();
    let (sonar_res, _, _) = poll_with_stats(
        apply_comfort_setting(&mut bus, sonar_spec, sonar_mode),
        &WAKER,
    );
    let sonar_applied = sonar_res.unwrap();
    assert!(sonar_applied.verified);
    let sent_commit = bus.emulator().traces[trace_before..]
        .iter()
        .any(|t| t.request_bytes == [0x3B, 0x01, 0x01]);
    assert!(
        sent_commit,
        "expected Sonar commit PDU 3B 01 01 to be transmitted"
    );

    // 2. Parked safety abort tests: moving speed (> 2 km/h), Drive gear, and 12V brownout (< 11.0 V)
    let mut moving_emu =
        build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::OracleFullActions);
    moving_emu
        .ecus
        .iter_mut()
        .find(|e| e.cfg.request_id == CanId::Standard(0x797))
        .unwrap()
        .dids
        .insert(0x121A, 1500u16.to_be_bytes().to_vec()); // 15.00 km/h
    let mut moving_bus = AsyncVehicleEmulatorBus::new(moving_emu).with_pending_polls(1);
    let (abort_res, _, _) = poll_with_stats(
        apply_comfort_setting_by_name(
            &mut moving_bus,
            GarageVehicle::LeafZe1,
            "selective-unlock",
            "off",
        ),
        &WAKER,
    );
    assert!(
        matches!(abort_res, Err(AsyncComfortError::SafetyAbort(ref msg)) if msg.contains("moving")),
        "expected SafetyAbort when moving, got {abort_res:?}"
    );
    // Confirm NO 0x3B write frame was ever sent to BCM!
    assert!(
        !moving_bus
            .emulator()
            .traces
            .iter()
            .any(|t| t.request_bytes.first() == Some(&0x3B))
    );

    // Active Drive gear (0x1156 = 0x04) must also abort before writing
    let mut drive_emu =
        build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::OracleFullActions);
    drive_emu
        .ecus
        .iter_mut()
        .find(|e| e.cfg.request_id == CanId::Standard(0x797))
        .unwrap()
        .dids
        .insert(0x1156, vec![0x04]);
    let mut drive_bus = AsyncVehicleEmulatorBus::new(drive_emu);
    let (drive_abort, _, _) = poll_with_stats(
        apply_comfort_setting_by_name(
            &mut drive_bus,
            GarageVehicle::LeafZe1,
            "selective-unlock",
            "off",
        ),
        &WAKER,
    );
    assert!(
        matches!(drive_abort, Err(AsyncComfortError::SafetyAbort(ref msg)) if msg.contains("Park")),
        "expected SafetyAbort in Drive gear, got {drive_abort:?}"
    );

    // Critical 12V brownout (10.4 V = 130 / 12.5) must also abort before writing
    let mut brownout_emu =
        build_brand_vehicle(Brand::Nissan).with_mode(EmulatorMode::OracleFullActions);
    brownout_emu
        .ecus
        .iter_mut()
        .find(|e| e.cfg.request_id == CanId::Standard(0x797))
        .unwrap()
        .dids
        .insert(0x1103, vec![130]);
    let mut brownout_bus = AsyncVehicleEmulatorBus::new(brownout_emu);
    let (brownout_abort, _, _) = poll_with_stats(
        apply_comfort_setting_by_name(
            &mut brownout_bus,
            GarageVehicle::LeafZe1,
            "selective-unlock",
            "off",
        ),
        &WAKER,
    );
    assert!(
        matches!(brownout_abort, Err(AsyncComfortError::SafetyAbort(ref msg)) if msg.contains("12V")),
        "expected SafetyAbort on 12V brownout, got {brownout_abort:?}"
    );

    // 3. Toyota Prius+ A8 03 RMW (standard 0x7C4 AC + extended ISO-TP 0x750:40 Main Body)
    //    executed end-to-end over fragmented AsyncElm327Client!
    let prius_emu = build_brand_vehicle(Brand::Toyota).with_mode(EmulatorMode::OracleFullActions);
    let prius_stream = AsyncVirtualElm327Stream::new(VirtualElm327::new(prius_emu))
        .with_max_read_chunk(6)
        .with_pending_per_io(1);
    let (prius_client, _, _) = poll_with_stats(AsyncElm327Client::init(prius_stream), &WAKER);
    let mut prius_client = prius_client.unwrap();

    let (prius_all, _, _) = poll_with_stats(
        read_comfort_all(&mut prius_client, GarageVehicle::PriusPlus),
        &WAKER,
    );
    let prius_all = prius_all.unwrap();
    assert!(
        prius_all
            .iter()
            .any(|r| r.spec.key == "ac-auto-recirc" && r.supported && r.mode.is_some())
    );
    assert!(
        prius_all
            .iter()
            .any(|r| r.spec.key == "interior-light-timer" && r.supported && r.mode.is_some())
    );

    // Apply standard 11-bit Toyota A8 RMW setting (AC 0x7C4 `ac-auto-recirc`)
    let (ac_res, _, _) = poll_with_stats(
        apply_comfort_setting_by_name(
            &mut prius_client,
            GarageVehicle::PriusPlus,
            "ac-auto-recirc",
            "off",
        ),
        &WAKER,
    );
    let ac_res = ac_res.unwrap();
    assert!(ac_res.verified);
    assert_eq!(ac_res.after_mode.unwrap().slug, "off");

    // Apply extended ISO-TP Toyota A8 RMW setting (Main Body 0x750:40 `interior-light-timer`)
    let (mb_res, _, _) = poll_with_stats(
        apply_comfort_setting_by_name(
            &mut prius_client,
            GarageVehicle::PriusPlus,
            "interior-light-timer",
            "30s",
        ),
        &WAKER,
    );
    let mb_res = mb_res.unwrap();
    assert!(mb_res.verified);
    assert_eq!(mb_res.after_mode.unwrap().slug, "30s");

    // Verify functional 01 0D STILL succeeds AFTER an extended 0x750 -> 0x758 exchange
    // (proves restore_normal_isotp cleared ATCRA758 via ATAR!).
    let (spd_after, _, _) = poll_with_stats(
        prius_client.exchange_pdu(CanId::OBD_FUNCTIONAL_11, None, &[0x01, 0x0D]),
        &WAKER,
    );
    let spd_after = spd_after.unwrap();
    assert_eq!(&spd_after[0..2], &[0x41, 0x0D]);
}

#[test]
fn async_elm327_29bit_header_split_and_extended_isotp_safety_guards() {
    static WAKER: CountingWaker = CountingWaker::new();

    // 1. 29-bit CAN ID must switch to ATSP7 and split into ATCP18 + 6-hex ATSHDA10F1
    let jlr_emu = build_brand_vehicle(Brand::Jlr).with_universal_capture(true);
    let stream = AsyncVirtualElm327Stream::new(VirtualElm327::new(jlr_emu));
    let (client, _, _) = poll_with_stats(AsyncElm327Client::init(stream), &WAKER);
    let mut client = client.unwrap();

    let (resp_29, _, _) = poll_with_stats(
        client.exchange_pdu(
            CanId::Extended(0x18DA_10F1),
            Some(CanId::Extended(0x18DA_F110)),
            &[0x19, 0x02, 0xAF],
        ),
        &WAKER,
    );
    assert!(resp_29.is_ok());
    let cmds: Vec<&str> = client
        .stream()
        .elm()
        .elm_log
        .iter()
        .map(|e| e.command.as_str())
        .collect();
    assert!(cmds.contains(&"ATSP7"), "expected ATSP7 in {cmds:?}");
    assert!(cmds.contains(&"ATCP18"), "expected ATCP18 in {cmds:?}");
    assert!(
        cmds.contains(&"ATSHDA10F1"),
        "expected 6-hex ATSHDA10F1 in {cmds:?}"
    );
    assert!(
        !cmds.contains(&"ATSH18DA10F1"),
        "must not emit 8-hex ATSH18DA10F1"
    );

    // 2. Scripted ELM stream helper for extended ISO-TP edge cases
    struct ScriptedElmStream {
        sent_cmds: Vec<String>,
        cmd_acc: Vec<u8>,
        out_buf: VecDeque<u8>,
        responder: Box<dyn FnMut(&str) -> String>,
    }

    impl ScriptedElmStream {
        fn new(responder: impl FnMut(&str) -> String + 'static) -> Self {
            Self {
                sent_cmds: Vec::new(),
                cmd_acc: Vec::new(),
                out_buf: VecDeque::new(),
                responder: Box::new(responder),
            }
        }
    }

    impl AsyncByteStream for ScriptedElmStream {
        type Error = core::convert::Infallible;

        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Result<usize, Self::Error>> {
            let n = buf.len().min(self.out_buf.len());
            for b in &mut buf[..n] {
                *b = self.out_buf.pop_front().unwrap();
            }
            Poll::Ready(Ok(n))
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, Self::Error>> {
            for &b in buf {
                if b == b'\r' {
                    let cmd = String::from_utf8_lossy(&self.cmd_acc).into_owned();
                    self.cmd_acc.clear();
                    self.sent_cmds.push(cmd.clone());
                    let reply = (self.responder)(&cmd);
                    self.out_buf.extend(reply.as_bytes());
                } else {
                    self.cmd_acc.push(b);
                }
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    // 2a. Incomplete extended ISO-TP multi-frame reply (advertises 10 bytes, FC returns NO DATA)
    //     MUST return Ok(None) instead of truncated partial bytes!
    let inc_stream = ScriptedElmStream::new(|cmd| {
        if cmd == "4002211200000000" {
            String::from("75840100A6112112233\r\r>") // FF declaring 10 bytes, only 5 present
        } else if cmd == "4030000000000000" {
            String::from("NO DATA\r\r>")
        } else {
            String::from("OK\r\r>")
        }
    });
    let mut inc_client = AsyncElm327Client::new_uninitialized(inc_stream);
    let (inc_res, _, _) = poll_with_stats(
        inc_client.exchange_extended_isotp(0x750, 0x758, 0x40, &[0x21, 0x12]),
        &WAKER,
    );
    assert_eq!(
        inc_res.unwrap(),
        None,
        "incomplete extended ISO-TP response must not be returned as Some"
    );

    // 2b. Extended ISO-TP multi-frame TX receiving Flow Control Overflow (0x32) MUST abort
    //     immediately and NEVER transmit Consecutive Frames!
    let ovf_stream = ScriptedElmStream::new(|cmd| {
        if cmd.starts_with("B510") {
            String::from("758B532000000000000\r\r>") // FC Overflow (0x32)
        } else {
            String::from("OK\r\r>")
        }
    });
    let mut ovf_client = AsyncElm327Client::new_uninitialized(ovf_stream);
    let (ovf_res, _, _) = poll_with_stats(
        ovf_client.exchange_extended_isotp(
            0x750,
            0x758,
            0xB5,
            &[0x3B, 0x11, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        &WAKER,
    );
    assert_eq!(ovf_res, Err(AsyncElm327Error::FlowControlOverflow));
    assert!(
        !ovf_client
            .stream()
            .sent_cmds
            .iter()
            .any(|c| c.starts_with("B521")),
        "CF must not be transmitted after FC Overflow"
    );

    // 2b2. Extended ISO-TP multi-frame TX with nonzero Block Size (`BS = 1`):
    //      initial CTS `30 01 00` permits CF1, CF1 receives Overflow `32 00 00` ->
    //      MUST abort and NEVER transmit CF2 or CF3!
    let bs_stream = ScriptedElmStream::new(|cmd| {
        if cmd.starts_with("B510") {
            String::from("758B530010000000000\r\r>") // CTS with BS=1
        } else if cmd.starts_with("B521") {
            String::from("758B532000000000000\r\r>") // Overflow after block 1!
        } else {
            String::from("OK\r\r>")
        }
    });
    let mut bs_client = AsyncElm327Client::new_uninitialized(bs_stream);
    let long_payload = [
        0x3B, 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    let (bs_res, _, _) = poll_with_stats(
        bs_client.exchange_extended_isotp(0x750, 0x758, 0xB5, &long_payload),
        &WAKER,
    );
    assert_eq!(bs_res, Err(AsyncElm327Error::FlowControlOverflow));
    assert!(
        bs_client
            .stream()
            .sent_cmds
            .iter()
            .any(|c| c.starts_with("B521")),
        "CF1 should have been transmitted under initial BS=1"
    );
    assert!(
        !bs_client
            .stream()
            .sent_cmds
            .iter()
            .any(|c| c.starts_with("B522") || c.starts_with("B523")),
        "CF2/CF3 must not be transmitted after block-boundary Overflow"
    );

    // 2c. Extended ISO-TP multi-frame reply with skipped/out-of-order CF (0x22 instead of 0x21)
    //     MUST be rejected (Ok(None)) instead of returning corrupted bytes!
    let ooo_stream = ScriptedElmStream::new(|cmd| {
        if cmd == "4002211200000000" {
            String::from("75840100A6112112233\r\r>") // FF declaring 10 bytes (5 bytes here)
        } else if cmd == "4030000000000000" {
            String::from("7584022445566778899\r\r>") // CF seq=2 (missing seq=1!)
        } else {
            String::from("OK\r\r>")
        }
    });
    let mut ooo_client = AsyncElm327Client::new_uninitialized(ooo_stream);
    let (ooo_res, _, _) = poll_with_stats(
        ooo_client.exchange_extended_isotp(0x750, 0x758, 0x40, &[0x21, 0x12]),
        &WAKER,
    );
    assert_eq!(
        ooo_res.unwrap(),
        None,
        "out-of-order extended ISO-TP CF must be rejected"
    );

    // 2d. Transient read error mid-extended-exchange MUST still run restore_normal_isotp
    //     so subsequent normal exchanges work cleanly!
    struct FaultyOnceStream {
        inner: AsyncVirtualElm327Stream,
        fail_next_read: bool,
        armed_on_cmd: bool,
    }

    impl AsyncByteStream for FaultyOnceStream {
        type Error = &'static str;

        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Result<usize, Self::Error>> {
            if self.fail_next_read {
                self.fail_next_read = false;
                // Drain unread reply from the failed command so the stream stays synchronized.
                let mut discard = [0u8; 64];
                while let Poll::Ready(Ok(n)) = Pin::new(&mut self.inner).poll_read(cx, &mut discard)
                {
                    if n == 0 || discard[..n].contains(&b'>') {
                        break;
                    }
                }
                return Poll::Ready(Err("transient read glitch"));
            }
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
                Poll::Ready(Err(e)) => match e {},
            }
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, Self::Error>> {
            if !self.armed_on_cmd && buf.starts_with(b"40022112") {
                self.armed_on_cmd = true;
                self.fail_next_read = true;
            }
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
                Poll::Ready(Err(e)) => match e {},
            }
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    let prius_emu = build_brand_vehicle(Brand::Toyota);
    let faulty = FaultyOnceStream {
        inner: AsyncVirtualElm327Stream::new(VirtualElm327::new(prius_emu)),
        fail_next_read: false,
        armed_on_cmd: false,
    };
    let (mut faulty_client, _, _) = poll_with_stats(AsyncElm327Client::init(faulty), &WAKER);
    let faulty_client = faulty_client.as_mut().unwrap();
    let (ext_err, _, _) = poll_with_stats(
        faulty_client.exchange_extended_isotp(0x750, 0x758, 0x40, &[0x21, 0x12]),
        &WAKER,
    );
    assert!(matches!(
        ext_err,
        Err(AsyncElm327Error::Stream("transient read glitch"))
    ));
    // Subsequent normal OBD functional 01 0D MUST still succeed because normal mode was restored!
    let (post_err_obd, _, _) = poll_with_stats(
        faulty_client.exchange_pdu(CanId::OBD_FUNCTIONAL_11, None, &[0x01, 0x0D]),
        &WAKER,
    );
    assert_eq!(&post_err_obd.unwrap()[0..2], &[0x41, 0x0D]);
}

#[test]
fn async_ble_gatt_flushes_framed_stream_and_preserves_cancelled_write_semantics() {
    static WAKER: CountingWaker = CountingWaker::new();

    // 1. LengthPrefixedAttDatagram MUST call poll_flush before returning Ready(Ok(()))
    struct BufferedStream {
        pending_buf: Vec<u8>,
        flushed_bytes: Vec<u8>,
        flush_calls: usize,
        flush_pending_once: bool,
    }

    impl AsyncByteStream for BufferedStream {
        type Error = core::convert::Infallible;

        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut [u8],
        ) -> Poll<Result<usize, Self::Error>> {
            Poll::Ready(Ok(0))
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, Self::Error>> {
            self.pending_buf.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            if self.flush_pending_once {
                self.flush_pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.flush_calls += 1;
            let bytes = core::mem::take(&mut self.pending_buf);
            self.flushed_bytes.extend(bytes);
            Poll::Ready(Ok(()))
        }
    }

    let mut dgram = LengthPrefixedAttDatagram::new(BufferedStream {
        pending_buf: Vec::new(),
        flushed_bytes: Vec::new(),
        flush_calls: 0,
        flush_pending_once: true,
    });
    let (send_res, _, pending) = poll_with_stats(dgram.send(&[0x02, 0xF7, 0x00]), &WAKER);
    send_res.unwrap();
    assert_eq!(pending, 1);
    let inner = dgram.into_inner();
    assert_eq!(inner.flush_calls, 1);
    assert!(inner.pending_buf.is_empty());
    assert_eq!(inner.flushed_bytes, vec![0x03, 0x00, 0x02, 0xF7, 0x00]);

    // 1b. Cancelling send(b"ABC") while flush is Pending and then calling send(b"X")
    //     MUST finish flushing ABC and then also transmit and flush X (never discard X!).
    let mut cancel_dgram = LengthPrefixedAttDatagram::new(BufferedStream {
        pending_buf: Vec::new(),
        flushed_bytes: Vec::new(),
        flush_calls: 0,
        flush_pending_once: true,
    });
    {
        let waker = WAKER.waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(cancel_dgram.send(b"ABC"));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        // Drop `fut` (cancelled while flush returned Pending).
    }
    let (second_res, _, _) = poll_with_stats(cancel_dgram.send(b"X"), &WAKER);
    second_res.unwrap();
    let cancel_inner = cancel_dgram.into_inner();
    assert_eq!(
        cancel_inner.flushed_bytes,
        vec![0x03, 0x00, b'A', b'B', b'C', 0x01, 0x00, b'X']
    );

    // 2. Cancelling a pending Write-with-Response write must NEVER return the old write's
    //    length for a different subsequent buffer!
    struct ManualAttDatagram {
        sent: Vec<Vec<u8>>,
        rx: VecDeque<Vec<u8>>,
    }

    impl AsyncDatagram for ManualAttDatagram {
        type Error = core::convert::Infallible;

        fn poll_send(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            pkt: &[u8],
        ) -> Poll<Result<(), Self::Error>> {
            self.sent.push(pkt.to_vec());
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Result<usize, Self::Error>> {
            if let Some(pkt) = self.rx.pop_front() {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Poll::Ready(Ok(n))
            } else {
                Poll::Pending
            }
        }
    }

    let handles = BleGattHandles {
        service_start: 0x0010,
        service_end: 0x0015,
        notify_handle: 0x0012,
        write_handle: 0x0012,
        cccd_handle: Some(0x0013),
        write_without_response: false,
    };
    let mut gatt = AsyncBleGattStream::from_handles(
        ManualAttDatagram {
            sent: Vec::new(),
            rx: VecDeque::new(),
        },
        BleElm327Profile::Hm10Ffe0,
        handles,
        23,
    );

    let waker = WAKER.waker();
    let mut cx = Context::from_waker(&waker);

    // First write("ABC") sends ATT_WRITE_REQ("ABC") immediately and returns Ready(Ok(3)).
    assert_eq!(
        Pin::new(&mut gatt).poll_write(&mut cx, b"ABC"),
        Poll::Ready(Ok(3))
    );
    assert_eq!(gatt.transport().sent.len(), 1);
    assert_eq!(&gatt.transport().sent[0][3..], b"ABC");

    // Second write("X") while ATT_WRITE_RSP for "ABC" has not arrived yet returns Pending
    // and does NOT send "X" yet — so cancelling it loses nothing!
    assert_eq!(Pin::new(&mut gatt).poll_write(&mut cx, b"X"), Poll::Pending);
    assert_eq!(gatt.transport().sent.len(), 1);

    // Now the peer sends ATT_WRITE_RSP (0x13), and a DIFFERENT write("Y") is issued:
    // it must consume 0x13, transmit "Y", and return Ok(1) (never stale Ok(3)!).
    gatt.transport_mut().rx.push_back(vec![att::OP_WRITE_RSP]);
    assert_eq!(
        Pin::new(&mut gatt).poll_write(&mut cx, b"Y"),
        Poll::Ready(Ok(1))
    );
    assert_eq!(gatt.transport().sent.len(), 2);
    assert_eq!(&gatt.transport().sent[1][3..], b"Y");

    // Flush waits for the second ATT_WRITE_RSP before returning Ready(Ok(())).
    assert_eq!(Pin::new(&mut gatt).poll_flush(&mut cx), Poll::Pending);
    gatt.transport_mut().rx.push_back(vec![att::OP_WRITE_RSP]);
    assert_eq!(Pin::new(&mut gatt).poll_flush(&mut cx), Poll::Ready(Ok(())));

    // 3. ATT Error Response arriving during poll_read after an acknowledged write MUST
    //    report AttError AND clear awaiting_write_rsp so flush/subsequent writes do not hang!
    assert_eq!(
        Pin::new(&mut gatt).poll_write(&mut cx, b"Z"),
        Poll::Ready(Ok(1))
    );
    gatt.transport_mut().rx.push_back(vec![
        att::OP_ERROR_RSP,
        att::OP_WRITE_REQ,
        0x12,
        0x00,
        0x03, // Write Not Permitted
    ]);
    let mut rbuf = [0u8; 8];
    assert_eq!(
        Pin::new(&mut gatt).poll_read(&mut cx, &mut rbuf),
        Poll::Ready(Err(BleGattError::AttError {
            req_opcode: att::OP_WRITE_REQ,
            handle: 0x0012,
            code: 0x03,
        }))
    );
    // Outstanding write was cleared, so flush completes immediately instead of stalling!
    assert_eq!(Pin::new(&mut gatt).poll_flush(&mut cx), Poll::Ready(Ok(())));

    // 4. Indication over buffered LengthPrefixedAttDatagram where confirmation flush returns
    //    Pending once MUST resume and complete flushing OP_HANDLE_VALUE_CFM on the next read!
    struct IndicationBufferedStream {
        rx_bytes: VecDeque<u8>,
        tx_pending: Vec<u8>,
        tx_flushed: Vec<u8>,
        flush_pending_once: bool,
    }

    impl AsyncByteStream for IndicationBufferedStream {
        type Error = core::convert::Infallible;

        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Result<usize, Self::Error>> {
            if self.rx_bytes.is_empty() {
                return Poll::Pending;
            }
            let n = buf.len().min(self.rx_bytes.len());
            for slot in &mut buf[..n] {
                *slot = self.rx_bytes.pop_front().unwrap();
            }
            Poll::Ready(Ok(n))
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, Self::Error>> {
            self.tx_pending.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            if self.flush_pending_once {
                self.flush_pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let bytes = core::mem::take(&mut self.tx_pending);
            self.tx_flushed.extend(bytes);
            Poll::Ready(Ok(()))
        }
    }

    let mut rx_bytes = VecDeque::new();
    // Framed ATT_HANDLE_VALUE_IND: [len=5, 0x00, 0x1D, 0x12, 0x00, b'O', b'K']
    rx_bytes.extend([0x05, 0x00, att::OP_HANDLE_VALUE_IND, 0x12, 0x00, b'O', b'K']);
    let ind_dgram = LengthPrefixedAttDatagram::new(IndicationBufferedStream {
        rx_bytes,
        tx_pending: Vec::new(),
        tx_flushed: Vec::new(),
        flush_pending_once: true,
    });
    let mut ind_gatt =
        AsyncBleGattStream::from_handles(ind_dgram, BleElm327Profile::Hm10Ffe0, handles, 23);

    // First poll_read delivers "OK" and queues OP_HANDLE_VALUE_CFM whose flush returns Pending.
    let mut ind_buf = [0u8; 8];
    assert_eq!(
        Pin::new(&mut ind_gatt).poll_read(&mut cx, &mut ind_buf),
        Poll::Ready(Ok(2))
    );
    assert_eq!(&ind_buf[..2], b"OK");
    // Second poll_read resumes and completes flushing OP_HANDLE_VALUE_CFM before polling recv!
    assert_eq!(
        Pin::new(&mut ind_gatt).poll_read(&mut cx, &mut ind_buf),
        Poll::Pending
    );
    let ind_inner = ind_gatt.into_inner().into_inner();
    assert!(ind_inner.tx_pending.is_empty());
    assert_eq!(
        ind_inner.tx_flushed,
        vec![0x01, 0x00, att::OP_HANDLE_VALUE_CFM]
    );
}
