//! End-to-end integration tests verifying `AsyncCanopyScanner` across every async transport
//! (`AsyncVehicleEmulatorBus`, `AsyncElm327Client`, and `AsyncDoipClient`).

use std::{
    future::Future,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use canopy_adapters::{
    AsyncDoipClient, AsyncElm327Client, AsyncVehicleEmulatorBus, AsyncVirtualDoipStream,
    AsyncVirtualElm327Stream, VirtualDoipGateway, VirtualElm327,
};
use canopy_capture::{AsyncCanopyScanner, EcuTarget};
use canopy_emu::{EmulatorMode, build_brand_vehicle};
use canopy_proto::{Brand, CanId};

fn block_on<F: Future>(fut: F) -> F::Output {
    unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
        RawWaker::new(ptr, &VTABLE)
    }
    unsafe fn wake_fn(_ptr: *const ()) {}
    unsafe fn drop_fn(_ptr: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    for _ in 0..100_000 {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("async future stalled");
}

#[test]
fn async_canopy_scanner_runs_end_to_end_over_emulator_elm327_and_doip() {
    let targets = [
        EcuTarget::normal(
            "ECM",
            "Powertrain",
            CanId::Standard(0x7E0),
            CanId::Standard(0x7E8),
        ),
        EcuTarget::normal(
            "BCM",
            "Body",
            CanId::Standard(0x726),
            CanId::Standard(0x72E),
        ),
    ];

    // 1. Direct AsyncVehicleEmulatorBus
    let emu1 = build_brand_vehicle(Brand::Jlr).with_mode(EmulatorMode::StrictReadOnly);
    let mut sc_emu =
        AsyncCanopyScanner::new(AsyncVehicleEmulatorBus::new(emu1).with_pending_polls(1));
    let snap_emu =
        block_on(sc_emu.scan_vehicle(Brand::Jlr, CanId::OBD_FUNCTIONAL_11, &targets)).unwrap();
    assert_eq!(snap_emu.vin.as_deref(), Some("SALAK2D42CA000001"));
    assert!(!snap_emu.live_pids.is_empty());
    assert_eq!(snap_emu.ecus[1].dtcs.len(), 4);

    // 2. Fragmented AsyncElm327Client over VirtualElm327
    let emu2 = build_brand_vehicle(Brand::Jlr).with_mode(EmulatorMode::StrictReadOnly);
    let elm_stream = AsyncVirtualElm327Stream::new(VirtualElm327::new(emu2))
        .with_max_read_chunk(5)
        .with_pending_per_io(1);
    let elm_client = block_on(AsyncElm327Client::init(elm_stream)).unwrap();
    let mut sc_elm = AsyncCanopyScanner::new(elm_client);
    let snap_elm =
        block_on(sc_elm.scan_vehicle(Brand::Jlr, CanId::OBD_FUNCTIONAL_11, &targets)).unwrap();
    assert_eq!(snap_elm.vin.as_deref(), Some("SALAK2D42CA000001"));
    assert_eq!(snap_elm.ecus[1].dtcs.len(), 4);

    // 3. Fragmented AsyncDoipClient over VirtualDoipGateway
    let emu3 = build_brand_vehicle(Brand::Jlr).with_mode(EmulatorMode::StrictReadOnly);
    let doip_stream = AsyncVirtualDoipStream::new(VirtualDoipGateway::new(emu3))
        .with_max_read_chunk(3)
        .with_pending_per_io(1);
    let doip_client = AsyncDoipClient::new(doip_stream, 0x0E80).with_logical_addr_offset(0x1000);
    let mut sc_doip = AsyncCanopyScanner::new(doip_client);
    let snap_doip =
        block_on(sc_doip.scan_vehicle(Brand::Jlr, CanId::OBD_FUNCTIONAL_11, &targets)).unwrap();
    assert_eq!(snap_doip.vin.as_deref(), Some("SALAK2D42CA000001"));
    assert_eq!(snap_doip.ecus[1].dtcs.len(), 4);
}
