#![cfg_attr(not(feature = "std"), no_std)]
//! Virtual diagnostic hardware adapters and discrepancy loggers for `CANopy`.
//!
//! Core ELM327/STN emulation, VCI bridge, and JSONL discrepancy formatting are `#![no_std]`.
//! Enable the `std` feature for live TCP and PTY server transports.

extern crate alloc;

pub mod async_ble_gatt;
pub mod async_elm327;
pub mod async_emu;
pub mod async_garage;
pub mod discrepancy;
pub mod doip;
pub mod elm327;
pub mod elm327_client;
pub mod legacy;
#[cfg(all(feature = "linux", any(target_os = "linux", target_os = "android")))]
pub mod linux;
pub mod rfcomm;
#[cfg(all(
    any(feature = "std", feature = "linux"),
    any(target_os = "linux", target_os = "android")
))]
pub mod socketcan;
#[cfg(feature = "std")]
pub mod tcp_server;

pub use async_ble_gatt::{
    AsyncBleElm327Error, AsyncBleGattElm327, AsyncBleGattStream, BleElm327Profile, BleGattError,
    BleGattHandles, GattCharDecl, LengthPrefixedAttDatagram, PacketizedStreamDatagram,
    parse_att_char_declarations, parse_bt_mac, score_obd_bt_info, select_elm_ble_handles,
};
pub use async_elm327::{
    AsyncElm327Client, AsyncElm327Error, TimedElmBus, TimedElmConfig, TimedElmError,
    parse_elm327_ath0_without_echo, select_elm327_ath0_reply,
};
pub use async_emu::{AsyncEmuError, AsyncVehicleEmulatorBus, AsyncVirtualElm327Stream};
pub use async_garage::{
    AsyncComfortError, AsyncDtcScanError, AsyncGarageError, AsyncSafetySnapshot,
    ComfortApplyResult, ComfortReading, DecodedDtcEntry, DtcProtocolUsed, DtcScanReport,
    DtcScanTarget, EcuDtcScanResult, GaragePollOptions, GaragePollReport, GarageReading,
    apply_comfort_setting, apply_comfort_setting_by_name, poll_garage_signals,
    poll_garage_signals_slice, poll_garage_signals_with_options, read_comfort_all, scan_dtcs_async,
    scan_dtcs_for_vehicle_async, verify_parked_safety_async,
};
pub use discrepancy::{format_discrepancy_jsonl, format_elm_exchange_jsonl, format_trace_jsonl};
pub use doip::{
    AsyncDoipClient, AsyncDoipError, AsyncVirtualDoipStream, DEFAULT_MAX_DOIP_PAYLOAD_BYTES,
    DoipFrame, VirtualDoipGateway,
};
pub use elm327::{ElmExchangeRecord, VirtualElm327};
pub use elm327_client::parse_elm327_ath0_response;
#[cfg(feature = "std")]
pub use elm327_client::{Elm327StreamBus, SerialElm327Bus, TcpElm327Bus};
#[cfg(all(feature = "linux", any(target_os = "linux", target_os = "android")))]
pub use linux::{
    LinuxIoError, MonotonicDelay, NonBlockingBleAttStream, NonBlockingFdStream,
    NonBlockingL2capDatagram, NonBlockingL2capRfcommStream, NonBlockingSocketCanStream, OwnedFd,
    PollReactor, delay_ms, discover_known_obd_ble_macs, monotonic_now_ms, monotonic_now_us,
    with_deadline_ms,
};
pub use rfcomm::{
    DEFAULT_INITIAL_CREDITS, DEFAULT_RFCOMM_MTU, DlciStats, L2capRfcommMultiplexer, MAX_RFCOMM_MTU,
    MuxRole, RfcommFrame, RfcommMuxEvent, decode_frame, dlci_to_channel, encode_ctrl, encode_uih,
    rfcomm_fcs, server_channel_to_dlci,
};
