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
#[cfg(all(feature = "std", target_os = "linux"))]
pub mod socketcan;
#[cfg(feature = "std")]
pub mod tcp_server;

pub use async_ble_gatt::{
    AsyncBleElm327Error, AsyncBleGattElm327, AsyncBleGattStream, BleElm327Profile, BleGattError,
    BleGattHandles, LengthPrefixedAttDatagram, PacketizedStreamDatagram,
};
pub use async_elm327::{
    AsyncElm327Client, AsyncElm327Error, parse_elm327_ath0_without_echo, select_elm327_ath0_reply,
};
pub use async_emu::{AsyncEmuError, AsyncVehicleEmulatorBus, AsyncVirtualElm327Stream};
pub use async_garage::{
    AsyncComfortError, AsyncDtcScanError, AsyncGarageError, AsyncSafetySnapshot,
    ComfortApplyResult, ComfortReading, DecodedDtcEntry, DtcProtocolUsed, DtcScanReport,
    DtcScanTarget, EcuDtcScanResult, GaragePollOptions, GaragePollReport, GarageReading,
    apply_comfort_setting, apply_comfort_setting_by_name, poll_garage_signals,
    poll_garage_signals_slice, poll_garage_signals_with_options, read_comfort_all, scan_dtcs_async,
    verify_parked_safety_async,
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
