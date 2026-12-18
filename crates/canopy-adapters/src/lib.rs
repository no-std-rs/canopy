#![cfg_attr(not(feature = "std"), no_std)]
//! Virtual diagnostic hardware adapters and discrepancy loggers for `CANopy`.
//!
//! Core ELM327/STN emulation, VCI bridge, and JSONL discrepancy formatting are `#![no_std]`.
//! Enable the `std` feature for live TCP and PTY server transports.

extern crate alloc;

pub mod discrepancy;
pub mod doip;
pub mod elm327;
pub mod elm327_client;
pub mod legacy;
#[cfg(all(feature = "std", target_os = "linux"))]
pub mod socketcan;
#[cfg(feature = "std")]
pub mod tcp_server;

pub use discrepancy::{format_discrepancy_jsonl, format_elm_exchange_jsonl, format_trace_jsonl};
pub use doip::{DoipFrame, VirtualDoipGateway};
pub use elm327::{ElmExchangeRecord, VirtualElm327};
pub use elm327_client::parse_elm327_ath0_response;
#[cfg(feature = "std")]
pub use elm327_client::{Elm327StreamBus, SerialElm327Bus, TcpElm327Bus};
