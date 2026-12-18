#![no_std]
//! Deterministic `#![no_std]` (+ `alloc`) multi-brand vehicle & ECU emulator.
//!
//! Designed to run third-party diagnostic libraries (ELM327, SocketCAN, DoIP, VCI)
//! and `CANopy`'s own clean implementation against identical virtual vehicles while
//! recording every frame, service action, and discrepancy.

extern crate alloc;

pub mod brands;
pub mod ecu;
mod ecu_ext;
pub mod trace;
pub mod vehicle;

pub use brands::build_brand_vehicle;
pub use ecu::{EcuConfig, EcuNode, EcuSession};
pub use trace::{DiscrepancyKind, DiscrepancyRecord, TraceEntry};
pub use vehicle::{EmulatorMode, VehicleEmulator};
