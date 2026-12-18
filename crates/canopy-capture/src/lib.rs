#![no_std]
//! Clean-room `#![no_std]` (+ `alloc`) read-only diagnostic scanner, snapshot collector,
//! and multi-session DTC/telemetry processor.

extern crate alloc;

pub mod diff;
pub mod scanner;
pub mod snapshot;

pub use diff::{SessionDiff, diff_snapshots};
pub use scanner::{CanopyScanner, ReadOnlyBus, ScanError};
pub use snapshot::{EcuSnapshot, PidSample, VehicleSnapshot};
