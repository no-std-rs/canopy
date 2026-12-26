#![no_std]
//! Clean-room `#![no_std]` (+ `alloc`) read-only diagnostic scanner, snapshot collector,
//! and multi-session DTC/telemetry processor.

extern crate alloc;

pub mod async_scanner;
pub mod diff;
pub mod protocol;
pub mod scanner;
pub mod snapshot;

pub use async_scanner::{AsyncCanopyScanner, AsyncScanError};
pub use diff::{SessionDiff, diff_snapshots};
pub use protocol::{
    DiagnosticBus, clear_ecu_dtcs, close_diagnostic_session, describe_unexpected_reply,
    exchange_one, exchange_with_session_retry, open_diagnostic_session, read_kwp_local,
    read_option_bit, read_uds_did, toyota_a8_read_expanded, toyota_a8_read_table,
    toyota_a8_write_expanded,
};
pub use scanner::{CanopyScanner, EcuTarget, ReadOnlyBus, ScanError};
pub use snapshot::{EcuSnapshot, PidSample, VehicleSnapshot};
