//! Structured transaction tracing and discrepancy logging for oracle cross-validation.

use alloc::{string::String, vec::Vec};
use canopy_proto::CanId;

/// Classification of every unexpected or notable diagnostic interaction observed by the emulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscrepancyKind {
    /// Request addressed a CAN ID / ECU not present in the emulated vehicle profile.
    UnroutedAddress,
    /// ECU returned NRC 0x11 (serviceNotSupported).
    UnsupportedService,
    /// ECU returned NRC 0x12 (subFunctionNotSupported).
    UnsupportedSubFunction,
    /// OBD-II Mode 01/02/06/09 PID is not populated in the emulated ECU.
    UnsupportedPid,
    /// UDS 0x22 ReadDataByIdentifier requested an unknown DID (NRC 0x31).
    UnsupportedDid,
    /// Request failed length or format validation (NRC 0x13).
    MalformedRequest,
    /// Third-party client issued a mutating/non-read-only command (0x04, 0x14, 0x2E, 0x2F, 0x31, ...).
    MutatingServiceObserved,
    /// Client attempted a restricted action in strict read-only emulator mode.
    ReadOnlyBlocked,
    /// ISO-TP framing/reassembly error on the wire.
    IsoTpError,
}

impl DiscrepancyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnroutedAddress => "unrouted_address",
            Self::UnsupportedService => "unsupported_service",
            Self::UnsupportedSubFunction => "unsupported_subfunction",
            Self::UnsupportedPid => "unsupported_pid",
            Self::UnsupportedDid => "unsupported_did",
            Self::MalformedRequest => "malformed_request",
            Self::MutatingServiceObserved => "mutating_service_observed",
            Self::ReadOnlyBlocked => "read_only_blocked",
            Self::IsoTpError => "isotp_error",
        }
    }
}

/// One discrepancy observed while a diagnostic client interacted with the emulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscrepancyRecord {
    pub seq: u64,
    pub kind: DiscrepancyKind,
    pub request_id: CanId,
    pub ecu_name: Option<String>,
    pub service_id: Option<u8>,
    pub detail: String,
    pub request_bytes: Vec<u8>,
    pub response_bytes: Vec<u8>,
}

/// Complete bus-level diagnostic exchange log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEntry {
    pub seq: u64,
    pub request_id: CanId,
    pub response_id: Option<CanId>,
    pub ecu_name: Option<String>,
    pub request_bytes: Vec<u8>,
    pub response_bytes: Vec<u8>,
    pub discrepancy: Option<DiscrepancyKind>,
}
