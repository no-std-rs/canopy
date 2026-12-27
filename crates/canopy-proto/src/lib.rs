#![no_std]
//! Zero-allocation `#![no_std]` automotive diagnostic protocol primitives.
//!
//! Covers CAN / CAN-FD framing, ISO-TP (ISO 15765-2), SAE J1979 OBD-II,
//! ISO 14229 UDS, SAE J2012 DTCs, multi-brand link-layer descriptors,
//! and strict read-only safety validation.

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod async_io;
pub mod async_isotp;
pub mod brand;
pub mod can;
pub mod dbc;
pub mod dtc;
pub mod isotp;
pub mod link;
pub mod obd;
pub mod uds;

pub use async_io::{
    AsyncByteStream, AsyncCanBus, AsyncDatagram, AsyncDelay, AsyncIoError, NoopDelay, TimeoutError,
    WithTimeout, with_timeout,
};
#[cfg(feature = "alloc")]
pub use async_io::{AsyncDiagnosticBus, AsyncUdsTransport};
pub use async_isotp::{AsyncIsoTp, AsyncIsoTpConfig, AsyncIsoTpError, st_min_to_us};
pub use brand::Brand;
pub use can::{CanFrame, CanId};
pub use dbc::DbcSignalSpec;
pub use dtc::{
    Dtc, DtcCategory, DtcStatusMask, UdsDtc, UdsDtcReply, classify_uds_dtc_reply, iter_kwp_18_dtcs,
    iter_uds_19_02_dtcs,
};
#[cfg(feature = "alloc")]
pub use dtc::{decode_kwp_18_dtcs, decode_uds_19_02_dtcs};
pub use isotp::{FlowStatus, IsoTpError, IsoTpRx, IsoTpTx};
pub use link::{AddressingMode, CanBitrate, CanPhy, EcuAddress, LinkConfig, LinkProtocol, ObdPins};
pub use obd::{ObdMode, ObdReadRequest, PidValue};
pub use uds::{
    NegativeResponseCode, ReadOnlyViolation, UdsReadRequest, UdsResponse, UdsService,
    check_read_only_uds, is_functional_suppressible_nrc, is_response_pending,
    is_session_timeout_nrc, parse_uds_response, sanitize_ascii_ident,
};
