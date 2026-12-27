#![no_std]
//! Zero-allocation, zero-copy `#![no_std]` vehicle knowledge database (`CNDB` v1/v2).
//!
//! Designed so an ESP32/Cortex-M microcontroller can query DTC descriptions, ECU maps,
//! UDS DID catalogs, fixed-point live-data formulas, and SAE J1979 PID/MID metadata directly
//! from flash (`&'static [u8]`) with zero RAM allocation, while Linux/Android/`rzero` can `mmap`
//! the exact same immutable binary artifact.

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod binary;
pub mod builtin;
pub mod customize;
pub mod garage;
pub mod leaf_dtc;
pub mod options;
pub mod profiles;
pub mod services;

#[cfg(feature = "alloc")]
pub use binary::KnowledgeDbBuilder;
pub use binary::{
    DbError, DidRecord, DtcRecord, EcuRecord, FormulaKind, FormulaRecord, KnowledgeDb, did_flags,
};
pub use builtin::{
    InfoTypeSpec, MidSpec, PidSpec, classify_dtc_subsystem, decode_mode01_pid_f32,
    lookup_mode01_pid, lookup_mode06_mid, lookup_mode09_infotype, lookup_standard_dtc,
};
pub use customize::{
    COMFORT_SETTINGS, ComfortSettingSpec, ComfortWriteStyle, CustomizeMode, KwpBitfieldRead,
    comfort_settings_for, find_toyota_a8_mask, lookup_comfort_setting, toyota_a8_supports_bitfield,
    toyota_compress_for_a8_mask, toyota_expand_for_a8_mask,
};
pub use garage::{
    GARAGE_PASSIVE_SIGNALS, GARAGE_SIGNALS, GarageSignalSpec, GarageVehicle, JlrCcfBlock,
    JlrCcfDecoded, JlrCcfEnumVal, JlrCcfFieldSpec, JlrCcfReassembler, L319_CCF_FIELDS,
    PassiveCanSignalSpec, SignalRequest, decode_l319_ccf_field, garage_passive_signals_for,
    garage_signals_for,
};
#[cfg(feature = "alloc")]
pub use leaf_dtc::lookup_leaf_dtc_knowledge;
pub use leaf_dtc::{
    LEAF_ZE1_DIAG_ECUS, LeafDiagEcuTarget, LeafDtcKnowledgeSpec, lookup_leaf_ze1_dtc,
};
pub use options::{FEATURE_OPTIONS, FeatureOptionSpec, OptionStorage, options_for_brand};
pub use profiles::{BrandProtocolProfile, brand_protocol_profile};
pub use services::{
    SERVICE_WORKFLOWS, ServiceWorkflowSpec, lookup_service_by_code, lookup_service_by_routine,
};
