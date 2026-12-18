//! Clean-room `#![no_std]` zero-alloc catalog of all 28 OEM Service / Reset workflows.
//!
//! Mirrors the 28 service/reset categories found across modern multi-brand diagnostic tools
//! (`oil`, `epb`, `sas`, `bms`, `dpf`, `tpm`, `bld`, `inj`, `etc`, `tcm`, `sps`, `egr`, `afs`,
//! `imm`, `odo`, `sit`, `dor`, `dwr`, `cyl`, `mis`, `idl`, `fpp`, `abr`, `acs`, `ect`, `lap`,
//! `bsc`, `ecm`) with real stateful UDS `0x31` routine IDs and observable `0x22` state DIDs.

/// Specification for one stateful multi-step service / reset workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceWorkflowSpec {
    pub code: &'static str,
    pub title: &'static str,
    pub subsystem: &'static str,
    pub routine_id: u16,
    pub state_did: u16,
    pub before_val: &'static [u8],
    pub after_val: &'static [u8],
    pub requires_security: bool,
    /// If `true`, heavy operation emits authentic UDS `NRC 0x78` (`ResponsePending`) before final positive reply.
    pub emits_response_pending: bool,
}

/// Complete catalog of all 28 stateful service & reset workflows.
pub static SERVICE_WORKFLOWS: &[ServiceWorkflowSpec] = &[
    ServiceWorkflowSpec {
        code: "oil",
        title: "Oil Service & Maintenance Interval Reset",
        subsystem: "powertrain",
        routine_id: 0x4026,
        state_did: 0xD201,
        before_val: &[12], // 12% remaining oil life
        after_val: &[100], // 100% reset
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "epb",
        title: "Electronic Parking Brake (EPB) Service Mode Retract",
        subsystem: "chassis",
        routine_id: 0x40D2,
        state_did: 0xD202,
        before_val: &[0x00, 0x01], // normal applied
        after_val: &[0x01, 0x00],  // service mode retracted
        requires_security: true,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "sas",
        title: "Steering Angle Sensor (SAS) Zero-Point Calibration",
        subsystem: "chassis",
        routine_id: 0x0202,
        state_did: 0xD203,
        before_val: &[0x00, 0x1E], // +3.0 deg drift
        after_val: &[0x00, 0x00],  // 0.0 deg zeroed
        requires_security: true,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "bms",
        title: "Battery Management System (BMS) New Battery Registration",
        subsystem: "body",
        routine_id: 0x030A,
        state_did: 0xD204,
        before_val: &[0x00, 0x50, 0x02], // 80 Ah, age=2 yrs
        after_val: &[0x00, 0x5F, 0x00],  // 95 Ah AGM, age=0
        requires_security: true,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "dpf",
        title: "Diesel Particulate Filter (DPF) Forced Regeneration",
        subsystem: "powertrain",
        routine_id: 0xDC10,
        state_did: 0xD205,
        before_val: &[85, 0x24], // 85% soot, 36g ash
        after_val: &[8, 0x04],   // 8% soot post-regen
        requires_security: true,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "tpm",
        title: "TPMS Sensor ID Relearn & Threshold Calibration",
        subsystem: "chassis",
        routine_id: 0x0226,
        state_did: 0xD206,
        before_val: &[0x11, 0x22, 0x33, 0x44],
        after_val: &[0xAA, 0xBB, 0xCC, 0xDD],
        requires_security: true,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "bld",
        title: "ABS Hydraulic Brake Bleeding Procedure",
        subsystem: "chassis",
        routine_id: 0x0314,
        state_did: 0xD207,
        before_val: &[0x00],
        after_val: &[0x01], // bleed cycle complete
        requires_security: true,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "inj",
        title: "Fuel Injector IMA Flow-Rate Coding",
        subsystem: "powertrain",
        routine_id: 0x0311,
        state_did: 0xD208,
        before_val: b"AAA111",
        after_val: b"B7F429",
        requires_security: true,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "etc",
        title: "Electronic Throttle Body (ETC) Adaptation Relearn",
        subsystem: "powertrain",
        routine_id: 0x0103,
        state_did: 0xD209,
        before_val: &[0x00, 0x0F],
        after_val: &[0x01, 0x00], // learned
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "tcm",
        title: "Transmission Clutch & Shift Adaptation Reset",
        subsystem: "powertrain",
        routine_id: 0x0302,
        state_did: 0xD20A,
        before_val: &[0x02, 0x10],
        after_val: &[0x00, 0x00], // adaptations cleared
        requires_security: true,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "sps",
        title: "Air Suspension / Ride-Height 4-Corner Calibration",
        subsystem: "chassis",
        routine_id: 0x4038,
        state_did: 0xD20B,
        before_val: &[0x01, 0xC2, 0x01, 0xCE], // uneven 450mm / 462mm
        after_val: &[0x01, 0xCC, 0x01, 0xCC],  // leveled 460mm / 460mm
        requires_security: true,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "egr",
        title: "EGR Valve Position Self-Test & Adaptation",
        subsystem: "powertrain",
        routine_id: 0x0421,
        state_did: 0xD20C,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "afs",
        title: "Adaptive Front Lighting (AFS) Headlamp Leveling Init",
        subsystem: "lighting",
        routine_id: 0x4079,
        state_did: 0xD20D,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "imm",
        title: "Immobilizer / Key Transponder Status Check & Learning",
        subsystem: "security",
        routine_id: 0xDF00,
        state_did: 0xD20E,
        before_val: &[0x02], // 2 keys learned
        after_val: &[0x03],  // 3 keys learned (sandbox)
        requires_security: true,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "odo",
        title: "Cross-ECU Odometer & Mileage Verification Readout",
        subsystem: "body",
        routine_id: 0x0107,
        state_did: 0xD20F,
        before_val: &[0x01, 0xD4, 0xC0], // 120,000 km
        after_val: &[0x01, 0xD4, 0xC0],  // verified read-only
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "sit",
        title: "Power Seat Memory & Occupancy Calibration",
        subsystem: "comfort",
        routine_id: 0x0207,
        state_did: 0xD210,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "dor",
        title: "Door Module / Power Tailgate End-Stop Initialization",
        subsystem: "body",
        routine_id: 0x0306,
        state_did: 0xD211,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "dwr",
        title: "Power Window & Sunroof Pinch-Protection Normalization",
        subsystem: "body",
        routine_id: 0x0307,
        state_did: 0xD212,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "cyl",
        title: "Cylinder Power Balance & Relative Compression Test",
        subsystem: "powertrain",
        routine_id: 0x0621,
        state_did: 0xD213,
        before_val: &[0x00, 0x00, 0x00, 0x00],
        after_val: &[99, 98, 100, 99], // relative compression %
        requires_security: false,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "mis",
        title: "Crankshaft Target Wheel & Misfire Profile Relearn",
        subsystem: "powertrain",
        routine_id: 0x0228,
        state_did: 0xD214,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "idl",
        title: "Idle Air Volume & Target RPM Calibration",
        subsystem: "powertrain",
        routine_id: 0x06FF,
        state_did: 0xD215,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "fpp",
        title: "Fuel Pump Priming & Rail Pressure Bleed",
        subsystem: "powertrain",
        routine_id: 0x040E,
        state_did: 0xD216,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "abr",
        title: "Airbag / Occupant Classification Weight Zeroing",
        subsystem: "safety",
        routine_id: 0x55F0,
        state_did: 0xD217,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: true,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "acs",
        title: "A/C Compressor Run-In & Blend-Door Flap Calibration",
        subsystem: "hvac",
        routine_id: 0x1100,
        state_did: 0xD218,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "ect",
        title: "Electric Coolant Pump & Thermostat Bleed Routine",
        subsystem: "powertrain",
        routine_id: 0x1002,
        state_did: 0xD219,
        before_val: &[0x00],
        after_val: &[0x01],
        requires_security: false,
        emits_response_pending: true,
    },
    ServiceWorkflowSpec {
        code: "lap",
        title: "Transport Mode / Showroom Mode Deactivation",
        subsystem: "body",
        routine_id: 0xDF05,
        state_did: 0xD21A,
        before_val: &[0x01], // transport mode active
        after_val: &[0x00],  // normal customer mode
        requires_security: true,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "bsc",
        title: "Brake Pad Wear Sensor & Stability Sensor Reset",
        subsystem: "chassis",
        routine_id: 0x300A,
        state_did: 0xD21B,
        before_val: &[15], // 15% pad life
        after_val: &[100], // 100% reset
        requires_security: false,
        emits_response_pending: false,
    },
    ServiceWorkflowSpec {
        code: "ecm",
        title: "ECM Keep-Alive Memory (KAM) & Fuel Trim Reset",
        subsystem: "powertrain",
        routine_id: 0x0303,
        state_did: 0xD21C,
        before_val: &[0x08], // +8% learned trim offset
        after_val: &[0x00],  // reset to 0
        requires_security: true,
        emits_response_pending: false,
    },
];

pub fn lookup_service_by_code(code: &str) -> Option<&'static ServiceWorkflowSpec> {
    SERVICE_WORKFLOWS.iter().find(|s| s.code == code)
}

pub fn lookup_service_by_routine(rid: u16) -> Option<&'static ServiceWorkflowSpec> {
    SERVICE_WORKFLOWS.iter().find(|s| s.routine_id == rid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_28_service_workflows_have_unique_codes_rids_and_dids() {
        assert_eq!(SERVICE_WORKFLOWS.len(), 28);
        for (i, a) in SERVICE_WORKFLOWS.iter().enumerate() {
            for b in &SERVICE_WORKFLOWS[i + 1..] {
                assert_ne!(a.code, b.code);
                assert_ne!(a.routine_id, b.routine_id);
                assert_ne!(a.state_did, b.state_did);
            }
        }
    }
}
