//! Nissan Leaf ZE1 ADAS / FEB / AEB / ABS / EV DTC root-cause knowledge base
//! and verified diagnostic ECU map (zero-allocation `#![no_std]`, with optional
//! `alloc` enrichment helper).

#[cfg(feature = "alloc")]
use alloc::{format, string::String};

use canopy_proto::Dtc;

#[cfg(feature = "alloc")]
use crate::builtin::{classify_dtc_subsystem, lookup_standard_dtc};

/// Static Nissan Leaf ZE1 DTC root-cause entry (zero-allocation, flash-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafDtcKnowledgeSpec {
    pub code: &'static str,
    pub description: &'static str,
    pub likely_cause: &'static str,
    pub short_headline: Option<&'static str>,
}

/// Verified Nissan Leaf ZE1 CAN diagnostic ECU descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafDiagEcuTarget {
    pub ecu_name: &'static str,
    pub subsystem: &'static str,
    pub tx_id: u16,
    pub rx_id: u16,
    /// `true` for the 10 priority ADAS / anti-collision / chassis ECUs.
    pub adas_priority: bool,
}

/// Verified Nissan Leaf ZE1 CAN diagnostic ECU map (10 ADAS/anti-collision priority ECUs
/// followed by 8 extended EV/body/electrical/HVAC ECUs).
pub const LEAF_ZE1_DIAG_ECUS: &[LeafDiagEcuTarget] = &[
    // ADAS / Anti-Collision priority group (10 ECUs)
    LeafDiagEcuTarget {
        ecu_name: "RADAR",
        subsystem: "adas",
        tx_id: 0x723,
        rx_id: 0x735,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "ADAS_CAM",
        subsystem: "adas",
        tx_id: 0x707,
        rx_id: 0x727,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "PROPILOT",
        subsystem: "adas",
        tx_id: 0x7CA,
        rx_id: 0x7DA,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "ABS",
        subsystem: "chassis",
        tx_id: 0x740,
        rx_id: 0x760,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "E_ACT",
        subsystem: "chassis",
        tx_id: 0x70C,
        rx_id: 0x700,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "EPS",
        subsystem: "chassis",
        tx_id: 0x742,
        rx_id: 0x762,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "SONAR_C",
        subsystem: "adas",
        tx_id: 0x75D,
        rx_id: 0x77D,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "AVM",
        subsystem: "adas",
        tx_id: 0x7B7,
        rx_id: 0x7BA,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "BSW_L",
        subsystem: "adas",
        tx_id: 0x73D,
        rx_id: 0x73E,
        adas_priority: true,
    },
    LeafDiagEcuTarget {
        ecu_name: "BSW_R",
        subsystem: "adas",
        tx_id: 0x7D4,
        rx_id: 0x7D5,
        adas_priority: true,
    },
    // Extended vehicle group (8 ECUs)
    LeafDiagEcuTarget {
        ecu_name: "LBC",
        subsystem: "ev",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        adas_priority: false,
    },
    LeafDiagEcuTarget {
        ecu_name: "INVERTER",
        subsystem: "ev",
        tx_id: 0x784,
        rx_id: 0x78C,
        adas_priority: false,
    },
    LeafDiagEcuTarget {
        ecu_name: "CHARGER",
        subsystem: "ev",
        tx_id: 0x797,
        rx_id: 0x79A,
        adas_priority: false,
    },
    LeafDiagEcuTarget {
        ecu_name: "BCM",
        subsystem: "body",
        tx_id: 0x745,
        rx_id: 0x765,
        adas_priority: false,
    },
    LeafDiagEcuTarget {
        ecu_name: "METER",
        subsystem: "body",
        tx_id: 0x743,
        rx_id: 0x763,
        adas_priority: false,
    },
    LeafDiagEcuTarget {
        ecu_name: "IPDM",
        subsystem: "electrical",
        tx_id: 0x74D,
        rx_id: 0x76D,
        adas_priority: false,
    },
    LeafDiagEcuTarget {
        ecu_name: "CGW",
        subsystem: "electrical",
        tx_id: 0x74E,
        rx_id: 0x76E,
        adas_priority: false,
    },
    LeafDiagEcuTarget {
        ecu_name: "HVAC",
        subsystem: "hvac",
        tx_id: 0x744,
        rx_id: 0x764,
        adas_priority: false,
    },
];

/// Zero-allocation lookup for exact Nissan Leaf ZE1 ADAS / FEB / AEB / ABS / EV DTC
/// root-cause descriptions and remediation guidance.
///
/// For dynamic ECU-aware fallback across `U0100..=U0499` CAN lost-communication codes,
/// `P3100..=P31FF` Nissan EV/VCM faults, and generic SAE J2012 DTCs, see
/// `lookup_leaf_dtc_knowledge` (requires the `alloc` feature).
pub const fn lookup_leaf_ze1_dtc(base: Dtc) -> Option<LeafDtcKnowledgeSpec> {
    // Raw 16-bit SAE J2012 encodings: C = 0x4000 | code, U = 0xC000 | code.
    let spec = match base.0 {
        0x5A16 => LeafDtcKnowledgeSpec {
            code: "C1A16",
            description: "Front Radar Stain / Sensor Blocked",
            likely_cause: "Clean snow, ice, mud, or wet grime off front Nissan emblem",
            short_headline: Some("RADAR BLOCKED (C1A16) -> CLEAN FRONT EMBLEM"),
        },
        0x5A12 => LeafDtcKnowledgeSpec {
            code: "C1A12",
            description: "Front Radar Beam Off-Center / Misalignment",
            likely_cause: "Check front radar bracket/bumper mount; recalibrate radar aim",
            short_headline: Some("RADAR MISALIGNED (C1A12) -> CHECK MOUNT/AIM"),
        },
        0x5A13 => LeafDtcKnowledgeSpec {
            code: "C1A13",
            description: "Front Radar Beam Off-Center / Misalignment",
            likely_cause: "Check front radar bracket/bumper mount; recalibrate radar aim",
            short_headline: Some("RADAR MISALIGNED (C1A13) -> CHECK MOUNT/AIM"),
        },
        0x5A04 => LeafDtcKnowledgeSpec {
            code: "C1A04",
            description: "ABS/VDC Fault Disabling FEB & ICC",
            likely_cause: "Resolve active ABS/VDC wheel speed or brake actuator fault first",
            short_headline: Some("ABS/VDC FAULT (C1A04) -> FEB/ICC DISABLED"),
        },
        0x5A10 => LeafDtcKnowledgeSpec {
            code: "C1A10",
            description: "Front Radar Power Supply / Low 12V / Sensor",
            likely_cause: "Check 12V aux battery voltage (>12.2V), radar fuse, and harness",
            short_headline: Some("RADAR POWER/SENSOR (C1A10) -> CHECK 12V & FUSE"),
        },
        0x5A11 => LeafDtcKnowledgeSpec {
            code: "C1A11",
            description: "Front Radar Power Supply / Low 12V / Sensor",
            likely_cause: "Check 12V aux battery voltage (>12.2V), radar fuse, and harness",
            short_headline: Some("RADAR POWER/SENSOR (C1A11) -> CHECK 12V & FUSE"),
        },
        0x5A14 => LeafDtcKnowledgeSpec {
            code: "C1A14",
            description: "Front Radar Power Supply / Low 12V / Sensor",
            likely_cause: "Check 12V aux battery voltage (>12.2V), radar fuse, and harness",
            short_headline: Some("RADAR POWER/SENSOR (C1A14) -> CHECK 12V & FUSE"),
        },
        0x5A26 => LeafDtcKnowledgeSpec {
            code: "C1A26",
            description: "Brake Control / E-ACT Booster Disabling FEB",
            likely_cause: "Inspect E-ACT electric brake booster, brake fluid, and ABS DTCs",
            short_headline: Some("E-ACT BRAKE FAULT (C1A26) -> CHECK BOOSTER"),
        },
        0x5B53 => LeafDtcKnowledgeSpec {
            code: "C1B53",
            description: "Forward ADAS Camera Blocked / Fog / Temp / Cal",
            likely_cause: "Clean/defog upper windshield camera zone; check glare or temp",
            short_headline: Some("ADAS CAMERA (C1B53) -> CLEAN/DEFOG WINDSHIELD"),
        },
        0x5B54 => LeafDtcKnowledgeSpec {
            code: "C1B54",
            description: "Forward ADAS Camera Blocked / Fog / Temp / Cal",
            likely_cause: "Clean/defog upper windshield camera zone; check glare or temp",
            short_headline: Some("ADAS CAMERA (C1B54) -> CLEAN/DEFOG WINDSHIELD"),
        },
        0x5B55 => LeafDtcKnowledgeSpec {
            code: "C1B55",
            description: "Forward ADAS Camera Blocked / Fog / Temp / Cal",
            likely_cause: "Clean/defog upper windshield camera zone; check glare or temp",
            short_headline: Some("ADAS CAMERA (C1B55) -> CLEAN/DEFOG WINDSHIELD"),
        },
        0x5B56 => LeafDtcKnowledgeSpec {
            code: "C1B56",
            description: "Forward ADAS Camera Blocked / Fog / Temp / Cal",
            likely_cause: "Clean/defog upper windshield camera zone; check glare or temp",
            short_headline: Some("ADAS CAMERA (C1B56) -> CLEAN/DEFOG WINDSHIELD"),
        },
        0x5101 => LeafDtcKnowledgeSpec {
            code: "C1101",
            description: "ABS Wheel Speed Sensor RR (Disables FEB/VDC)",
            likely_cause: "Check RR wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("RR WHEEL SENSOR (C1101) -> DISABLES FEB/VDC"),
        },
        0x5105 => LeafDtcKnowledgeSpec {
            code: "C1105",
            description: "ABS Wheel Speed Sensor RR (Disables FEB/VDC)",
            likely_cause: "Check RR wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("RR WHEEL SENSOR (C1105) -> DISABLES FEB/VDC"),
        },
        0x5102 => LeafDtcKnowledgeSpec {
            code: "C1102",
            description: "ABS Wheel Speed Sensor RL (Disables FEB/VDC)",
            likely_cause: "Check RL wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("RL WHEEL SENSOR (C1102) -> DISABLES FEB/VDC"),
        },
        0x5106 => LeafDtcKnowledgeSpec {
            code: "C1106",
            description: "ABS Wheel Speed Sensor RL (Disables FEB/VDC)",
            likely_cause: "Check RL wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("RL WHEEL SENSOR (C1106) -> DISABLES FEB/VDC"),
        },
        0x5103 => LeafDtcKnowledgeSpec {
            code: "C1103",
            description: "ABS Wheel Speed Sensor FR (Disables FEB/VDC)",
            likely_cause: "Check FR wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("FR WHEEL SENSOR (C1103) -> DISABLES FEB/VDC"),
        },
        0x5107 => LeafDtcKnowledgeSpec {
            code: "C1107",
            description: "ABS Wheel Speed Sensor FR (Disables FEB/VDC)",
            likely_cause: "Check FR wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("FR WHEEL SENSOR (C1107) -> DISABLES FEB/VDC"),
        },
        0x5104 => LeafDtcKnowledgeSpec {
            code: "C1104",
            description: "ABS Wheel Speed Sensor FL (Disables FEB/VDC)",
            likely_cause: "Check FL wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("FL WHEEL SENSOR (C1104) -> DISABLES FEB/VDC"),
        },
        0x5108 => LeafDtcKnowledgeSpec {
            code: "C1108",
            description: "ABS Wheel Speed Sensor FL (Disables FEB/VDC)",
            likely_cause: "Check FL wheel speed sensor harness, connector, and tone ring",
            short_headline: Some("FL WHEEL SENSOR (C1108) -> DISABLES FEB/VDC"),
        },
        0x5143 => LeafDtcKnowledgeSpec {
            code: "C1143",
            description: "Steering Angle Sensor (Disables ProPILOT/FEB)",
            likely_cause: "Perform steering angle zero-point calibration; check clockspring",
            short_headline: Some("STEERING SENSOR (C1143) -> RECALIBRATE SAS"),
        },
        0x5116 => LeafDtcKnowledgeSpec {
            code: "C1116",
            description: "Stop Lamp Switch / VCM Signal Fault",
            likely_cause: "Inspect brake stop lamp switch adjustment and VCM/inverter faults",
            short_headline: Some("BRAKE/VCM SIGNAL (C1116) -> CHECK SWITCH/VCM"),
        },
        0x5130 => LeafDtcKnowledgeSpec {
            code: "C1130",
            description: "Stop Lamp Switch / VCM Signal Fault",
            likely_cause: "Inspect brake stop lamp switch adjustment and VCM/inverter faults",
            short_headline: Some("BRAKE/VCM SIGNAL (C1130) -> CHECK SWITCH/VCM"),
        },
        0xD000 => LeafDtcKnowledgeSpec {
            code: "U1000",
            description: "CAN Communication Circuit / Bus Off",
            likely_cause: "Check 12V aux battery health, CAN bus wiring, and chassis grounds",
            short_headline: Some("CAN BUS COMM (U1000) -> CHECK 12V & WIRING"),
        },
        0xD001 => LeafDtcKnowledgeSpec {
            code: "U1001",
            description: "CAN Communication Circuit / Bus Off",
            likely_cause: "Check 12V aux battery health, CAN bus wiring, and chassis grounds",
            short_headline: Some("CAN BUS COMM (U1001) -> CHECK 12V & WIRING"),
        },
        _ => return None,
    };
    Some(spec)
}

/// Nissan Leaf ZE1 ADAS / FEB / AEB / ABS / EV root-cause knowledge lookup with fallback to
/// [`lookup_standard_dtc`] and [`classify_dtc_subsystem`].
///
/// Returns `(description, likely_cause, optional_short_headline)`.
#[cfg(feature = "alloc")]
pub fn lookup_leaf_dtc_knowledge(base: Dtc, ecu_name: &str) -> (String, String, Option<String>) {
    if let Some(spec) = lookup_leaf_ze1_dtc(base) {
        return (
            String::from(spec.description),
            String::from(spec.likely_cause),
            spec.short_headline.map(String::from),
        );
    }

    let ascii = base.to_ascii();
    let code5 = core::str::from_utf8(&ascii).unwrap_or("?????");
    let raw = base.0;

    if (0xC100..=0xC499).contains(&raw) {
        let desc = lookup_standard_dtc(base)
            .map(String::from)
            .unwrap_or_else(|| String::from("Lost Communication / Invalid Data on CAN"));
        return (
            desc,
            format!("Check {ecu_name} CAN bus connectors, power fuse, and 12V voltage"),
            Some(format!("CAN LOST COMM ({code5}) -> CHECK {ecu_name} LINK")),
        );
    }
    if (0x3100..=0x31FF).contains(&raw) {
        let desc = lookup_standard_dtc(base)
            .map(String::from)
            .unwrap_or_else(|| String::from("Nissan EV / HV Battery / Inverter / VCM Fault"));
        return (
            desc,
            String::from("Inspect HV battery, inverter, VCM freeze frame, and 12V battery"),
            Some(format!("EV/VCM FAULT ({code5}) -> CHECK HV/INVERTER/12V")),
        );
    }

    let desc = lookup_standard_dtc(base)
        .map(String::from)
        .unwrap_or_else(|| {
            let sub = classify_dtc_subsystem(base);
            format!("{ecu_name} {sub} fault ({code5})")
        });
    let cause = format!("Inspect {ecu_name} sensor/harness and verify 12V aux voltage");
    (desc, cause, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_ze1_static_dtc_table_codes_match_parsed_u16() {
        let all_codes = [
            "C1A16", "C1A12", "C1A13", "C1A04", "C1A10", "C1A11", "C1A14", "C1A26", "C1B53",
            "C1B54", "C1B55", "C1B56", "C1101", "C1105", "C1102", "C1106", "C1103", "C1107",
            "C1104", "C1108", "C1143", "C1116", "C1130", "U1000", "U1001",
        ];
        for code in all_codes {
            let dtc = Dtc::parse(code).expect("valid DTC");
            let spec = lookup_leaf_ze1_dtc(dtc).expect("known Leaf ZE1 DTC");
            assert_eq!(spec.code, code);
            assert!(!spec.description.is_empty());
            assert!(!spec.likely_cause.is_empty());
            assert!(spec.short_headline.is_some());
        }
        assert!(lookup_leaf_ze1_dtc(Dtc::parse("P0137").unwrap()).is_none());
    }

    #[test]
    fn leaf_ze1_diag_ecu_map_has_adas_and_extended_groups() {
        assert_eq!(LEAF_ZE1_DIAG_ECUS.len(), 18);
        assert_eq!(
            LEAF_ZE1_DIAG_ECUS
                .iter()
                .filter(|e| e.adas_priority)
                .count(),
            10
        );
        assert!(
            LEAF_ZE1_DIAG_ECUS
                .iter()
                .any(|e| e.ecu_name == "RADAR" && e.tx_id == 0x723 && e.rx_id == 0x735)
        );
        assert!(
            LEAF_ZE1_DIAG_ECUS
                .iter()
                .any(|e| e.ecu_name == "LBC" && e.tx_id == 0x79B && e.rx_id == 0x7BB)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn leaf_dtc_knowledge_covers_adas_abs_can_ev_and_generic_fallbacks() {
        for (code, expected_substr) in [
            ("C1A16", "Radar"),
            ("C1A04", "ABS"),
            ("C1A12", "Misalignment"),
            ("C1A10", "Power"),
            ("C1A26", "E-ACT"),
            ("C1B53", "Camera"),
            ("C1104", "Wheel Speed"),
            ("C1143", "Steering"),
            ("C1116", "Stop Lamp"),
            ("U1000", "CAN"),
            ("U0100", "Lost"),
            ("P3176", "EV"),
        ] {
            let (desc, cause, hint) = lookup_leaf_dtc_knowledge(Dtc::parse(code).unwrap(), "RADAR");
            assert!(
                desc.contains(expected_substr),
                "code {code}: expected '{expected_substr}' in '{desc}'"
            );
            assert!(!cause.is_empty());
            assert!(hint.is_some());
        }

        // Standard OBD-II DTC falls back to lookup_standard_dtc with None short_headline
        let (desc, cause, hint) = lookup_leaf_dtc_knowledge(Dtc::parse("P0137").unwrap(), "ECM");
        assert!(!desc.is_empty());
        assert!(cause.contains("ECM"));
        assert!(hint.is_none());

        // Unknown manufacturer DTC falls back to subsystem classifier
        let (desc, cause, hint) = lookup_leaf_dtc_knowledge(Dtc::parse("B1999").unwrap(), "BCM");
        assert!(desc.contains("BCM"));
        assert!(desc.contains("B1999"));
        assert!(cause.contains("BCM"));
        assert!(hint.is_none());
    }
}
