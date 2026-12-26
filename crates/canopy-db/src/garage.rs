//! Dedicated `#![no_std]` zero-alloc deep telemetry & passive CAN signal catalogs for:
//! - **Land Rover Discovery 4 / LR4 (`L319`)**
//! - **Toyota Prius+ / Prius V (`ZVW40`, 2ZR-FXE + Li-Ion HV)**
//! - **Nissan Leaf ZE1 (`ZE1`, 40/62 kWh Li-Ion)**
//!
//! All diagnostic queries are strictly read-only (`UDS 0x22` / `KWP 0x21`) and evaluated
//! with zero heap allocation using fixed-point `FormulaRecord` and `DbcSignalSpec`.

use canopy_proto::{Brand, DbcSignalSpec};

use crate::binary::{FormulaKind, FormulaRecord};

/// Supported deep-profile garage vehicles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GarageVehicle {
    Lr4,
    PriusPlus,
    LeafZe1,
}

impl GarageVehicle {
    pub const ALL: &'static [Self] = &[Self::Lr4, Self::PriusPlus, Self::LeafZe1];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Lr4 => "lr4",
            Self::PriusPlus => "prius-plus",
            Self::LeafZe1 => "leaf-ze1",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Lr4 => "Land Rover Discovery 4 / LR4 (L319)",
            Self::PriusPlus => "Toyota Prius+ / Prius V (ZVW40)",
            Self::LeafZe1 => "Nissan Leaf ZE1 (40/62 kWh)",
        }
    }

    pub const fn brand(self) -> Brand {
        match self {
            Self::Lr4 => Brand::Jlr,
            Self::PriusPlus => Brand::Toyota,
            Self::LeafZe1 => Brand::Nissan,
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        match s {
            "lr4" | "disco4" | "discovery4" | "l319" | "jlr" => Some(Self::Lr4),
            "prius-plus" | "prius+" | "priusv" | "zvw40" | "toyota" => Some(Self::PriusPlus),
            "leaf-ze1" | "leaf" | "ze1" | "nissan" => Some(Self::LeafZe1),
            _ => None,
        }
    }
}

/// Strictly read-only diagnostic request wire format for a garage live signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalRequest {
    /// UDS `0x22 <hi> <lo>` (reply payload starts at byte 3 after `0x62 <hi> <lo>`).
    UdsDid(u16),
    /// KWP2000 `0x21 <lid>` (reply payload starts at byte 2 after `0x61 <lid>`).
    KwpLocal(u8),
}

/// Static specification of one verified deep read-only live signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GarageSignalSpec {
    pub vehicle: GarageVehicle,
    pub ecu_name: &'static str,
    pub tx_id: u16,
    pub rx_id: u16,
    pub request: SignalRequest,
    pub key: &'static str,
    pub label: &'static str,
    pub unit: &'static str,
    pub formula: FormulaRecord,
}

/// Static specification of one passive CAN broadcast signal (from MIT `commaai/opendbc` & `OVMS-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassiveCanSignalSpec {
    pub vehicle: GarageVehicle,
    pub can_id: u16,
    pub key: &'static str,
    pub label: &'static str,
    pub unit: &'static str,
    pub signal: DbcSignalSpec,
}

const fn f_u8(off: u8, num: i32, den: i32, offset_milli: i32) -> FormulaRecord {
    FormulaRecord {
        kind: FormulaKind::LinearU8,
        byte_offset: off,
        bit_shift: 0,
        bit_mask: 0xFF,
        scale_num: num,
        scale_den: den,
        offset_milli,
    }
}

const fn f_u16(off: u8, num: i32, den: i32, offset_milli: i32) -> FormulaRecord {
    FormulaRecord {
        kind: FormulaKind::LinearU16Be,
        byte_offset: off,
        bit_shift: 0,
        bit_mask: 0xFF,
        scale_num: num,
        scale_den: den,
        offset_milli,
    }
}

const fn f_i16(off: u8, num: i32, den: i32, offset_milli: i32) -> FormulaRecord {
    FormulaRecord {
        kind: FormulaKind::LinearI16Be,
        byte_offset: off,
        bit_shift: 0,
        bit_mask: 0xFF,
        scale_num: num,
        scale_den: den,
        offset_milli,
    }
}

const fn f_u24(off: u8, num: i32, den: i32, offset_milli: i32) -> FormulaRecord {
    FormulaRecord {
        kind: FormulaKind::LinearU24Be,
        byte_offset: off,
        bit_shift: 0,
        bit_mask: 0xFF,
        scale_num: num,
        scale_den: den,
        offset_milli,
    }
}

const fn f_u32(off: u8, num: i32, den: i32, offset_milli: i32) -> FormulaRecord {
    FormulaRecord {
        kind: FormulaKind::LinearU32Be,
        byte_offset: off,
        bit_shift: 0,
        bit_mask: 0xFF,
        scale_num: num,
        scale_den: den,
        offset_milli,
    }
}

/// Complete verified read-only live telemetry catalog for LR4, Prius+ ZVW40, and Leaf ZE1.
pub const GARAGE_SIGNALS: &[GarageSignalSpec] = &[
    // =================== Land Rover Discovery 4 / LR4 (L319) ===================
    // ECM (0x7E0 -> 0x7E8, HS-CAN) — OEM SDD L319 MY10/12/14 petrol V8 & diesel 3.0 TDV6/SDV6
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF423),
        key: "fuel_rail_pressure",
        label: "Fuel Rail Pressure (Actual)",
        unit: "kPa",
        formula: f_u16(0, 10, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x03DC),
        key: "fuel_rail_desired_kpa",
        label: "Fuel Rail Pressure (Desired)",
        unit: "kPa",
        formula: f_u16(0, 10, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x033E),
        key: "boost_abs_kpa",
        label: "Boost Absolute Pressure",
        unit: "kPa",
        formula: f_u16(0, 125, 16_384, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF405),
        key: "coolant_temp_c",
        label: "Engine Coolant Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x03E6),
        key: "oil_level_mm",
        label: "Electronic Oil Level",
        unit: "mm",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x03F2),
        key: "oil_volume_l",
        label: "Calculated Engine Oil Volume",
        unit: "L",
        formula: f_u8(0, 1, 10, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x03F3),
        key: "oil_temp_c",
        label: "Sump Oil Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x1310),
        key: "oil_temp_est_c",
        label: "Estimated Oil Temperature",
        unit: "C",
        formula: f_u16(0, 1, 100, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x1313),
        key: "oil_temp_my12_c",
        label: "Engine Oil Temperature (MY12+)",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    // Petrol V8 (AJ133) & V6 (AJ126) health: fuel trims, catalyst temps & camshaft VCT adaptations
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF406),
        key: "stft_b1_pct",
        label: "Short Term Fuel Trim Bank 1",
        unit: "%",
        formula: f_u8(0, 100, 128, -100_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF407),
        key: "ltft_b1_pct",
        label: "Long Term Fuel Trim Bank 1",
        unit: "%",
        formula: f_u8(0, 100, 128, -100_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF408),
        key: "stft_b2_pct",
        label: "Short Term Fuel Trim Bank 2",
        unit: "%",
        formula: f_u8(0, 100, 128, -100_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF409),
        key: "ltft_b2_pct",
        label: "Long Term Fuel Trim Bank 2",
        unit: "%",
        formula: f_u8(0, 100, 128, -100_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF43C),
        key: "cat_temp_b1s1_c",
        label: "Catalyst Temp Bank 1 S1",
        unit: "C",
        formula: f_u16(0, 1, 10, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xF43D),
        key: "cat_temp_b1s2_c",
        label: "Catalyst Temp Bank 1 S2",
        unit: "C",
        formula: f_u16(0, 1, 10, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x040E),
        key: "cam_adapt_in_b1_deg",
        label: "Camshaft Adaptation Intake B1",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x040F),
        key: "cam_adapt_ex_b1_deg",
        label: "Camshaft Adaptation Exhaust B1",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0410),
        key: "cam_adapt_in_b2_deg",
        label: "Camshaft Adaptation Intake B2",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0411),
        key: "cam_adapt_ex_b2_deg",
        label: "Camshaft Adaptation Exhaust B2",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0330),
        key: "vvt_actual_in_b1_deg",
        label: "VVT Actual Position Intake B1",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x032F),
        key: "vvt_actual_ex_b1_deg",
        label: "VVT Actual Position Exhaust B1",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0337),
        key: "vvt_actual_in_b2_deg",
        label: "VVT Actual Position Intake B2",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0331),
        key: "vvt_actual_ex_b2_deg",
        label: "VVT Actual Position Exhaust B2",
        unit: "deg",
        formula: f_u32(0, 1, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x03C3),
        key: "fuel_relief_duty_pct",
        label: "Fuel Pressure Relief Valve Duty",
        unit: "%",
        formula: f_u8(0, 100, 255, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0xDD01),
        key: "ecm_odometer_km",
        label: "ECM Odometer",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0373),
        key: "dpf_diff_p_b1_kpa",
        label: "DPF Differential Pressure Bank 1",
        unit: "kPa",
        formula: f_u16(0, 8, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0373),
        key: "dpf_diff_p_b2_kpa",
        label: "DPF Differential Pressure Bank 2",
        unit: "kPa",
        formula: f_u16(2, 8, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x042C),
        key: "dpf_soot_pct",
        label: "DPF Soot Concentration",
        unit: "%",
        formula: f_u16(0, 100, 65_535, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0397),
        key: "egt_pre_dpf_1_c",
        label: "Exhaust Gas Temp Pre-DPF S1",
        unit: "C",
        formula: f_u8(0, 4, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x0397),
        key: "egt_pre_dpf_2_c",
        label: "Exhaust Gas Temp Pre-DPF S2",
        unit: "C",
        formula: f_u8(1, 4, 1, 0),
    },
    // TCM (0x7E1 -> 0x7E9, HS-CAN) — ZF 6HP28 & 8HP70
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1E69),
        key: "gearbox_temp_c",
        label: "Gearbox Oil Temperature (6HP)",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1FDC),
        key: "gearbox_temp_8hp_c",
        label: "Gearbox Oil Temperature (8HP)",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1FD0),
        key: "gear_current",
        label: "Transmission Current Gear",
        unit: "gear",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1FE0),
        key: "engine_torque_nm",
        label: "Current Engine Torque",
        unit: "Nm",
        formula: f_u8(0, 4, 1, -100_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1E65),
        key: "tcm_fluid_overtemp_cnt",
        label: "Trans Fluid Over-Temp Events",
        unit: "count",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1E66),
        key: "tcm_eng_oil_overtemp_cnt",
        label: "Engine Oil Over-Temp Events",
        unit: "count",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1E71),
        key: "tcm_eng_coolant_overtemp_cnt",
        label: "Engine Coolant Over-Temp Events",
        unit: "count",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1E6A),
        key: "tcm_internal_overtemp_cnt",
        label: "TCM Internal Over-Temp Events",
        unit: "count",
        formula: f_u8(0, 1, 1, 0),
    },
    // ABS (0x760 -> 0x768, HS-CAN)
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ABS",
        tx_id: 0x760,
        rx_id: 0x768,
        request: SignalRequest::UdsDid(0x2B06),
        key: "wheel_fl_kmh",
        label: "Wheel Speed FL",
        unit: "km/h",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ABS",
        tx_id: 0x760,
        rx_id: 0x768,
        request: SignalRequest::UdsDid(0x2B07),
        key: "wheel_fr_kmh",
        label: "Wheel Speed FR",
        unit: "km/h",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ABS",
        tx_id: 0x760,
        rx_id: 0x768,
        request: SignalRequest::UdsDid(0x2B08),
        key: "wheel_rl_kmh",
        label: "Wheel Speed RL",
        unit: "km/h",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ABS",
        tx_id: 0x760,
        rx_id: 0x768,
        request: SignalRequest::UdsDid(0x2B09),
        key: "wheel_rr_kmh",
        label: "Wheel Speed RR",
        unit: "km/h",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ABS",
        tx_id: 0x760,
        rx_id: 0x768,
        request: SignalRequest::UdsDid(0x3302),
        key: "steering_angle_deg",
        label: "Steering Wheel Angle",
        unit: "deg",
        formula: f_u16(0, 1, 10, -780_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ABS",
        tx_id: 0x760,
        rx_id: 0x768,
        request: SignalRequest::UdsDid(0xDD01),
        key: "abs_odometer_km",
        label: "ABS Total Distance",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    // RLM Air Suspension (0x7D3 -> 0x7DB, HS-CAN) — OEM L319 heights, gallery pressure & compressor
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B03),
        key: "corner_height_fl_mm",
        label: "Air Suspension Height FL",
        unit: "mm",
        formula: f_u16(0, 1, 1, -200_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B04),
        key: "corner_height_fr_mm",
        label: "Air Suspension Height FR",
        unit: "mm",
        formula: f_u16(0, 1, 1, -200_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B05),
        key: "corner_height_rl_mm",
        label: "Air Suspension Height RL",
        unit: "mm",
        formula: f_u16(0, 1, 1, -200_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B06),
        key: "corner_height_rr_mm",
        label: "Air Suspension Height RR",
        unit: "mm",
        formula: f_u16(0, 1, 1, -200_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B07),
        key: "air_gallery_pressure_kpa",
        label: "Air Suspension Gallery Pressure",
        unit: "kPa",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0xD11C),
        key: "compressor_motor_temp_c",
        label: "Air Compressor Motor Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B70),
        key: "height_sensor_fl_v",
        label: "Height Sensor FL Voltage",
        unit: "V",
        formula: f_u8(0, 25, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B71),
        key: "height_sensor_fr_v",
        label: "Height Sensor FR Voltage",
        unit: "V",
        formula: f_u8(0, 25, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B72),
        key: "height_sensor_rl_v",
        label: "Height Sensor RL Voltage",
        unit: "V",
        formula: f_u8(0, 25, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B73),
        key: "height_sensor_rr_v",
        label: "Height Sensor RR Voltage",
        unit: "V",
        formula: f_u8(0, 25, 1000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B4D),
        key: "terrain_mode",
        label: "Terrain Response Mode",
        unit: "mode",
        formula: f_u8(0, 1, 1, 0),
    },
    // PBM Electronic Parking Brake (0x756 -> 0x75E, HS-CAN) — actuator wear counters
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "PBM",
        tx_id: 0x756,
        rx_id: 0x75E,
        request: SignalRequest::UdsDid(0x2B20),
        key: "epb_static_activations",
        label: "EPB Static Activations Count",
        unit: "count",
        formula: f_u32(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "PBM",
        tx_id: 0x756,
        rx_id: 0x75E,
        request: SignalRequest::UdsDid(0x2B21),
        key: "epb_dynamic_activations",
        label: "EPB Dynamic Activations Count",
        unit: "count",
        formula: f_u32(0, 1, 1, 0),
    },
    // RDCM Rear E-Diff (0x795 -> 0x79D, HS-CAN) & TCCM Transfer Case (0x761 -> 0x769, HS-CAN)
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RDCM",
        tx_id: 0x795,
        rx_id: 0x79D,
        request: SignalRequest::UdsDid(0x1E8A),
        key: "rear_diff_temp_c",
        label: "Rear E-Diff Sump Oil Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RDCM",
        tx_id: 0x795,
        rx_id: 0x79D,
        request: SignalRequest::UdsDid(0xD11D),
        key: "rear_diff_clutch_temp_c",
        label: "Rear E-Diff Clutch Temp",
        unit: "C",
        formula: f_u8(0, 2, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RDCM",
        tx_id: 0x795,
        rx_id: 0x79D,
        request: SignalRequest::UdsDid(0xD11E),
        key: "rear_diff_clutch_overtemp_cnt",
        label: "Rear E-Diff Clutch Over-Temp Events",
        unit: "count",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RDCM",
        tx_id: 0x795,
        rx_id: 0x79D,
        request: SignalRequest::UdsDid(0xD11F),
        key: "rear_diff_motor_overtemp_cnt",
        label: "Rear E-Diff Motor Over-Temp Events",
        unit: "count",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCCM",
        tx_id: 0x761,
        rx_id: 0x769,
        request: SignalRequest::UdsDid(0xD11C),
        key: "tccm_motor_temp_c",
        label: "Transfer Case Motor Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCCM",
        tx_id: 0x761,
        rx_id: 0x769,
        request: SignalRequest::UdsDid(0xD11F),
        key: "tccm_motor_overtemp_cnt",
        label: "Transfer Case Over-Temp Events",
        unit: "count",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCCM",
        tx_id: 0x761,
        rx_id: 0x769,
        request: SignalRequest::UdsDid(0xD12A),
        key: "tccm_adapt_count",
        label: "Transfer Case Adaptation Count",
        unit: "count",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "TCCM",
        tx_id: 0x761,
        rx_id: 0x769,
        request: SignalRequest::UdsDid(0x196C),
        key: "tccm_target_torque_nm",
        label: "Transfer Case Target Torque",
        unit: "Nm",
        formula: f_u16(0, 1, 1, 0),
    },
    // BCM (0x726 -> 0x72E, HS-CAN) — 12V BMS, ambient & TPMS
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x4028),
        key: "bms_soc_pct",
        label: "12V Battery State of Charge",
        unit: "%",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x402A),
        key: "bms_voltage_v",
        label: "12V Battery Voltage (BMS)",
        unit: "V",
        formula: f_u8(0, 1, 20, 6_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x402B),
        key: "bms_current_a",
        label: "12V Battery Current (BMS)",
        unit: "A",
        formula: f_u8(0, 1, 1, -127_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x4029),
        key: "bms_temp_c",
        label: "12V Battery Temp (BMS)",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x4035),
        key: "bms_lowest_soc_pct",
        label: "12V Battery Lowest SOC",
        unit: "%",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x4027),
        key: "bms_days_in_service",
        label: "12V Battery Days in Service",
        unit: "days",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x4020),
        key: "bms_reset_count",
        label: "12V Battery Reset Count",
        unit: "count",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x4025),
        key: "bms_quiescent_ma",
        label: "12V Quiescent Sleep Current",
        unit: "mA",
        formula: f_u16(0, 1, 2, -1_000_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x401C),
        key: "bms_sleep_discharge_pct",
        label: "Cumulative Sleep Discharge",
        unit: "%",
        formula: f_u16(0, 1, 50, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0xA494),
        key: "ambient_temp_c",
        label: "External Ambient Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x4127),
        key: "tpms_missing_units",
        label: "Missing TPMS Wheel Units",
        unit: "count",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0xDD01),
        key: "bcm_odometer_km",
        label: "BCM Total Distance",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    // VIM Immobilizer (0x722 -> 0x72A, HS-CAN, MY12+) — byte 1 of 2-byte response
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "VIM",
        tx_id: 0x722,
        rx_id: 0x72A,
        request: SignalRequest::UdsDid(0xFD02),
        key: "vim_unlock_cycles",
        label: "Immobilizer Unlock Cycles",
        unit: "count",
        formula: f_u8(1, 1, 1, 0),
    },
    // ATCM All-Terrain (0x792 -> 0x79A, HS-CAN) — off-road mode distance history (km)
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ATCM",
        tx_id: 0x792,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x2A36),
        key: "atcm_dist_normal_km",
        label: "Terrain Dist: Normal (High Range)",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ATCM",
        tx_id: 0x792,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x2A37),
        key: "atcm_dist_grass_snow_km",
        label: "Terrain Dist: Grass/Gravel/Snow",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ATCM",
        tx_id: 0x792,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x2A38),
        key: "atcm_dist_mud_ruts_km",
        label: "Terrain Dist: Mud & Ruts",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ATCM",
        tx_id: 0x792,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x2A39),
        key: "atcm_dist_sand_km",
        label: "Terrain Dist: Sand",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ATCM",
        tx_id: 0x792,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x2A3A),
        key: "atcm_dist_rock_crawl_km",
        label: "Terrain Dist: Rock Crawl",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    // IPC (0x720 -> 0x728, HS-CAN) — OEM Odo_Diag.bin & ADR-0024: 1 km/LSB (24-bit BE)
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "IPC",
        tx_id: 0x720,
        rx_id: 0x728,
        request: SignalRequest::UdsDid(0x61BB),
        key: "odometer_km",
        label: "IPC Odometer",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "IPC",
        tx_id: 0x720,
        rx_id: 0x728,
        request: SignalRequest::UdsDid(0xD111),
        key: "ipc_supply_v",
        label: "IPC Supply Voltage",
        unit: "V",
        formula: f_u8(0, 1, 10, 0),
    },
    // =================== Toyota Prius+ / Prius V (ZVW40, 2-way verified: priuscan MIT + OBDb) ===================
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "GW",
        tx_id: 0x700,
        rx_id: 0x708,
        request: SignalRequest::UdsDid(0x1002),
        key: "aux_12v_v",
        label: "12V Auxiliary Voltage",
        unit: "V",
        formula: f_u16(0, 12207, 10_000_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "GW",
        tx_id: 0x700,
        rx_id: 0x708,
        request: SignalRequest::UdsDid(0x1041),
        key: "coolant_ign_c",
        label: "Coolant Temp at Ignition",
        unit: "C",
        formula: f_u8(0, 625, 1000, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x61),
        key: "mg1_temp_c",
        label: "MG1 Motor Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x61),
        key: "mg1_rpm",
        label: "MG1 Revolution Speed",
        unit: "rpm",
        formula: f_u16(3, 1, 1, -16_383_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x62),
        key: "mg2_temp_c",
        label: "MG2 Motor Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x62),
        key: "mg2_rpm",
        label: "MG2 Revolution Speed",
        unit: "rpm",
        formula: f_u16(3, 1, 1, -16_383_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x67),
        key: "mg1_torque_nm",
        label: "MG1 Motor Torque",
        unit: "Nm",
        formula: f_u16(0, 1, 8, -4_096_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x70),
        key: "inv_mg1_temp_c",
        label: "Inverter MG1 Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x71),
        key: "inv_mg2_temp_c",
        label: "Inverter MG2 Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x74),
        key: "boost_conv_temp_c",
        label: "Boost Converter Temp (Upper)",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x74),
        key: "boost_conv_lower_c",
        label: "Boost Converter Temp (Lower)",
        unit: "C",
        formula: f_u8(1, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x75),
        key: "inv_pump_rpm",
        label: "Inverter Water Pump Speed",
        unit: "rpm",
        formula: f_u16(1, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x75),
        key: "inv_coolant_c",
        label: "Inverter Coolant Temp",
        unit: "C",
        formula: f_u8(3, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x87),
        key: "hv_intake_temp_c",
        label: "HV Battery Intake Temp",
        unit: "C",
        formula: f_u16(0, 2559, 655_350, -50_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x87),
        key: "hv_bat_t1_c",
        label: "HV Battery Temp Sensor 1",
        unit: "C",
        formula: f_u16(2, 2559, 655_350, -50_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x87),
        key: "hv_bat_t2_c",
        label: "HV Battery Temp Sensor 2",
        unit: "C",
        formula: f_u16(4, 2559, 655_350, -50_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x87),
        key: "hv_bat_t3_c",
        label: "HV Battery Temp Sensor 3",
        unit: "C",
        formula: f_u16(6, 2559, 655_350, -50_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x8E),
        key: "hv_fan_pct",
        label: "HV Battery Cooling Fan",
        unit: "%",
        formula: f_u8(0, 1, 2, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x98),
        key: "hv_current_a",
        label: "HV Battery Pack Current",
        unit: "A",
        formula: f_u16(0, 1, 100, -327_680),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x98),
        key: "hv_discharge_lim_kw",
        label: "HV Discharge Power Limit",
        unit: "kW",
        formula: f_u8(2, 1, 2, -64_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_ECU",
        tx_id: 0x7E2,
        rx_id: 0x7EA,
        request: SignalRequest::KwpLocal(0x98),
        key: "hv_charge_lim_kw",
        label: "HV Charge Power Limit",
        unit: "kW",
        formula: f_u8(3, 1, 2, -64_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HV_BAT",
        tx_id: 0x7E3,
        rx_id: 0x7EB,
        request: SignalRequest::KwpLocal(0xCE),
        key: "hv_soc_pct",
        label: "HV Battery State of Charge",
        unit: "%",
        formula: f_u8(0, 1, 2, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HVAC",
        tx_id: 0x7C4,
        rx_id: 0x7CC,
        request: SignalRequest::KwpLocal(0x21),
        key: "cabin_temp_c",
        label: "Cabin Air Temperature",
        unit: "C",
        formula: f_u8(0, 1, 4, -6_500),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HVAC",
        tx_id: 0x7C4,
        rx_id: 0x7CC,
        request: SignalRequest::KwpLocal(0x49),
        key: "ac_compressor_rpm",
        label: "A/C Compressor Speed",
        unit: "rpm",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "HVAC",
        tx_id: 0x7C4,
        rx_id: 0x7CC,
        request: SignalRequest::KwpLocal(0x4B),
        key: "ac_evap_temp_c",
        label: "A/C Evaporator Temp",
        unit: "C",
        formula: f_u8(0, 7, 20, -29_700),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name: "ABS",
        tx_id: 0x7B0,
        rx_id: 0x7B8,
        request: SignalRequest::KwpLocal(0x07),
        key: "brake_mc_pressure_v",
        label: "Brake Master Cylinder Pressure",
        unit: "V",
        formula: f_u8(0, 1, 51, 0),
    },
    // =================== Nissan Leaf ZE1 (40/62 kWh, OVMS-3 MIT + 2019 ZE1 capture verified) ===================
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x61),
        key: "hv_soh_pct",
        label: "Battery State of Health (SOH)",
        unit: "%",
        formula: f_u16(2, 1, 100, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x01),
        key: "lbc_pack_v",
        label: "LBC Group-1 Pack Voltage",
        unit: "V",
        formula: f_u16(18, 1, 100, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x01),
        key: "hv_hx_pct",
        label: "Battery Conductance Health (Hx)",
        unit: "%",
        formula: f_u16(28, 1, 100, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x02),
        key: "hv_pack_v",
        label: "HV Battery Pack Voltage",
        unit: "V",
        formula: f_u16(192, 1, 100, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x04),
        key: "hv_temp_1_c",
        label: "HV Pack Sensor 1 Temp",
        unit: "C",
        formula: f_u8(2, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x04),
        key: "hv_temp_2_c",
        label: "HV Pack Sensor 2 Temp",
        unit: "C",
        formula: f_u8(5, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x04),
        key: "hv_temp_4_c",
        label: "HV Pack Sensor 4 Temp",
        unit: "C",
        formula: f_u8(11, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1103),
        key: "aux_12v_v",
        label: "12V Battery Voltage",
        unit: "V",
        formula: f_u8(0, 2, 25, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1151),
        key: "ac_ptc_power_w",
        label: "A/C & PTC Heater Power",
        unit: "W",
        formula: f_u8(0, 250, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1152),
        key: "aux_load_power_w",
        label: "12V Auxiliary Equipment Power",
        unit: "W",
        formula: f_u8(0, 100, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1203),
        key: "qc_chademo_count",
        label: "Quick Charges (CHAdeMO)",
        unit: "count",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1205),
        key: "l1l2_ac_count",
        label: "L1/L2 AC Charges",
        unit: "count",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1183),
        key: "aux_12v_current_a",
        label: "12V Battery Current",
        unit: "A",
        formula: f_i16(0, 1, 256, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E01),
        key: "odometer_km",
        label: "Meter Odometer (UDS 0x0E01)",
        unit: "km",
        formula: f_u24(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E2D),
        key: "dash_soc_pct",
        label: "Dashboard Display SOC",
        unit: "%",
        formula: f_u8(14, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E25),
        key: "tpms_fr_kpa",
        label: "TPMS Front Right",
        unit: "kPa",
        formula: f_u8(0, 17237, 10_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E26),
        key: "tpms_fl_kpa",
        label: "TPMS Front Left",
        unit: "kPa",
        formula: f_u8(0, 17237, 10_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E27),
        key: "tpms_rr_kpa",
        label: "TPMS Rear Right",
        unit: "kPa",
        formula: f_u8(0, 17237, 10_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E28),
        key: "tpms_rl_kpa",
        label: "TPMS Rear Left",
        unit: "kPa",
        formula: f_u8(0, 17237, 10_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "HVAC",
        tx_id: 0x744,
        rx_id: 0x764,
        request: SignalRequest::KwpLocal(0x10),
        key: "ambient_temp_c",
        label: "Ambient Air Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "HVAC",
        tx_id: 0x744,
        rx_id: 0x764,
        request: SignalRequest::KwpLocal(0x10),
        key: "cabin_temp_c",
        label: "Cabin Temperature",
        unit: "C",
        formula: f_u8(1, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "HVAC",
        tx_id: 0x744,
        rx_id: 0x764,
        request: SignalRequest::KwpLocal(0x10),
        key: "evap_temp_c",
        label: "Evaporator Temperature",
        unit: "C",
        formula: f_u8(2, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "RADAR",
        tx_id: 0x723,
        rx_id: 0x735,
        request: SignalRequest::UdsDid(0x0107),
        key: "propilot_radar_m",
        label: "ProPILOT Radar Distance",
        unit: "m",
        formula: f_u16(0, 1, 10, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "RADAR",
        tx_id: 0x723,
        rx_id: 0x735,
        request: SignalRequest::UdsDid(0x0110),
        key: "steer_angle_deg",
        label: "Steering Angle",
        unit: "deg",
        formula: f_i16(0, 1, 10, 0),
    },
    // Real-hardware-verified Leaf ZE1 deep telemetry (anti-rollback BMS odometer, lifetime ON clock,
    // Inverter HV DC-link & thermal peaks, 4-wheel ABS speeds, cluster range/speed, ProPILOT rel speed)
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "LBC",
        tx_id: 0x79B,
        rx_id: 0x7BB,
        request: SignalRequest::KwpLocal(0x65),
        key: "bms_odometer_km",
        label: "Internal BMS Odometer (LBC 0x21 0x65)",
        unit: "km",
        formula: f_u32(16, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1202),
        key: "lifetime_on_hours",
        label: "Lifetime Ignition-ON Time",
        unit: "h",
        formula: f_u32(0, 1, 360, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1211),
        key: "lifetime_awake_hours",
        label: "Lifetime 12V-Awake Time",
        unit: "h",
        formula: f_u32(0, 1, 360, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x121A),
        key: "vcm_speed_kmh",
        label: "VCM Vehicle Speed",
        unit: "km/h",
        formula: f_u16(0, 1, 10, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1255),
        key: "motor_rpm",
        label: "Traction Motor RPM",
        unit: "rpm",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "CHARGER",
        tx_id: 0x797,
        rx_id: 0x79A,
        request: SignalRequest::UdsDid(0x1146),
        key: "motor_power_w",
        label: "Traction Motor Power",
        unit: "W",
        formula: f_u16(0, 40, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "INVERTER",
        tx_id: 0x784,
        rx_id: 0x78C,
        request: SignalRequest::UdsDid(0x1222),
        key: "inverter_dc_bus_v",
        label: "Inverter HV DC-Link Voltage",
        unit: "V",
        formula: f_u16(0, 1, 2, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "INVERTER",
        tx_id: 0x784,
        rx_id: 0x78C,
        request: SignalRequest::UdsDid(0x1121),
        key: "inverter_board_temp_c",
        label: "Inverter Board Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "INVERTER",
        tx_id: 0x784,
        rx_id: 0x78C,
        request: SignalRequest::UdsDid(0x112D),
        key: "motor_stator_temp_c",
        label: "Motor Stator Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "INVERTER",
        tx_id: 0x784,
        rx_id: 0x78C,
        request: SignalRequest::UdsDid(0x112E),
        key: "motor_stator_peak_c",
        label: "Motor Stator Lifetime Peak Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E00),
        key: "cluster_speed_kmh",
        label: "Cluster Vehicle Speed",
        unit: "km/h",
        formula: f_u16(0, 1, 100, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "METER",
        tx_id: 0x743,
        rx_id: 0x763,
        request: SignalRequest::UdsDid(0x0E2E),
        key: "est_range_km",
        label: "Estimated Range Remaining",
        unit: "km",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "ABS",
        tx_id: 0x740,
        rx_id: 0x760,
        request: SignalRequest::UdsDid(0x120C),
        key: "wheel_fl_kmh",
        label: "ABS Front-Left Wheel Speed",
        unit: "km/h",
        formula: f_u16(0, 1, 200, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "ABS",
        tx_id: 0x740,
        rx_id: 0x760,
        request: SignalRequest::UdsDid(0x120D),
        key: "wheel_fr_kmh",
        label: "ABS Front-Right Wheel Speed",
        unit: "km/h",
        formula: f_u16(0, 1, 200, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "ABS",
        tx_id: 0x740,
        rx_id: 0x760,
        request: SignalRequest::UdsDid(0x120E),
        key: "wheel_rl_kmh",
        label: "ABS Rear-Left Wheel Speed",
        unit: "km/h",
        formula: f_u16(0, 1, 200, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "ABS",
        tx_id: 0x740,
        rx_id: 0x760,
        request: SignalRequest::UdsDid(0x120F),
        key: "wheel_rr_kmh",
        label: "ABS Rear-Right Wheel Speed",
        unit: "km/h",
        formula: f_u16(0, 1, 200, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "RADAR",
        tx_id: 0x723,
        rx_id: 0x735,
        request: SignalRequest::UdsDid(0x0108),
        key: "propilot_rel_speed_ms",
        label: "ProPILOT Target Relative Speed",
        unit: "m/s",
        formula: f_i16(0, 1, 10, 0),
    },
];

/// Verified passive CAN broadcast signals (MIT: `jaguar-xf-x250-can`, `commaai/opendbc`, `leaf_can_bus_messages`, `OVMS-3`).
pub const GARAGE_PASSIVE_SIGNALS: &[PassiveCanSignalSpec] = &[
    // Land Rover Discovery 4 / LR4 — JLR T5/X250 Dual-Bus HS-CAN & MS-CAN (jaguar-xf-x250-can, MIT)
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x20B, // c_HS_ABS_WheelSpeed_0x20B : i_VehicleSpeed 55|16@0+ (0.01,0)
        key: "vehicle_speed_kmh",
        label: "Vehicle Speed (Passive HS-CAN 0x20B)",
        unit: "km/h",
        signal: DbcSignalSpec {
            start_bit: 55,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 100,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x20B, // c_HS_ABS_WheelSpeed_0x20B : i_BrakePressure 33|10@0+ (0.2,0)
        key: "brake_pressure_bar",
        label: "ABS Brake Pressure (Passive HS-CAN 0x20B)",
        unit: "bar",
        signal: DbcSignalSpec {
            start_bit: 33,
            bit_len: 10,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 5,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x217, // c_HS_IPC_BatteryCurrentRelay_0x217 : 32|8@1+ (1,-127)
        key: "battery_current_a",
        label: "BMS Charging Current (Passive HS-CAN 0x217)",
        unit: "A",
        signal: DbcSignalSpec {
            start_bit: 32,
            bit_len: 8,
            big_endian: false,
            signed: false,
            scale_num: 1,
            scale_den: 1,
            offset_milli: -127_000,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x257, // c_HS_IPC_RTCClock_0x257 : c_BatteryVoltage_Relay 8|8@1+ (0.05,6)
        key: "battery_voltage_v",
        label: "BMS Battery Voltage (Passive HS-CAN 0x257)",
        unit: "V",
        signal: DbcSignalSpec {
            start_bit: 8,
            bit_len: 8,
            big_endian: false,
            signed: false,
            scale_num: 1,
            scale_den: 20,
            offset_milli: 6_000,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x280, // i_HS_SteeringAngle_0x280 : 55|16@0+ (0.1,-780)
        key: "steer_angle_deg",
        label: "Steering Angle (Passive HS-CAN 0x280)",
        unit: "deg",
        signal: DbcSignalSpec {
            start_bit: 55,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 10,
            offset_milli: -780_000,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x295, // c_HS_ECM_RPM_0x295 : c_RPM_Raw 52|13@0+ (1,0)
        key: "engine_rpm",
        label: "Engine RPM (Passive HS-CAN 0x295)",
        unit: "rpm",
        signal: DbcSignalSpec {
            start_bit: 52,
            bit_len: 13,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 1,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x315, // i_HS_AirTemperature_0x315 : 9|10@0+ (0.25,-128)
        key: "ambient_temp_c",
        label: "Ambient Air Temp (Passive HS-CAN 0x315)",
        unit: "C",
        signal: DbcSignalSpec {
            start_bit: 9,
            bit_len: 10,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 4,
            offset_milli: -128_000,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x3D3, // i_HS_TransmissionOilTemp_0x3D3 : 39|8@0+ (1,-40)
        key: "trans_oil_temp_c",
        label: "Transmission Oil Temp (Passive HS-CAN 0x3D3)",
        unit: "C",
        signal: DbcSignalSpec {
            start_bit: 39,
            bit_len: 8,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 1,
            offset_milli: -40_000,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x188, // c_MS_IPC_Odometer_0x188 : c_Odometer_KM_Raw 39|24@0+ (0.1,0)
        key: "ms_odometer_km",
        label: "IPC Odometer (Passive MS-CAN 0x188)",
        unit: "km",
        signal: DbcSignalSpec {
            start_bit: 39,
            bit_len: 24,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 10,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::Lr4,
        can_id: 0x1A8, // c_MS_RJB_BMS_Battery_0x1A8 : BatteryVoltage 24|8@1+ (0.05,6)
        key: "ms_bms_voltage_v",
        label: "RJB BMS Voltage (Passive MS-CAN 0x1A8)",
        unit: "V",
        signal: DbcSignalSpec {
            start_bit: 24,
            bit_len: 8,
            big_endian: false,
            signed: false,
            scale_num: 1,
            scale_den: 20,
            offset_milli: 6_000,
        },
    },
    // Toyota Prius / Prius+ (2-way cross-validated: commaai/opendbc toyota_prius_2010_pt.dbc MIT + priuscan)
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x025, // BO_ 37 STEER_ANGLE_SENSOR
        key: "steer_angle_deg",
        label: "Steering Angle (Passive CAN 0x025)",
        unit: "deg",
        signal: DbcSignalSpec {
            start_bit: 3,
            bit_len: 12,
            big_endian: true,
            signed: true,
            scale_num: 3,
            scale_den: 2,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x0B4, // BO_ 180 SPEED (0.01 km/h == 0.0062 mph)
        key: "vehicle_speed_kmh",
        label: "Vehicle Speed (Passive CAN 0x0B4)",
        unit: "km/h",
        signal: DbcSignalSpec {
            start_bit: 47,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 100,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x1C4, // BO_ 452 POWERTRAIN : ENGINE_RPM 7|16@0+ (1,0)
        key: "engine_rpm",
        label: "ICE Engine RPM (Passive CAN 0x1C4)",
        unit: "rpm",
        signal: DbcSignalSpec {
            start_bit: 7,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 1,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x0AA, // BO_ 170 WHEEL_SPEEDS : WHEEL_SPEED_FR 7|16@0+ (0.01,-67.67)
        key: "wheel_speed_fr_kmh",
        label: "ABS Wheel Speed FR (Passive CAN 0x0AA)",
        unit: "km/h",
        signal: DbcSignalSpec {
            start_bit: 7,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 100,
            offset_milli: -67_670,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x0AA, // BO_ 170 WHEEL_SPEEDS : WHEEL_SPEED_FL 23|16@0+ (0.01,-67.67)
        key: "wheel_speed_fl_kmh",
        label: "ABS Wheel Speed FL (Passive CAN 0x0AA)",
        unit: "km/h",
        signal: DbcSignalSpec {
            start_bit: 23,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 100,
            offset_milli: -67_670,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x0AA, // BO_ 170 WHEEL_SPEEDS : WHEEL_SPEED_RR 39|16@0+ (0.01,-67.67)
        key: "wheel_speed_rr_kmh",
        label: "ABS Wheel Speed RR (Passive CAN 0x0AA)",
        unit: "km/h",
        signal: DbcSignalSpec {
            start_bit: 39,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 100,
            offset_milli: -67_670,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x0AA, // BO_ 170 WHEEL_SPEEDS : WHEEL_SPEED_RL 55|16@0+ (0.01,-67.67)
        key: "wheel_speed_rl_kmh",
        label: "ABS Wheel Speed RL (Passive CAN 0x0AA)",
        unit: "km/h",
        signal: DbcSignalSpec {
            start_bit: 55,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 100,
            offset_milli: -67_670,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x245, // BO_ 581 GAS_PEDAL : 23|8@0+ (0.5%,0) [opendbc + priuscan MIT]
        key: "gas_pedal_pct",
        label: "Accelerator Pedal (Passive CAN 0x245)",
        unit: "%",
        signal: DbcSignalSpec {
            start_bit: 23,
            bit_len: 8,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 2,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::PriusPlus,
        can_id: 0x611, // Combination meter odometer bytes[5..7] BE km [priuscan MIT]
        key: "passive_odometer_km",
        label: "Combination Meter Odometer (Passive CAN 0x611)",
        unit: "km",
        signal: DbcSignalSpec {
            start_bit: 47,
            bit_len: 24,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 1,
            offset_milli: 0,
        },
    },
    // Nissan Leaf ZE1 EV-CAN (cross-validated: dalathegreat/leaf_can_bus_messages EV-can_ZE1.dbc + OVMS-3 MIT)
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        can_id: 0x1DA, // MG_OutputRevolution : 39|15@0- (1,0)
        key: "motor_rpm",
        label: "EM57 Motor RPM (Passive EV-CAN 0x1DA)",
        unit: "rpm",
        signal: DbcSignalSpec {
            start_bit: 39,
            bit_len: 15,
            big_endian: true,
            signed: true,
            scale_num: 1,
            scale_den: 1,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        can_id: 0x1DA, // MG_EffectiveTorque : 18|11@0- (0.5,0)
        key: "motor_torque_nm",
        label: "EM57 Motor Torque (Passive EV-CAN 0x1DA)",
        unit: "Nm",
        signal: DbcSignalSpec {
            start_bit: 18,
            bit_len: 11,
            big_endian: true,
            signed: true,
            scale_num: 1,
            scale_den: 2,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        can_id: 0x1DB, // LB_Total_Voltage : 23|10@0+ (0.5,0)
        key: "lbc_bus_voltage_v",
        label: "LBC HV Bus Voltage (Passive EV-CAN 0x1DB)",
        unit: "V",
        signal: DbcSignalSpec {
            start_bit: 23,
            bit_len: 10,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 2,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        can_id: 0x1DB, // LB_Current : 7|11@0- (0.5,0)
        key: "lbc_current_a",
        label: "LBC Pack Current (Passive EV-CAN 0x1DB)",
        unit: "A",
        signal: DbcSignalSpec {
            start_bit: 7,
            bit_len: 11,
            big_endian: true,
            signed: true,
            scale_num: 1,
            scale_den: 2,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        can_id: 0x1DC, // LB_Discharge_Power_Limit : 7|10@0+ (0.25,0)
        key: "lbc_discharge_limit_kw",
        label: "LBC Max Discharge Power (EV-CAN 0x1DC)",
        unit: "kW",
        signal: DbcSignalSpec {
            start_bit: 7,
            bit_len: 10,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 4,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        can_id: 0x5BC, // LB_Remain_Capacity_GIDS : 7|10@0+ (1,0)
        key: "lbc_gids",
        label: "LBC Remaining Capacity Gids (EV-CAN 0x5BC)",
        unit: "gids",
        signal: DbcSignalSpec {
            start_bit: 7,
            bit_len: 10,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 1,
            offset_milli: 0,
        },
    },
    PassiveCanSignalSpec {
        vehicle: GarageVehicle::LeafZe1,
        can_id: 0x55B, // LB_SOC : 7|10@0+ (0.1,0)
        key: "lbc_highres_soc_pct",
        label: "LBC High-Res SOC (Passive EV-CAN 0x55B)",
        unit: "%",
        signal: DbcSignalSpec {
            start_bit: 7,
            bit_len: 10,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 10,
            offset_milli: 0,
        },
    },
];

/// Zero-allocation iterator over a specific garage vehicle's verified read-only signals.
pub fn garage_signals_for(
    vehicle: GarageVehicle,
) -> impl Iterator<Item = &'static GarageSignalSpec> {
    GARAGE_SIGNALS.iter().filter(move |s| s.vehicle == vehicle)
}

/// Zero-allocation iterator over a specific garage vehicle's passive CAN broadcast signals.
pub fn garage_passive_signals_for(
    vehicle: GarageVehicle,
) -> impl Iterator<Item = &'static PassiveCanSignalSpec> {
    GARAGE_PASSIVE_SIGNALS
        .iter()
        .filter(move |s| s.vehicle == vehicle)
}

/// Zero-allocation `#![no_std]` reassembler for passive JLR CAN CCF broadcasts
/// (`0x400` EUCD Block 1, `0x401` T5/L319 Block 2, `0x407` HS-CAN mirror).
///
/// Each 8-byte CAN frame carries `[line_number_1based, d0, d1, d2, d3, d4, d5, d6]`.
/// Collecting sequential lines `1..=max_line` yields the raw CCF byte stream without
/// transmitting a single UDS request on the bus.
#[derive(Debug, Clone)]
pub struct JlrCcfReassembler {
    /// Target CAN ID (`0x401` for T5/LR4 default, `0x400` EUCD, or `0x407` HS mirror).
    pub can_id: u16,
    /// Fixed 448-byte storage (up to 64 lines × 7 bytes/line).
    buf: [u8; 64 * 7],
    /// Bitmask of received 1-based lines (`bit (line - 1)`).
    seen_mask: u64,
    /// Highest 1-based line number observed so far.
    max_line: u8,
}

impl JlrCcfReassembler {
    /// Create a new passive reassembler targeting `can_id` (typically `0x401`, `0x407`, or `0x400`).
    pub const fn new(can_id: u16) -> Self {
        Self {
            can_id,
            buf: [0u8; 64 * 7],
            seen_mask: 0,
            max_line: 0,
        }
    }

    /// Feed one raw 8-byte CAN frame (`can_id`, `data`). Returns `true` if accepted.
    pub fn feed(&mut self, can_id: u16, data: &[u8]) -> bool {
        if can_id != self.can_id || data.len() < 8 {
            return false;
        }
        let line = data[0];
        if line == 0 || line > 64 {
            return false;
        }
        let idx = (line - 1) as usize;
        let off = idx * 7;
        self.buf[off..off + 7].copy_from_slice(&data[1..8]);
        self.seen_mask |= 1u64 << idx;
        if line > self.max_line {
            self.max_line = line;
        }
        true
    }

    /// Number of distinct CCF lines captured so far.
    pub const fn lines_received(&self) -> u32 {
        self.seen_mask.count_ones()
    }

    /// Highest 1-based line index observed.
    pub const fn max_line(&self) -> u8 {
        self.max_line
    }

    /// True when every line `1..=max_line` has been captured with no gaps.
    pub const fn is_contiguous(&self) -> bool {
        if self.max_line == 0 {
            return false;
        }
        let expected = if self.max_line == 64 {
            u64::MAX
        } else {
            (1u64 << self.max_line) - 1
        };
        (self.seen_mask & expected) == expected
    }

    /// Borrow the assembled raw CCF bytes (`max_line * 7` bytes).
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..(self.max_line as usize) * 7]
    }
}

/// Which block of the 448-byte Land Rover Discovery 4 (L319) CCF a field lives in.
///
/// On MY10–MY16 L319, UDS `22 E3 0E` on BCM (`0x726`) or GWM (`0x716`) returns both blocks
/// concatenated (`0..196` = `Main`, `196..448` = `Eucd`). On MY10–MY13 ECM (`0x7E0`),
/// `22 E5 21` returns `Main` (196 bytes) and `22 E6 21` returns `Eucd` (252 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JlrCcfBlock {
    /// Block 0: Main CCF (196 bytes; bytes `0..196` of `22 E3 0E` or `22 E5 21`).
    Main,
    /// Block 1: Extended / EUCD CCF (252 bytes; bytes `196..448` of `22 E3 0E` or `22 E6 21`).
    Eucd,
}

/// One factual enum option of an L319 CCF byte/bitmask field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JlrCcfEnumVal {
    pub raw: u8,
    pub label: &'static str,
}

/// Zero-allocation `#![no_std]` descriptor for one L319 Discovery 4 CCF parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JlrCcfFieldSpec {
    pub block: JlrCcfBlock,
    pub key: &'static str,
    pub label: &'static str,
    pub byte_offset: u16,
    pub byte_len: u8,
    pub mask: u8,
    pub is_ascii: bool,
    pub values: &'static [JlrCcfEnumVal],
}

/// Zero-allocation decoded view of one L319 CCF field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JlrCcfDecoded<'a> {
    Ascii(&'a str),
    Enum { raw: u8, label: &'static str },
    Raw(u8),
}

const CCF_MAIN_LEN: usize = 196;

/// Verified Discovery 4 (L319 MY10–MY16) CCF byte/bitmask map (Main 196B + EUCD 252B).
pub const L319_CCF_FIELDS: &[JlrCcfFieldSpec] = &[
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "vin",
        label: "VIN",
        byte_offset: 3,
        byte_len: 17,
        mask: 0xFF,
        is_ascii: true,
        values: &[],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "model_year",
        label: "Model Year (Main B2, MY05-13)",
        byte_offset: 2,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x0B,
                label: "2005",
            },
            JlrCcfEnumVal {
                raw: 0x0D,
                label: "2006",
            },
            JlrCcfEnumVal {
                raw: 0x0F,
                label: "2007",
            },
            JlrCcfEnumVal {
                raw: 0x11,
                label: "2008",
            },
            JlrCcfEnumVal {
                raw: 0x13,
                label: "2009",
            },
            JlrCcfEnumVal {
                raw: 0x15,
                label: "2010",
            },
            JlrCcfEnumVal {
                raw: 0x16,
                label: "2010.5",
            },
            JlrCcfEnumVal {
                raw: 0x17,
                label: "2011",
            },
            JlrCcfEnumVal {
                raw: 0x18,
                label: "2011.5",
            },
            JlrCcfEnumVal {
                raw: 0x19,
                label: "2012",
            },
            JlrCcfEnumVal {
                raw: 0x1A,
                label: "2012.5",
            },
            JlrCcfEnumVal {
                raw: 0x1B,
                label: "2013",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "vin_model_year",
        label: "Model Year (VIN B12, MY10-16)",
        byte_offset: 12,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: b'A',
                label: "2010",
            },
            JlrCcfEnumVal {
                raw: b'B',
                label: "2011",
            },
            JlrCcfEnumVal {
                raw: b'C',
                label: "2012",
            },
            JlrCcfEnumVal {
                raw: b'D',
                label: "2013",
            },
            JlrCcfEnumVal {
                raw: b'E',
                label: "2014",
            },
            JlrCcfEnumVal {
                raw: b'F',
                label: "2015",
            },
            JlrCcfEnumVal {
                raw: b'G',
                label: "2016",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "transmission",
        label: "Transmission",
        byte_offset: 20,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Manual",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Automatic",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "engine_aspiration",
        label: "Engine Aspiration",
        byte_offset: 26,
        byte_len: 1,
        mask: 0x07,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Naturally Aspirated",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Turbocharged",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Supercharged",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "engine_type",
        label: "Engine Type",
        byte_offset: 26,
        byte_len: 1,
        mask: 0xF8,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x08,
                label: "Petrol V8 (AJ-V8)",
            },
            JlrCcfEnumVal {
                raw: 0x10,
                label: "Diesel V6 (TDV6 / SDV6)",
            },
            JlrCcfEnumVal {
                raw: 0x18,
                label: "4.0L V6 Cologne NA",
            },
            JlrCcfEnumVal {
                raw: 0x20,
                label: "V12",
            },
            JlrCcfEnumVal {
                raw: 0x28,
                label: "Diesel V8 (TDV8)",
            },
            JlrCcfEnumVal {
                raw: 0x40,
                label: "AJ33 4.2L V8 Petrol",
            },
            JlrCcfEnumVal {
                raw: 0x50,
                label: "Cleveland 3.0L V6",
            },
            JlrCcfEnumVal {
                raw: 0x60,
                label: "AJ133 5.0L V8 Petrol",
            },
            JlrCcfEnumVal {
                raw: 0x80,
                label: "AJ126 3.0L V6 Petrol",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "rear_diff_lock",
        label: "Rear Locking E-Diff",
        byte_offset: 33,
        byte_len: 1,
        mask: 0x10,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x00,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x10,
                label: "Fitted",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "air_suspension",
        label: "4-Corner Air Suspension",
        byte_offset: 34,
        byte_len: 1,
        mask: 0x04,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x00,
                label: "Coil / Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "4-Corner Air Suspension",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "terrain_response",
        label: "Terrain Response",
        byte_offset: 34,
        byte_len: 1,
        mask: 0x08,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x00,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x08,
                label: "Fitted",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "tpms",
        label: "TPMS",
        byte_offset: 36,
        byte_len: 1,
        mask: 0x07,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "TPMS Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Deflation Warning Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Not Fitted",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "drive_side",
        label: "Drive Side",
        byte_offset: 37,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "LHD",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "RHD",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "gearbox_speeds",
        label: "Gearbox Speeds",
        byte_offset: 176,
        byte_len: 1,
        mask: 0xE0,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x20,
                label: "6-Speed (ZF 6HP28)",
            },
            JlrCcfEnumVal {
                raw: 0x40,
                label: "8-Speed (ZF 8HP70)",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "speed_control",
        label: "Cruise / Speed Control",
        byte_offset: 184,
        byte_len: 1,
        mask: 0xE0,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x20,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x40,
                label: "Standard Cruise",
            },
            JlrCcfEnumVal {
                raw: 0x60,
                label: "Adaptive Cruise (ACC)",
            },
            JlrCcfEnumVal {
                raw: 0x80,
                label: "ACC with Queue Assist",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Main,
        key: "dab_main",
        label: "DAB Digital Radio (Main)",
        byte_offset: 76,
        byte_len: 1,
        mask: 0x01,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x00,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Fitted",
            },
        ],
    },
    // EUCD / Extended CCF block (bytes 196..448 of `22 E3 0E` or `0..252` of `22 E6 21`)
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "headlamps",
        label: "Headlamps",
        byte_offset: 13,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Halogen Fixed",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Halogen Manual Level",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Bi-Xenon Auto Level",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "Bi-Xenon AFS Bending",
            },
            JlrCcfEnumVal {
                raw: 0x05,
                label: "AFS Static Bending + Auto Level",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "keyless",
        label: "Keyless Entry / Start",
        byte_offset: 20,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "None",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Keyless Entry & Start",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Keyless Start Only",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "Keyless Entry & Start (Passive)",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "fuel_fired_heater",
        label: "Fuel-Fired Heater (Webasto)",
        byte_offset: 21,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "FFH (Booster Only)",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "FFPH (Parking Heater / Timed)",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "blind_spot_monitor",
        label: "Blind Spot Monitor",
        byte_offset: 36,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "BSM Radar",
            },
            JlrCcfEnumVal {
                raw: 0x06,
                label: "BSM + Rear Traffic Detection",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "parking_aid",
        label: "Parking Aid (PDC)",
        byte_offset: 58,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "None",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Rear Only",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Front & Rear",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "Front, Corner & Rear",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "rear_ac",
        label: "Rear Air Conditioning",
        byte_offset: 63,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Fitted",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "memory_seats",
        label: "Memory Seats",
        byte_offset: 85,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Without Memory",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "With Memory",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "park_camera",
        label: "Park Assist / Surround Camera",
        byte_offset: 98,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Surround Cameras (IPMB)",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "Rear Camera Only",
            },
            JlrCcfEnumVal {
                raw: 0x06,
                label: "Rear Camera Only (MY14+)",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "audio_tier",
        label: "Audio System Tier",
        byte_offset: 118,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "No Audio",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Base (6 Speakers)",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "High (8 Speakers)",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "Premium Harman/Kardon (12+ Speakers)",
            },
            JlrCcfEnumVal {
                raw: 0x05,
                label: "Base (4 Speakers)",
            },
            JlrCcfEnumVal {
                raw: 0x08,
                label: "Base Audio (MY12+)",
            },
            JlrCcfEnumVal {
                raw: 0x09,
                label: "High Audio (MY12+)",
            },
            JlrCcfEnumVal {
                raw: 0x10,
                label: "Premium Audio (MY12+)",
            },
            JlrCcfEnumVal {
                raw: 0x11,
                label: "Midline Audio (MY12+)",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "nav_region",
        label: "Navigation Region",
        byte_offset: 126,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Europe",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Japan",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "USA / Canada",
            },
            JlrCcfEnumVal {
                raw: 0x05,
                label: "Australia",
            },
            JlrCcfEnumVal {
                raw: 0x11,
                label: "Middle East",
            },
            JlrCcfEnumVal {
                raw: 0x12,
                label: "China",
            },
            JlrCcfEnumVal {
                raw: 0x13,
                label: "South Africa",
            },
            JlrCcfEnumVal {
                raw: 0x14,
                label: "Russia",
            },
            JlrCcfEnumVal {
                raw: 0x15,
                label: "South America",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "bluetooth",
        label: "Bluetooth / Audio Streaming",
        byte_offset: 156,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Handsfree",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Handsfree + SMS",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "Handsfree + Audio Streaming",
            },
            JlrCcfEnumVal {
                raw: 0x05,
                label: "Handsfree + Voice + USB",
            },
            JlrCcfEnumVal {
                raw: 0x07,
                label: "Bluetooth Autostreaming",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "front_camera",
        label: "Front Parking Camera",
        byte_offset: 206,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Single Front Camera",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Dual Front Cameras",
            },
        ],
    },
    JlrCcfFieldSpec {
        block: JlrCcfBlock::Eucd,
        key: "side_cameras",
        label: "Side Cameras",
        byte_offset: 219,
        byte_len: 1,
        mask: 0xFF,
        is_ascii: false,
        values: &[
            JlrCcfEnumVal {
                raw: 0x01,
                label: "Not Fitted",
            },
            JlrCcfEnumVal {
                raw: 0x02,
                label: "Right Only",
            },
            JlrCcfEnumVal {
                raw: 0x03,
                label: "Left Only",
            },
            JlrCcfEnumVal {
                raw: 0x04,
                label: "Left & Right",
            },
        ],
    },
];

/// Decode one L319 CCF parameter from either a combined 448-byte `22 E3 0E` blob (`main` = all 448B,
/// `eucd` = `&[]`) or separate `main` (196B `22 E5 21`) and `eucd` (252B `22 E6 21`) blocks.
pub fn decode_l319_ccf_field<'a>(
    spec: &JlrCcfFieldSpec,
    main_or_combined: &'a [u8],
    eucd_opt: &'a [u8],
) -> Option<JlrCcfDecoded<'a>> {
    let slice = match spec.block {
        JlrCcfBlock::Main => main_or_combined,
        JlrCcfBlock::Eucd => {
            if !eucd_opt.is_empty() {
                eucd_opt
            } else if main_or_combined.len() > CCF_MAIN_LEN {
                &main_or_combined[CCF_MAIN_LEN..]
            } else {
                return None;
            }
        }
    };
    let start = spec.byte_offset as usize;
    let end = start + spec.byte_len as usize;
    if end > slice.len() {
        return None;
    }
    if spec.is_ascii {
        let s = core::str::from_utf8(&slice[start..end]).ok()?;
        let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
        if trimmed.is_empty() {
            return None;
        }
        return Some(JlrCcfDecoded::Ascii(trimmed));
    }
    let raw = slice[start] & spec.mask;
    if let Some(opt) = spec.values.iter().find(|v| v.raw == raw) {
        Some(JlrCcfDecoded::Enum {
            raw,
            label: opt.label,
        })
    } else {
        Some(JlrCcfDecoded::Raw(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_garage_vehicles_have_rich_signal_catalogs() {
        assert!(garage_signals_for(GarageVehicle::Lr4).count() >= 35);
        assert!(garage_signals_for(GarageVehicle::PriusPlus).count() >= 15);
        assert!(garage_signals_for(GarageVehicle::LeafZe1).count() >= 15);
        assert!(garage_passive_signals_for(GarageVehicle::Lr4).count() >= 10);
        assert!(garage_passive_signals_for(GarageVehicle::PriusPlus).count() >= 7);
        assert!(garage_passive_signals_for(GarageVehicle::LeafZe1).count() >= 7);
    }

    #[test]
    fn l319_ccf_decoder_decodes_combined_448b_e30e_blob() {
        let mut blob = [0u8; 448];
        blob[2] = 0x19; // MY2012 (half-year OEM encoding)
        blob[3..20].copy_from_slice(b"SALAK2D42CA000001"); // B12 = 'C' (2012)
        blob[20] = 0x02; // Automatic
        blob[26] = 0x60 | 0x01; // AJ133 5.0L V8 Petrol + Naturally Aspirated
        blob[33] = 0x10; // Rear Locking E-Diff fitted
        blob[34] = 0x04 | 0x08; // 4-Corner Air Suspension + Terrain Response
        blob[176] = 0x40; // 8-Speed ZF 8HP70
        blob[196 + 21] = 0x03; // EUCD byte 21: FFPH Parking Heater
        blob[196 + 98] = 0x02; // EUCD byte 98: Surround Cameras

        let find = |k: &str| {
            let f = L319_CCF_FIELDS.iter().find(|f| f.key == k).unwrap();
            decode_l319_ccf_field(f, &blob, &[]).unwrap()
        };
        assert_eq!(find("vin"), JlrCcfDecoded::Ascii("SALAK2D42CA000001"));
        assert_eq!(
            find("model_year"),
            JlrCcfDecoded::Enum {
                raw: 0x19,
                label: "2012"
            }
        );
        assert_eq!(
            find("vin_model_year"),
            JlrCcfDecoded::Enum {
                raw: b'C',
                label: "2012"
            }
        );
        assert_eq!(
            find("engine_type"),
            JlrCcfDecoded::Enum {
                raw: 0x60,
                label: "AJ133 5.0L V8 Petrol"
            }
        );
        assert_eq!(
            find("rear_diff_lock"),
            JlrCcfDecoded::Enum {
                raw: 0x10,
                label: "Fitted"
            }
        );
        assert_eq!(
            find("fuel_fired_heater"),
            JlrCcfDecoded::Enum {
                raw: 0x03,
                label: "FFPH (Parking Heater / Timed)"
            }
        );
    }

    #[test]
    fn jlr_passive_ccf_reassembler_collects_0x401_lines() {
        let mut r = JlrCcfReassembler::new(0x401);
        assert!(!r.is_contiguous());
        assert!(!r.feed(0x400, &[0x01, 1, 2, 3, 4, 5, 6, 7]));
        assert!(r.feed(0x401, &[0x02, b'S', b'A', b'L', b'A', b'K', b'2', b'D']));
        assert!(!r.is_contiguous()); // missing line 1
        assert!(r.feed(0x401, &[0x01, 0x03, 0x19, 0x0C, 0xAA, 0xBB, 0xCC, 0xDD]));
        assert!(r.is_contiguous());
        assert_eq!(r.lines_received(), 2);
        assert_eq!(r.as_bytes().len(), 14);
        assert_eq!(&r.as_bytes()[7..14], b"SALAK2D");
    }
}
