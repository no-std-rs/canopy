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
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "ECM",
        tx_id: 0x7E0,
        rx_id: 0x7E8,
        request: SignalRequest::UdsDid(0x033E),
        key: "fuel_rail_pressure",
        label: "Fuel Rail Pressure",
        unit: "kPa",
        formula: f_u16(0, 1, 1, 0),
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
        request: SignalRequest::UdsDid(0x03F3),
        key: "oil_temp_c",
        label: "Engine Oil Temperature",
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
        ecu_name: "TCM",
        tx_id: 0x7E1,
        rx_id: 0x7E9,
        request: SignalRequest::UdsDid(0x1E69),
        key: "gearbox_temp_c",
        label: "Gearbox Oil Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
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
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x2B12),
        key: "ride_height_mm",
        label: "Air Suspension Ride Height",
        unit: "mm",
        formula: f_u16(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B03),
        key: "air_spring_fr_psi",
        label: "Air Spring Pressure FR",
        unit: "psi",
        formula: f_u8(1, 1, 5, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B04),
        key: "air_spring_fl_psi",
        label: "Air Spring Pressure FL",
        unit: "psi",
        formula: f_u8(1, 1, 5, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B05),
        key: "air_spring_rr_psi",
        label: "Air Spring Pressure RR",
        unit: "psi",
        formula: f_u8(1, 1, 5, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B06),
        key: "air_spring_rl_psi",
        label: "Air Spring Pressure RL",
        unit: "psi",
        formula: f_u8(1, 1, 5, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B71),
        key: "ride_height_front",
        label: "Front Ride Height",
        unit: "mm",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RLM",
        tx_id: 0x7D3,
        rx_id: 0x7DB,
        request: SignalRequest::UdsDid(0x3B72),
        key: "ride_height_rear",
        label: "Rear Ride Height",
        unit: "mm",
        formula: f_u8(0, 1, 1, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "RDCM",
        tx_id: 0x795,
        rx_id: 0x79D,
        request: SignalRequest::UdsDid(0x1E8A),
        key: "rear_diff_temp_c",
        label: "Rear E-Diff Temperature",
        unit: "C",
        formula: f_u8(0, 1, 1, -40_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x2076),
        key: "tpms_fl_bar",
        label: "TPMS Front Left Pressure",
        unit: "bar",
        formula: f_u16(0, 1373, 100_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x2077),
        key: "tpms_fr_bar",
        label: "TPMS Front Right Pressure",
        unit: "bar",
        formula: f_u16(0, 1373, 100_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x2078),
        key: "tpms_rr_bar",
        label: "TPMS Rear Right Pressure",
        unit: "bar",
        formula: f_u16(0, 1373, 100_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x2079),
        key: "tpms_rl_bar",
        label: "TPMS Rear Left Pressure",
        unit: "bar",
        formula: f_u16(0, 1373, 100_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x207A),
        key: "tpms_spare_bar",
        label: "TPMS Spare Tire Pressure",
        unit: "bar",
        formula: f_u16(0, 1373, 100_000, 0),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x2A0A),
        key: "tpms_fl_temp_c",
        label: "TPMS Front Left Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -50_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "BCM",
        tx_id: 0x726,
        rx_id: 0x72E,
        request: SignalRequest::UdsDid(0x2A0B),
        key: "tpms_fr_temp_c",
        label: "TPMS Front Right Temp",
        unit: "C",
        formula: f_u8(0, 1, 1, -50_000),
    },
    GarageSignalSpec {
        vehicle: GarageVehicle::Lr4,
        ecu_name: "IPC",
        tx_id: 0x720,
        rx_id: 0x728,
        request: SignalRequest::UdsDid(0x61BB),
        key: "odometer_km",
        label: "IPC Odometer (UDS 0x61BB)",
        unit: "km",
        formula: f_u24(0, 1, 10, 0),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_garage_vehicles_have_rich_signal_catalogs() {
        assert!(garage_signals_for(GarageVehicle::Lr4).count() >= 18);
        assert!(garage_signals_for(GarageVehicle::PriusPlus).count() >= 15);
        assert!(garage_signals_for(GarageVehicle::LeafZe1).count() >= 15);
        assert!(garage_passive_signals_for(GarageVehicle::Lr4).count() >= 10);
        assert!(garage_passive_signals_for(GarageVehicle::PriusPlus).count() >= 7);
        assert!(garage_passive_signals_for(GarageVehicle::LeafZe1).count() >= 7);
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
