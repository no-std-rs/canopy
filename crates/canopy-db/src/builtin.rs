//! Clean-room standard SAE J1979 (OBD-II Mode 01/06/09) and SAE J2012 generic DTC tables
//! (zero-allocation, flash-safe `#![no_std]`).
//!
//! Covers all 96 standard SAE J1979 Mode 01 PIDs (`0x00..=0x5F`) with zero-alloc engineering
//! decoding, standard Mode 06 OBD Monitor IDs (MIDs), Mode 09 InfoTypes, and generic SAE J2012
//! P/C/B/U DTC descriptions + subsystem classification.

use canopy_proto::Dtc;

/// Static metadata for a standard SAE J1979 Mode 01 PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidSpec {
    pub pid: u8,
    pub data_bytes: u8,
    pub name: &'static str,
    pub unit: &'static str,
}

/// Static metadata for a standard SAE J1979 Mode 06 On-Board Diagnostic Monitor ID (MID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MidSpec {
    pub mid: u8,
    pub name: &'static str,
    pub subsystem: &'static str,
}

/// Static metadata for a standard SAE J1979 Mode 09 Vehicle Information Type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoTypeSpec {
    pub infotype: u8,
    pub name: &'static str,
}

/// Lookup any of the 96 standard SAE J1979 Mode 01 PIDs (`0x00..=0x5F`) with zero allocation.
pub const fn lookup_mode01_pid(pid: u8) -> Option<PidSpec> {
    let spec = match pid {
        0x00 => PidSpec {
            pid,
            data_bytes: 4,
            name: "Supported PIDs [01-20]",
            unit: "bitmask",
        },
        0x01 => PidSpec {
            pid,
            data_bytes: 4,
            name: "Monitor Status Since DTCs Cleared",
            unit: "bitmask",
        },
        0x02 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Freeze Frame DTC",
            unit: "dtc",
        },
        0x03 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Fuel System Status",
            unit: "enum",
        },
        0x04 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Calculated Engine Load",
            unit: "%",
        },
        0x05 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Engine Coolant Temperature",
            unit: "C",
        },
        0x06 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Short Term Fuel Trim Bank 1",
            unit: "%",
        },
        0x07 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Long Term Fuel Trim Bank 1",
            unit: "%",
        },
        0x08 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Short Term Fuel Trim Bank 2",
            unit: "%",
        },
        0x09 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Long Term Fuel Trim Bank 2",
            unit: "%",
        },
        0x0A => PidSpec {
            pid,
            data_bytes: 1,
            name: "Fuel Pressure (Gauge)",
            unit: "kPa",
        },
        0x0B => PidSpec {
            pid,
            data_bytes: 1,
            name: "Intake Manifold Absolute Pressure",
            unit: "kPa",
        },
        0x0C => PidSpec {
            pid,
            data_bytes: 2,
            name: "Engine Speed (RPM)",
            unit: "rpm",
        },
        0x0D => PidSpec {
            pid,
            data_bytes: 1,
            name: "Vehicle Speed",
            unit: "km/h",
        },
        0x0E => PidSpec {
            pid,
            data_bytes: 1,
            name: "Timing Advance",
            unit: "deg",
        },
        0x0F => PidSpec {
            pid,
            data_bytes: 1,
            name: "Intake Air Temperature",
            unit: "C",
        },
        0x10 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Mass Air Flow Rate",
            unit: "g/s",
        },
        0x11 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Throttle Position",
            unit: "%",
        },
        0x12 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Commanded Secondary Air Status",
            unit: "enum",
        },
        0x13 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Oxygen Sensors Present (2 Banks)",
            unit: "bitmask",
        },
        0x14 => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 1 Voltage & STFT (B1S1)",
            unit: "V",
        },
        0x15 => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 2 Voltage & STFT (B1S2)",
            unit: "V",
        },
        0x16 => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 3 Voltage & STFT (B1S3)",
            unit: "V",
        },
        0x17 => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 4 Voltage & STFT (B1S4)",
            unit: "V",
        },
        0x18 => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 5 Voltage & STFT (B2S1)",
            unit: "V",
        },
        0x19 => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 6 Voltage & STFT (B2S2)",
            unit: "V",
        },
        0x1A => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 7 Voltage & STFT (B2S3)",
            unit: "V",
        },
        0x1B => PidSpec {
            pid,
            data_bytes: 2,
            name: "O2 Sensor 8 Voltage & STFT (B2S4)",
            unit: "V",
        },
        0x1C => PidSpec {
            pid,
            data_bytes: 1,
            name: "OBD Standards Conformance",
            unit: "enum",
        },
        0x1D => PidSpec {
            pid,
            data_bytes: 1,
            name: "Oxygen Sensors Present (4 Banks)",
            unit: "bitmask",
        },
        0x1E => PidSpec {
            pid,
            data_bytes: 1,
            name: "Auxiliary Input Status (PTO)",
            unit: "bitmask",
        },
        0x1F => PidSpec {
            pid,
            data_bytes: 2,
            name: "Run Time Since Engine Start",
            unit: "s",
        },
        0x20 => PidSpec {
            pid,
            data_bytes: 4,
            name: "Supported PIDs [21-40]",
            unit: "bitmask",
        },
        0x21 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Distance Traveled With MIL On",
            unit: "km",
        },
        0x22 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Fuel Rail Pressure (Manifold Rel)",
            unit: "kPa",
        },
        0x23 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Fuel Rail Gauge Pressure (Direct)",
            unit: "kPa",
        },
        0x24 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 1 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x25 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 2 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x26 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 3 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x27 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 4 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x28 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 5 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x29 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 6 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x2A => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 7 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x2B => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 8 Wide-Range Lambda & Voltage",
            unit: "V",
        },
        0x2C => PidSpec {
            pid,
            data_bytes: 1,
            name: "Commanded EGR",
            unit: "%",
        },
        0x2D => PidSpec {
            pid,
            data_bytes: 1,
            name: "EGR Error",
            unit: "%",
        },
        0x2E => PidSpec {
            pid,
            data_bytes: 1,
            name: "Commanded Evaporative Purge",
            unit: "%",
        },
        0x2F => PidSpec {
            pid,
            data_bytes: 1,
            name: "Fuel Tank Level Input",
            unit: "%",
        },
        0x30 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Warm-ups Since Codes Cleared",
            unit: "count",
        },
        0x31 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Distance Since Codes Cleared",
            unit: "km",
        },
        0x32 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Evaporative System Vapor Pressure",
            unit: "Pa",
        },
        0x33 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Absolute Barometric Pressure",
            unit: "kPa",
        },
        0x34 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 1 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x35 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 2 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x36 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 3 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x37 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 4 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x38 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 5 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x39 => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 6 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x3A => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 7 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x3B => PidSpec {
            pid,
            data_bytes: 4,
            name: "O2 Sensor 8 Wide-Range Lambda & Current",
            unit: "mA",
        },
        0x3C => PidSpec {
            pid,
            data_bytes: 2,
            name: "Catalyst Temperature Bank 1 Sensor 1",
            unit: "C",
        },
        0x3D => PidSpec {
            pid,
            data_bytes: 2,
            name: "Catalyst Temperature Bank 2 Sensor 1",
            unit: "C",
        },
        0x3E => PidSpec {
            pid,
            data_bytes: 2,
            name: "Catalyst Temperature Bank 1 Sensor 2",
            unit: "C",
        },
        0x3F => PidSpec {
            pid,
            data_bytes: 2,
            name: "Catalyst Temperature Bank 2 Sensor 2",
            unit: "C",
        },
        0x40 => PidSpec {
            pid,
            data_bytes: 4,
            name: "Supported PIDs [41-60]",
            unit: "bitmask",
        },
        0x41 => PidSpec {
            pid,
            data_bytes: 4,
            name: "Monitor Status This Drive Cycle",
            unit: "bitmask",
        },
        0x42 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Control Module Voltage",
            unit: "V",
        },
        0x43 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Absolute Load Value",
            unit: "%",
        },
        0x44 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Commanded Air-Fuel Equivalence Ratio",
            unit: "lambda",
        },
        0x45 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Relative Throttle Position",
            unit: "%",
        },
        0x46 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Ambient Air Temperature",
            unit: "C",
        },
        0x47 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Absolute Throttle Position B",
            unit: "%",
        },
        0x48 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Absolute Throttle Position C",
            unit: "%",
        },
        0x49 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Accelerator Pedal Position D",
            unit: "%",
        },
        0x4A => PidSpec {
            pid,
            data_bytes: 1,
            name: "Accelerator Pedal Position E",
            unit: "%",
        },
        0x4B => PidSpec {
            pid,
            data_bytes: 1,
            name: "Accelerator Pedal Position F",
            unit: "%",
        },
        0x4C => PidSpec {
            pid,
            data_bytes: 1,
            name: "Commanded Throttle Actuator",
            unit: "%",
        },
        0x4D => PidSpec {
            pid,
            data_bytes: 2,
            name: "Time Run With MIL On",
            unit: "min",
        },
        0x4E => PidSpec {
            pid,
            data_bytes: 2,
            name: "Time Since Trouble Codes Cleared",
            unit: "min",
        },
        0x4F => PidSpec {
            pid,
            data_bytes: 4,
            name: "Maximum Values (Lambda, O2 V, O2 mA, MAP)",
            unit: "mixed",
        },
        0x50 => PidSpec {
            pid,
            data_bytes: 4,
            name: "Maximum Mass Air Flow Sensor Value",
            unit: "g/s",
        },
        0x51 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Fuel Type",
            unit: "enum",
        },
        0x52 => PidSpec {
            pid,
            data_bytes: 1,
            name: "Ethanol Fuel Percentage",
            unit: "%",
        },
        0x53 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Absolute Evap System Vapor Pressure",
            unit: "kPa",
        },
        0x54 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Evap System Vapor Pressure (Signed)",
            unit: "Pa",
        },
        0x55 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Short Term Secondary O2 Trim Bank 1/3",
            unit: "%",
        },
        0x56 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Long Term Secondary O2 Trim Bank 1/3",
            unit: "%",
        },
        0x57 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Short Term Secondary O2 Trim Bank 2/4",
            unit: "%",
        },
        0x58 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Long Term Secondary O2 Trim Bank 2/4",
            unit: "%",
        },
        0x59 => PidSpec {
            pid,
            data_bytes: 2,
            name: "Fuel Rail Absolute Pressure",
            unit: "kPa",
        },
        0x5A => PidSpec {
            pid,
            data_bytes: 1,
            name: "Relative Accelerator Pedal Position",
            unit: "%",
        },
        0x5B => PidSpec {
            pid,
            data_bytes: 1,
            name: "Hybrid Battery Pack Remaining Life",
            unit: "%",
        },
        0x5C => PidSpec {
            pid,
            data_bytes: 1,
            name: "Engine Oil Temperature",
            unit: "C",
        },
        0x5D => PidSpec {
            pid,
            data_bytes: 2,
            name: "Fuel Injection Timing",
            unit: "deg",
        },
        0x5E => PidSpec {
            pid,
            data_bytes: 2,
            name: "Engine Fuel Rate",
            unit: "L/h",
        },
        0x5F => PidSpec {
            pid,
            data_bytes: 1,
            name: "Emission Requirements Conformance",
            unit: "enum",
        },
        _ => return None,
    };
    Some(spec)
}

/// Zero-allocation SAE J1979 Mode 01 engineering-value decoder for numeric PIDs.
///
/// Matches standard ISO 15031-5 / SAE J1979 scaling formulas (`data` contains the raw PID data bytes
/// after `[0x41, pid]`).
pub fn decode_mode01_pid_f32(pid: u8, data: &[u8]) -> Option<f32> {
    let a = *data.first()? as f32;
    let ab = || -> Option<f32> {
        if data.len() < 2 {
            None
        } else {
            Some(((data[0] as u16) << 8 | data[1] as u16) as f32)
        }
    };
    let cd = || -> Option<f32> {
        if data.len() < 4 {
            None
        } else {
            Some(((data[2] as u16) << 8 | data[3] as u16) as f32)
        }
    };
    match pid {
        // 0..100% (100/255 * A)
        0x04 | 0x11 | 0x2C | 0x2E | 0x2F | 0x45 | 0x47 | 0x48 | 0x49 | 0x4A | 0x4B | 0x4C
        | 0x52 | 0x5A | 0x5B => Some(a * (100.0 / 255.0)),
        // Temperature (A - 40 C)
        0x05 | 0x0F | 0x46 | 0x5C => Some(a - 40.0),
        // Signed fuel trim / EGR error ((A - 128) * 100 / 128 %)
        0x06..=0x09 | 0x2D | 0x55..=0x58 => Some((a - 128.0) * (100.0 / 128.0)),
        // Fuel pressure (3 * A kPa)
        0x0A => Some(a * 3.0),
        // MAP / Speed / Baro / Warmups (A)
        0x0B | 0x0D | 0x30 | 0x33 => Some(a),
        // RPM ((256A + B) / 4)
        0x0C => Some(ab()? * 0.25),
        // Timing advance (A/2 - 64 deg)
        0x0E => Some(a * 0.5 - 64.0),
        // MAF ((256A + B) / 100 g/s)
        0x10 => Some(ab()? / 100.0),
        // Narrowband O2 sensor voltage (A / 200 V)
        0x14..=0x1B => Some(a / 200.0),
        // 16-bit integer counters (s, km, min)
        0x1F | 0x21 | 0x31 | 0x4D | 0x4E => Some(ab()?),
        // Fuel rail pressure vac (0.079 * (256A + B) kPa)
        0x22 => Some(ab()? * 0.079),
        // Fuel rail pressure direct / absolute (10 * (256A + B) kPa)
        0x23 | 0x59 => Some(ab()? * 10.0),
        // Wide-range O2 voltage ((256C + D) * 8 / 65536 V)
        0x24..=0x2B => Some(cd()? * (8.0 / 65536.0)),
        // Evap vapor pressure signed 16-bit / 4 Pa
        0x32 => {
            if data.len() < 2 {
                return None;
            }
            let signed = i16::from_be_bytes([data[0], data[1]]) as f32;
            Some(signed * 0.25)
        }
        // Wide-range O2 current ((256C + D) / 256 - 128 mA)
        0x34..=0x3B => Some(cd()? / 256.0 - 128.0),
        // Catalyst temp ((256A + B) / 10 - 40 C)
        0x3C..=0x3F => Some(ab()? / 10.0 - 40.0),
        // Control module voltage ((256A + B) / 1000 V)
        0x42 => Some(ab()? / 1000.0),
        // Absolute load ((256A + B) * 100 / 255 %)
        0x43 => Some(ab()? * (100.0 / 255.0)),
        // Commanded equivalence ratio ((256A + B) * 2 / 65536)
        0x44 => Some(ab()? * (2.0 / 65536.0)),
        // Max MAF (A * 10 g/s)
        0x50 => Some(a * 10.0),
        // Absolute Evap vapor pressure ((256A + B) / 200 kPa)
        0x53 => Some(ab()? / 200.0),
        // Evap vapor pressure signed ((256A + B) - 32767 Pa)
        0x54 => Some(ab()? - 32767.0),
        // Fuel injection timing ((256A + B) / 128 - 210 deg)
        0x5D => Some(ab()? / 128.0 - 210.0),
        // Engine fuel rate ((256A + B) / 20 L/h)
        0x5E => Some(ab()? / 20.0),
        _ => None,
    }
}

/// Lookup a standard SAE J1979 Mode 06 Monitor ID (MID) with zero allocation.
pub const fn lookup_mode06_mid(mid: u8) -> Option<MidSpec> {
    let spec = match mid {
        0x00 => MidSpec {
            mid,
            name: "Supported MIDs [01-20]",
            subsystem: "obd",
        },
        0x01 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 1 Sensor 1",
            subsystem: "emissions",
        },
        0x02 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 1 Sensor 2",
            subsystem: "emissions",
        },
        0x03 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 1 Sensor 3",
            subsystem: "emissions",
        },
        0x04 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 1 Sensor 4",
            subsystem: "emissions",
        },
        0x05 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 2 Sensor 1",
            subsystem: "emissions",
        },
        0x06 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 2 Sensor 2",
            subsystem: "emissions",
        },
        0x07 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 2 Sensor 3",
            subsystem: "emissions",
        },
        0x08 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 2 Sensor 4",
            subsystem: "emissions",
        },
        0x09 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 3 Sensor 1",
            subsystem: "emissions",
        },
        0x0A => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 3 Sensor 2",
            subsystem: "emissions",
        },
        0x0D => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 4 Sensor 1",
            subsystem: "emissions",
        },
        0x0E => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Monitor Bank 4 Sensor 2",
            subsystem: "emissions",
        },
        0x20 => MidSpec {
            mid,
            name: "Supported MIDs [21-40]",
            subsystem: "obd",
        },
        0x21 => MidSpec {
            mid,
            name: "Catalyst Monitor Bank 1",
            subsystem: "emissions",
        },
        0x22 => MidSpec {
            mid,
            name: "Catalyst Monitor Bank 2",
            subsystem: "emissions",
        },
        0x23 => MidSpec {
            mid,
            name: "Catalyst Monitor Bank 3",
            subsystem: "emissions",
        },
        0x24 => MidSpec {
            mid,
            name: "Catalyst Monitor Bank 4",
            subsystem: "emissions",
        },
        0x31 => MidSpec {
            mid,
            name: "EGR / VVT Monitor Bank 1",
            subsystem: "emissions",
        },
        0x32 => MidSpec {
            mid,
            name: "EGR / VVT Monitor Bank 2",
            subsystem: "emissions",
        },
        0x33 => MidSpec {
            mid,
            name: "EGR / VVT Monitor Bank 3",
            subsystem: "emissions",
        },
        0x34 => MidSpec {
            mid,
            name: "EGR / VVT Monitor Bank 4",
            subsystem: "emissions",
        },
        0x35 => MidSpec {
            mid,
            name: "VVT Monitor Bank 1",
            subsystem: "powertrain",
        },
        0x36 => MidSpec {
            mid,
            name: "VVT Monitor Bank 2",
            subsystem: "powertrain",
        },
        0x39 => MidSpec {
            mid,
            name: "EVAP Monitor (Cap Off / Gross Leak)",
            subsystem: "emissions",
        },
        0x3A => MidSpec {
            mid,
            name: "EVAP Monitor (0.090 in Leak)",
            subsystem: "emissions",
        },
        0x3B => MidSpec {
            mid,
            name: "EVAP Monitor (0.040 in Leak)",
            subsystem: "emissions",
        },
        0x3C => MidSpec {
            mid,
            name: "EVAP Monitor (0.020 in Leak)",
            subsystem: "emissions",
        },
        0x3D => MidSpec {
            mid,
            name: "Purge Flow Monitor",
            subsystem: "emissions",
        },
        0x40 => MidSpec {
            mid,
            name: "Supported MIDs [41-60]",
            subsystem: "obd",
        },
        0x41 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Heater Monitor Bank 1 Sensor 1",
            subsystem: "emissions",
        },
        0x42 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Heater Monitor Bank 1 Sensor 2",
            subsystem: "emissions",
        },
        0x45 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Heater Monitor Bank 2 Sensor 1",
            subsystem: "emissions",
        },
        0x46 => MidSpec {
            mid,
            name: "Exhaust Gas Sensor Heater Monitor Bank 2 Sensor 2",
            subsystem: "emissions",
        },
        0x60 => MidSpec {
            mid,
            name: "Supported MIDs [61-80]",
            subsystem: "obd",
        },
        0x61 => MidSpec {
            mid,
            name: "Heated Catalyst Monitor Bank 1",
            subsystem: "emissions",
        },
        0x62 => MidSpec {
            mid,
            name: "Heated Catalyst Monitor Bank 2",
            subsystem: "emissions",
        },
        0x71 => MidSpec {
            mid,
            name: "Secondary Air Monitor 1",
            subsystem: "emissions",
        },
        0x72 => MidSpec {
            mid,
            name: "Secondary Air Monitor 2",
            subsystem: "emissions",
        },
        0x80 => MidSpec {
            mid,
            name: "Supported MIDs [81-A0]",
            subsystem: "obd",
        },
        0x81 => MidSpec {
            mid,
            name: "Fuel System Monitor Bank 1",
            subsystem: "fuel",
        },
        0x82 => MidSpec {
            mid,
            name: "Fuel System Monitor Bank 2",
            subsystem: "fuel",
        },
        0x85 => MidSpec {
            mid,
            name: "Boost Pressure Control Monitor Bank 1",
            subsystem: "powertrain",
        },
        0x86 => MidSpec {
            mid,
            name: "Boost Pressure Control Monitor Bank 2",
            subsystem: "powertrain",
        },
        0x90 => MidSpec {
            mid,
            name: "NOx Adsorber Monitor Bank 1",
            subsystem: "emissions",
        },
        0x91 => MidSpec {
            mid,
            name: "NOx Adsorber Monitor Bank 2",
            subsystem: "emissions",
        },
        0x98 => MidSpec {
            mid,
            name: "NOx Catalyst Monitor Bank 1",
            subsystem: "emissions",
        },
        0x99 => MidSpec {
            mid,
            name: "NOx Catalyst Monitor Bank 2",
            subsystem: "emissions",
        },
        0xA0 => MidSpec {
            mid,
            name: "Supported MIDs [A1-C0]",
            subsystem: "obd",
        },
        0xA1 => MidSpec {
            mid,
            name: "Misfire Monitor General Data",
            subsystem: "powertrain",
        },
        0xA2 => MidSpec {
            mid,
            name: "Misfire Cylinder 1 Data",
            subsystem: "powertrain",
        },
        0xA3 => MidSpec {
            mid,
            name: "Misfire Cylinder 2 Data",
            subsystem: "powertrain",
        },
        0xA4 => MidSpec {
            mid,
            name: "Misfire Cylinder 3 Data",
            subsystem: "powertrain",
        },
        0xA5 => MidSpec {
            mid,
            name: "Misfire Cylinder 4 Data",
            subsystem: "powertrain",
        },
        0xA6 => MidSpec {
            mid,
            name: "Misfire Cylinder 5 Data",
            subsystem: "powertrain",
        },
        0xA7 => MidSpec {
            mid,
            name: "Misfire Cylinder 6 Data",
            subsystem: "powertrain",
        },
        0xA8 => MidSpec {
            mid,
            name: "Misfire Cylinder 7 Data",
            subsystem: "powertrain",
        },
        0xA9 => MidSpec {
            mid,
            name: "Misfire Cylinder 8 Data",
            subsystem: "powertrain",
        },
        0xAA => MidSpec {
            mid,
            name: "Misfire Cylinder 9 Data",
            subsystem: "powertrain",
        },
        0xAB => MidSpec {
            mid,
            name: "Misfire Cylinder 10 Data",
            subsystem: "powertrain",
        },
        0xAC => MidSpec {
            mid,
            name: "Misfire Cylinder 11 Data",
            subsystem: "powertrain",
        },
        0xAD => MidSpec {
            mid,
            name: "Misfire Cylinder 12 Data",
            subsystem: "powertrain",
        },
        0xB2 => MidSpec {
            mid,
            name: "PM Filter Monitor Bank 1",
            subsystem: "emissions",
        },
        0xB3 => MidSpec {
            mid,
            name: "PM Filter Monitor Bank 2",
            subsystem: "emissions",
        },
        _ => return None,
    };
    Some(spec)
}

/// Lookup a standard SAE J1979 Mode 09 Vehicle Information Type with zero allocation.
pub const fn lookup_mode09_infotype(infotype: u8) -> Option<InfoTypeSpec> {
    let spec = match infotype {
        0x00 => InfoTypeSpec {
            infotype,
            name: "Supported Mode 09 InfoTypes",
        },
        0x01 => InfoTypeSpec {
            infotype,
            name: "VIN Message Count",
        },
        0x02 => InfoTypeSpec {
            infotype,
            name: "Vehicle Identification Number (VIN)",
        },
        0x03 => InfoTypeSpec {
            infotype,
            name: "Calibration ID Message Count",
        },
        0x04 => InfoTypeSpec {
            infotype,
            name: "Calibration ID (CALID)",
        },
        0x05 => InfoTypeSpec {
            infotype,
            name: "Calibration Verification Number Message Count",
        },
        0x06 => InfoTypeSpec {
            infotype,
            name: "Calibration Verification Number (CVN)",
        },
        0x07 => InfoTypeSpec {
            infotype,
            name: "In-Use Performance Tracking Message Count",
        },
        0x08 => InfoTypeSpec {
            infotype,
            name: "In-Use Performance Tracking (Spark Ignition)",
        },
        0x09 => InfoTypeSpec {
            infotype,
            name: "ECU Name Message Count",
        },
        0x0A => InfoTypeSpec {
            infotype,
            name: "ECU Name",
        },
        0x0B => InfoTypeSpec {
            infotype,
            name: "In-Use Performance Tracking (Compression Ignition)",
        },
        0x0D => InfoTypeSpec {
            infotype,
            name: "Engine Serial Number (ESN)",
        },
        0x0F => InfoTypeSpec {
            infotype,
            name: "Exhaust Regulation / Type Approval Number",
        },
        _ => return None,
    };
    Some(spec)
}

/// Zero-allocation SAE J2012 subsystem classifier for ANY 16-bit DTC (`P/C/B/U`).
pub const fn classify_dtc_subsystem(dtc: Dtc) -> &'static str {
    let family = dtc.0 >> 14;
    let is_oem = ((dtc.0 >> 12) & 0x3) == 1 || ((dtc.0 >> 12) & 0x3) == 3;
    let sub = (dtc.0 >> 8) & 0x0F;
    match family {
        0 => {
            if is_oem {
                "Powertrain (OEM Specific)"
            } else {
                match sub {
                    0x0..=0x2 => "Fuel and Air Metering",
                    0x3 => "Ignition System / Misfire",
                    0x4 => "Auxiliary Emission Controls",
                    0x5 => "Vehicle Speed, Idle & Auxiliary Inputs",
                    0x6 => "Computer & Output Circuits",
                    0x7..=0x9 => "Transmission",
                    0xA..=0xC => "Hybrid / EV Propulsion",
                    _ => "Powertrain (Generic)",
                }
            }
        }
        1 => {
            if is_oem {
                "Chassis (OEM Specific)"
            } else {
                "Chassis / ABS / Steering / Suspension"
            }
        }
        2 => {
            if is_oem {
                "Body (OEM Specific)"
            } else {
                "Body / Restraints / HVAC / Lighting"
            }
        }
        _ => {
            if is_oem {
                "Network (OEM Specific)"
            } else {
                "Network & CAN Communication"
            }
        }
    }
}

/// Lookup a standard SAE J2012 / ISO 15031-6 generic DTC description with zero allocation.
pub const fn lookup_standard_dtc(dtc: Dtc) -> Option<&'static str> {
    match dtc.0 {
        // === P00xx–P02xx: Fuel, Air Metering & Sensors ===
        0x0010 => Some("Intake Camshaft Position Actuator Circuit (Bank 1)"),
        0x0011 => Some("Intake Camshaft Position Timing Over-Advanced (Bank 1)"),
        0x0012 => Some("Intake Camshaft Position Timing Over-Retarded (Bank 1)"),
        0x0013 => Some("Exhaust Camshaft Position Actuator Circuit (Bank 1)"),
        0x0014 => Some("Exhaust Camshaft Position Timing Over-Advanced (Bank 1)"),
        0x0015 => Some("Exhaust Camshaft Position Timing Over-Retarded (Bank 1)"),
        0x0016 => Some("Crankshaft/Camshaft Position Correlation (Bank 1 Sensor A)"),
        0x0017 => Some("Crankshaft/Camshaft Position Correlation (Bank 1 Sensor B)"),
        0x0018 => Some("Crankshaft/Camshaft Position Correlation (Bank 2 Sensor A)"),
        0x0020 => Some("Intake Camshaft Position Actuator Circuit (Bank 2)"),
        0x0021 => Some("Intake Camshaft Position Timing Over-Advanced (Bank 2)"),
        0x0030 => Some("HO2S Heater Control Circuit (Bank 1 Sensor 1)"),
        0x0031 => Some("HO2S Heater Control Circuit Low (Bank 1 Sensor 1)"),
        0x0032 => Some("HO2S Heater Control Circuit High (Bank 1 Sensor 1)"),
        0x0036 => Some("HO2S Heater Control Circuit (Bank 1 Sensor 2)"),
        0x0037 => Some("HO2S Heater Control Circuit Low (Bank 1 Sensor 2)"),
        0x0038 => Some("HO2S Heater Control Circuit High (Bank 1 Sensor 2)"),
        0x0050 => Some("HO2S Heater Control Circuit (Bank 2 Sensor 1)"),
        0x0056 => Some("HO2S Heater Control Circuit (Bank 2 Sensor 2)"),
        0x0068 => Some("MAP/MAF - Throttle Position Correlation"),
        0x0070 => Some("Ambient Air Temperature Sensor Circuit"),
        0x0073 => Some("Ambient Air Temperature Sensor Circuit High"),
        0x0087 => Some("Fuel Rail/System Pressure Too Low"),
        0x0088 => Some("Fuel Rail/System Pressure Too High"),
        0x0089 => Some("Fuel Pressure Regulator 1 Performance"),
        0x0093 => Some("Fuel System Leak Detected - Large Leak"),
        0x0100 => Some("Mass or Volume Air Flow Circuit"),
        0x0101 => Some("Mass or Volume Air Flow Circuit Range/Performance"),
        0x0102 => Some("Mass or Volume Air Flow Circuit Low Input"),
        0x0103 => Some("Mass or Volume Air Flow Circuit High Input"),
        0x0104 => Some("Mass or Volume Air Flow Circuit Intermittent"),
        0x0105 => Some("Manifold Absolute Pressure/Barometric Pressure Circuit"),
        0x0106 => Some("Manifold Absolute Pressure/Barometric Pressure Range/Performance"),
        0x0107 => Some("Manifold Absolute Pressure/Barometric Pressure Low Input"),
        0x0108 => Some("Manifold Absolute Pressure/Barometric Pressure High Input"),
        0x0110 => Some("Intake Air Temperature Sensor 1 Circuit"),
        0x0111 => Some("Intake Air Temperature Sensor 1 Circuit Range/Performance"),
        0x0112 => Some("Intake Air Temperature Sensor 1 Circuit Low"),
        0x0113 => Some("Intake Air Temperature Sensor 1 Circuit High"),
        0x0115 => Some("Engine Coolant Temperature Sensor 1 Circuit"),
        0x0116 => Some("Engine Coolant Temperature Sensor 1 Circuit Range/Performance"),
        0x0117 => Some("Engine Coolant Temperature Sensor 1 Circuit Low"),
        0x0118 => Some("Engine Coolant Temperature Sensor 1 Circuit High"),
        0x0120 => Some("Throttle/Pedal Position Sensor/Switch A Circuit"),
        0x0121 => Some("Throttle/Pedal Position Sensor/Switch A Range/Performance"),
        0x0122 => Some("Throttle/Pedal Position Sensor/Switch A Circuit Low"),
        0x0123 => Some("Throttle/Pedal Position Sensor/Switch A Circuit High"),
        0x0128 => Some("Coolant Thermostat Below Regulating Temperature"),
        0x0130 => Some("O2 Sensor Circuit (Bank 1 Sensor 1)"),
        0x0131 => Some("O2 Sensor Circuit Low Voltage (Bank 1 Sensor 1)"),
        0x0132 => Some("O2 Sensor Circuit High Voltage (Bank 1 Sensor 1)"),
        0x0133 => Some("O2 Sensor Circuit Slow Response (Bank 1 Sensor 1)"),
        0x0134 => Some("O2 Sensor Circuit No Activity Detected (Bank 1 Sensor 1)"),
        0x0135 => Some("O2 Sensor Heater Circuit (Bank 1 Sensor 1)"),
        0x0136 => Some("O2 Sensor Circuit (Bank 1 Sensor 2)"),
        0x0137 => Some("O2 Sensor Circuit Low Voltage (Bank 1 Sensor 2)"),
        0x0138 => Some("O2 Sensor Circuit High Voltage (Bank 1 Sensor 2)"),
        0x0139 => Some("O2 Sensor Circuit Slow Response (Bank 1 Sensor 2)"),
        0x0140 => Some("O2 Sensor Circuit No Activity Detected (Bank 1 Sensor 2)"),
        0x0141 => Some("O2 Sensor Heater Circuit (Bank 1 Sensor 2)"),
        0x0150 => Some("O2 Sensor Circuit (Bank 2 Sensor 1)"),
        0x0151 => Some("O2 Sensor Circuit Low Voltage (Bank 2 Sensor 1)"),
        0x0152 => Some("O2 Sensor Circuit High Voltage (Bank 2 Sensor 1)"),
        0x0153 => Some("O2 Sensor Circuit Slow Response (Bank 2 Sensor 1)"),
        0x0154 => Some("O2 Sensor Circuit No Activity Detected (Bank 2 Sensor 1)"),
        0x0155 => Some("O2 Sensor Heater Circuit (Bank 2 Sensor 1)"),
        0x0156 => Some("O2 Sensor Circuit (Bank 2 Sensor 2)"),
        0x0157 => Some("O2 Sensor Circuit Low Voltage (Bank 2 Sensor 2)"),
        0x0158 => Some("O2 Sensor Circuit High Voltage (Bank 2 Sensor 2)"),
        0x0161 => Some("O2 Sensor Heater Circuit (Bank 2 Sensor 2)"),
        0x0171 => Some("System Too Lean (Bank 1)"),
        0x0172 => Some("System Too Rich (Bank 1)"),
        0x0174 => Some("System Too Lean (Bank 2)"),
        0x0175 => Some("System Too Rich (Bank 2)"),
        0x0190 => Some("Fuel Rail Pressure Sensor A Circuit"),
        0x0191 => Some("Fuel Rail Pressure Sensor A Circuit Range/Performance"),
        0x0192 => Some("Fuel Rail Pressure Sensor A Circuit Low"),
        0x0193 => Some("Fuel Rail Pressure Sensor A Circuit High"),
        0x0196 => Some("Engine Oil Temperature Sensor Range/Performance"),
        0x0201 => Some("Injector Circuit/Open - Cylinder 1"),
        0x0202 => Some("Injector Circuit/Open - Cylinder 2"),
        0x0203 => Some("Injector Circuit/Open - Cylinder 3"),
        0x0204 => Some("Injector Circuit/Open - Cylinder 4"),
        0x0205 => Some("Injector Circuit/Open - Cylinder 5"),
        0x0206 => Some("Injector Circuit/Open - Cylinder 6"),
        0x0207 => Some("Injector Circuit/Open - Cylinder 7"),
        0x0208 => Some("Injector Circuit/Open - Cylinder 8"),
        0x0217 => Some("Engine Coolant Over Temperature Condition"),
        0x0218 => Some("Transmission Fluid Over Temperature Condition"),
        0x0219 => Some("Engine Overspeed Condition"),
        0x0220 => Some("Throttle/Pedal Position Sensor/Switch B Circuit"),
        0x0222 => Some("Throttle/Pedal Position Sensor/Switch B Circuit Low"),
        0x0223 => Some("Throttle/Pedal Position Sensor/Switch B Circuit High"),
        0x0230 => Some("Fuel Pump Primary Circuit"),
        0x0234 => Some("Turbocharger/Supercharger Overboost Condition"),
        0x0236 => Some("Turbocharger/Supercharger Boost Sensor A Circuit Range/Performance"),
        0x0299 => Some("Turbocharger/Supercharger Underboost Condition"),
        // === P03xx: Ignition & Misfire ===
        0x0300 => Some("Random/Multiple Cylinder Misfire Detected"),
        0x0301 => Some("Cylinder 1 Misfire Detected"),
        0x0302 => Some("Cylinder 2 Misfire Detected"),
        0x0303 => Some("Cylinder 3 Misfire Detected"),
        0x0304 => Some("Cylinder 4 Misfire Detected"),
        0x0305 => Some("Cylinder 5 Misfire Detected"),
        0x0306 => Some("Cylinder 6 Misfire Detected"),
        0x0307 => Some("Cylinder 7 Misfire Detected"),
        0x0308 => Some("Cylinder 8 Misfire Detected"),
        0x0309 => Some("Cylinder 9 Misfire Detected"),
        0x0310 => Some("Cylinder 10 Misfire Detected"),
        0x0311 => Some("Cylinder 11 Misfire Detected"),
        0x0312 => Some("Cylinder 12 Misfire Detected"),
        0x0316 => Some("Misfire Detected On Startup (First 1000 Revolutions)"),
        0x0325 => Some("Knock Sensor 1 Circuit (Bank 1)"),
        0x0326 => Some("Knock Sensor 1 Circuit Range/Performance (Bank 1)"),
        0x0327 => Some("Knock Sensor 1 Circuit Low (Bank 1)"),
        0x0328 => Some("Knock Sensor 1 Circuit High (Bank 1)"),
        0x0330 => Some("Knock Sensor 2 Circuit (Bank 2)"),
        0x0335 => Some("Crankshaft Position Sensor A Circuit"),
        0x0336 => Some("Crankshaft Position Sensor A Circuit Range/Performance"),
        0x0339 => Some("Crankshaft Position Sensor A Circuit Intermittent"),
        0x0340 => Some("Camshaft Position Sensor A Circuit (Bank 1)"),
        0x0341 => Some("Camshaft Position Sensor A Circuit Range/Performance (Bank 1)"),
        0x0344 => Some("Camshaft Position Sensor A Circuit Intermittent (Bank 1)"),
        0x0345 => Some("Camshaft Position Sensor A Circuit (Bank 2)"),
        0x0351 => Some("Ignition Coil A Primary/Secondary Circuit"),
        0x0352 => Some("Ignition Coil B Primary/Secondary Circuit"),
        0x0353 => Some("Ignition Coil C Primary/Secondary Circuit"),
        0x0354 => Some("Ignition Coil D Primary/Secondary Circuit"),
        0x0355 => Some("Ignition Coil E Primary/Secondary Circuit"),
        0x0356 => Some("Ignition Coil F Primary/Secondary Circuit"),
        0x0380 => Some("Glow Plug/Heater Circuit A"),
        // === P04xx: Auxiliary Emission Controls ===
        0x0400 => Some("Exhaust Gas Recirculation Flow"),
        0x0401 => Some("Exhaust Gas Recirculation Flow Insufficient Detected"),
        0x0402 => Some("Exhaust Gas Recirculation Flow Excessive Detected"),
        0x0403 => Some("Exhaust Gas Recirculation Control Circuit"),
        0x0404 => Some("Exhaust Gas Recirculation Control Circuit Range/Performance"),
        0x0405 => Some("Exhaust Gas Recirculation Sensor A Circuit Low"),
        0x0410 => Some("Secondary Air Injection System"),
        0x0411 => Some("Secondary Air Injection System Incorrect Flow Detected"),
        0x0420 => Some("Catalyst System Efficiency Below Threshold (Bank 1)"),
        0x0421 => Some("Warm Up Catalyst Efficiency Below Threshold (Bank 1)"),
        0x0430 => Some("Catalyst System Efficiency Below Threshold (Bank 2)"),
        0x0440 => Some("Evaporative Emission System"),
        0x0441 => Some("Evaporative Emission System Incorrect Purge Flow"),
        0x0442 => Some("Evaporative Emission System Leak Detected (Small Leak)"),
        0x0443 => Some("Evaporative Emission System Purge Control Valve Circuit"),
        0x0446 => Some("Evaporative Emission System Vent Control Circuit"),
        0x0449 => Some("Evaporative Emission System Vent Valve/Solenoid Circuit"),
        0x0451 => Some("Evaporative Emission System Pressure Sensor Range/Performance"),
        0x0452 => Some("Evaporative Emission System Pressure Sensor Low"),
        0x0453 => Some("Evaporative Emission System Pressure Sensor High"),
        0x0455 => Some("Evaporative Emission System Leak Detected (Large Leak)"),
        0x0456 => Some("Evaporative Emission System Leak Detected (Very Small Leak)"),
        0x0457 => Some("Evaporative Emission System Leak Detected (Fuel Cap Loose/Off)"),
        0x0461 => Some("Fuel Level Sensor A Circuit Range/Performance"),
        0x0463 => Some("Fuel Level Sensor A Circuit High"),
        0x0480 => Some("Fan 1 Control Circuit"),
        0x0481 => Some("Fan 2 Control Circuit"),
        // === P05xx–P07xx: Speed, Idle, Voltage, Transmission ===
        0x0500 => Some("Vehicle Speed Sensor A"),
        0x0501 => Some("Vehicle Speed Sensor A Range/Performance"),
        0x0505 => Some("Idle Air Control System"),
        0x0506 => Some("Idle Air Control System RPM Lower Than Expected"),
        0x0507 => Some("Idle Air Control System RPM Higher Than Expected"),
        0x0520 => Some("Engine Oil Pressure Sensor/Switch Circuit"),
        0x0524 => Some("Engine Oil Pressure Too Low"),
        0x0560 => Some("System Voltage"),
        0x0562 => Some("System Voltage Low"),
        0x0563 => Some("System Voltage High"),
        0x0571 => Some("Brake Switch A Circuit"),
        0x0600 => Some("Serial Communication Link"),
        0x0601 => Some("Internal Control Module Memory Check Sum Error"),
        0x0604 => Some("Internal Control Module Random Access Memory (RAM) Error"),
        0x0606 => Some("ECM/PCM Processor Fault"),
        0x0607 => Some("Control Module Performance"),
        0x0627 => Some("Fuel Pump A Control Circuit/Open"),
        0x0638 => Some("Throttle Actuator Control Range/Performance (Bank 1)"),
        0x0685 => Some("ECM/PCM Power Relay Control Circuit/Open"),
        0x0700 => Some("Transmission Control System (MIL Request)"),
        0x0705 => Some("Transmission Range Sensor Circuit (PRNDL Input)"),
        0x0710 => Some("Transmission Fluid Temperature Sensor A Circuit"),
        0x0715 => Some("Input/Turbine Speed Sensor A Circuit"),
        0x0717 => Some("Input/Turbine Speed Sensor A Circuit No Signal"),
        0x0720 => Some("Output Speed Sensor Circuit"),
        0x0722 => Some("Output Speed Sensor Circuit No Signal"),
        0x0730 => Some("Incorrect Gear Ratio"),
        0x0731 => Some("Gear 1 Incorrect Ratio"),
        0x0732 => Some("Gear 2 Incorrect Ratio"),
        0x0733 => Some("Gear 3 Incorrect Ratio"),
        0x0734 => Some("Gear 4 Incorrect Ratio"),
        0x0740 => Some("Torque Converter Clutch Circuit/Open"),
        0x0741 => Some("Torque Converter Clutch Circuit Performance or Stuck Off"),
        0x0750 => Some("Shift Solenoid A"),
        0x0755 => Some("Shift Solenoid B"),
        0x0760 => Some("Shift Solenoid C"),
        0x0765 => Some("Shift Solenoid D"),
        0x0770 => Some("Shift Solenoid E"),
        0x0841 => Some("Transmission Fluid Pressure Sensor/Switch A Circuit Range/Performance"),
        // === P0Axx / P2xxx: Hybrid/EV & Extended Powertrain ===
        0x0A0F => Some("Engine Failed to Start (Hybrid)"),
        0x0A1A => Some("Generator Control Module"),
        0x0A7F => Some("Hybrid Battery Pack Deterioration"),
        0x0A80 => Some("Replace Hybrid Battery Pack"),
        0x0A93 => Some("Inverter Cooling System Performance"),
        0x0AA6 => Some("Hybrid Battery Voltage System Isolation Fault"),
        0x2002 => Some("Diesel Particulate Filter Efficiency Below Threshold (Bank 1)"),
        0x20EE => Some("SCR NOx Catalyst Efficiency Below Threshold (Bank 1)"),
        0x2101 => Some("Throttle Actuator A Control Motor Circuit Range/Performance"),
        0x2135 => Some("Throttle/Pedal Position Sensor/Switch A/B Voltage Correlation"),
        0x2138 => Some("Throttle/Pedal Position Sensor/Switch D/E Voltage Correlation"),
        0x2187 => Some("System Too Lean at Idle (Bank 1)"),
        0x2195 => Some("O2 Sensor Signal Biased/Stuck Lean (Bank 1 Sensor 1)"),
        0x2270 => Some("O2 Sensor Signal Biased/Stuck Lean (Bank 1 Sensor 2)"),
        0x2452 => Some("Diesel Particulate Filter Pressure Sensor A Circuit"),
        0x2463 => Some("Diesel Particulate Filter Restriction - Soot Accumulation"),
        // === C0xxx: Chassis / ABS / Steering (SAE J2012 Generic) ===
        0x4031 => Some("Left Front Wheel Speed Sensor"),
        0x4034 => Some("Right Front Wheel Speed Sensor"),
        0x4035 => Some("Right Front Wheel Speed Sensor Supply"),
        0x4037 => Some("Left Rear Wheel Speed Sensor"),
        0x403A => Some("Right Rear Wheel Speed Sensor"),
        0x4040 => Some("Brake Pedal Switch A"),
        0x4045 => Some("Brake Pressure Sensor B"),
        0x4051 => Some("Steering Wheel Position Sensor"),
        0x4071 => Some("2/4 Wheel Drive Status Input"),
        0x4074 => Some("Requested Driving Torque"),
        // === B0xxx: Body / Restraints (SAE J2012 Generic) ===
        0x8001 => Some("Driver Frontal Stage 1 Deployment Control"),
        0x8010 => Some("Passenger Frontal Stage 1 Deployment Control"),
        0x8020 => Some("Left Side Airbag Deployment Control"),
        0x8028 => Some("Right Side Airbag Deployment Control"),
        // === U0xxx: Network / CAN Communication ===
        0xC001 => Some("High Speed CAN Communication Bus"),
        0xC002 => Some("High Speed CAN Communication Bus Performance"),
        0xC010 => Some("Medium Speed CAN Communication Bus"),
        0xC028 => Some("Lost Communication With Vehicle Dynamics Control Module"),
        0xC073 => Some("Control Module Communication Bus A Off"),
        0xC100 => Some("Lost Communication With ECM/PCM A"),
        0xC101 => Some("Lost Communication With TCM"),
        0xC121 => Some("Lost Communication With Anti-Lock Brake System (ABS) Control Module"),
        0xC122 => Some("Lost Communication With Vehicle Dynamics Control Module"),
        0xC126 => Some("Lost Communication With Steering Angle Sensor Module"),
        0xC140 => Some("Lost Communication With Body Control Module"),
        0xC151 => Some("Lost Communication With Restraints Control Module"),
        0xC155 => Some("Lost Communication With Instrument Panel Cluster (IPC) Control Module"),
        0xC164 => Some("Lost Communication With HVAC Control Module"),
        0xC241 => Some("Lost Communication With Headlamp Control Module A"),
        0xC401 => Some("Invalid Data Received From ECM/PCM A"),
        0xC402 => Some("Invalid Data Received From TCM"),
        0xC415 => Some("Invalid Data Received From ABS Control Module"),
        0xC422 => Some("Invalid Data Received From Body Control Module"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_96_mode01_pids_present_and_decode_accurately() {
        for pid in 0x00u8..=0x5Fu8 {
            let spec = lookup_mode01_pid(pid).expect("all 96 SAE J1979 Mode 01 PIDs defined");
            assert_eq!(spec.pid, pid);
            assert!((1..=4).contains(&spec.data_bytes));
        }
        // Spot-check exact SAE J1979 engineering math
        assert_eq!(decode_mode01_pid_f32(0x0C, &[0x0B, 0xB8]), Some(750.0)); // 3000 / 4 = 750 rpm
        assert_eq!(decode_mode01_pid_f32(0x05, &[130]), Some(90.0)); // 130 - 40 = 90 C
        assert_eq!(decode_mode01_pid_f32(0x42, &[0x37, 0x78]), Some(14.2)); // 14200 / 1000 = 14.2 V
        assert_eq!(decode_mode01_pid_f32(0x5E, &[0x00, 0x28]), Some(2.0)); // 40 / 20 = 2.0 L/h
        assert_eq!(decode_mode01_pid_f32(0x0D, &[100]), Some(100.0)); // 100 km/h
        assert!(lookup_mode06_mid(0xA1).is_some());
        assert!(lookup_mode09_infotype(0x02).is_some());
    }

    #[test]
    fn lookup_covers_powertrain_chassis_body_network_and_classifiers() {
        assert!(lookup_standard_dtc(Dtc::parse("P0137").unwrap()).is_some());
        assert!(lookup_standard_dtc(Dtc::parse("P0A80").unwrap()).is_some());
        assert!(lookup_standard_dtc(Dtc::parse("P2002").unwrap()).is_some());
        assert!(lookup_standard_dtc(Dtc::parse("C0035").unwrap()).is_some());
        assert!(lookup_standard_dtc(Dtc::parse("B0001").unwrap()).is_some());
        assert!(lookup_standard_dtc(Dtc::parse("U0100").unwrap()).is_some());
        assert_eq!(
            classify_dtc_subsystem(Dtc::parse("P0730").unwrap()),
            "Transmission"
        );
        assert_eq!(
            classify_dtc_subsystem(Dtc::parse("U1234").unwrap()),
            "Network (OEM Specific)"
        );
    }
}
