//! Read-only SAE J1979 OBD-II request definitions and standard PID decoders.

/// Read-only SAE J1979 OBD-II diagnostic service modes.
///
/// Notice that Mode `0x04` (Clear DTCs) and Mode `0x08` (Actuator control)
/// are intentionally excluded from this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObdMode {
    /// Mode 01: Show current powertrain diagnostic data.
    CurrentData = 0x01,
    /// Mode 02: Show freeze frame data.
    FreezeFrame = 0x02,
    /// Mode 03: Show stored diagnostic trouble codes.
    StoredDtcs = 0x03,
    /// Mode 06: Test results, non-continuously monitored systems.
    TestResults = 0x06,
    /// Mode 07: Show pending diagnostic trouble codes.
    PendingDtcs = 0x07,
    /// Mode 09: Request vehicle information (VIN, CalID, CVN, ECU name).
    VehicleInfo = 0x09,
    /// Mode 0A: Permanent diagnostic trouble codes.
    PermanentDtcs = 0x0A,
}

impl ObdMode {
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::CurrentData),
            0x02 => Some(Self::FreezeFrame),
            0x03 => Some(Self::StoredDtcs),
            0x06 => Some(Self::TestResults),
            0x07 => Some(Self::PendingDtcs),
            0x09 => Some(Self::VehicleInfo),
            0x0A => Some(Self::PermanentDtcs),
            _ => None,
        }
    }

    pub const fn response_sid(self) -> u8 {
        (self as u8) + 0x40
    }
}

/// Structurally read-only OBD-II request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObdReadRequest {
    CurrentPid(u8),
    FreezeFramePid { pid: u8, frame: u8 },
    StoredDtcs,
    TestResultMid(u8),
    PendingDtcs,
    VehicleInfoPid(u8),
    PermanentDtcs,
}

impl ObdReadRequest {
    /// Encode request bytes into `out`, returning the encoded slice length.
    pub fn encode(&self, out: &mut [u8; 4]) -> usize {
        match *self {
            Self::CurrentPid(pid) => {
                out[0] = 0x01;
                out[1] = pid;
                2
            }
            Self::FreezeFramePid { pid, frame } => {
                out[0] = 0x02;
                out[1] = pid;
                out[2] = frame;
                3
            }
            Self::StoredDtcs => {
                out[0] = 0x03;
                1
            }
            Self::TestResultMid(mid) => {
                out[0] = 0x06;
                out[1] = mid;
                2
            }
            Self::PendingDtcs => {
                out[0] = 0x07;
                1
            }
            Self::VehicleInfoPid(pid) => {
                out[0] = 0x09;
                out[1] = pid;
                2
            }
            Self::PermanentDtcs => {
                out[0] = 0x0A;
                1
            }
        }
    }
}

/// Decoded engineering value from a standard Mode 01 PID.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PidValue {
    pub pid: u8,
    pub name: &'static str,
    pub unit: &'static str,
    pub value: f32,
}

/// Decode a standard SAE J1979 Mode 01 PID payload (`data` starts right after `[0x41, pid]`).
pub fn decode_mode01_pid(pid: u8, data: &[u8]) -> Option<PidValue> {
    let a = *data.first()? as f32;
    let b = data.get(1).copied().unwrap_or(0) as f32;
    match pid {
        0x04 => Some(PidValue {
            pid,
            name: "Calculated engine load",
            unit: "%",
            value: a * 100.0 / 255.0,
        }),
        0x05 => Some(PidValue {
            pid,
            name: "Engine coolant temperature",
            unit: "C",
            value: a - 40.0,
        }),
        0x06 => Some(PidValue {
            pid,
            name: "Short term fuel trim Bank 1",
            unit: "%",
            value: (a - 128.0) * 100.0 / 128.0,
        }),
        0x07 => Some(PidValue {
            pid,
            name: "Long term fuel trim Bank 1",
            unit: "%",
            value: (a - 128.0) * 100.0 / 128.0,
        }),
        0x0A => Some(PidValue {
            pid,
            name: "Fuel pressure",
            unit: "kPa",
            value: a * 3.0,
        }),
        0x0B => Some(PidValue {
            pid,
            name: "Intake manifold absolute pressure",
            unit: "kPa",
            value: a,
        }),
        0x0C if data.len() >= 2 => Some(PidValue {
            pid,
            name: "Engine speed",
            unit: "rpm",
            value: (256.0 * a + b) / 4.0,
        }),
        0x0D => Some(PidValue {
            pid,
            name: "Vehicle speed",
            unit: "km/h",
            value: a,
        }),
        0x0E => Some(PidValue {
            pid,
            name: "Timing advance",
            unit: "deg",
            value: a / 2.0 - 64.0,
        }),
        0x0F => Some(PidValue {
            pid,
            name: "Intake air temperature",
            unit: "C",
            value: a - 40.0,
        }),
        0x10 if data.len() >= 2 => Some(PidValue {
            pid,
            name: "MAF air flow rate",
            unit: "g/s",
            value: (256.0 * a + b) / 100.0,
        }),
        0x11 => Some(PidValue {
            pid,
            name: "Throttle position",
            unit: "%",
            value: a * 100.0 / 255.0,
        }),
        0x1F if data.len() >= 2 => Some(PidValue {
            pid,
            name: "Run time since engine start",
            unit: "s",
            value: 256.0 * a + b,
        }),
        0x21 if data.len() >= 2 => Some(PidValue {
            pid,
            name: "Distance traveled with MIL on",
            unit: "km",
            value: 256.0 * a + b,
        }),
        0x2F => Some(PidValue {
            pid,
            name: "Fuel tank level input",
            unit: "%",
            value: a * 100.0 / 255.0,
        }),
        0x33 => Some(PidValue {
            pid,
            name: "Absolute barometric pressure",
            unit: "kPa",
            value: a,
        }),
        0x42 if data.len() >= 2 => Some(PidValue {
            pid,
            name: "Control module voltage",
            unit: "V",
            value: (256.0 * a + b) / 1000.0,
        }),
        0x46 => Some(PidValue {
            pid,
            name: "Ambient air temperature",
            unit: "C",
            value: a - 40.0,
        }),
        0x5C => Some(PidValue {
            pid,
            name: "Engine oil temperature",
            unit: "C",
            value: a - 40.0,
        }),
        _ => None,
    }
}

/// Check if a PID in range `base+1..=base+0x20` is set in a 4-byte SAE J1979 support bitmask.
pub const fn pid_supported_in_mask(base: u8, mask: [u8; 4], pid: u8) -> bool {
    if pid <= base {
        return false;
    }
    let delta = pid - base;
    if delta == 0 || delta > 32 {
        return false;
    }
    let bit = 32 - delta;
    let word = u32::from_be_bytes(mask);
    ((word >> bit) & 1) != 0
}
