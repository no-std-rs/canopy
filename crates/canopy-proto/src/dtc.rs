//! SAE J2012 (2-byte OBD-II) and ISO 14229 UDS (3-byte + status mask) DTCs.

use core::fmt;

/// SAE J2012 DTC system category (top 2 bits of high byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DtcCategory {
    Powertrain = 0, // P
    Chassis = 1,    // C
    Body = 2,       // B
    Network = 3,    // U
}

impl DtcCategory {
    pub const fn prefix_char(self) -> char {
        match self {
            Self::Powertrain => 'P',
            Self::Chassis => 'C',
            Self::Body => 'B',
            Self::Network => 'U',
        }
    }

    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Powertrain,
            1 => Self::Chassis,
            2 => Self::Body,
            _ => Self::Network,
        }
    }
}

/// Standard 2-byte SAE J2012 Diagnostic Trouble Code (e.g. `P0137`, `U0241`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Dtc(pub u16);

impl Dtc {
    pub const fn from_be_bytes(hi: u8, lo: u8) -> Self {
        Self(u16::from_be_bytes([hi, lo]))
    }

    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn category(self) -> DtcCategory {
        DtcCategory::from_bits(((self.0 >> 14) & 0x03) as u8)
    }

    /// Format into a 5-byte ASCII buffer like `b"P0137"`.
    pub const fn to_ascii(self) -> [u8; 5] {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let cat = match (self.0 >> 14) & 0x03 {
            0 => b'P',
            1 => b'C',
            2 => b'B',
            _ => b'U',
        };
        let d1 = HEX[((self.0 >> 12) & 0x03) as usize];
        let d2 = HEX[((self.0 >> 8) & 0x0F) as usize];
        let d3 = HEX[((self.0 >> 4) & 0x0F) as usize];
        let d4 = HEX[(self.0 & 0x0F) as usize];
        [cat, d1, d2, d3, d4]
    }

    /// Parse a 5-character ASCII DTC such as `"P0137"`, `"B1D21"`, `"U0241"`.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 5 {
            return None;
        }
        let cat: u16 = match b[0].to_ascii_uppercase() {
            b'P' => 0,
            b'C' => 1,
            b'B' => 2,
            b'U' => 3,
            _ => return None,
        };
        let d1 = hex_nibble(b[1])?;
        if d1 > 3 {
            return None;
        }
        let d2 = hex_nibble(b[2])?;
        let d3 = hex_nibble(b[3])?;
        let d4 = hex_nibble(b[4])?;
        Some(Self(
            (cat << 14)
                | ((d1 as u16) << 12)
                | ((d2 as u16) << 8)
                | ((d3 as u16) << 4)
                | (d4 as u16),
        ))
    }
}

impl fmt::Display for Dtc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.to_ascii();
        let s = core::str::from_utf8(&buf).unwrap_or("?????");
        f.write_str(s)
    }
}

/// ISO 14229-1 UDS DTC status availability / status byte flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DtcStatusMask(pub u8);

impl DtcStatusMask {
    pub const TEST_FAILED: u8 = 0x01;
    pub const TEST_FAILED_THIS_OP_CYCLE: u8 = 0x02;
    pub const PENDING_DTC: u8 = 0x04;
    pub const CONFIRMED_DTC: u8 = 0x08;
    pub const TEST_NOT_COMPLETED_SINCE_LAST_CLEAR: u8 = 0x10;
    pub const TEST_FAILED_SINCE_LAST_CLEAR: u8 = 0x20;
    pub const TEST_NOT_COMPLETED_THIS_OP_CYCLE: u8 = 0x40;
    pub const WARNING_INDICATOR_REQUESTED: u8 = 0x80;

    pub const fn is_active(self) -> bool {
        (self.0 & Self::TEST_FAILED) != 0
    }
    pub const fn is_pending(self) -> bool {
        (self.0 & Self::PENDING_DTC) != 0
    }
    pub const fn is_confirmed(self) -> bool {
        (self.0 & Self::CONFIRMED_DTC) != 0
    }
    pub const fn is_mil_requested(self) -> bool {
        (self.0 & Self::WARNING_INDICATOR_REQUESTED) != 0
    }
}

/// ISO 14229 3-byte UDS DTC (`P0137-00`, `B1163-15`, `C1D21-05`) + status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdsDtc {
    pub base: Dtc,
    pub failure_type: u8,
    pub status: DtcStatusMask,
}

impl UdsDtc {
    pub const fn new(base: Dtc, failure_type: u8, status: DtcStatusMask) -> Self {
        Self {
            base,
            failure_type,
            status,
        }
    }

    pub const fn from_bytes(b: [u8; 4]) -> Self {
        Self {
            base: Dtc::from_be_bytes(b[0], b[1]),
            failure_type: b[2],
            status: DtcStatusMask(b[3]),
        }
    }

    pub const fn to_bytes(self) -> [u8; 4] {
        let [hi, lo] = self.base.to_be_bytes();
        [hi, lo, self.failure_type, self.status.0]
    }

    /// Format into an 8-byte ASCII buffer like `b"P0137-00"`.
    pub const fn to_ascii(self) -> [u8; 8] {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let base = self.base.to_ascii();
        [
            base[0],
            base[1],
            base[2],
            base[3],
            base[4],
            b'-',
            HEX[(self.failure_type >> 4) as usize],
            HEX[(self.failure_type & 0x0F) as usize],
        ]
    }
}

impl fmt::Display for UdsDtc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.to_ascii();
        let s = core::str::from_utf8(&buf).unwrap_or("?????-??");
        f.write_str(s)
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_jlr_dtcs() {
        let cases = [
            ("P0137", 0x00, 0x04),
            ("C1D21", 0x05, 0x28),
            ("B1B01", 0x87, 0x28),
            ("U0241", 0x00, 0x28),
            ("B1163", 0x15, 0x09),
            ("B1D21", 0x13, 0x28),
            ("B12BE", 0x31, 0x28),
        ];
        for (code, ftb, status) in cases {
            let dtc = Dtc::parse(code).expect("valid DTC");
            assert_eq!(&dtc.to_ascii(), code.as_bytes());
            let uds = UdsDtc::new(dtc, ftb, DtcStatusMask(status));
            let raw = uds.to_bytes();
            assert_eq!(UdsDtc::from_bytes(raw), uds);
        }
    }
}
