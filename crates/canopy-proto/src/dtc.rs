//! SAE J2012 (2-byte OBD-II) and ISO 14229 UDS (3-byte + status mask) DTCs,
//! plus zero-allocation UDS `0x19 0x02` and KWP2000 `0x18` DTC reply decoders.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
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

/// Classification of a raw UDS `0x19 0x02` (`reportDTCByStatusMask`) reply PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdsDtcReply<'a> {
    /// Positive `0x59 0x02 <status_availability_mask> [4-byte UdsDtc...]` response.
    Positive {
        status_availability_mask: u8,
        /// Raw 4-byte-aligned DTC record bytes following the 3-byte positive header.
        dtc_bytes: &'a [u8],
    },
    /// Genuine negative response `0x7F <sid> <nrc>` confirming ECU presence on CAN
    /// while rejecting the DTC read (must NOT be misreported as "0 DTCs clear").
    NegativeResponse { sid: u8, nrc: u8 },
    /// Malformed, truncated, echoed, or unrecognized bytes.
    Unrecognized,
}

impl<'a> UdsDtcReply<'a> {
    /// Returns `true` when the ECU returned a verified positive `0x59 0x02` reply.
    pub const fn is_positive(self) -> bool {
        matches!(self, Self::Positive { .. })
    }

    /// Returns `true` when the ECU returned a `0x7F` negative response.
    pub const fn is_negative(self) -> bool {
        matches!(self, Self::NegativeResponse { .. })
    }

    /// Returns `true` when the ECU rejected UDS `0x19` with `NRC 0x11` (ServiceNotSupported)
    /// or `NRC 0x12` (SubFunctionNotSupported), indicating KWP2000 `0x18` fallback should be tried.
    pub const fn should_fallback_to_kwp(self) -> bool {
        matches!(
            self,
            Self::NegativeResponse {
                sid: 0x19,
                nrc: 0x11 | 0x12
            }
        )
    }

    /// Iterate over all non-empty [`UdsDtc`] entries in a positive reply (empty for non-positive).
    pub fn dtcs(self) -> impl Iterator<Item = UdsDtc> + 'a {
        let bytes = match self {
            Self::Positive { dtc_bytes, .. } => dtc_bytes,
            Self::NegativeResponse { .. } | Self::Unrecognized => &[],
        };
        bytes.as_chunks::<4>().0.iter().filter_map(|chunk| {
            let dtc = UdsDtc::from_bytes(*chunk);
            if dtc.base.is_empty() { None } else { Some(dtc) }
        })
    }
}

/// Classify a raw UDS `0x19 0x02` reply PDU without heap allocation.
///
/// Distinguishes:
/// - Positive `0x59 0x02 <avail_mask> ...` responses ([`UdsDtcReply::Positive`])
/// - Genuine negative responses `0x7F <sid> <nrc>` ([`UdsDtcReply::NegativeResponse`])
/// - Echoed request bytes, truncated frames, or bus noise ([`UdsDtcReply::Unrecognized`])
pub const fn classify_uds_dtc_reply(reply: &[u8]) -> UdsDtcReply<'_> {
    if reply.len() >= 3 && reply[0] == 0x59 && reply[1] == 0x02 {
        let (_, dtc_bytes) = reply.split_at(3);
        return UdsDtcReply::Positive {
            status_availability_mask: reply[2],
            dtc_bytes,
        };
    }
    if reply.len() >= 3 && reply[0] == 0x7F {
        return UdsDtcReply::NegativeResponse {
            sid: reply[1],
            nrc: reply[2],
        };
    }
    UdsDtcReply::Unrecognized
}

/// Zero-allocation iterator over non-empty [`UdsDtc`] entries in a UDS
/// `0x59 0x02 <avail_mask> [4-byte UdsDtc...]` reply.
pub fn iter_uds_19_02_dtcs(reply: &[u8]) -> impl Iterator<Item = UdsDtc> + '_ {
    classify_uds_dtc_reply(reply).dtcs()
}

/// Zero-allocation iterator over non-empty KWP2000 DTC entries in a `0x58 <count> [3-byte DTC...]`
/// reply (respecting the `count` header byte and skipping `0x0000` padding records).
///
/// Each 3-byte KWP2000 entry `[hi, lo, status]` is represented as a [`UdsDtc`] with
/// `failure_type = 0x00`.
pub fn iter_kwp_18_dtcs(reply: &[u8]) -> impl Iterator<Item = UdsDtc> + '_ {
    let (count, body) = if reply.len() >= 2 && reply[0] == 0x58 {
        (reply[1] as usize, &reply[2..])
    } else {
        (0, &reply[..0])
    };
    body.as_chunks::<3>()
        .0
        .iter()
        .take(count)
        .filter_map(|chunk| {
            let base = Dtc::from_be_bytes(chunk[0], chunk[1]);
            if base.is_empty() {
                None
            } else {
                Some(UdsDtc::new(base, 0x00, DtcStatusMask(chunk[2])))
            }
        })
}

/// Decode all non-empty [`UdsDtc`] records from a UDS `0x59 0x02 <avail_mask> [...]` reply.
#[cfg(feature = "alloc")]
pub fn decode_uds_19_02_dtcs(reply: &[u8]) -> Vec<UdsDtc> {
    iter_uds_19_02_dtcs(reply).collect()
}

/// Decode all non-empty KWP2000 DTC records from a `0x58 <count> [3-byte DTC...]` reply.
#[cfg(feature = "alloc")]
pub fn decode_kwp_18_dtcs(reply: &[u8]) -> Vec<UdsDtc> {
    iter_kwp_18_dtcs(reply).collect()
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

    #[test]
    fn classify_uds_dtc_reply_distinguishes_positive_nrc_and_noise() {
        // Positive with 0 DTCs -> verified clear
        let clear = classify_uds_dtc_reply(&[0x59, 0x02, 0xFF]);
        assert!(clear.is_positive());
        assert!(!clear.is_negative());
        assert_eq!(clear.dtcs().count(), 0);

        // SecurityAccessDenied (`7F 19 33`) -> negative, NOT clear, NOT KWP fallback
        let sec_denied = classify_uds_dtc_reply(&[0x7F, 0x19, 0x33]);
        assert!(sec_denied.is_negative());
        assert!(!sec_denied.should_fallback_to_kwp());
        assert_eq!(
            sec_denied,
            UdsDtcReply::NegativeResponse {
                sid: 0x19,
                nrc: 0x33
            }
        );

        // ServiceNotSupported / SubFunctionNotSupported -> KWP fallback trigger
        assert!(classify_uds_dtc_reply(&[0x7F, 0x19, 0x11]).should_fallback_to_kwp());
        assert!(classify_uds_dtc_reply(&[0x7F, 0x19, 0x12]).should_fallback_to_kwp());

        // Echoed request (`19 02 FF`) or truncated frames -> Unrecognized
        assert_eq!(
            classify_uds_dtc_reply(&[0x19, 0x02, 0xFF]),
            UdsDtcReply::Unrecognized
        );
        assert_eq!(
            classify_uds_dtc_reply(&[0x59, 0x02]),
            UdsDtcReply::Unrecognized
        );
        assert_eq!(classify_uds_dtc_reply(&[]), UdsDtcReply::Unrecognized);
    }

    #[test]
    fn uds_19_02_and_kwp_18_decoders_skip_empty_and_respect_kwp_count() {
        let c1a16 = Dtc::parse("C1A16").unwrap().to_be_bytes();
        let u1000 = Dtc::parse("U1000").unwrap().to_be_bytes();

        // UDS 0x59 0x02 with C1A16-00, an empty 0x0000 padding entry, U1000-01, and 2 trailing bytes
        let uds_reply = [
            0x59,
            0x02,
            0xFF,
            c1a16[0],
            c1a16[1],
            0x00,
            DtcStatusMask::TEST_FAILED | DtcStatusMask::CONFIRMED_DTC,
            0x00,
            0x00,
            0x00,
            0x00,
            u1000[0],
            u1000[1],
            0x01,
            DtcStatusMask::CONFIRMED_DTC,
            0xAA,
            0xBB,
        ];
        let mut uds_iter = iter_uds_19_02_dtcs(&uds_reply);
        let first = uds_iter.next().unwrap();
        assert_eq!(&first.to_ascii(), b"C1A16-00");
        assert!(first.status.is_active());
        assert!(first.status.is_confirmed());
        let second = uds_iter.next().unwrap();
        assert_eq!(&second.to_ascii(), b"U1000-01");
        assert!(!second.status.is_active());
        assert!(second.status.is_confirmed());
        assert!(uds_iter.next().is_none());

        // KWP 0x58 with count=2 followed by 3 chunks (3rd chunk is trailing ISO-TP padding)
        let c1a26 = Dtc::parse("C1A26").unwrap().to_be_bytes();
        let kwp_reply = [
            0x58,
            2,
            c1a26[0],
            c1a26[1],
            DtcStatusMask::TEST_FAILED | DtcStatusMask::CONFIRMED_DTC,
            u1000[0],
            u1000[1],
            DtcStatusMask::CONFIRMED_DTC,
            0x55,
            0x55,
            0x55,
        ];
        let mut kwp_iter = iter_kwp_18_dtcs(&kwp_reply);
        let k0 = kwp_iter.next().unwrap();
        assert_eq!(&k0.base.to_ascii(), b"C1A26");
        assert_eq!(k0.failure_type, 0x00);
        assert!(k0.status.is_active());
        let k1 = kwp_iter.next().unwrap();
        assert_eq!(&k1.base.to_ascii(), b"U1000");
        assert!(!k1.status.is_active());
        assert!(k1.status.is_confirmed());
        assert!(kwp_iter.next().is_none());

        // Non-0x58 reply yields nothing
        assert_eq!(iter_kwp_18_dtcs(&[0x7F, 0x18, 0x11]).count(), 0);
    }
}
