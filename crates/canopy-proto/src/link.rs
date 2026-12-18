//! Automotive physical bus, OBD-II pinout, bitrate, and link-layer protocol taxonomy.

/// Diagnostic link-layer / transport protocol families observed across vehicles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LinkProtocol {
    /// ISO 15765-4 / UDS over 11-bit standard CAN.
    Iso15765Can11 = 1,
    /// ISO 15765-4 / UDS over 29-bit extended CAN.
    Iso15765Can29 = 2,
    /// ISO 15765-4 / UDS over CAN-FD (up to 64-byte payload).
    CanFd = 3,
    /// Unframed raw CAN bus access.
    RawCan = 4,
    /// Volkswagen Group Transport Protocol 2.0 over CAN.
    VwTp20 = 5,
    /// Volkswagen Group Transport Protocol 1.6 over CAN.
    VwTp16 = 6,
    /// GM Single-Wire CAN (GMLAN, 33.3 kbps / 83.3 kbps).
    GmSwCan = 7,
    /// BMW extended-addressing CAN (D-CAN / K-CAN).
    BmwCan = 8,
    /// Diagnostics over IP (ISO 13400 / ISO 27145-4).
    DoIp = 9,
    /// KWP2000 over K-line (ISO 14230-4 fast init).
    Kwp2000Fast = 10,
    /// KWP2000 over K-line (ISO 14230-4 5-baud init).
    Kwp2000Slow = 11,
    /// ISO 9141-2 K/L-line (5-baud init).
    Iso9141 = 12,
    /// VAG KW1281 legacy K-line protocol.
    Kw1281 = 13,
    /// BMW DS2 legacy K-line protocol.
    BmwDs2 = 14,
    /// SAE J1850 PWM (41.6 kbps, Ford legacy).
    J1850Pwm = 15,
    /// SAE J1850 VPW (10.4 kbps, GM / Chrysler legacy).
    J1850Vpw = 16,
    /// Chrysler Collision Detection (CCD) bus.
    ChryslerCcd = 17,
    /// SAE J1939 heavy-duty 29-bit CAN.
    J1939 = 18,
    /// SAE J1708 / J1587 legacy heavy-duty serial.
    J1708 = 19,
}

/// Physical CAN transceiver wiring topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CanPhy {
    /// High-speed dual-wire differential CAN (ISO 11898-2).
    HighSpeedDualWire = 0,
    /// Single-wire CAN (SAE J2411 / GMLAN).
    SingleWire = 1,
    /// Fault-tolerant low-speed CAN (ISO 11898-3).
    FaultTolerant = 2,
    /// Dual-wire CAN with Flexible Data-Rate (ISO 11898-2:2016).
    CanFd = 3,
}

/// Nominal CAN (and optional CAN-FD data phase) bitrates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanBitrate {
    Bps25k,
    Bps33k3,
    Bps50k,
    Bps62k5,
    Bps83k3,
    Bps96k,
    Bps100k,
    Bps125k,
    Bps250k,
    Bps500k,
    Bps800k,
    Bps1M,
    Fd500k2M,
    Fd500k5M,
}

impl CanBitrate {
    /// Nominal arbitration-phase bitrate in bits per second.
    pub const fn nominal_bps(self) -> u32 {
        match self {
            CanBitrate::Bps25k => 25_000,
            CanBitrate::Bps33k3 => 33_333,
            CanBitrate::Bps50k => 50_000,
            CanBitrate::Bps62k5 => 62_500,
            CanBitrate::Bps83k3 => 83_333,
            CanBitrate::Bps96k => 96_000,
            CanBitrate::Bps100k => 100_000,
            CanBitrate::Bps125k => 125_000,
            CanBitrate::Bps250k => 250_000,
            CanBitrate::Bps500k | CanBitrate::Fd500k2M | CanBitrate::Fd500k5M => 500_000,
            CanBitrate::Bps800k => 800_000,
            CanBitrate::Bps1M => 1_000_000,
        }
    }

    /// Data-phase bitrate for CAN-FD, if applicable.
    pub const fn data_bps(self) -> Option<u32> {
        match self {
            CanBitrate::Fd500k2M => Some(2_000_000),
            CanBitrate::Fd500k5M => Some(5_000_000),
            _ => None,
        }
    }
}

/// J1962 OBD-II 16-pin connector pin pair used for a given vehicle bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObdPins {
    pub high_or_k: u8,
    pub low_or_l: u8,
}

impl ObdPins {
    /// Standard HS-CAN (pins 6 & 14).
    pub const HS_CAN: Self = Self {
        high_or_k: 6,
        low_or_l: 14,
    };
    /// Medium-speed CAN on Ford / JLR / Volvo / Mazda (pins 3 & 11).
    pub const MS_CAN_3_11: Self = Self {
        high_or_k: 3,
        low_or_l: 11,
    };
    /// Single-wire CAN / GMLAN (pin 1, ground 5).
    pub const SW_CAN_1: Self = Self {
        high_or_k: 1,
        low_or_l: 5,
    };
    /// Secondary CAN on PSA / Fiat / Nissan / Hyundai (pins 1 & 9 or 12 & 13).
    pub const AUX_CAN_12_13: Self = Self {
        high_or_k: 12,
        low_or_l: 13,
    };
    /// ISO 9141 / KWP2000 K & L lines (pins 7 & 15).
    pub const K_LINE: Self = Self {
        high_or_k: 7,
        low_or_l: 15,
    };
    /// J1850 PWM (pins 2 & 10).
    pub const J1850_PWM: Self = Self {
        high_or_k: 2,
        low_or_l: 10,
    };
    /// J1850 VPW (pin 2, ground 5).
    pub const J1850_VPW: Self = Self {
        high_or_k: 2,
        low_or_l: 5,
    };
    /// Ethernet DoIP (Option 1: pins 3/11/12/13, activation pin 8).
    pub const DOIP_OPT1: Self = Self {
        high_or_k: 3,
        low_or_l: 11,
    };
}

/// Complete link-layer configuration required to open a diagnostic channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkConfig {
    pub protocol: LinkProtocol,
    pub phy: CanPhy,
    pub bitrate: CanBitrate,
    pub pins: ObdPins,
    pub p2_timeout_ms: u16,
    pub p2_star_timeout_ms: u16,
}

impl LinkConfig {
    /// Standard 500 kbps 11-bit OBD-II / UDS over HS-CAN (pins 6/14).
    pub const STANDARD_HS_CAN_500K: Self = Self {
        protocol: LinkProtocol::Iso15765Can11,
        phy: CanPhy::HighSpeedDualWire,
        bitrate: CanBitrate::Bps500k,
        pins: ObdPins::HS_CAN,
        p2_timeout_ms: 50,
        p2_star_timeout_ms: 5_000,
    };

    /// Medium-speed 125 kbps 11-bit CAN on pins 3/11 (used by JLR, Ford, Volvo).
    pub const MS_CAN_125K: Self = Self {
        protocol: LinkProtocol::Iso15765Can11,
        phy: CanPhy::HighSpeedDualWire,
        bitrate: CanBitrate::Bps125k,
        pins: ObdPins::MS_CAN_3_11,
        p2_timeout_ms: 100,
        p2_star_timeout_ms: 5_000,
    };

    /// 500 kbps 29-bit extended CAN (used by Honda, Acura, some FCA/heavy-duty).
    pub const EXT_CAN_500K: Self = Self {
        protocol: LinkProtocol::Iso15765Can29,
        phy: CanPhy::HighSpeedDualWire,
        bitrate: CanBitrate::Bps500k,
        pins: ObdPins::HS_CAN,
        p2_timeout_ms: 50,
        p2_star_timeout_ms: 5_000,
    };
}
