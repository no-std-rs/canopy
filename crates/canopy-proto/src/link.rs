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

    /// 250 kbps 11-bit HS-CAN (older CAN vehicles / some heavy-duty).
    pub const HS_CAN_250K: Self = Self {
        protocol: LinkProtocol::Iso15765Can11,
        phy: CanPhy::HighSpeedDualWire,
        bitrate: CanBitrate::Bps250k,
        pins: ObdPins::HS_CAN,
        p2_timeout_ms: 50,
        p2_star_timeout_ms: 5_000,
    };

    /// 250 kbps 29-bit extended CAN (J1939 / heavy-duty / older 29-bit).
    pub const EXT_CAN_250K: Self = Self {
        protocol: LinkProtocol::Iso15765Can29,
        phy: CanPhy::HighSpeedDualWire,
        bitrate: CanBitrate::Bps250k,
        pins: ObdPins::HS_CAN,
        p2_timeout_ms: 50,
        p2_star_timeout_ms: 5_000,
    };

    /// GM Single-Wire CAN (GMLAN, 33.3 kbps on pin 1).
    pub const SW_CAN_33K3: Self = Self {
        protocol: LinkProtocol::GmSwCan,
        phy: CanPhy::SingleWire,
        bitrate: CanBitrate::Bps33k3,
        pins: ObdPins::SW_CAN_1,
        p2_timeout_ms: 100,
        p2_star_timeout_ms: 5_000,
    };

    /// KWP2000 fast-init over K-line (ISO 14230-4, pin 7).
    pub const KWP2000_FAST: Self = Self {
        protocol: LinkProtocol::Kwp2000Fast,
        phy: CanPhy::HighSpeedDualWire,
        bitrate: CanBitrate::Bps500k,
        pins: ObdPins::K_LINE,
        p2_timeout_ms: 50,
        p2_star_timeout_ms: 5_000,
    };

    /// Standard ELM327 `ATSP` protocol selection command for this link, if natively supported.
    pub const fn elm327_protocol_cmd(self) -> Option<&'static str> {
        match (self.protocol, self.bitrate) {
            (
                LinkProtocol::Iso15765Can11 | LinkProtocol::BmwCan | LinkProtocol::CanFd,
                CanBitrate::Bps500k | CanBitrate::Fd500k2M | CanBitrate::Fd500k5M,
            ) => Some("ATSP6"),
            (LinkProtocol::Iso15765Can29, CanBitrate::Bps500k) => Some("ATSP7"),
            (LinkProtocol::Iso15765Can11, CanBitrate::Bps250k) => Some("ATSP8"),
            (LinkProtocol::Iso15765Can29 | LinkProtocol::J1939, CanBitrate::Bps250k) => {
                Some("ATSP9")
            }
            (LinkProtocol::J1850Pwm, _) => Some("ATSP1"),
            (LinkProtocol::J1850Vpw, _) => Some("ATSP2"),
            (LinkProtocol::Iso9141, _) => Some("ATSP3"),
            (LinkProtocol::Kwp2000Slow, _) => Some("ATSP4"),
            (LinkProtocol::Kwp2000Fast, _) => Some("ATSP5"),
            _ => None,
        }
    }

    /// STN2120 / OBDLink `STP` protocol command for multi-bus switching (HS-CAN, MS-CAN 125k, SW-CAN 33.3k, CAN-FD).
    ///
    /// Matches the STN2120 datasheet:
    /// - `STP33`/`34`/`35`/`36`: HS-CAN ISO 15765 (500k/250k, 11/29-bit, pins 6/14)
    /// - `STP53`: MS-CAN ISO 15765 11-bit 125k (Ford/JLR/Mazda/Volvo, pins 3/11)
    /// - `STP63`: SW-CAN ISO 15765 11-bit 33.3k (GM GMLAN, pin 1)
    /// - `STP73`: CAN-FD ISO 15765 11-bit (pins 6/14)
    pub const fn stn_protocol_cmd(self) -> Option<&'static str> {
        match (self.protocol, self.bitrate, self.pins.high_or_k) {
            (LinkProtocol::Iso15765Can11, CanBitrate::Bps125k, 3) => Some("STP53"),
            (LinkProtocol::GmSwCan, CanBitrate::Bps33k3, 1) => Some("STP63"),
            (LinkProtocol::CanFd, _, 6) => Some("STP73"),
            (LinkProtocol::Iso15765Can11 | LinkProtocol::BmwCan, CanBitrate::Bps500k, 6) => {
                Some("STP33")
            }
            (LinkProtocol::Iso15765Can29, CanBitrate::Bps500k, 6) => Some("STP34"),
            (LinkProtocol::Iso15765Can11, CanBitrate::Bps250k, 6) => Some("STP35"),
            (LinkProtocol::Iso15765Can29, CanBitrate::Bps250k, 6) => Some("STP36"),
            _ => None,
        }
    }
}

/// ISO 15765-2 addressing mode for an ECU channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressingMode {
    /// Normal 11-bit or 29-bit ISO-TP addressing (no extra address byte inside CAN data[0]).
    Normal,
    /// ISO 15765-2 Extended Addressing (`data[0]` carries a 1-byte target/source address).
    ///
    /// Covers both symmetric gateways (Toyota `0x750 -> 0x758`, `tx_ext == rx_ext`, e.g. `0x40`/`0xB5`)
    /// and asymmetric gateways (BMW `0x6F1 -> 0x6<ec>`, `tx_ext = ec`, `rx_ext = 0xF1`).
    Extended { tx_ext: u8, rx_ext: u8 },
}

impl AddressingMode {
    /// Symmetric ISO 15765-2 extended addressing where TX and RX share `ext` (e.g. Toyota `0x750`).
    pub const fn extended_symmetric(ext: u8) -> Self {
        Self::Extended {
            tx_ext: ext,
            rx_ext: ext,
        }
    }

    /// BMW asymmetric gateway extended addressing (`tx_ext = target_ec`, `rx_ext = 0xF1`).
    pub const fn bmw_gateway(target_ec: u8) -> Self {
        Self::Extended {
            tx_ext: target_ec,
            rx_ext: 0xF1,
        }
    }
}

/// Complete, self-contained wire address for a single ECU (CAN IDs, ISO-TP addressing, and physical bus).
///
/// Consumers pass `EcuAddress` to transport/protocol APIs so they never have to track
/// per-brand quirks like 29-bit `ATCP` headers, MS-CAN bus switching, Toyota `0x750` extended
/// framing, or BMW asymmetric `0x6F1:<ec> -> 0x6<ec>:F1` replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcuAddress {
    pub tx_id: crate::CanId,
    pub rx_id: crate::CanId,
    pub addressing: AddressingMode,
    pub link: LinkConfig,
}

impl EcuAddress {
    /// Standard 11-bit HS-CAN (500 kbps) ECU address.
    pub const fn normal_11(tx: u16, rx: u16) -> Self {
        Self {
            tx_id: crate::CanId::Standard(tx),
            rx_id: crate::CanId::Standard(rx),
            addressing: AddressingMode::Normal,
            link: LinkConfig::STANDARD_HS_CAN_500K,
        }
    }

    /// Standard 29-bit extended HS-CAN (500 kbps) ECU address (e.g. Honda, JLR 29-bit).
    pub const fn normal_29(tx: u32, rx: u32) -> Self {
        Self {
            tx_id: crate::CanId::Extended(tx),
            rx_id: crate::CanId::Extended(rx),
            addressing: AddressingMode::Normal,
            link: LinkConfig::EXT_CAN_500K,
        }
    }

    /// Toyota / Lexus symmetric extended-addressing gateway ECU (e.g. `0x750 -> 0x758`, `ext = 0x40` / `0xB5`).
    pub const fn toyota_gateway(tx: u16, rx: u16, ext: u8) -> Self {
        Self {
            tx_id: crate::CanId::Standard(tx),
            rx_id: crate::CanId::Standard(rx),
            addressing: AddressingMode::extended_symmetric(ext),
            link: LinkConfig::STANDARD_HS_CAN_500K,
        }
    }

    /// BMW asymmetric gateway ECU (`tx = 0x6F1`, `rx = 0x600 | target_ec`, `tx_ext = target_ec`, `rx_ext = 0xF1`).
    pub const fn bmw_gateway(target_ec: u8) -> Self {
        Self {
            tx_id: crate::CanId::Standard(0x6F1),
            rx_id: crate::CanId::Standard(0x600 | (target_ec as u16)),
            addressing: AddressingMode::bmw_gateway(target_ec),
            link: LinkConfig {
                protocol: LinkProtocol::BmwCan,
                ..LinkConfig::STANDARD_HS_CAN_500K
            },
        }
    }

    /// Override the physical bus / link configuration (e.g. `LinkConfig::MS_CAN_125K` for JLR/Ford MS-CAN).
    pub const fn with_link(mut self, link: LinkConfig) -> Self {
        self.link = link;
        self
    }

    /// Construct from arbitrary CAN IDs and optional `(ext_addr, resp_ext_addr)` pair.
    pub const fn from_parts(
        tx_id: crate::CanId,
        rx_id: crate::CanId,
        ext_addr: Option<u8>,
        resp_ext_addr: Option<u8>,
        link: LinkConfig,
    ) -> Self {
        let addressing = match ext_addr {
            Some(tx_ext) => AddressingMode::Extended {
                tx_ext,
                rx_ext: match resp_ext_addr {
                    Some(r) => r,
                    None => tx_ext,
                },
            },
            None => AddressingMode::Normal,
        };
        Self {
            tx_id,
            rx_id,
            addressing,
            link,
        }
    }
}
