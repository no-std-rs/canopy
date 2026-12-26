//! `#![no_std]` virtual ELM327 v1.5 / STN1110 serial AT-command bridge over `VehicleEmulator`.
//!
//! Allows any standard ELM327/STN client (e.g. `python-OBD`, `scapy`, mobile apps, or
//! `CANopy`'s own clean ELM327 transport) to talk to any brand's `VehicleEmulator`.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use canopy_emu::VehicleEmulator;
use canopy_proto::{CanId, IsoTpTx, LinkProtocol};

/// Record of a single raw ASCII line exchanged with an ELM327/STN client (e.g. Android app).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElmExchangeRecord {
    pub seq: u64,
    pub tx_header: CanId,
    pub rx_filter: Option<CanId>,
    pub headers_on: bool,
    pub command: String,
    pub response: String,
    pub unknown_command: bool,
}

/// Active physical bus channel selected on a multi-bus STN2120 / OBDLink MX+ / ELM327 adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanBusChannel {
    HsCan,
    MsCan,
    SwCan,
    CanFd,
    LegacyKLine,
}

/// Stateful `#![no_std]` ELM327 v1.5 / STN1110 / STN2120 virtual adapter wrapping a `VehicleEmulator`.
pub struct VirtualElm327 {
    pub vehicle: VehicleEmulator,
    pub echo: bool,
    pub linefeeds: bool,
    pub spaces: bool,
    pub headers: bool,
    pub auto_format: bool,
    pub flow_control_auto: bool,
    pub tx_header: CanId,
    pub rx_filter: Option<CanId>,
    pub can_ext_addr: Option<u8>,
    /// ELM327 `ATCP` 5-bit CAN priority byte prepended to 6-hex-digit 29-bit `ATSH` headers (default `0x18`).
    pub can_priority: u8,
    /// True when an ISO 15765 CAN-FD protocol (`STP71`..`STP74`) is active (up to 64-byte CAN-FD frames).
    pub can_fd: bool,
    /// Currently selected bus channel (HS-CAN, MS-CAN 125k, SW-CAN 33.3k, CAN-FD, or K-Line).
    pub active_bus: CanBusChannel,
    pub protocol_code: u8,
    pub last_command: String,
    pub battery_volts_mv: u16,
    pub elm_log: Vec<ElmExchangeRecord>,
    pending_cf_frames: Vec<String>,
    rx_isotp_buf: Vec<u8>,
    rx_isotp_expected: usize,
    rx_isotp_ext_addr: Option<u8>,
    elm_seq: u64,
}

impl VirtualElm327 {
    pub fn new(vehicle: VehicleEmulator) -> Self {
        let is_ext = vehicle.default_link.protocol == LinkProtocol::Iso15765Can29;
        let tx_header = if is_ext {
            CanId::OBD_FUNCTIONAL_29
        } else {
            CanId::OBD_FUNCTIONAL_11
        };
        let protocol_code = if is_ext { 7 } else { 6 };
        Self {
            vehicle,
            echo: true,
            linefeeds: false,
            spaces: true,
            headers: false,
            auto_format: true,
            flow_control_auto: true,
            tx_header,
            rx_filter: None,
            can_ext_addr: None,
            can_priority: 0x18,
            can_fd: false,
            active_bus: CanBusChannel::HsCan,
            protocol_code,
            last_command: String::new(),
            battery_volts_mv: 14_200,
            elm_log: Vec::new(),
            pending_cf_frames: Vec::new(),
            rx_isotp_buf: Vec::new(),
            rx_isotp_expected: 0,
            rx_isotp_ext_addr: None,
            elm_seq: 0,
        }
    }

    pub fn reset_defaults(&mut self) {
        self.echo = true;
        self.linefeeds = false;
        self.spaces = true;
        self.headers = false;
        self.auto_format = true;
        self.flow_control_auto = true;
        self.pending_cf_frames.clear();
        self.rx_isotp_buf.clear();
        self.rx_isotp_expected = 0;
        self.rx_isotp_ext_addr = None;
        let is_ext = self.vehicle.default_link.protocol == LinkProtocol::Iso15765Can29;
        self.tx_header = if is_ext {
            CanId::OBD_FUNCTIONAL_29
        } else {
            CanId::OBD_FUNCTIONAL_11
        };
        self.rx_filter = None;
        self.can_ext_addr = None;
        self.can_priority = 0x18;
        self.can_fd = false;
        self.active_bus = CanBusChannel::HsCan;
        self.protocol_code = if is_ext { 7 } else { 6 };
    }

    /// Process one CR/LF-terminated ASCII command line and return the complete ELM327 reply
    /// ending with the `>` prompt.
    pub fn handle_line(&mut self, raw_line: &str) -> String {
        let trimmed = raw_line.trim();
        let cmd = if trimmed.is_empty() {
            self.last_command.clone()
        } else {
            self.last_command = trimmed.to_string();
            trimmed.to_string()
        };

        let eol = if self.linefeeds { "\r\n" } else { "\r" };
        let mut out = String::new();
        if self.echo && !trimmed.is_empty() {
            out.push_str(trimmed);
            out.push_str(eol);
        }

        let compact: String = cmd
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();

        if compact.is_empty() {
            out.push('?');
            out.push_str(eol);
            out.push_str(eol);
            out.push('>');
            return out;
        }

        let body = if let Some(at) = compact.strip_prefix("AT") {
            self.handle_at(at, eol)
        } else if compact.starts_with("ST") || compact.starts_with("VT") {
            self.handle_st(&compact, eol)
        } else {
            self.handle_hex_request(&compact, eol)
        };

        self.elm_seq += 1;
        let unknown_command = body == "?";
        self.elm_log.push(ElmExchangeRecord {
            seq: self.elm_seq,
            tx_header: self.tx_header,
            rx_filter: self.rx_filter,
            headers_on: self.headers,
            command: cmd,
            response: body.clone(),
            unknown_command,
        });

        out.push_str(&body);
        out.push_str(eol);
        out.push_str(eol);
        out.push('>');
        out
    }

    fn handle_at(&mut self, at: &str, eol: &str) -> String {
        match at {
            "Z" => {
                self.reset_defaults();
                format!("{eol}ELM327 v1.5")
            }
            "WS" => {
                self.reset_defaults();
                String::from("ELM327 v1.5")
            }
            "I" => String::from("ELM327 v1.5"),
            "@1" => format!("CANopy Virtual OBD ({})", self.vehicle.brand.slug()),
            "@2" => String::from("CANOPY01"),
            "D" => {
                self.reset_defaults();
                String::from("OK")
            }
            "E0" => {
                self.echo = false;
                String::from("OK")
            }
            "E1" => {
                self.echo = true;
                String::from("OK")
            }
            "L0" => {
                self.linefeeds = false;
                String::from("OK")
            }
            "L1" => {
                self.linefeeds = true;
                String::from("OK")
            }
            "S0" => {
                self.spaces = false;
                String::from("OK")
            }
            "S1" => {
                self.spaces = true;
                String::from("OK")
            }
            "H0" => {
                self.headers = false;
                String::from("OK")
            }
            "H1" => {
                self.headers = true;
                String::from("OK")
            }
            "CAF0" => {
                self.auto_format = false;
                self.pending_cf_frames.clear();
                self.rx_isotp_buf.clear();
                self.rx_isotp_expected = 0;
                self.rx_isotp_ext_addr = None;
                String::from("OK")
            }
            "CAF1" => {
                self.auto_format = true;
                self.pending_cf_frames.clear();
                self.rx_isotp_buf.clear();
                self.rx_isotp_expected = 0;
                self.rx_isotp_ext_addr = None;
                String::from("OK")
            }
            "CFC0" => {
                self.flow_control_auto = false;
                String::from("OK")
            }
            "CFC1" => {
                self.flow_control_auto = true;
                self.pending_cf_frames.clear();
                String::from("OK")
            }
            "RV" => {
                let whole = self.battery_volts_mv / 1000;
                let tenths = (self.battery_volts_mv % 1000) / 100;
                format!("{whole}.{tenths}V")
            }
            "DP" => String::from(match self.protocol_code {
                1 => "AUTO, SAE J1850 PWM",
                2 => "AUTO, SAE J1850 VPW",
                3 => "AUTO, ISO 9141-2",
                4 => "AUTO, ISO 14230-4 (KWP 5BAUD)",
                5 => "AUTO, ISO 14230-4 (KWP FAST)",
                6 => "AUTO, ISO 15765-4 (CAN 11/500)",
                7 => "AUTO, ISO 15765-4 (CAN 29/500)",
                8 => "AUTO, ISO 15765-4 (CAN 11/250)",
                9 => "AUTO, ISO 15765-4 (CAN 29/250)",
                0xA => "AUTO, SAE J1939 (CAN 29/250)",
                0xB => "AUTO, USER1 CAN (11/125)",
                0xC => "AUTO, USER2 CAN (11/50)",
                _ => "AUTO, ISO 15765-4 (CAN 11/500)",
            }),
            "DPN" => format!("A{:X}", self.protocol_code),
            "CRA" => {
                self.rx_filter = None;
                String::from("OK")
            }
            // Common Android app AT commands (Carista, LeafSpy, Dr. Prius, Hybrid Assistant, Torque, FORScan)
            "CEA" => {
                self.can_ext_addr = None;
                String::from("OK")
            }
            "AL" | "NL" | "M0" | "M1" | "V0" | "V1" | "R0" | "R1" | "PC" | "AR" | "D0" | "D1"
            | "BI" | "KW" | "KW0" | "KW1" | "CS" | "IGN" | "CSM0" | "CSM1" | "LP" | "MA" | "FI"
            | "SI" => {
                if at == "IGN" {
                    String::from("ON")
                } else if at == "CS" {
                    String::from("T:00 R:00")
                } else if at == "MA" {
                    let matching: Vec<_> = self
                        .vehicle
                        .passive_frames
                        .iter()
                        .filter(|(id, _)| self.rx_filter.is_none_or(|f| f == *id))
                        .take(if self.rx_filter.is_some() { 1 } else { 4 })
                        .collect();
                    if matching.is_empty() {
                        String::from("NO DATA")
                    } else {
                        let eol = if self.linefeeds { "\r\n" } else { "\r" };
                        let mut out = Vec::with_capacity(matching.len());
                        for (id, payload) in matching {
                            let data_str = format_hex(payload, self.spaces);
                            if self.headers {
                                let id_str = match id {
                                    CanId::Standard(v) => format!("{v:03X}"),
                                    CanId::Extended(v) => format!("{v:08X}"),
                                };
                                if self.spaces {
                                    out.push(format!("{id_str} {data_str}"));
                                } else {
                                    out.push(format!("{id_str}{data_str}"));
                                }
                            } else {
                                out.push(data_str);
                            }
                        }
                        out.join(eol)
                    }
                } else if at == "FI" || at == "SI" {
                    // ELM327 v1.0 Fast/Slow Init (ISO 14230-4 / 9141-2): never reply '?' on genuine ELM327.
                    if matches!(self.protocol_code, 3..=5) {
                        String::from("BUS INIT: OK")
                    } else {
                        String::from("BUS INIT: ERROR")
                    }
                } else {
                    String::from("OK")
                }
            }
            _ if at.starts_with("CV") && at.len() == 6 => {
                // ELM327 Calibrate Voltage (`ATCV dddd`, e.g. `ATCV 1424` -> 14.24V, `ATCV 0000` -> reset)
                if let Ok(centivolts) = at[2..].parse::<u16>() {
                    self.battery_volts_mv = if centivolts == 0 {
                        14200
                    } else {
                        centivolts.saturating_mul(10)
                    };
                    String::from("OK")
                } else {
                    String::from("?")
                }
            }
            _ if at.starts_with("SP") => {
                let arg = &at[2..];
                if arg == "0" || arg == "00" || arg == "DEF" {
                    let is_ext = self.vehicle.default_link.protocol == LinkProtocol::Iso15765Can29;
                    self.protocol_code = if is_ext { 7 } else { 6 };
                    self.can_fd = false;
                    self.active_bus = CanBusChannel::HsCan;
                    String::from("OK")
                } else if let Ok(v) = u8::from_str_radix(arg, 16) {
                    self.protocol_code = v;
                    self.can_fd = false;
                    self.active_bus = match v {
                        3..=5 => CanBusChannel::LegacyKLine,
                        0xB => CanBusChannel::MsCan,
                        0xC => CanBusChannel::SwCan,
                        _ => CanBusChannel::HsCan,
                    };
                    String::from("OK")
                } else {
                    String::from("?")
                }
            }
            _ if at.starts_with("TP") => {
                let arg = &at[2..];
                if let Ok(v) = u8::from_str_radix(arg, 16) {
                    self.protocol_code = v;
                    String::from("OK")
                } else {
                    String::from("?")
                }
            }
            _ if at.starts_with("CP") => {
                let hex = &at[2..];
                if hex.len() == 2
                    && let Ok(prio) = u8::from_str_radix(hex, 16)
                {
                    self.can_priority = prio & 0x1F;
                    return String::from("OK");
                }
                String::from("?")
            }
            _ if at.starts_with("SH") => {
                let hex = &at[2..];
                if hex.len() == 3 {
                    if let Ok(id) = u16::from_str_radix(hex, 16)
                        && let Some(cid) = CanId::standard(id)
                    {
                        self.tx_header = cid;
                        return String::from("OK");
                    }
                } else if hex.len() == 6
                    && let Ok(low24) = u32::from_str_radix(hex, 16)
                {
                    // Per ELM327 spec: 6-hex ATSH combines the 5-bit ATCP priority byte (default 0x18)
                    // with the 24-bit header (e.g. ATCP18 + ATSHDA10F1 -> 0x18DA10F1, ATCP17 + ATSHFC0076 -> 0x17FC0076).
                    let full = (((self.can_priority & 0x1F) as u32) << 24) | (low24 & 0x00FF_FFFF);
                    if let Some(cid) = CanId::extended(full) {
                        self.tx_header = cid;
                        return String::from("OK");
                    }
                } else if hex.len() == 8
                    && let Ok(id) = u32::from_str_radix(hex, 16)
                    && let Some(cid) = CanId::extended(id)
                {
                    self.tx_header = cid;
                    return String::from("OK");
                }
                String::from("?")
            }
            _ if at.starts_with("CRA") => {
                let hex = &at[3..];
                if hex.len() == 3 {
                    if let Ok(id) = u16::from_str_radix(hex, 16) {
                        self.rx_filter = CanId::standard(id);
                        return String::from("OK");
                    }
                } else if hex.len() == 8
                    && let Ok(id) = u32::from_str_radix(hex, 16)
                {
                    self.rx_filter = CanId::extended(id);
                    return String::from("OK");
                }
                String::from("?")
            }
            _ if at.starts_with("CEA") => {
                let hex = &at[3..];
                if hex.len() == 2
                    && let Ok(ea) = u8::from_str_radix(hex, 16)
                {
                    self.can_ext_addr = Some(ea);
                    return String::from("OK");
                }
                String::from("?")
            }
            _ if at.starts_with("ST")
                || at.starts_with("SW")
                || at.starts_with("TA")
                || at.starts_with("AT")
                || at.starts_with("CP")
                || at.starts_with("CF")
                || at.starts_with("CM")
                || at.starts_with("PB")
                || at.starts_with("PP")
                || at.starts_with("BRD")
                || at.starts_with("BRT")
                || at.starts_with("MR")
                || at.starts_with("MT")
                || at.starts_with("FCSH")
                || at.starts_with("FCSD")
                || at.starts_with("FCSM") =>
            {
                if at.starts_with("MR") || at.starts_with("MT") {
                    String::from("NO DATA")
                } else {
                    String::from("OK")
                }
            }
            _ => String::from("?"),
        }
    }

    fn handle_st(&mut self, cmd: &str, eol: &str) -> String {
        match cmd {
            "STI" | "STIX" => String::from("STN2120 v5.6.5 (CANopy)"),
            "STDI" => String::from("CANopy Virtual STN2120"),
            "STSN" => String::from("212000000001"),
            "STCAF0" => {
                self.can_ext_addr = None;
                String::from("OK")
            }
            _ if cmd.starts_with("STCAF1,") => {
                let hex = &cmd["STCAF1,".len()..];
                if hex.len() == 2
                    && let Ok(ea) = u8::from_str_radix(hex, 16)
                {
                    self.can_ext_addr = Some(ea);
                    String::from("OK")
                } else {
                    String::from("?")
                }
            }
            _ if cmd.starts_with("STP") && cmd.len() == 5 && !cmd.starts_with("STPX") => {
                // STN2120 multi-bus protocol selector:
                // 31..36 = HS-CAN, 51..56 = MS-CAN (125k), 61..64 = SW-CAN (33.3k), 71..74 = ISO 15765 CAN-FD
                match &cmd[3..] {
                    "31" | "33" | "35" => {
                        self.protocol_code = 6;
                        self.can_fd = false;
                        self.active_bus = CanBusChannel::HsCan;
                        String::from("OK")
                    }
                    "32" | "34" | "36" => {
                        self.protocol_code = 7;
                        self.can_fd = false;
                        self.active_bus = CanBusChannel::HsCan;
                        String::from("OK")
                    }
                    "51" | "53" | "55" => {
                        self.protocol_code = 0xB;
                        self.can_fd = false;
                        self.active_bus = CanBusChannel::MsCan;
                        String::from("OK")
                    }
                    "52" | "54" | "56" => {
                        self.protocol_code = 0xB;
                        self.can_fd = false;
                        self.active_bus = CanBusChannel::MsCan;
                        String::from("OK")
                    }
                    "61" | "62" | "63" | "64" => {
                        self.protocol_code = 0xC;
                        self.can_fd = false;
                        self.active_bus = CanBusChannel::SwCan;
                        String::from("OK")
                    }
                    "71" | "73" => {
                        self.protocol_code = 6;
                        self.can_fd = true;
                        self.active_bus = CanBusChannel::CanFd;
                        String::from("OK")
                    }
                    "72" | "74" => {
                        self.protocol_code = 7;
                        self.can_fd = true;
                        self.active_bus = CanBusChannel::CanFd;
                        String::from("OK")
                    }
                    _ => String::from("OK"),
                }
            }
            _ if cmd.starts_with("STPX") => {
                // STN2120 segmented arbitrary-length TX/RX: `STPX H:<hdr>,D:<hex>[,R:<cnt>]`
                let body = &cmd[4..];
                let mut data_hex: Option<&str> = None;
                let prev_header = self.tx_header;
                let mut changed_header = false;
                for part in body.split(',') {
                    if let Some(h) = part.strip_prefix("H:") {
                        if h.len() == 3
                            && let Ok(id) = u16::from_str_radix(h, 16)
                            && let Some(cid) = CanId::standard(id)
                        {
                            self.tx_header = cid;
                            changed_header = true;
                        } else if h.len() == 8
                            && let Ok(id) = u32::from_str_radix(h, 16)
                            && let Some(cid) = CanId::extended(id)
                        {
                            self.tx_header = cid;
                            changed_header = true;
                        }
                    } else if let Some(d) = part.strip_prefix("D:") {
                        data_hex = Some(d);
                    }
                }
                let res = match data_hex {
                    Some(d) if !d.is_empty() => {
                        let prev_caf = self.auto_format;
                        self.auto_format = true;
                        let out = self.handle_hex_request(d, eol);
                        self.auto_format = prev_caf;
                        out
                    }
                    _ => String::from("?"),
                };
                if changed_header {
                    self.tx_header = prev_header;
                }
                res
            }
            // Do not claim vLinker (`VTI`/`VT*`) unless vLinker's proprietary `vtswgp` framing is implemented.
            _ if cmd.starts_with("VT") => String::from("?"),
            _ if cmd.starts_with("ST") => String::from("OK"),
            _ => String::from("?"),
        }
    }

    fn handle_hex_request(&mut self, compact: &str, eol: &str) -> String {
        // ELM327 allows an optional trailing 1-nibble expected-response-count digit (odd length)
        let hex_slice = if compact.len() % 2 == 1 && compact.len() >= 3 {
            &compact[..compact.len() - 1]
        } else {
            compact
        };
        let Some(raw_bytes) = decode_hex(hex_slice) else {
            return String::from("?");
        };
        if raw_bytes.is_empty() {
            return String::from("?");
        }

        // In ATCAF0 (manual ISO-TP formatting, used by LeafSpy Pro, Carista, CarScanner, and CANopy):
        // - Detect implicit extended addressing when byte 0 matches an extended-address ECU on `tx_header`.
        // - Flow Control `30 xx yy` flushes buffered Consecutive Frames (when ATCFC0).
        // - First Frame `1L LL ...` buffers multi-frame TX and replies with an ECU Flow Control frame.
        // - Consecutive Frame `2N ...` appends to buffered multi-frame TX until complete.
        // - Single Frame `0L <L bytes...>` unwraps the explicit ISO-TP PCI length byte.
        let mut effective_ea = self.can_ext_addr;
        let req_bytes: Vec<u8> = if !self.auto_format {
            if effective_ea.is_none()
                && raw_bytes.len() >= 2
                && self
                    .vehicle
                    .ecus
                    .iter()
                    .any(|e| e.cfg.request_id == self.tx_header && e.ext_addr == Some(raw_bytes[0]))
            {
                effective_ea = Some(raw_bytes[0]);
            }
            let body = if let Some(ea) = effective_ea
                && raw_bytes.len() >= 2
                && raw_bytes[0] == ea
            {
                &raw_bytes[1..]
            } else {
                &raw_bytes[..]
            };
            let pci = body[0] >> 4;
            if pci == 0x3 {
                if self.pending_cf_frames.is_empty() {
                    return String::from("NO DATA");
                }
                let out = self.pending_cf_frames.join(eol);
                self.pending_cf_frames.clear();
                return out;
            } else if pci == 0x1 && body.len() >= 2 {
                let total_len = (((body[0] & 0x0F) as usize) << 8) | (body[1] as usize);
                self.rx_isotp_buf.clear();
                self.rx_isotp_buf.extend_from_slice(&body[2..]);
                self.rx_isotp_expected = total_len;
                self.rx_isotp_ext_addr = effective_ea;
                // Find the responding ECU CAN ID for the Flow Control frame
                let resp_id = self
                    .vehicle
                    .ecus
                    .iter()
                    .find(|e| e.cfg.request_id == self.tx_header && e.ext_addr == effective_ea)
                    .or_else(|| {
                        self.vehicle
                            .ecus
                            .iter()
                            .find(|e| e.cfg.request_id == self.tx_header)
                    })
                    .map(|e| e.cfg.response_id)
                    .or(self.rx_filter)
                    .unwrap_or(CanId::Standard(0x7E8));
                let id_str = match resp_id {
                    CanId::Standard(id) => format!("{id:03X}"),
                    CanId::Extended(id) => format!("{id:08X}"),
                };
                let mut fc = [0x55u8; 8];
                if let Some(ea) = effective_ea {
                    fc[0] = ea;
                    fc[1] = 0x30;
                    fc[2] = 0x00;
                    fc[3] = 0x00;
                } else {
                    fc[0] = 0x30;
                    fc[1] = 0x00;
                    fc[2] = 0x00;
                }
                let data_str = format_hex(&fc, self.spaces);
                return if self.headers {
                    if self.spaces {
                        format!("{id_str} {data_str}")
                    } else {
                        format!("{id_str}{data_str}")
                    }
                } else {
                    data_str
                };
            } else if pci == 0x2 && self.rx_isotp_expected > 0 {
                if self.rx_isotp_ext_addr.is_some() {
                    effective_ea = self.rx_isotp_ext_addr;
                }
                self.rx_isotp_buf.extend_from_slice(&body[1..]);
                if self.rx_isotp_buf.len() < self.rx_isotp_expected {
                    return String::from("NO DATA");
                }
                let mut assembled = core::mem::take(&mut self.rx_isotp_buf);
                assembled.truncate(self.rx_isotp_expected);
                self.rx_isotp_expected = 0;
                self.rx_isotp_ext_addr = None;
                assembled
            } else if pci == 0x0 {
                let sf_len = (body[0] & 0x0F) as usize;
                if (1..=7).contains(&sf_len) && body.len() > sf_len {
                    body[1..1 + sf_len].to_vec()
                } else {
                    body.to_vec()
                }
            } else {
                body.to_vec()
            }
        } else {
            raw_bytes
        };

        self.pending_cf_frames.clear();
        let mut replies = if let Some(ea) = effective_ea {
            if let Some(ext_reply) = self
                .vehicle
                .exchange_extended_pdu(self.tx_header, ea, &req_bytes)
            {
                alloc::vec![ext_reply]
            } else if self.vehicle.universal_capture {
                self.vehicle
                    .exchange_universal_fallback(self.tx_header, self.rx_filter, Some(ea), &req_bytes)
                    .into_iter()
                    .collect()
            } else {
                self.vehicle.exchange_pdu(self.tx_header, &req_bytes)
            }
        } else {
            let r = self.vehicle.exchange_pdu(self.tx_header, &req_bytes);
            if r.is_empty() && self.vehicle.universal_capture {
                self.vehicle
                    .exchange_universal_fallback(self.tx_header, self.rx_filter, None, &req_bytes)
                    .into_iter()
                    .collect()
            } else {
                r
            }
        };
        if replies.is_empty() && self.vehicle.universal_capture {
            replies = self
                .vehicle
                .exchange_universal_fallback(self.tx_header, self.rx_filter, effective_ea, &req_bytes)
                .into_iter()
                .collect();
        }
        let mut filtered: Vec<_> = replies
            .into_iter()
            .filter(|r| self.rx_filter.is_none_or(|f| f == r.response_id))
            .collect();
        if filtered.is_empty() && self.vehicle.universal_capture {
            filtered = self
                .vehicle
                .exchange_universal_fallback(
                    self.tx_header,
                    self.rx_filter,
                    effective_ea,
                    &req_bytes,
                )
                .into_iter()
                .collect();
        }

        if filtered.is_empty() {
            return String::from("NO DATA");
        }

        let mut lines = Vec::new();
        for reply in filtered {
            let reply_ea = reply.resp_ext_addr.or(effective_ea);
            if self.headers || !self.auto_format {
                let mut frame_lines = Vec::new();
                let id_str = match reply.response_id {
                    CanId::Standard(id) => format!("{id:03X}"),
                    CanId::Extended(id) => format!("{id:08X}"),
                };
                if let Some(ea) = reply_ea {
                    // ISO 15765-2 Extended Addressing (e.g. Toyota 0x750->0x758 with ATCEA40):
                    // Byte 0 of every CAN frame carries the target/source extended address `ea`.
                    let mut raw_frames: Vec<[u8; 8]> = Vec::new();
                    if reply.payload.len() <= 6 {
                        let mut f = [0x55u8; 8];
                        f[0] = ea;
                        f[1] = reply.payload.len() as u8;
                        f[2..2 + reply.payload.len()].copy_from_slice(&reply.payload);
                        raw_frames.push(f);
                    } else {
                        let len = reply.payload.len();
                        let mut ff = [0x55u8; 8];
                        ff[0] = ea;
                        ff[1] = 0x10 | (((len >> 8) as u8) & 0x0F);
                        ff[2] = (len & 0xFF) as u8;
                        ff[3..8].copy_from_slice(&reply.payload[..5]);
                        raw_frames.push(ff);
                        let mut off = 5usize;
                        let mut sn = 1u8;
                        while off < len {
                            let take = (len - off).min(6);
                            let mut cf = [0x55u8; 8];
                            cf[0] = ea;
                            cf[1] = 0x20 | (sn & 0x0F);
                            cf[2..2 + take].copy_from_slice(&reply.payload[off..off + take]);
                            raw_frames.push(cf);
                            off += take;
                            sn = sn.wrapping_add(1) & 0x0F;
                        }
                    }
                    for f in raw_frames {
                        let data_str = format_hex(&f, self.spaces);
                        if self.headers {
                            if self.spaces {
                                frame_lines.push(format!("{id_str} {data_str}"));
                            } else {
                                frame_lines.push(format!("{id_str}{data_str}"));
                            }
                        } else {
                            frame_lines.push(data_str);
                        }
                    }
                } else {
                    // Use 0x00 ISO 15765-2 padding on 29-bit CAN so 3rd-party 29-bit DTC parsers
                    // never misinterpret 0x55 fill bytes as a phantom C155555 fault code.
                    let pad = match reply.response_id {
                        CanId::Extended(_) => 0x00,
                        CanId::Standard(_) => 0x55,
                    };
                    let mut tx = IsoTpTx::new(reply.response_id, &reply.payload, pad);
                    while let Some(frame) = tx.next_frame() {
                        let data_str = format_hex(frame.payload(), self.spaces);
                        if self.headers {
                            if self.spaces {
                                frame_lines.push(format!("{id_str} {data_str}"));
                            } else {
                                frame_lines.push(format!("{id_str}{data_str}"));
                            }
                        } else {
                            frame_lines.push(data_str);
                        }
                    }
                }
                if !self.auto_format && !self.flow_control_auto && frame_lines.len() > 1 {
                    lines.push(frame_lines[0].clone());
                    self.pending_cf_frames.extend_from_slice(&frame_lines[1..]);
                } else {
                    lines.extend(frame_lines);
                }
            } else if reply.payload.len() <= 7 {
                lines.push(format_hex(&reply.payload, self.spaces));
            } else {
                // Standard ELM327 ISO-TP multi-frame formatting (ATH0):
                // First line is 3-hex-digit payload length, followed by "0: ..", "1: .."
                lines.push(format!("{:03X}", reply.payload.len()));
                let mut offset = 0usize;
                let mut line_idx = 0usize;
                while offset < reply.payload.len() {
                    let take = if line_idx == 0 {
                        6.min(reply.payload.len())
                    } else {
                        7.min(reply.payload.len() - offset)
                    };
                    let chunk = format_hex(&reply.payload[offset..offset + take], self.spaces);
                    if self.spaces {
                        lines.push(format!("{:X}: {chunk}", line_idx & 0x0F));
                    } else {
                        lines.push(format!("{:X}:{chunk}", line_idx & 0x0F));
                    }
                    offset += take;
                    line_idx += 1;
                }
            }
        }
        lines.join(eol)
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn format_hex(bytes: &[u8], spaces: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * if spaces { 3 } else { 2 });
    for (i, &b) in bytes.iter().enumerate() {
        if spaces && i > 0 {
            out.push(' ');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use canopy_emu::build_brand_vehicle;
    use canopy_proto::Brand;

    #[test]
    fn elm327_at_and_jlr_physical_uds_session() {
        let mut elm = VirtualElm327::new(build_brand_vehicle(Brand::Jlr));
        assert!(elm.handle_line("ATZ").contains("ELM327 v1.5"));
        // Real ELM327 echoes ATE0 before disabling echo for subsequent commands.
        let ate0 = elm.handle_line("ATE0");
        assert!(ate0.contains("OK"));
        let rpm = elm.handle_line("010C");
        assert!(!rpm.contains("010C"));
        assert!(rpm.starts_with("41 0C 0A 00")); // 640 RPM = 2560 = 0x0A00

        // Multi-frame VIN read (Mode 09 PID 02)
        let vin_resp = elm.handle_line("0902");
        assert!(vin_resp.starts_with("014\r0: 49 02 01"));

        // Switch physical CAN header to LR4 BCM (0x726) and read UDS DTCs (19 02 FF)
        assert!(elm.handle_line("ATSH 726").starts_with("OK"));
        let bcm_dtcs = elm.handle_line("19 02 FF");
        assert!(bcm_dtcs.starts_with("013\r0: 59 02 FF"));
    }

    #[test]
    fn leafspy_atcaf0_manual_flow_control_and_drprius_ath1() {
        // 1. LeafSpy Pro ATCAF0 + ATCFC0 + ATH1 + 022101 + 300000 against Nissan Leaf ZE1
        let mut leaf = VirtualElm327::new(build_brand_vehicle(Brand::Nissan));
        for cmd in [
            "ATE0", "ATL0", "ATS0", "ATH1", "ATCAF0", "ATCFC0", "ATSH79B", "ATCRA7BB",
        ] {
            assert!(leaf.handle_line(cmd).contains("OK"), "failed {cmd}");
        }
        let ff = leaf.handle_line("022101");
        assert!(ff.starts_with("7BB10356101"), "unexpected FF: {ff}");
        assert!(!ff.contains("7BB21"), "ATCFC0 should wait for 300000 FC");
        let cfs = leaf.handle_line("300000");
        assert!(
            cfs.contains("7BB21") && cfs.contains("7BB27"),
            "expected CFs: {cfs}"
        );

        // 2. Dr. Prius / Hybrid Assistant ATH1 + ATCAF1 + 2181 against Toyota Prius+
        let mut prius = VirtualElm327::new(build_brand_vehicle(Brand::Toyota));
        for cmd in ["ATE0", "ATL0", "ATS0", "ATH1", "ATSH7E2", "ATCRA7EA"] {
            assert!(prius.handle_line(cmd).contains("OK"), "failed {cmd}");
        }
        let blocks = prius.handle_line("2181");
        assert!(
            blocks.contains("7EA101E6181") && blocks.contains("7EA24"),
            "unexpected blocks: {blocks}"
        );
    }

    #[test]
    fn carscanner_and_eobdfacile_harvested_commands() {
        // 1. EOBD Facile ATSW32 + Car Scanner JLR L319 RLM(0x7D3), RDCM(0x795), TCM(1E69), ECM(F180/F423/F42F)
        let mut jlr = VirtualElm327::new(build_brand_vehicle(Brand::Jlr));
        for cmd in ["ATE0", "ATL0", "ATS0", "ATH1", "ATSW32"] {
            assert!(jlr.handle_line(cmd).contains("OK"), "failed {cmd}");
        }
        assert!(jlr.handle_line("01010405").contains("7E8100A4101"));
        assert!(jlr.handle_line("ATSH7E0").contains("OK"));
        assert!(jlr.handle_line("22F180").contains("62F180"));
        assert!(jlr.handle_line("22F423").contains("62F423015E"));
        assert!(jlr.handle_line("22F42F").contains("62F42FB2"));
        assert!(jlr.handle_line("2203F3").contains("6203F382"));
        assert!(jlr.handle_line("ATSH7E1").contains("OK"));
        assert!(jlr.handle_line("221E69").contains("621E696E"));
        assert!(jlr.handle_line("ATSH7D3").contains("OK"));
        assert!(jlr.handle_line("223B03").contains("7DB05623B0300CA"));
        assert!(jlr.handle_line("223B07").contains("7DB05623B07053C"));
        assert!(jlr.handle_line("ATSH726").contains("OK"));
        assert!(jlr.handle_line("224028").contains("72E0462402854"));
        assert!(jlr.handle_line("22E30E").contains("72E11C362E30E"));
        assert!(jlr.handle_line("ATSH795").contains("OK"));
        assert!(jlr.handle_line("221E8A").contains("79D04621E8A5E"));
        assert_eq!(jlr.vehicle.discrepancies.len(), 0);

        // 2. Car Scanner Toyota Prius+: KWP 0x13, UDS 19 0F, ABS 0x7B0 21 05/06/21/3C/3D
        let mut toyota = VirtualElm327::new(build_brand_vehicle(Brand::Toyota));
        for cmd in ["ATE0", "ATL0", "ATS0", "ATH1"] {
            assert!(toyota.handle_line(cmd).contains("OK"));
        }
        assert!(toyota.handle_line("13").contains("5300"));
        assert!(toyota.handle_line("190FAC").contains("590FFF"));
        assert!(toyota.handle_line("ATSH7B0").contains("OK"));
        for lid in ["2105", "2106", "211D", "211F", "2121", "213C", "213D"] {
            assert!(
                toyota.handle_line(lid).contains("7B8"),
                "failed Toyota ABS {lid}"
            );
        }
        assert_eq!(toyota.vehicle.discrepancies.len(), 0);

        // 3. Car Scanner Nissan Leaf ZE1: LBC 0x79B 21 03
        let mut leaf = VirtualElm327::new(build_brand_vehicle(Brand::Nissan));
        for cmd in ["ATE0", "ATL0", "ATS0", "ATH1", "ATSH79B"] {
            assert!(leaf.handle_line(cmd).contains("OK"));
        }
        assert!(leaf.handle_line("2103").contains("7BB101A6103"));
        assert_eq!(leaf.vehicle.discrepancies.len(), 0);
    }

    #[test]
    fn carista_extended_addressing_and_toyota_a8_customize() {
        let mut toyota = VirtualElm327::new(build_brand_vehicle(Brand::Toyota));
        // Adapter identification: STN2120 supported, vLinker VT* unsupported (`?`)
        assert!(toyota.handle_line("STIX").contains("STN2120"));
        assert!(toyota.handle_line("VTI").contains('?'));
        // KWP fast init works on protocol 5, errors on CAN protocol 6
        assert!(toyota.handle_line("ATSP5").contains("OK"));
        assert!(toyota.handle_line("ATFI").contains("BUS INIT: OK"));
        assert!(toyota.handle_line("ATSP6").contains("OK"));
        assert!(toyota.handle_line("ATFI").contains("BUS INIT: ERROR"));

        // Single-ECU functional 09 02 VIN (no duplicate HV_ECU VIN response)
        for cmd in ["ATD", "ATE0", "ATS0", "ATH0", "ATCAF1", "ATSP6"] {
            assert!(toyota.handle_line(cmd).contains("OK"), "failed {cmd}");
        }
        let vin_resp = toyota.handle_line("0902");
        assert_eq!(
            vin_resp.matches("0:4902").count(),
            1,
            "expected single VIN: {vin_resp}"
        );
        assert!(
            vin_resp.contains("4A5444"),
            "missing JTD prefix: {vin_resp}"
        );

        // ISO 15765-2 Extended Addressing on Toyota Main Body ECU (0x750->0x758, EA 0x40)
        for cmd in [
            "ATH1",
            "ATCAF0",
            "ATCFC1",
            "ATSH750",
            "ATCRA758",
            "ATCEA40",
            "ATTA40",
            "ATFCSH750",
            "ATFCSD40300010",
            "ATFCSM1",
        ] {
            assert!(toyota.handle_line(cmd).contains("OK"), "failed {cmd}");
        }
        assert!(toyota.handle_line("013E1").contains("75840017E5555555555"));

        // Toyota 0xA8 0x03 Customize TLV (real ZVW40 Main Body 0x750:40) & 32-byte UDS 22 2200 support bitmap over extended addressing
        let a8 = toyota.handle_line("02A803AAAAAAAA");
        assert!(
            a8.contains("7584010") && a8.contains("E8031104"),
            "bad A803: {a8}"
        );
        let bm = toyota.handle_line("03222200AAAAAA");
        assert!(
            bm.contains("758401023622200"),
            "expected 35-byte (0x23) 22 2200: {bm}"
        );

        // STN1110 STCAF1,B5 extended addressing -> Toyota Smart Key ECU (0x750:B5) KWP 21 12
        assert!(toyota.handle_line("STCAF1,B5").contains("OK"));
        let sk = toyota.handle_line("022112");
        assert!(
            sk.contains("758B504611220F0"),
            "expected Smart Key 0x750:B5 21 12 = 20 F0: {sk}"
        );
        assert!(toyota.handle_line("STCAF0").contains("OK"));

        // Implicit ATCAF0 raw extended ISO-TP multi-frame TX/RX (without ATCEA/STCAF1, used by CANopy Elm327Client)
        assert!(toyota.handle_line("ATCAF0").contains("OK"));
        assert!(toyota.handle_line("ATCFC0").contains("OK"));
        let fc = toyota.handle_line("B510083B1220D000");
        assert!(
            fc.contains("758B5300000"),
            "expected Smart Key Flow Control: {fc}"
        );
        let wr_ok = toyota.handle_line("B521000000000000");
        assert!(
            wr_ok.contains("758B5027B12"),
            "expected Smart Key 7B 12 write ack: {wr_ok}"
        );
        let rd_back = toyota.handle_line("B502211200000000");
        assert!(
            rd_back.contains("758B504611220D0"),
            "expected updated 20 D0 read-back: {rd_back}"
        );
        // The single recorded discrepancy is the intentional MutatingServiceObserved audit for 3B 12.
        assert_eq!(toyota.vehicle.discrepancies.len(), 1);
        assert_eq!(
            toyota.vehicle.discrepancies[0].kind,
            canopy_emu::DiscrepancyKind::MutatingServiceObserved
        );
    }

    #[test]
    fn leafspy_ze1_atcv_dids_and_passive_tpms_atma() {
        let mut leaf = VirtualElm327::new(build_brand_vehicle(Brand::Nissan));
        for cmd in [
            "ATE0",
            "ATL0",
            "ATSP6",
            "ATH1",
            "ATS0",
            "ATCAF0",
            "ATCV 1424",
            "ATSH797",
        ] {
            assert!(leaf.handle_line(cmd).contains("OK"), "failed {cmd}");
        }
        assert!(leaf.handle_line("0322124E").contains("79A0762124E00720098"));
        assert!(leaf.handle_line("ATSH758").contains("OK"));
        // Real ZE1 TCU 0x22 0x1510 returns 4x4-byte TPMS sensor IDs (19-byte ISO-TP multi-frame: 10 13 62 15 10 ...)
        assert!(leaf.handle_line("03221510").contains("77810136215100D0000"));
        assert!(leaf.handle_line("ATCRA385").contains("OK"));
        assert!(leaf.handle_line("ATMA").contains("385000090919291FC00"));
        assert_eq!(leaf.vehicle.discrepancies.len(), 0);
    }

    #[test]
    fn stn2120_multibus_29bit_atcp_stpx_bmw_gateway_and_universal_capture() {
        // 1. BMW F30 ZGW Gateway asymmetric extended addressing (`0x6F1:12` -> `0x612:F1`)
        let mut bmw = VirtualElm327::new(build_brand_vehicle(Brand::Bmw));
        for cmd in [
            "ATE0",
            "ATL0",
            "ATS0",
            "ATH1",
            "ATSP6",
            "ATSH6F1",
            "ATCRA612",
            "STCAF1,12",
        ] {
            assert!(bmw.handle_line(cmd).contains("OK"), "failed {cmd}");
        }
        let dme_vin = bmw.handle_line("22F190");
        assert!(
            dme_vin.contains("612F1101462F190"),
            "expected BMW asymmetric 0xF1 extended reply: {dme_vin}"
        );
        assert!(bmw.handle_line("STCAF0").contains("OK"));

        // 2. STN2120 multi-bus protocol switching (MS-CAN, SW-CAN, CAN-FD, HS-CAN, ATSPDEF) + STPX
        let mut jlr = VirtualElm327::new(build_brand_vehicle(Brand::Jlr).with_universal_capture(true));
        assert!(jlr.handle_line("ATE0").contains("OK"));
        assert!(jlr.handle_line("ATS0").contains("OK"));
        assert!(jlr.handle_line("ATH1").contains("OK"));
        assert!(jlr.handle_line("STP53").contains("OK"));
        assert_eq!(jlr.active_bus, CanBusChannel::MsCan);
        assert!(jlr.handle_line("STP61").contains("OK"));
        assert_eq!(jlr.active_bus, CanBusChannel::SwCan);
        assert!(jlr.handle_line("STP71").contains("OK"));
        assert_eq!(jlr.active_bus, CanBusChannel::CanFd);
        assert!(jlr.can_fd);
        assert!(jlr.handle_line("ATSPDEF").contains("OK"));
        assert_eq!(jlr.active_bus, CanBusChannel::HsCan);
        assert!(!jlr.can_fd);

        // STPX segmented TX/RX against LR4 BCM 0x726
        let stpx = jlr.handle_line("STPX H:726,D:22F190");
        assert!(stpx.contains("72E101462F190"), "bad STPX reply: {stpx}");

        // 3. 29-bit CAN ATCP + 6-hex ATSH + universal omniscient capture (JLR 29-bit + VAG 29-bit + Volvo SPA)
        assert!(jlr.handle_line("ATSP7").contains("OK"));
        assert!(jlr.handle_line("ATCP18").contains("OK"));
        assert!(jlr.handle_line("ATSHDA10F1").contains("OK"));
        assert_eq!(jlr.tx_header, CanId::Extended(0x18DA10F1));
        assert!(jlr.handle_line("ATCRA18DAF110").contains("OK"));
        let lr29 = jlr.handle_line("1902AF");
        assert!(lr29.contains("18DAF110035902FF"), "bad 29-bit JLR reply: {lr29}");

        assert!(jlr.handle_line("ATCP17").contains("OK"));
        assert!(jlr.handle_line("ATSHFC0076").contains("OK"));
        assert_eq!(jlr.tx_header, CanId::Extended(0x17FC0076));
        assert!(jlr.handle_line("ATCRA17FE0076").contains("OK"));
        let vag29 = jlr.handle_line("22F190");
        assert!(vag29.contains("17FE0076101462F190"), "bad 29-bit VAG reply: {vag29}");

        // 4. Stateful universal capture: arbitrary DID write persists and reads back on materialized ECU
        let rd0 = jlr.handle_line("22ABCD");
        assert!(rd0.contains("62ABCD00000000"), "expected auto-seeded DID: {rd0}");
        let wr = jlr.handle_line("2EABCDCAFE");
        assert!(wr.contains("6EABCD"), "expected write ack: {wr}");
        let rd1 = jlr.handle_line("22ABCD");
        assert!(rd1.contains("62ABCDCAFE"), "expected persisted write: {rd1}");
    }
}
