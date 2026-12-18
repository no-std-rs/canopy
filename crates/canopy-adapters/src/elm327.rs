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

/// Stateful `#![no_std]` ELM327 v1.5 / STN1110 virtual adapter wrapping a `VehicleEmulator`.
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
    pub protocol_code: u8,
    pub last_command: String,
    pub battery_volts_mv: u16,
    pub elm_log: Vec<ElmExchangeRecord>,
    pending_cf_frames: Vec<String>,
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
            protocol_code,
            last_command: String::new(),
            battery_volts_mv: 14_200,
            elm_log: Vec::new(),
            pending_cf_frames: Vec::new(),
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
        let is_ext = self.vehicle.default_link.protocol == LinkProtocol::Iso15765Can29;
        self.tx_header = if is_ext {
            CanId::OBD_FUNCTIONAL_29
        } else {
            CanId::OBD_FUNCTIONAL_11
        };
        self.rx_filter = None;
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
            self.handle_st(&compact)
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
                String::from("OK")
            }
            "CAF1" => {
                self.auto_format = true;
                self.pending_cf_frames.clear();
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
            "AL" | "NL" | "M0" | "M1" | "V0" | "V1" | "R0" | "R1" | "PC" | "AR" | "D0" | "D1"
            | "BI" | "KW" | "KW0" | "KW1" | "CS" | "IGN" | "CSM0" | "CSM1" | "CEA" | "LP"
            | "MA" => {
                if at == "IGN" {
                    String::from("ON")
                } else if at == "CS" {
                    String::from("T:00 R:00")
                } else if at == "MA" {
                    String::from("NO DATA")
                } else {
                    String::from("OK")
                }
            }
            _ if at.starts_with("SP") => {
                let arg = &at[2..];
                if arg == "0" || arg == "00" {
                    let is_ext = self.vehicle.default_link.protocol == LinkProtocol::Iso15765Can29;
                    self.protocol_code = if is_ext { 7 } else { 6 };
                    String::from("OK")
                } else if let Ok(v) = u8::from_str_radix(arg, 16) {
                    self.protocol_code = v;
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
            _ if at.starts_with("SH") => {
                let hex = &at[2..];
                if hex.len() == 3 {
                    if let Ok(id) = u16::from_str_radix(hex, 16)
                        && let Some(cid) = CanId::standard(id)
                    {
                        self.tx_header = cid;
                        return String::from("OK");
                    }
                } else if (hex.len() == 6 || hex.len() == 8)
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
            _ if at.starts_with("ST")
                || at.starts_with("SW")
                || at.starts_with("AT")
                || at.starts_with("CP")
                || at.starts_with("CF")
                || at.starts_with("CM")
                || at.starts_with("CEA")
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

    fn handle_st(&self, cmd: &str) -> String {
        match cmd {
            "STI" => String::from("STN1110 v5.6.5 (CANopy)"),
            "STDI" => String::from("CANopy Virtual STN"),
            "STSN" => String::from("111000000001"),
            "VTI" => String::from("vLinker MC v2.2.92 (CANopy)"),
            _ if cmd.starts_with("ST") || cmd.starts_with("VT") => String::from("OK"),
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

        // In ATCAF0 (manual ISO-TP formatting, used heavily by LeafSpy Pro & Carista):
        // - Flow Control frame `30 xx yy` flushes buffered Consecutive Frames (when ATCFC0).
        // - Single Frame `0L <L bytes...>` unwraps the explicit ISO-TP PCI length byte.
        let req_bytes: Vec<u8> = if !self.auto_format {
            let pci = raw_bytes[0] >> 4;
            if pci == 0x3 {
                if self.pending_cf_frames.is_empty() {
                    return String::from("NO DATA");
                }
                let out = self.pending_cf_frames.join(eol);
                self.pending_cf_frames.clear();
                return out;
            } else if pci == 0x0 {
                let sf_len = (raw_bytes[0] & 0x0F) as usize;
                if (1..=7).contains(&sf_len) && raw_bytes.len() > sf_len {
                    raw_bytes[1..1 + sf_len].to_vec()
                } else {
                    raw_bytes
                }
            } else {
                raw_bytes
            }
        } else {
            raw_bytes
        };

        self.pending_cf_frames.clear();
        let replies = self.vehicle.exchange_pdu(self.tx_header, &req_bytes);
        let filtered: Vec<_> = replies
            .into_iter()
            .filter(|r| self.rx_filter.is_none_or(|f| f == r.response_id))
            .collect();

        if filtered.is_empty() {
            return String::from("NO DATA");
        }

        let mut lines = Vec::new();
        for reply in filtered {
            if self.headers || !self.auto_format {
                let mut tx = IsoTpTx::new(reply.response_id, &reply.payload, 0x55);
                let mut frame_lines = Vec::new();
                while let Some(frame) = tx.next_frame() {
                    let data_str = format_hex(frame.payload(), self.spaces);
                    if self.headers {
                        let id_str = match frame.id {
                            CanId::Standard(id) => format!("{id:03X}"),
                            CanId::Extended(id) => format!("{id:08X}"),
                        };
                        if self.spaces {
                            frame_lines.push(format!("{id_str} {data_str}"));
                        } else {
                            frame_lines.push(format!("{id_str}{data_str}"));
                        }
                    } else {
                        frame_lines.push(data_str);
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
        assert!(jlr.handle_line("223B03").contains("7DB05623B0300D7"));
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
}
