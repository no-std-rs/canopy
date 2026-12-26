//! Clean `#![no_std]` ELM327 response parser + optional `std` TCP `ReadOnlyBus` client.
//!
//! Allows `canopy-capture::CanopyScanner` to talk to any real or virtual ELM327/STN adapter
//! over TCP (or any byte stream on bare-metal UART/BLE/Wi-Fi).

#[cfg(feature = "std")]
use alloc::{format, string::ToString};
use alloc::{string::String, vec::Vec};
#[cfg(feature = "std")]
use canopy_proto::{AddressingMode, CanBitrate, CanId, EcuAddress, LinkConfig, LinkProtocol};

/// Returns true if an ELM327 response line indicates a bus/adapter error or no-data condition.
fn is_elm_error_line(line: &str) -> bool {
    line == "?"
        || line.contains("NO DATA")
        || line.contains("BUFFER FULL")
        || line.contains("ERROR")
        || line.contains("STOPPED")
        || line.contains("UNABLE")
}

/// Parse an ELM327 response block (with `ATH0` headers off) into one or more raw OBD/UDS PDUs.
pub fn parse_elm327_ath0_response(raw: &str) -> Vec<Vec<u8>> {
    let lines: Vec<&str> = raw
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != ">" && *l != "SEARCHING...")
        .collect();

    if lines.is_empty() || lines.iter().any(|l| is_elm_error_line(l)) {
        return Vec::new();
    }

    // Check for multi-frame ISO-TP format: "<len3>\r0: ...\r1: ..."
    let mut results = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        if i + 1 < lines.len()
            && lines[i + 1].contains(':')
            && let Ok(expected_len) = usize::from_str_radix(lines[i], 16)
        {
            let mut assembled = Vec::with_capacity(expected_len);
            i += 1;
            while i < lines.len() && lines[i].contains(':') {
                if let Some((_, rest)) = lines[i].split_once(':')
                    && let Some(bytes) = decode_hex_loose(rest)
                {
                    assembled.extend_from_slice(&bytes);
                }
                i += 1;
            }
            if expected_len > 0 && assembled.len() >= expected_len {
                assembled.truncate(expected_len);
                results.push(assembled);
            }
            continue;
        }
        if let Some(bytes) = decode_hex_loose(lines[i])
            && !bytes.is_empty()
            && !(bytes.len() == 3 && bytes[0] == 0x7F && bytes[2] == 0x78)
        {
            results.push(bytes);
        }
        i += 1;
    }
    results
}

/// Parse raw `ATH1` + `ATCAF0` ELM327 CAN frames matching an 11-bit `rx_id` and extended-address byte `ext_addr`.
///
/// Returns each matching 8-byte CAN frame body AFTER the 3-hex-digit CAN ID prefix
/// (starting at byte 0 = `ext_addr`, byte 1 = ISO-TP PCI).
pub fn parse_elm327_ext_frames(raw: &str, rx_id: u16, ext_addr: u8) -> Vec<Vec<u8>> {
    let prefix = alloc::format!("{rx_id:03X}");
    let mut frames = Vec::new();
    for line in raw.split(['\r', '\n']) {
        let compact: String = line
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if compact.is_empty() || compact == ">" || compact == "?" || compact.contains("ERROR") {
            continue;
        }
        if let Some(rest) = compact.strip_prefix(&prefix)
            && let Some(bytes) = decode_hex_loose(rest)
            && bytes.first() == Some(&ext_addr)
            && bytes.len() >= 2
        {
            frames.push(bytes);
        }
    }
    frames
}

/// Encode an ISO 15765-2 Extended Addressing TX payload into 1 or more 8-byte CAN frames
/// (`[ext_addr, pci, ...]`, zero-padded to 8 bytes as required by Toyota `0x750` gateways).
///
/// - `payload.len() <= 6`: Single Frame `[ext, len, payload..., 0..]`
/// - `payload.len() > 6`: First Frame `[ext, 0x10|hi, lo, p[0..5]]` followed by
///   Consecutive Frames `[ext, 0x20|seq, p[..6], 0..]` (e.g. Smart Key `750:B5 3B 11` 8-byte write).
pub fn encode_ext_isotp_tx_frames(ext_addr: u8, payload: &[u8]) -> Vec<[u8; 8]> {
    let mut frames = Vec::new();
    if payload.len() <= 6 {
        let mut sf = [0u8; 8];
        sf[0] = ext_addr;
        sf[1] = payload.len() as u8;
        sf[2..2 + payload.len()].copy_from_slice(payload);
        frames.push(sf);
        return frames;
    }
    let total = payload.len();
    let mut ff = [0u8; 8];
    ff[0] = ext_addr;
    ff[1] = 0x10 | (((total >> 8) as u8) & 0x0F);
    ff[2] = (total & 0xFF) as u8;
    ff[3..8].copy_from_slice(&payload[..5]);
    frames.push(ff);

    let mut offset = 5;
    let mut seq: u8 = 1;
    while offset < total {
        let mut cf = [0u8; 8];
        cf[0] = ext_addr;
        cf[1] = 0x20 | (seq & 0x0F);
        let take = (total - offset).min(6);
        cf[2..2 + take].copy_from_slice(&payload[offset..offset + take]);
        frames.push(cf);
        offset += take;
        seq = seq.wrapping_add(1) & 0x0F;
    }
    frames
}

/// Returns true if an extended ISO-TP frame is a `0x7F <sid> 0x78` (ResponsePending) single frame.
pub fn is_ext_isotp_response_pending(frame: &[u8]) -> bool {
    frame.len() >= 5 && frame[1] == 0x03 && frame[2] == 0x7F && frame[4] == 0x78
}

/// Select the final non-ResponsePending reply frame from a sequence of extended ISO-TP RX frames.
pub fn select_ext_isotp_reply(frames: &[Vec<u8>]) -> Option<&[u8]> {
    frames
        .iter()
        .find(|f| !is_ext_isotp_response_pending(f))
        .or_else(|| frames.last())
        .map(Vec::as_slice)
}

/// Reassemble an ISO 15765-2 Extended Addressing single-frame or multi-frame reply
/// from raw CAN frames (starting at `[ext_addr, pci, ...]`).
///
/// Returns `(payload, expected_total_len)`. When `payload.len() < expected_total_len`,
/// the caller should send Flow Control `[ext_addr, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]`
/// and append consecutive frames (`(pci & 0xF0) == 0x20`).
pub fn decode_ext_isotp_first_or_single(frame: &[u8]) -> Option<(Vec<u8>, usize)> {
    if frame.len() < 2 {
        return None;
    }
    let pci = frame[1];
    match pci & 0xF0 {
        0x00 => {
            let len = (pci & 0x0F) as usize;
            let end = (2 + len).min(frame.len());
            Some((frame[2..end].to_vec(), len))
        }
        0x10 if frame.len() >= 3 => {
            let total = (((pci & 0x0F) as usize) << 8) | (frame[2] as usize);
            Some((frame[3..].to_vec(), total))
        }
        _ => None,
    }
}

fn decode_hex_loose(s: &str) -> Option<Vec<u8>> {
    let compact: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !compact.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    for pair in compact.as_chunks::<2>().0 {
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

#[cfg(feature = "std")]
fn format_can_frame_hex(frame: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut buf = [0u8; 16];
    for (i, &b) in frame.iter().enumerate() {
        buf[i * 2] = HEX[(b >> 4) as usize];
        buf[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    // SAFETY: `buf` contains only ASCII hex digits.
    String::from_utf8(buf.to_vec()).unwrap_or_default()
}

/// Generic host ELM327 / STN2120 client over any blocking `Read + Write` transport
/// (TCP, USB serial, Bluetooth RFCOMM).
///
/// Encodes real-hardware adapter quirks so callers never have to manage them:
/// - 29-bit CAN headers automatically switch to `ATSP7`/`ATSP9` and split into `ATCP` + 6-hex `ATSH`
/// - Multi-bus switching (`HS-CAN`, `MS-CAN 125k` via `STP53`, `SW-CAN 33.3k` via `STP63`, `CAN-FD` via `STP73`, K-line)
/// - Configurable ISO-TP Flow Control `STmin` pacing (default 20 ms for BLE ELM327 stability)
/// - Both symmetric (Toyota `0x750`) and asymmetric (BMW `0x6F1`) ISO 15765-2 extended addressing
///   with guaranteed `ATH0`/`ATCAF1`/`ATCFC1` restoration even on error
#[cfg(feature = "std")]
pub struct Elm327StreamBus<S> {
    stream: S,
    current_link: LinkConfig,
    current_header: Option<CanId>,
    current_rx_filter: Option<CanId>,
    current_atcp: Option<u8>,
    stmin_ms: u8,
}

/// Host TCP ELM327 client.
#[cfg(feature = "std")]
pub type TcpElm327Bus = Elm327StreamBus<std::net::TcpStream>;

/// Host serial / USB / Bluetooth RFCOMM (`/dev/ttyUSB0`, `/dev/rfcomm0`) ELM327 client.
#[cfg(feature = "std")]
pub type SerialElm327Bus = Elm327StreamBus<std::fs::File>;

#[cfg(feature = "std")]
impl TcpElm327Bus {
    pub fn connect(addr: &str) -> Result<Self, String> {
        let stream = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(8)))
            .map_err(|e| e.to_string())?;
        Self::init_stream(stream)
    }
}

#[cfg(feature = "std")]
impl SerialElm327Bus {
    /// Open a POSIX serial/TTY/RFCOMM ELM327 adapter (e.g. `/dev/ttyUSB0`, `/dev/rfcomm0`, `/dev/cu.*`)
    /// in raw non-echo mode at `baud` (e.g. `115200` for OBDLink EX / vLinker, `38400` for ELM327).
    pub fn open(path: &str, baud: u32) -> Result<Self, String> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let flag = if cfg!(target_os = "macos") {
                "-f"
            } else {
                "-F"
            };
            let _ = std::process::Command::new("stty")
                .args([
                    flag,
                    path,
                    &baud.to_string(),
                    "raw",
                    "-echo",
                    "-icrnl",
                    "-onlcr",
                    "min",
                    "0",
                    "time",
                    "50",
                ])
                .status();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = baud;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("open serial {path}: {e}"))?;
        Self::init_stream(file)
    }
}

#[cfg(feature = "std")]
impl<S: std::io::Read + std::io::Write> Elm327StreamBus<S> {
    /// Initialize an ELM327/STN session over any `Read + Write` stream (also usable with loopback mocks).
    pub fn from_stream(stream: S) -> Result<Self, String> {
        Self::init_stream(stream)
    }

    fn init_stream(stream: S) -> Result<Self, String> {
        let mut me = Self {
            stream,
            current_link: LinkConfig::STANDARD_HS_CAN_500K,
            current_header: None,
            current_rx_filter: None,
            current_atcp: None,
            // 20 ms default paces large 451B JLR CCF transfers so BLE ELM327 buffers don't overflow.
            stmin_ms: 0x14,
        };
        for cmd in [
            "ATZ", "ATE0", "ATL0", "ATS0", "ATH0", "ATSP6", "ATAL", "ATCAF1", "ATCFC1", "ATST96",
        ] {
            me.send_raw(cmd)?;
        }
        Ok(me)
    }

    /// Set ISO-TP Flow Control `STmin` separation time in milliseconds (clamped to 0..=127 ms).
    pub fn set_isotp_stmin_ms(&mut self, stmin_ms: u8) {
        self.stmin_ms = stmin_ms.min(0x7F);
    }

    fn send_raw(&mut self, cmd: &str) -> Result<String, String> {
        let line = format!("{cmd}\r");
        self.stream
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())?;
        let mut buf = Vec::with_capacity(256);
        let mut chunk = [0u8; 256];
        let mut saw_prompt = false;
        loop {
            let n = self.stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.last() == Some(&b'>') {
                saw_prompt = true;
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        if !saw_prompt {
            return Err(format!(
                "ELM327 timeout before '>' prompt on '{cmd}': {text}"
            ));
        }
        Ok(text)
    }

    /// Switch the ELM327 / STN2120 physical bus and link protocol (HS-CAN 11/29-bit, MS-CAN 125k,
    /// SW-CAN 33.3k, K-line, J1850) when needed, resetting stale header/filter state automatically.
    pub fn set_link_config(&mut self, link: LinkConfig) -> Result<(), String> {
        if self.current_link.protocol == link.protocol
            && self.current_link.bitrate == link.bitrate
            && self.current_link.pins == link.pins
        {
            return Ok(());
        }

        // For CAN-FD, try STN2120 `STP73` first and fall back to classic `ATSP6`.
        // For standard CAN/K-line/J1850, use `ATSP`; for MS-CAN/SW-CAN, use STN2120 `STP53`/`STP63`.
        let ok = if link.protocol == LinkProtocol::CanFd {
            let stn_ok = link
                .stn_protocol_cmd()
                .map(|c| self.send_raw(c))
                .transpose()?
                .is_some_and(|r| r.contains("OK"));
            if stn_ok {
                true
            } else {
                self.send_raw("ATSP6")?.contains("OK")
            }
        } else if let Some(elm_cmd) = link.elm327_protocol_cmd() {
            self.send_raw(elm_cmd)?.contains("OK")
        } else if let Some(stn_cmd) = link.stn_protocol_cmd() {
            let resp = self.send_raw(stn_cmd)?;
            if resp.contains("OK") {
                true
            } else {
                return Err(format!(
                    "Adapter rejected '{stn_cmd}' (STN2120/OBDLink required for {:?} {:?} pins {}/{}): {resp}",
                    link.protocol, link.bitrate, link.pins.high_or_k, link.pins.low_or_l
                ));
            }
        } else {
            return Err(format!(
                "No ELM327/STN protocol command for {:?} {:?}",
                link.protocol, link.bitrate
            ));
        };

        if !ok {
            return Err(format!("Protocol switch failed for {:?}", link.protocol));
        }
        self.current_link = link;
        self.current_header = None;
        self.current_rx_filter = None;
        self.current_atcp = None;
        Ok(())
    }

    fn ensure_can_width(&mut self, is_29bit: bool) -> Result<(), String> {
        let on_29bit = matches!(
            self.current_link.protocol,
            LinkProtocol::Iso15765Can29 | LinkProtocol::J1939
        );
        if is_29bit == on_29bit {
            return Ok(());
        }
        let target_link = match (is_29bit, self.current_link.bitrate) {
            (true, CanBitrate::Bps250k) => LinkConfig::EXT_CAN_250K,
            (true, _) => LinkConfig::EXT_CAN_500K,
            (false, CanBitrate::Bps250k) => LinkConfig::HS_CAN_250K,
            (false, CanBitrate::Bps125k) => LinkConfig::MS_CAN_125K,
            (false, _) => LinkConfig::STANDARD_HS_CAN_500K,
        };
        self.set_link_config(target_link)
    }

    fn set_header(&mut self, target: CanId) -> Result<(), String> {
        self.ensure_can_width(target.is_extended())?;
        if self.current_header == Some(target) {
            return Ok(());
        }
        let (prio, hdr) = target.elm327_tx_header_parts();
        if let Some(p) = prio {
            if self.current_atcp != Some(p) {
                let cp_resp = self.send_raw(&format!("ATCP{p:02X}"))?;
                if !cp_resp.contains("OK") {
                    return Err(format!("ATCP{p:02X} failed: {cp_resp}"));
                }
                self.current_atcp = Some(p);
            }
            let resp = self.send_raw(&format!("ATSH{hdr:06X}"))?;
            if !resp.contains("OK") {
                return Err(format!("ATSH{hdr:06X} failed: {resp}"));
            }
        } else {
            let resp = self.send_raw(&format!("ATSH{hdr:03X}"))?;
            if !resp.contains("OK") {
                return Err(format!("ATSH{hdr:03X} failed: {resp}"));
            }
        }
        self.current_header = Some(target);
        Ok(())
    }

    /// Configure explicit TX header, RX filter (`ATCRA`), and ISO-TP Flow Control (`ATFCSH`/`ATFCSD`/`ATFCSM1`)
    /// so real ELM327/STN hardware handles multi-frame replies on non-standard CAN offsets (e.g. Nissan `0x79B -> 0x7BB`)
    /// as well as 29-bit extended CAN (`0x18DA10F1 -> 0x18DAF110`).
    pub fn set_isotp_pair(&mut self, tx: CanId, rx: Option<CanId>) -> Result<(), String> {
        let header_changed = self.current_header != Some(tx);
        self.set_header(tx)?;
        if self.current_rx_filter == rx && !header_changed {
            return Ok(());
        }
        match rx {
            Some(rx_id) => {
                let cra = match rx_id {
                    CanId::Standard(id) => format!("ATCRA{id:03X}"),
                    CanId::Extended(id) => format!("ATCRA{id:08X}"),
                };
                let fcsh = match tx {
                    CanId::Standard(id) => format!("ATFCSH{id:03X}"),
                    CanId::Extended(id) => format!("ATFCSH{id:08X}"),
                };
                let _ = self.send_raw(&cra)?;
                let _ = self.send_raw(&fcsh)?;
                let _ = self.send_raw(&format!("ATFCSD3000{:02X}", self.stmin_ms))?;
                let _ = self.send_raw("ATFCSM1")?;
            }
            None => {
                if self.current_rx_filter.is_some() {
                    let _ = self.send_raw("ATAR")?;
                    let _ = self.send_raw("ATFCSM0")?;
                }
            }
        }
        self.current_rx_filter = rx;
        Ok(())
    }

    /// Execute one OBD/UDS PDU over ELM327 with an explicit optional RX filter and return `(target, payload)` pairs.
    pub fn exchange_pdu_with_rx(
        &mut self,
        target: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.set_isotp_pair(target, rx)?;
        let mut hex = String::with_capacity(payload.len() * 2);
        for &b in payload {
            hex.push_str(&format!("{b:02X}"));
        }
        let raw = self.send_raw(&hex)?;
        let pdus = parse_elm327_ath0_response(&raw);
        Ok(pdus.into_iter().map(|p| (target, p)).collect())
    }

    fn restore_normal_isotp(&mut self) {
        let _ = self.send_raw("ATH0");
        let _ = self.send_raw("ATCAF1");
        let _ = self.send_raw("ATCFC1");
    }

    fn receive_ext_isotp_reply(
        &mut self,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        raw_rx: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let frames = parse_elm327_ext_frames(raw_rx, rx, rx_ext);
        let Some(first) = select_ext_isotp_reply(&frames) else {
            return Ok(None);
        };
        let Some((mut data, total)) = decode_ext_isotp_first_or_single(first) else {
            return Ok(None);
        };
        if data.len() < total {
            let fc = format!("{tx_ext:02X}3000{:02X}00000000", self.stmin_ms);
            let raw2 = self.send_raw(&fc)?;
            for cf in parse_elm327_ext_frames(&raw2, rx, rx_ext) {
                if cf.len() >= 2 && (cf[1] & 0xF0) == 0x20 {
                    data.extend_from_slice(&cf[2..]);
                }
            }
        }
        data.truncate(total);
        Ok(Some(data))
    }

    /// Execute an ISO 15765-2 Extended Addressing PDU supporting BOTH symmetric gateways
    /// (Toyota `0x750:40 -> 0x758:40`, `tx_ext == rx_ext`) and asymmetric gateways
    /// (BMW `0x6F1:<ec> -> 0x6<ec>:F1`, `tx_ext = ec`, `rx_ext = 0xF1`).
    ///
    /// Uses manual `ATH1` + `ATCAF0` + `ATCFC0` framing so ELM327 v1.5 adapters (where `ATCEA`
    /// silently fails) work reliably, and ALWAYS restores `ATH0`/`ATCAF1`/`ATCFC1` even on error.
    pub fn exchange_extended_isotp_asym(
        &mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        if payload.len() > 4095 {
            return Err(format!(
                "Extended ISO-TP TX exceeds 4095 bytes ({})",
                payload.len()
            ));
        }
        self.ensure_can_width(false)?;

        let result = (|| -> Result<Option<Vec<u8>>, String> {
            for cmd in ["ATH1", "ATCAF0", "ATCFC0", "ATST96"] {
                self.send_raw(cmd)?;
            }
            self.send_raw(&format!("ATSH{tx:03X}"))?;
            self.send_raw(&format!("ATCRA{rx:03X}"))?;
            self.current_header = None;
            self.current_rx_filter = None;

            let tx_frames = encode_ext_isotp_tx_frames(tx_ext, payload);
            let raw_rx = if tx_frames.len() == 1 {
                self.send_raw(&format_can_frame_hex(&tx_frames[0]))?
            } else {
                let ff_raw = self.send_raw(&format_can_frame_hex(&tx_frames[0]))?;
                let fc_frames = parse_elm327_ext_frames(&ff_raw, rx, rx_ext);
                let got_fc = fc_frames
                    .iter()
                    .any(|f| f.len() >= 2 && (f[1] & 0xF0) == 0x30);
                if !got_fc {
                    return Ok(select_ext_isotp_reply(&fc_frames)
                        .and_then(decode_ext_isotp_first_or_single)
                        .map(|(mut d, t)| {
                            d.truncate(t);
                            d
                        }));
                }
                let mut last_raw = String::new();
                for cf in &tx_frames[1..] {
                    last_raw = self.send_raw(&format_can_frame_hex(cf))?;
                }
                last_raw
            };

            self.receive_ext_isotp_reply(rx, tx_ext, rx_ext, &raw_rx)
        })();

        self.restore_normal_isotp();
        result
    }

    /// Convenience wrapper for symmetric ISO 15765-2 Extended Addressing (`tx_ext == rx_ext`, e.g. Toyota `0x750`).
    pub fn exchange_extended_isotp(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        self.exchange_extended_isotp_asym(tx, rx, ext_addr, ext_addr, payload)
    }

    /// Universal quirk-free PDU exchange for any [`EcuAddress`]:
    /// automatically handles physical bus switching (`HS-CAN`, `MS-CAN 125k`, `SW-CAN 33.3k`),
    /// 11-bit vs 29-bit `ATCP`+6-hex `ATSH`, explicit RX filters, and symmetric/asymmetric
    /// ISO 15765-2 extended addressing.
    pub fn exchange_addressed(
        &mut self,
        addr: &EcuAddress,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.set_link_config(addr.link)?;
        match addr.addressing {
            AddressingMode::Normal => {
                self.exchange_pdu_with_rx(addr.tx_id, Some(addr.rx_id), payload)
            }
            AddressingMode::Extended { tx_ext, rx_ext } => {
                let (CanId::Standard(tx), CanId::Standard(rx)) = (addr.tx_id, addr.rx_id) else {
                    return Err("Extended ISO-TP addressing requires 11-bit CAN IDs".to_string());
                };
                Ok(self
                    .exchange_extended_isotp_asym(tx, rx, tx_ext, rx_ext, payload)?
                    .into_iter()
                    .map(|p| (addr.rx_id, p))
                    .collect())
            }
        }
    }

    /// Execute one OBD/UDS PDU over ELM327 and return `(target, payload)` pairs.
    pub fn exchange_pdu(
        &mut self,
        target: CanId,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.set_header(target)?;
        let mut hex = String::with_capacity(payload.len() * 2);
        for &b in payload {
            hex.push_str(&format!("{b:02X}"));
        }
        let raw = self.send_raw(&hex)?;
        let pdus = parse_elm327_ath0_response(&raw);
        Ok(pdus.into_iter().map(|p| (target, p)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_multiframe_elm327_replies() {
        let sf = parse_elm327_ath0_response("41 0C 0A 00\r\r>");
        assert_eq!(sf, alloc::vec![alloc::vec![0x41, 0x0C, 0x0A, 0x00]]);

        let mf = parse_elm327_ath0_response(
            "014\r0: 49 02 01 53 41 4C\r1: 41 4B 32 44 34 30 43\r2: 41 30 30 30 30 30 31\r\r>",
        );
        assert_eq!(mf.len(), 1);
        assert_eq!(mf[0].len(), 20);
        assert_eq!(&mf[0][3..], b"SALAK2D40CA000001");

        // Reject BUFFER FULL mid-transfer on 451B (0x1C3) JLR CCF read
        let overflow = parse_elm327_ath0_response(
            "1C3\r0: 62 E3 0E 00 00 19\r1: 53 41 4C 41 4B 32 44\rBUFFER FULL\r\r>",
        );
        assert!(overflow.is_empty());

        // Reject truncated multi-frame response where assembled < expected_len
        let truncated =
            parse_elm327_ath0_response("1C3\r0: 62 E3 0E 00 00 19\r1: 53 41 4C 41 4B 32 44\r\r>");
        assert!(truncated.is_empty());

        // Full 451-byte (0x1C3) 65-frame JLR CCF with 0:..F: wrapping 4 times
        let mut raw_ccf = alloc::string::String::from("1C3\r0: 62 E3 0E 00 00 19\r");
        for f in 1usize..=64 {
            let seq = f & 0x0F;
            raw_ccf.push_str(&alloc::format!("{seq:X}: 11 22 33 44 55 66 77\r"));
        }
        raw_ccf.push_str("\r>");
        let full = parse_elm327_ath0_response(&raw_ccf);
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].len(), 451);
        assert_eq!(&full[0][0..3], &[0x62, 0xE3, 0x0E]);

        // Skip standalone UDS NRC 0x78 (ResponsePending)
        let pending = parse_elm327_ath0_response("7F 22 78\r62 40 28 54\r\r>");
        assert_eq!(pending, alloc::vec![alloc::vec![0x62, 0x40, 0x28, 0x54]]);
    }

    #[test]
    fn parses_toyota_750_extended_isotp_single_and_first_frames() {
        let sf = parse_elm327_ext_frames("7584006610000E8DA21\r\r>", 0x758, 0x40);
        assert_eq!(sf.len(), 1);
        let (body, total) = decode_ext_isotp_first_or_single(&sf[0]).unwrap();
        assert_eq!(total, 6);
        assert_eq!(body, alloc::vec![0x61, 0x00, 0x00, 0xE8, 0xDA, 0x21]);

        let ff = parse_elm327_ext_frames("75840103AE8030004FF\r\r>", 0x758, 0x40);
        assert_eq!(ff.len(), 1);
        let (head, total) = decode_ext_isotp_first_or_single(&ff[0]).unwrap();
        assert_eq!(total, 0x3A);
        assert_eq!(head, alloc::vec![0xE8, 0x03, 0x00, 0x04, 0xFF]);

        // Multi-frame TX (Smart Key 750:B5 3B 11 14 00 00 00 00 00 -> 8 bytes -> FF + CF)
        let tx =
            encode_ext_isotp_tx_frames(0xB5, &[0x3B, 0x11, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(tx.len(), 2);
        assert_eq!(tx[0], [0xB5, 0x10, 0x08, 0x3B, 0x11, 0x14, 0x00, 0x00]);
        assert_eq!(tx[1], [0xB5, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        // Skip NRC 0x78 (ResponsePending) before positive 7B 12 EEPROM write reply
        let write_rx =
            parse_elm327_ext_frames("75840037F3B78000000\r75840027B1200000000\r\r>", 0x758, 0x40);
        assert_eq!(write_rx.len(), 2);
        let chosen = select_ext_isotp_reply(&write_rx).unwrap();
        let (pdu, len) = decode_ext_isotp_first_or_single(chosen).unwrap();
        assert_eq!(len, 2);
        assert_eq!(pdu, alloc::vec![0x7B, 0x12]);
    }

    #[cfg(feature = "std")]
    #[test]
    fn elm327_stream_bus_handles_29bit_mscan_toyota_and_bmw_quirks() {
        use crate::elm327::VirtualElm327;
        use canopy_emu::build_brand_vehicle;
        use canopy_proto::Brand;
        use std::io::{self, Read, Write};

        struct VirtualStream {
            elm: VirtualElm327,
            tx_buf: Vec<u8>,
            rx_buf: Vec<u8>,
            sent_cmds: Vec<String>,
        }
        impl VirtualStream {
            fn new(brand: Brand) -> Self {
                Self {
                    elm: VirtualElm327::new(build_brand_vehicle(brand)),
                    tx_buf: Vec::new(),
                    rx_buf: Vec::new(),
                    sent_cmds: Vec::new(),
                }
            }
        }
        impl Write for VirtualStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.tx_buf.extend_from_slice(buf);
                while let Some(pos) = self.tx_buf.iter().position(|&b| b == b'\r') {
                    let line = String::from_utf8_lossy(&self.tx_buf[..pos]).into_owned();
                    self.tx_buf.drain(..=pos);
                    self.sent_cmds.push(line.clone());
                    let reply = self.elm.handle_line(&line);
                    self.rx_buf.extend_from_slice(reply.as_bytes());
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Read for VirtualStream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.rx_buf.len().min(buf.len());
                buf[..n].copy_from_slice(&self.rx_buf[..n]);
                self.rx_buf.drain(..n);
                Ok(n)
            }
        }

        // 1. Honda 29-bit: must switch to ATSP7 and send ATCP18 + 6-hex ATSH (never 8-hex ATSH!)
        let mut honda = Elm327StreamBus::from_stream(VirtualStream::new(Brand::Honda)).unwrap();
        let honda_ecm = EcuAddress::normal_29(0x18DA_10F1, 0x18DA_F110);
        let r = honda
            .exchange_addressed(&honda_ecm, &[0x22, 0xF1, 0x90])
            .unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(&r[0].1[..3], &[0x62, 0xF1, 0x90]);
        assert!(honda.stream.sent_cmds.iter().any(|c| c == "ATSP7"));
        assert!(honda.stream.sent_cmds.iter().any(|c| c == "ATCP18"));
        assert!(honda.stream.sent_cmds.iter().any(|c| c == "ATSHDA10F1"));
        assert!(
            !honda
                .stream
                .sent_cmds
                .iter()
                .any(|c| c.starts_with("ATSH18DA"))
        );

        // 2. JLR MS-CAN 125k bus switch via STP53
        let mut jlr = Elm327StreamBus::from_stream(VirtualStream::new(Brand::Jlr)).unwrap();
        let bcm_ms = EcuAddress::normal_11(0x726, 0x72E).with_link(LinkConfig::MS_CAN_125K);
        let r = jlr
            .exchange_addressed(&bcm_ms, &[0x22, 0xF1, 0x87])
            .unwrap();
        assert_eq!(r.len(), 1);
        assert!(jlr.stream.sent_cmds.iter().any(|c| c == "STP53"));

        // 3. Toyota symmetric extended addressing (0x750:40 -> 0x758:40) + clean ATH0/ATCAF1 recovery
        let mut toy = Elm327StreamBus::from_stream(VirtualStream::new(Brand::Toyota)).unwrap();
        let main_body = EcuAddress::toyota_gateway(0x750, 0x758, 0x40);
        let a8 = toy.exchange_addressed(&main_body, &[0xA8, 0x03]).unwrap();
        assert_eq!(a8.len(), 1);
        assert_eq!(&a8[0].1[..2], &[0xE8, 0x03]);
        // Subsequent normal 11-bit call still works cleanly because ATH0/ATCAF1/ATCFC1 was restored
        let meter = EcuAddress::normal_11(0x7C0, 0x7C8);
        let m_a8 = toy.exchange_addressed(&meter, &[0xA8, 0x03]).unwrap();
        assert_eq!(m_a8.len(), 1);
        assert_eq!(&m_a8[0].1[..2], &[0xE8, 0x03]);

        // 4. BMW asymmetric extended addressing (0x6F1:12 -> 0x612:F1)
        let mut bmw_v = build_brand_vehicle(Brand::Bmw).with_universal_capture(true);
        let bmw_addr = EcuAddress::bmw_gateway(0x12);
        let _ = bmw_v.exchange_universal_fallback(
            CanId::Standard(0x6F1),
            Some(CanId::Standard(0x612)),
            Some(0x12),
            &[0x22, 0xF1, 0x90],
        );
        let mut bmw = Elm327StreamBus::from_stream(VirtualStream {
            elm: VirtualElm327::new(bmw_v),
            tx_buf: Vec::new(),
            rx_buf: Vec::new(),
            sent_cmds: Vec::new(),
        })
        .unwrap();
        let vin = bmw
            .exchange_addressed(&bmw_addr, &[0x22, 0xF1, 0x90])
            .unwrap();
        assert_eq!(vin.len(), 1);
        assert_eq!(&vin[0].1[..3], &[0x62, 0xF1, 0x90]);
    }
}
