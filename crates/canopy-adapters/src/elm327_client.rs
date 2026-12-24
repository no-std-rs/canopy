//! Clean `#![no_std]` ELM327 response parser + optional `std` TCP `ReadOnlyBus` client.
//!
//! Allows `canopy-capture::CanopyScanner` to talk to any real or virtual ELM327/STN adapter
//! over TCP (or any byte stream on bare-metal UART/BLE/Wi-Fi).

use alloc::vec::Vec;
#[cfg(feature = "std")]
use alloc::{
    format,
    string::{String, ToString},
};
#[cfg(feature = "std")]
use canopy_proto::CanId;

/// Parse an ELM327 response block (with `ATH0` headers off) into one or more raw OBD/UDS PDUs.
pub fn parse_elm327_ath0_response(raw: &str) -> Vec<Vec<u8>> {
    let normalized = raw.replace("\r\n", "\r");
    let lines: Vec<&str> = normalized
        .split('\r')
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != ">" && *l != "SEARCHING...")
        .collect();

    if lines.is_empty() {
        return Vec::new();
    }
    if lines[0].contains("NO DATA")
        || lines[0].contains("ERROR")
        || lines[0].contains("UNABLE")
        || lines[0] == "?"
    {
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
            assembled.truncate(expected_len);
            if !assembled.is_empty() {
                results.push(assembled);
            }
            continue;
        }
        if let Some(bytes) = decode_hex_loose(lines[i])
            && !bytes.is_empty()
        {
            results.push(bytes);
        }
        i += 1;
    }
    results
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

/// Generic host ELM327 client over any blocking `Read + Write` transport (TCP, USB serial, Bluetooth RFCOMM).
#[cfg(feature = "std")]
pub struct Elm327StreamBus<S> {
    stream: S,
    current_header: Option<CanId>,
    current_rx_filter: Option<CanId>,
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
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        Self::init_stream(stream)
    }
}

#[cfg(feature = "std")]
impl SerialElm327Bus {
    /// Open a POSIX serial/TTY/RFCOMM ELM327 adapter (e.g. `/dev/ttyUSB0` or `/dev/rfcomm0`)
    /// in raw non-echo mode at `baud` (e.g. `115200` for OBDLink EX / vLinker, `38400` for ELM327).
    pub fn open(path: &str, baud: u32) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("stty")
                .args([
                    "-F",
                    path,
                    &baud.to_string(),
                    "raw",
                    "-echo",
                    "-icrnl",
                    "-onlcr",
                    "min",
                    "0",
                    "time",
                    "25",
                ])
                .status();
        }
        #[cfg(not(target_os = "linux"))]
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
    fn init_stream(stream: S) -> Result<Self, String> {
        let mut me = Self {
            stream,
            current_header: None,
            current_rx_filter: None,
        };
        for cmd in [
            "ATZ", "ATE0", "ATL0", "ATS0", "ATH0", "ATSP6", "ATCAF1", "ATCFC1", "ATST64",
        ] {
            me.send_raw(cmd)?;
        }
        Ok(me)
    }

    fn send_raw(&mut self, cmd: &str) -> Result<String, String> {
        let line = format!("{cmd}\r");
        self.stream
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())?;
        let mut buf = Vec::with_capacity(256);
        let mut chunk = [0u8; 256];
        loop {
            let n = self.stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.last() == Some(&b'>') {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    fn set_header(&mut self, target: CanId) -> Result<(), String> {
        if self.current_header == Some(target) {
            return Ok(());
        }
        let cmd = match target {
            CanId::Standard(id) => format!("ATSH{id:03X}"),
            CanId::Extended(id) => format!("ATSH{id:08X}"),
        };
        let resp = self.send_raw(&cmd)?;
        if !resp.contains("OK") {
            return Err(format!("ATSH failed: {resp}"));
        }
        self.current_header = Some(target);
        Ok(())
    }

    /// Configure explicit TX header, RX filter (`ATCRA`), and ISO-TP Flow Control (`ATFCSH`/`ATFCSD`/`ATFCSM1`)
    /// so real ELM327/STN hardware handles multi-frame replies on non-standard CAN offsets (e.g. Nissan `0x79B -> 0x7BB`).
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
                let _ = self.send_raw("ATFCSD300000")?;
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
    }
}
