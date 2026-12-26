//! `#![no_std]` async ELM327 / STN diagnostic client over any [`AsyncByteStream`].
//!
//! Works with zero `std` and zero runtime lock-in over UART, BLE GATT UART, TCP, RFCOMM,
//! or virtual/mock streams. Supports:
//! - Full Nissan / JLR non-standard ISO-TP Flow Control (`ATFCSH` / `ATFCSD` / `ATFCSM1`)
//! - `ATH0` single-frame & multi-frame (`<len>\r0: ...\r1: ...`) parsing with `NRC 0x78` skipping
//! - ISO 15765-2 Extended Addressing (`ATH1` + `ATCAF0` + `ATCFC0`) for Toyota `0x750` gateways
//! - Non-blocking chunked prompt reader safe across arbitrary fragmentation and `Poll::Pending`

use alloc::{format, string::String, vec::Vec};
use core::future::Future;

use canopy_proto::{
    AsyncByteStream, AsyncDiagnosticBus, AsyncIoError, CanBitrate, CanId, FlowStatus, LinkConfig,
    LinkProtocol,
};

use crate::elm327_client::{
    decode_ext_isotp_first_or_single, encode_ext_isotp_tx_frames, parse_elm327_ath0_response,
    parse_elm327_ext_frames, select_ext_isotp_reply,
};

/// Default upper bound for a single ELM327 response before aborting (prevents unbounded RAM growth).
pub const DEFAULT_MAX_ELM_RESPONSE_BYTES: usize = 16_384;

/// Errors returned by [`AsyncElm327Client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncElm327Error<E> {
    /// Underlying async byte stream error.
    Stream(E),
    /// Peer closed stream before sending the `>` ELM327 prompt.
    UnexpectedEof { cmd: String, partial: String },
    /// Response exceeded `max_response_bytes` without reaching `>`.
    ResponseTooLarge { cmd: String, limit: usize },
    /// Adapter rejected an AT configuration command (e.g. `ATSH` did not return `OK`).
    CommandRejected { cmd: String, response: String },
    /// Bus returned `NO DATA` / error / empty response for a PDU exchange.
    NoData,
    /// Extended ISO-TP payload exceeded the 4095-byte classic limit.
    PayloadTooLarge(usize),
    /// Extended ISO-TP peer replied with Flow Control Overflow (`0x32`).
    FlowControlOverflow,
    /// Extended ISO-TP peer replied with Flow Control Wait (`0x31`) without ContinueToSend.
    FlowControlWait,
}

impl<E> From<AsyncIoError<E>> for AsyncElm327Error<E> {
    fn from(err: AsyncIoError<E>) -> Self {
        match err {
            AsyncIoError::Transport(e) => Self::Stream(e),
            AsyncIoError::UnexpectedEof => Self::UnexpectedEof {
                cmd: String::new(),
                partial: String::new(),
            },
        }
    }
}

/// Pure `#![no_std]` non-blocking ELM327 / STN client over any [`AsyncByteStream`].
pub struct AsyncElm327Client<S> {
    stream: S,
    current_link: LinkConfig,
    current_header: Option<CanId>,
    current_rx_filter: Option<CanId>,
    current_atcp: Option<u8>,
    stmin_ms: u8,
    rx_buf: Vec<u8>,
    max_response_bytes: usize,
}

impl<S> AsyncElm327Client<S> {
    /// Wrap an already-initialized stream without sending `ATZ`/`ATE0` setup commands.
    pub fn new_uninitialized(stream: S) -> Self {
        Self {
            stream,
            current_link: LinkConfig::STANDARD_HS_CAN_500K,
            current_header: None,
            current_rx_filter: None,
            current_atcp: None,
            stmin_ms: 0x14,
            rx_buf: Vec::with_capacity(256),
            max_response_bytes: DEFAULT_MAX_ELM_RESPONSE_BYTES,
        }
    }

    /// Set ISO-TP Flow Control `STmin` separation time in milliseconds (clamped to `0..=127` ms).
    pub fn set_isotp_stmin_ms(&mut self, stmin_ms: u8) {
        self.stmin_ms = stmin_ms.min(0x7F);
    }

    /// Configure the maximum response buffer size in bytes.
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.max(64);
        self
    }

    pub fn stream(&self) -> &S {
        &self.stream
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Invalidate cached `ATSH` / `ATCRA` / `ATCP` state (useful after external bus resets).
    pub fn reset_filter_cache(&mut self) {
        self.current_header = None;
        self.current_rx_filter = None;
        self.current_atcp = None;
    }
}

impl<S: AsyncByteStream + Unpin> AsyncElm327Client<S> {
    /// Initialize an ELM327/STN adapter over `stream` into clean ISO 15765-4 CAN mode (`ATSP6`,
    /// `ATH0`, `ATAL`, `ATCAF1`, `ATCFC1`, `ATST96`).
    pub async fn init(stream: S) -> Result<Self, AsyncElm327Error<S::Error>> {
        let mut client = Self::new_uninitialized(stream);
        for cmd in [
            "ATZ", "ATE0", "ATL0", "ATS0", "ATH0", "ATSP6", "ATAL", "ATCAF1", "ATCFC1", "ATST96",
        ] {
            client.send_raw(cmd).await?;
        }
        Ok(client)
    }

    /// Send one raw AT or hex command terminated by `\r` and asynchronously read until the `>` prompt.
    ///
    /// Safe across arbitrary stream fragmentation (including 1 byte per `Poll::Ready` with
    /// `Poll::Pending` between bytes).
    pub async fn send_raw(&mut self, cmd: &str) -> Result<String, AsyncElm327Error<S::Error>> {
        let mut line = Vec::with_capacity(cmd.len() + 1);
        line.extend_from_slice(cmd.as_bytes());
        line.push(b'\r');

        self.stream
            .write_all(&line)
            .await
            .map_err(|err| match err {
                AsyncIoError::Transport(e) => AsyncElm327Error::Stream(e),
                AsyncIoError::UnexpectedEof => AsyncElm327Error::UnexpectedEof {
                    cmd: String::from(cmd),
                    partial: String::new(),
                },
            })?;
        self.stream
            .flush()
            .await
            .map_err(AsyncElm327Error::Stream)?;

        self.rx_buf.clear();
        let mut chunk = [0u8; 256];
        loop {
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(AsyncElm327Error::Stream)?;
            if n == 0 {
                return Err(AsyncElm327Error::UnexpectedEof {
                    cmd: String::from(cmd),
                    partial: String::from_utf8_lossy(&self.rx_buf).into_owned(),
                });
            }
            if self.rx_buf.len().saturating_add(n) > self.max_response_bytes {
                return Err(AsyncElm327Error::ResponseTooLarge {
                    cmd: String::from(cmd),
                    limit: self.max_response_bytes,
                });
            }
            self.rx_buf.extend_from_slice(&chunk[..n]);
            if self.rx_buf.contains(&b'>') {
                return Ok(String::from_utf8_lossy(&self.rx_buf).into_owned());
            }
        }
    }

    /// Switch the ELM327 / STN2120 physical bus and link protocol (11/29-bit HS-CAN, MS-CAN,
    /// SW-CAN, CAN-FD, K-Line, J1850) when needed, resetting stale header/filter state.
    pub async fn set_link_config(
        &mut self,
        link: LinkConfig,
    ) -> Result<(), AsyncElm327Error<S::Error>> {
        if self.current_link.protocol == link.protocol
            && self.current_link.bitrate == link.bitrate
            && self.current_link.pins == link.pins
        {
            return Ok(());
        }

        let (cmd, resp) = if link.protocol == LinkProtocol::CanFd {
            if let Some(stn_cmd) = link.stn_protocol_cmd() {
                let r = self.send_raw(stn_cmd).await?;
                if r.contains("OK") {
                    (stn_cmd, r)
                } else {
                    ("ATSP6", self.send_raw("ATSP6").await?)
                }
            } else {
                ("ATSP6", self.send_raw("ATSP6").await?)
            }
        } else if let Some(elm_cmd) = link.elm327_protocol_cmd() {
            (elm_cmd, self.send_raw(elm_cmd).await?)
        } else if let Some(stn_cmd) = link.stn_protocol_cmd() {
            (stn_cmd, self.send_raw(stn_cmd).await?)
        } else {
            return Err(AsyncElm327Error::CommandRejected {
                cmd: format!("{:?}", link.protocol),
                response: String::from("unsupported link protocol"),
            });
        };

        if !resp.contains("OK") {
            return Err(AsyncElm327Error::CommandRejected {
                cmd: String::from(cmd),
                response: resp,
            });
        }
        self.current_link = link;
        self.current_header = None;
        self.current_rx_filter = None;
        self.current_atcp = None;
        Ok(())
    }

    async fn ensure_can_width(&mut self, is_29bit: bool) -> Result<(), AsyncElm327Error<S::Error>> {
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
        self.set_link_config(target_link).await
    }

    /// Set the active CAN transmit header (`ATSH`, plus `ATSP` width selection and `ATCP` priority
    /// splitting for 29-bit extended IDs) if it differs from the cached value.
    pub async fn set_header(&mut self, target: CanId) -> Result<(), AsyncElm327Error<S::Error>> {
        self.ensure_can_width(target.is_extended()).await?;
        if self.current_header == Some(target) {
            return Ok(());
        }
        let (prio, hdr) = target.elm327_tx_header_parts();
        if let Some(p) = prio {
            if self.current_atcp != Some(p) {
                let cp_cmd = format!("ATCP{p:02X}");
                let cp_resp = self.send_raw(&cp_cmd).await?;
                if !cp_resp.contains("OK") {
                    return Err(AsyncElm327Error::CommandRejected {
                        cmd: cp_cmd,
                        response: cp_resp,
                    });
                }
                self.current_atcp = Some(p);
            }
            let cmd = format!("ATSH{hdr:06X}");
            let resp = self.send_raw(&cmd).await?;
            if !resp.contains("OK") {
                return Err(AsyncElm327Error::CommandRejected {
                    cmd,
                    response: resp,
                });
            }
        } else {
            let cmd = format!("ATSH{hdr:03X}");
            let resp = self.send_raw(&cmd).await?;
            if !resp.contains("OK") {
                return Err(AsyncElm327Error::CommandRejected {
                    cmd,
                    response: resp,
                });
            }
        }
        self.current_header = Some(target);
        Ok(())
    }

    /// Configure explicit TX header (`ATSH`), RX filter (`ATCRA`), and ISO-TP Flow Control
    /// (`ATFCSH` / `ATFCSD300014` / `ATFCSM1`) for non-standard offsets such as Nissan
    /// `0x79B -> 0x7BB` or large 451B JLR CCF transfers.
    pub async fn set_isotp_pair(
        &mut self,
        tx: CanId,
        rx: Option<CanId>,
    ) -> Result<(), AsyncElm327Error<S::Error>> {
        let header_changed = self.current_header != Some(tx);
        self.set_header(tx).await?;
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
                let _ = self.send_raw(&cra).await?;
                let _ = self.send_raw(&fcsh).await?;
                let _ = self
                    .send_raw(&format!("ATFCSD3000{:02X}", self.stmin_ms))
                    .await?;
                let _ = self.send_raw("ATFCSM1").await?;
            }
            None => {
                if self.current_rx_filter.is_some() {
                    let _ = self.send_raw("ATCRA").await?;
                    let _ = self.send_raw("ATAR").await?;
                    let _ = self.send_raw("ATFCSM0").await?;
                }
            }
        }
        self.current_rx_filter = rx;
        Ok(())
    }

    /// Exchange one OBD-II / UDS / KWP2000 PDU and return all parsed `ATH0` response PDUs.
    pub async fn exchange_pdu_all(
        &mut self,
        target: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, AsyncElm327Error<S::Error>> {
        self.set_isotp_pair(target, rx).await?;
        let hex = encode_hex_upper(payload);
        let raw = self.send_raw(&hex).await?;
        let pdus = parse_elm327_ath0_response(&raw);
        let resp_id = rx.unwrap_or(target);
        Ok(pdus.into_iter().map(|p| (resp_id, p)).collect())
    }

    async fn restore_normal_isotp(&mut self) {
        let _ = self.send_raw("ATCRA").await;
        let _ = self.send_raw("ATAR").await;
        let _ = self.send_raw("ATFCSM0").await;
        let _ = self.send_raw("ATH0").await;
        let _ = self.send_raw("ATCAF1").await;
        let _ = self.send_raw("ATCFC1").await;
        self.current_rx_filter = None;
        self.current_header = None;
    }

    async fn receive_ext_isotp_reply(
        &mut self,
        rx: u16,
        ext_addr: u8,
        raw_rx: &str,
    ) -> Result<Option<Vec<u8>>, AsyncElm327Error<S::Error>> {
        let frames = parse_elm327_ext_frames(raw_rx, rx, ext_addr);
        let Some(first) = select_ext_isotp_reply(&frames) else {
            return Ok(None);
        };
        let Some((mut data, total)) = decode_ext_isotp_first_or_single(first) else {
            return Ok(None);
        };
        if total == 0 {
            return Ok(None);
        }
        if data.len() < total {
            let fc = format!("{ext_addr:02X}30000000000000");
            let raw2 = self.send_raw(&fc).await?;
            let mut expected_seq: u8 = 1;
            for cf in parse_elm327_ext_frames(&raw2, rx, ext_addr) {
                if cf.len() >= 2 && (cf[1] & 0xF0) == 0x20 {
                    let seq = cf[1] & 0x0F;
                    if seq != expected_seq {
                        return Ok(None);
                    }
                    expected_seq = (expected_seq + 1) & 0x0F;
                    let remaining = total - data.len();
                    let take = (cf.len() - 2).min(remaining);
                    data.extend_from_slice(&cf[2..2 + take]);
                    if data.len() >= total {
                        break;
                    }
                }
            }
        }
        // Reject incomplete single-frame or multi-frame responses rather than returning truncated data.
        if data.len() < total {
            return Ok(None);
        }
        data.truncate(total);
        Ok(Some(data))
    }

    /// Execute an ISO 15765-2 Extended Addressing PDU (e.g. Toyota `0x750 -> 0x758`,
    /// `ext_addr = 0x40` Main Body / `0xB5` Smart Key) using `ATH1` + `ATCAF0` + `ATCFC0`.
    pub async fn exchange_extended_isotp(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, AsyncElm327Error<S::Error>> {
        if payload.len() > 4095 {
            return Err(AsyncElm327Error::PayloadTooLarge(payload.len()));
        }
        self.ensure_can_width(false).await?;

        let result = async {
            for cmd in ["ATH1", "ATCAF0", "ATCFC0", "ATST96"] {
                self.send_raw(cmd).await?;
            }
            self.send_raw(&format!("ATSH{tx:03X}")).await?;
            self.current_header = Some(CanId::Standard(tx));
            self.send_raw(&format!("ATCRA{rx:03X}")).await?;
            self.current_rx_filter = Some(CanId::Standard(rx));

            let tx_frames = encode_ext_isotp_tx_frames(ext_addr, payload);
            let raw_rx = if tx_frames.len() == 1 {
                self.send_raw(&encode_hex_upper(&tx_frames[0])).await?
            } else {
                let ff_raw = self.send_raw(&encode_hex_upper(&tx_frames[0])).await?;
                let fc_frames = parse_elm327_ext_frames(&ff_raw, rx, ext_addr);
                let mut block_size: u8 = match parse_ext_flow_control(&fc_frames) {
                    Some((FlowStatus::ContinueToSend, bs)) => bs,
                    Some((FlowStatus::Overflow, _)) => {
                        return Err(AsyncElm327Error::FlowControlOverflow);
                    }
                    Some((FlowStatus::Wait, _)) => {
                        return Err(AsyncElm327Error::FlowControlWait);
                    }
                    None => {
                        return Ok(select_ext_isotp_reply(&fc_frames)
                            .and_then(decode_ext_isotp_first_or_single)
                            .and_then(|(mut d, t)| {
                                if t == 0 || d.len() < t {
                                    return None;
                                }
                                d.truncate(t);
                                Some(d)
                            }));
                    }
                };
                let mut last_raw = String::new();
                let mut sent_in_block: u8 = 0;
                let cf_slice = &tx_frames[1..];
                for (idx, cf) in cf_slice.iter().enumerate() {
                    last_raw = self.send_raw(&encode_hex_upper(cf)).await?;
                    sent_in_block = sent_in_block.wrapping_add(1);
                    let has_more = idx + 1 < cf_slice.len();
                    if has_more && block_size != 0 && sent_in_block >= block_size {
                        let next_fc_frames = parse_elm327_ext_frames(&last_raw, rx, ext_addr);
                        match parse_ext_flow_control(&next_fc_frames) {
                            Some((FlowStatus::ContinueToSend, next_bs)) => {
                                block_size = next_bs;
                                sent_in_block = 0;
                            }
                            Some((FlowStatus::Overflow, _)) => {
                                return Err(AsyncElm327Error::FlowControlOverflow);
                            }
                            Some((FlowStatus::Wait, _)) | None => {
                                return Err(AsyncElm327Error::FlowControlWait);
                            }
                        }
                    }
                }
                last_raw
            };

            self.receive_ext_isotp_reply(rx, ext_addr, &raw_rx).await
        }
        .await;

        // Always restore normal ISO-TP adapter mode even if an intermediate I/O error occurred.
        self.restore_normal_isotp().await;
        result
    }
}

impl<S: AsyncByteStream + Unpin> AsyncDiagnosticBus for AsyncElm327Client<S> {
    type Error = AsyncElm327Error<S::Error>;

    async fn exchange_pdu(
        &mut self,
        tx: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let mut replies = self.exchange_pdu_all(tx, rx, payload).await?;
        if replies.is_empty() {
            return Err(AsyncElm327Error::NoData);
        }
        Ok(replies.remove(0).1)
    }

    fn exchange_extended_pdu<'a>(
        &'a mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        self.exchange_extended_isotp(tx, rx, ext_addr, payload)
    }
}

fn parse_ext_flow_control(frames: &[Vec<u8>]) -> Option<(FlowStatus, u8)> {
    let mut last: Option<(FlowStatus, u8)> = None;
    for f in frames {
        if f.len() >= 2
            && (f[1] & 0xF0) == 0x30
            && let Some(st) = FlowStatus::from_nibble(f[1] & 0x0F)
        {
            let bs = f.get(2).copied().unwrap_or(0);
            last = Some((st, bs));
            if st == FlowStatus::ContinueToSend || st == FlowStatus::Overflow {
                break;
            }
        }
    }
    last
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0F) as usize]);
    }
    // SAFETY: `out` contains exclusively ASCII hex characters.
    String::from_utf8(out).unwrap_or_default()
}
