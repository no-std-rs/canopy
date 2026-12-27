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
    AsyncByteStream, AsyncDelay, AsyncDiagnosticBus, AsyncIoError, CanBitrate, CanId, FlowStatus,
    LinkConfig, LinkProtocol, with_timeout,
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
    link_dirty: bool,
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
            link_dirty: false,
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

    /// Invalidate cached `ATSP` / `ATSH` / `ATCRA` / `ATCP` state (useful after external bus resets
    /// or timed-out commands that may have changed adapter protocol or filters).
    pub fn reset_filter_cache(&mut self) {
        self.link_dirty = true;
        self.current_header = None;
        self.current_rx_filter = None;
        self.current_atcp = None;
    }
}

impl<S: AsyncByteStream + Unpin> AsyncElm327Client<S> {
    /// Initialize an ELM327/STN adapter over `stream` into clean ISO 15765-4 CAN mode (`ATSP6`,
    /// `ATH0`, `ATAL`, `ATCAF1`, `ATCFC1`, `ATST96`).
    ///
    /// Sends `ATE0` cleanly (and repeats it once if the adapter echoed `"ATE0"` or omitted `"OK"`
    /// right after `ATZ`) so echo is reliably disabled on real Carista and clone ELM327 adapters.
    pub async fn init(stream: S) -> Result<Self, AsyncElm327Error<S::Error>> {
        let mut client = Self::new_uninitialized(stream);
        client.send_raw("ATZ").await?;
        let ate0 = client.send_raw("ATE0").await?;
        let ate0_upper = ate0.to_ascii_uppercase();
        if !ate0_upper.contains("OK") || ate0_upper.contains("ATE0") {
            client.send_raw("ATE0").await?;
        }
        for cmd in [
            "ATL0", "ATS0", "ATH0", "ATSP6", "ATAL", "ATCAF1", "ATCFC1", "ATST96",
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
        if !self.link_dirty
            && self.current_link.protocol == link.protocol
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
        self.link_dirty = false;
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
        if !self.link_dirty && is_29bit == on_29bit {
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

    /// Exchange one OBD-II / UDS / KWP2000 PDU and return all non-echo `ATH0` response PDUs.
    pub async fn exchange_pdu_all(
        &mut self,
        target: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, AsyncElm327Error<S::Error>> {
        self.set_isotp_pair(target, rx).await?;
        let hex = encode_hex_upper(payload);
        let raw = self.send_raw(&hex).await?;
        let pdus = parse_elm327_ath0_without_echo(&raw, payload);
        let resp_id = rx.unwrap_or(target);
        Ok(pdus.into_iter().map(|p| (resp_id, p)).collect())
    }

    /// Exchange one OBD-II / UDS / KWP2000 PDU in `ATH0` mode with echo resilience:
    /// skips any echoed request PDU, prefers a genuine positive response (`sid + 0x40`) or real
    /// NRC (`0x7F`), and returns `Err(AsyncElm327Error::NoData)` if only an echo or no data arrived.
    pub async fn exchange_ath0(
        &mut self,
        target: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<u8>, AsyncElm327Error<S::Error>> {
        self.set_isotp_pair(target, rx).await?;
        let hex = encode_hex_upper(payload);
        let raw = self.send_raw(&hex).await?;
        select_elm327_ath0_reply(&raw, payload).ok_or(AsyncElm327Error::NoData)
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
        tx_ext: u8,
        rx_ext: u8,
        raw_rx: &str,
    ) -> Result<Option<Vec<u8>>, AsyncElm327Error<S::Error>> {
        let frames = parse_elm327_ext_frames(raw_rx, rx, rx_ext);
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
            let fc = format!("{tx_ext:02X}3000{:02X}00000000", self.stmin_ms);
            let raw2 = self.send_raw(&fc).await?;
            let mut expected_seq: u8 = 1;
            for cf in parse_elm327_ext_frames(&raw2, rx, rx_ext) {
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

    /// Execute an ISO 15765-2 Extended Addressing PDU supporting BOTH symmetric gateways
    /// (Toyota `0x750:40 -> 0x758:40`, `tx_ext == rx_ext`) and asymmetric gateways
    /// (BMW `0x6F1:<ec> -> 0x6<ec>:F1`, `tx_ext = ec`, `rx_ext = 0xF1`) using `ATH1` + `ATCAF0` + `ATCFC0`.
    pub async fn exchange_extended_isotp_asym(
        &mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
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

            let tx_frames = encode_ext_isotp_tx_frames(tx_ext, payload);
            let raw_rx = if tx_frames.len() == 1 {
                self.send_raw(&encode_hex_upper(&tx_frames[0])).await?
            } else {
                let ff_raw = self.send_raw(&encode_hex_upper(&tx_frames[0])).await?;
                let fc_frames = parse_elm327_ext_frames(&ff_raw, rx, rx_ext);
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
                        let next_fc_frames = parse_elm327_ext_frames(&last_raw, rx, rx_ext);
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

            self.receive_ext_isotp_reply(rx, tx_ext, rx_ext, &raw_rx)
                .await
        }
        .await;

        // Always restore normal ISO-TP adapter mode even if an intermediate I/O error occurred.
        self.restore_normal_isotp().await;
        result
    }

    /// Execute a symmetric ISO 15765-2 Extended Addressing PDU (e.g. Toyota `0x750 -> 0x758`,
    /// `ext_addr = 0x40` Main Body / `0xB5` Smart Key) using `ATH1` + `ATCAF0` + `ATCFC0`.
    pub async fn exchange_extended_isotp(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, AsyncElm327Error<S::Error>> {
        self.exchange_extended_isotp_asym(tx, rx, ext_addr, ext_addr, payload)
            .await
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
        self.exchange_ath0(tx, rx, payload).await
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

    fn exchange_extended_pdu_asym<'a>(
        &'a mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        self.exchange_extended_isotp_asym(tx, rx, tx_ext, rx_ext, payload)
    }

    fn set_link_config<'a>(
        &'a mut self,
        link: LinkConfig,
    ) -> impl Future<Output = Result<(), Self::Error>> + 'a {
        self.set_link_config(link)
    }

    fn is_no_response_error(&self, err: &Self::Error) -> bool {
        matches!(err, AsyncElm327Error::NoData)
    }
}

/// Configuration for [`TimedElmBus::init`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedElmConfig {
    /// ISO-TP Flow Control `STmin` separation time in milliseconds (`0..=127`).
    pub stmin_ms: u8,
    /// Per-PDU diagnostic exchange timeout in milliseconds.
    pub cmd_timeout_ms: u64,
    /// Optional delay in milliseconds after `ATZ` before sending `ATE0` (for slow adapters).
    pub atz_delay_ms: u64,
    /// Per-AT-command timeout in milliseconds during initialization.
    pub init_cmd_timeout_ms: u64,
}

impl Default for TimedElmConfig {
    fn default() -> Self {
        Self {
            stmin_ms: 0x14,
            cmd_timeout_ms: 1_500,
            atz_delay_ms: 0,
            init_cmd_timeout_ms: 350,
        }
    }
}

/// Errors returned by [`TimedElmBus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimedElmError<E> {
    /// Underlying ELM327 or stream error.
    Elm(AsyncElm327Error<E>),
    /// Command or PDU exchange exceeded its configured deadline.
    Timeout,
    /// None of the initialization AT commands received a valid ELM327 reply.
    InitNoResponse,
    /// Bounded stream resynchronization or normal-mode restoration after a timeout failed.
    ///
    /// Treated as fatal by [`AsyncDiagnosticBus::is_no_response_error`] so subsequent ECUs are
    /// never read over a desynchronized or extended-mode adapter stream.
    ResyncFailed,
}

impl<E> From<AsyncElm327Error<E>> for TimedElmError<E> {
    fn from(err: AsyncElm327Error<E>) -> Self {
        Self::Elm(err)
    }
}

async fn delay_ms_chunks<D: AsyncDelay>(delay: &mut D, mut ms: u64) {
    const MAX_CHUNK_MS: u64 = 4_000_000;
    while ms > 0 {
        let step_ms = ms.min(MAX_CHUNK_MS);
        delay.delay_us((step_ms * 1_000) as u32).await;
        ms -= step_ms;
    }
}

/// Bounded-timeout `#![no_std]` wrapper around [`AsyncElm327Client`] backed by any [`AsyncDelay`].
///
/// Races every `exchange_pdu`, `exchange_extended_pdu`, `exchange_extended_pdu_asym`, and
/// `set_link_config` call against `cmd_timeout_ms` via [`canopy_proto::with_timeout`] while
/// preserving Carista/clone echo resilience and reporting both timeouts and `NO DATA` as
/// non-fatal no-response errors for multi-ECU scans.
pub struct TimedElmBus<S, D> {
    client: AsyncElm327Client<S>,
    delay: D,
    cmd_timeout_ms: u64,
    last_diag: Option<String>,
    needs_resync: bool,
    needs_normal_isotp_restore: bool,
}

impl<S, D> TimedElmBus<S, D> {
    /// Wrap an already-initialized [`AsyncElm327Client`] with `delay` and `cmd_timeout_ms`.
    pub fn new(client: AsyncElm327Client<S>, delay: D, cmd_timeout_ms: u64) -> Self {
        Self {
            client,
            delay,
            cmd_timeout_ms,
            last_diag: None,
            needs_resync: false,
            needs_normal_isotp_restore: false,
        }
    }

    /// Returns `true` if a prior command timed out and stream resynchronization (and/or
    /// normal ISO-TP mode restoration) is pending before the next exchange.
    pub const fn needs_resync(&self) -> bool {
        self.needs_resync
    }

    pub fn client(&self) -> &AsyncElm327Client<S> {
        &self.client
    }

    pub fn client_mut(&mut self) -> &mut AsyncElm327Client<S> {
        &mut self.client
    }

    pub fn stream(&self) -> &S {
        self.client.stream()
    }

    pub fn stream_mut(&mut self) -> &mut S {
        self.client.stream_mut()
    }

    pub fn delay(&self) -> &D {
        &self.delay
    }

    pub fn delay_mut(&mut self) -> &mut D {
        &mut self.delay
    }

    pub fn cmd_timeout_ms(&self) -> u64 {
        self.cmd_timeout_ms
    }

    pub fn set_cmd_timeout_ms(&mut self, timeout_ms: u64) {
        self.cmd_timeout_ms = timeout_ms;
    }

    /// Diagnostic summary of the most recent failed/timed-out exchange, if any.
    pub fn last_diag(&self) -> Option<&str> {
        self.last_diag.as_deref()
    }

    pub fn into_inner(self) -> (AsyncElm327Client<S>, D) {
        (self.client, self.delay)
    }
}

impl<S: AsyncByteStream + Unpin, D: AsyncDelay> TimedElmBus<S, D> {
    /// Initialize an ELM327/STN adapter over `stream` with bounded per-command deadlines.
    ///
    /// Tolerates silent `ATZ` resets, optionally waits `atz_delay_ms`, settles `ATE0` echo
    /// suppression (retrying once if the first reply echoed `ATE0` or omitted `OK`), and
    /// requires explicit `OK` acknowledgements for the mandatory framing & protocol commands
    /// (`ATH0`, `ATCAF1`, `ATCFC1`, `ATSP6`) that establish the client's cached state.
    pub async fn init(
        stream: S,
        mut delay: D,
        config: TimedElmConfig,
    ) -> Result<Self, TimedElmError<S::Error>> {
        let mut client = AsyncElm327Client::new_uninitialized(stream);
        client.set_isotp_stmin_ms(config.stmin_ms);

        let atz_timeout = config.cmd_timeout_ms.max(400);
        let _ = with_timeout(
            client.send_raw("ATZ"),
            delay_ms_chunks(&mut delay, atz_timeout),
        )
        .await;
        if config.atz_delay_ms > 0 {
            delay_ms_chunks(&mut delay, config.atz_delay_ms).await;
        }

        // 1. Settle echo suppression (`ATE0`), allowing a second attempt if the first echoed
        //    itself right after `ATZ` or aborted a delayed `ATZ` banner.
        let mut ate0_ok = false;
        for attempt in 0..2 {
            match with_timeout(
                client.send_raw("ATE0"),
                delay_ms_chunks(&mut delay, config.init_cmd_timeout_ms),
            )
            .await
            {
                Ok(Ok(reply)) => {
                    let upper = reply.to_ascii_uppercase();
                    if upper.contains("OK") {
                        ate0_ok = true;
                        if !upper.contains("ATE0") || attempt == 1 {
                            break;
                        }
                    }
                }
                Ok(Err(err)) => return Err(TimedElmError::Elm(err)),
                Err(_) if attempt == 0 => {}
                Err(_) => return Err(TimedElmError::InitNoResponse),
            }
        }
        if !ate0_ok {
            return Err(TimedElmError::InitNoResponse);
        }

        // 2. Mandatory framing & protocol commands matching `current_link = STANDARD_HS_CAN_500K`.
        for cmd in ["ATH0", "ATCAF1", "ATCFC1", "ATSP6"] {
            let reply = match with_timeout(
                client.send_raw(cmd),
                delay_ms_chunks(&mut delay, config.init_cmd_timeout_ms),
            )
            .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(err)) => return Err(TimedElmError::Elm(err)),
                Err(_) => return Err(TimedElmError::Timeout),
            };
            let upper = reply.to_ascii_uppercase();
            if !upper.contains("OK") {
                return Err(TimedElmError::Elm(AsyncElm327Error::CommandRejected {
                    cmd: String::from(cmd),
                    response: reply,
                }));
            }
        }

        // 3. Best-effort formatting & timing commands (tolerate `?` on minimal clones,
        //    but still propagate stream errors or timeouts so the stream never desynchronizes).
        for cmd in ["ATL0", "ATS0", "ATAL", "ATST96"] {
            match with_timeout(
                client.send_raw(cmd),
                delay_ms_chunks(&mut delay, config.init_cmd_timeout_ms),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => return Err(TimedElmError::Elm(err)),
                Err(_) => return Err(TimedElmError::Timeout),
            }
        }

        Ok(Self {
            client,
            delay,
            cmd_timeout_ms: config.cmd_timeout_ms,
            last_diag: None,
            needs_resync: false,
            needs_normal_isotp_restore: false,
        })
    }

    fn mark_timeout(&mut self, extended_mode: bool) {
        self.needs_resync = true;
        if extended_mode {
            self.needs_normal_isotp_restore = true;
        }
        self.client.reset_filter_cache();
    }

    /// Perform bounded stream resynchronization (and normal ISO-TP mode restoration if an
    /// extended-addressing exchange timed out) before issuing another diagnostic command.
    ///
    /// Drains any buffered late ECU bytes, synchronizes on a fresh `ATE0` -> `OK` prompt
    /// (retrying once if an in-progress search aborted with `STOPPED`/`?`), and restores
    /// `ATCRA`/`ATAR`/`ATFCSM0`/`ATH0`/`ATCAF1`/`ATCFC1` when needed. Fails closed with
    /// [`TimedElmError::ResyncFailed`] if recovery cannot complete within `cmd_timeout_ms`.
    pub async fn resync(&mut self) -> Result<(), TimedElmError<S::Error>> {
        if !self.needs_resync && !self.needs_normal_isotp_restore {
            return Ok(());
        }
        let timeout_ms = self.cmd_timeout_ms.max(350);
        let max_bytes = self.client.max_response_bytes;
        let restore_normal = self.needs_normal_isotp_restore;

        let resync_fut = async {
            // 1. Non-blockingly drain any stale bytes already buffered on the stream.
            {
                let stream = self.client.stream_mut();
                let mut drain_buf = [0u8; 256];
                let mut drained = 0usize;
                while drained < max_bytes {
                    let step = core::future::poll_fn(|cx| {
                        match core::pin::Pin::new(&mut *stream).poll_read(cx, &mut drain_buf) {
                            core::task::Poll::Ready(res) => core::task::Poll::Ready(Some(res)),
                            core::task::Poll::Pending => core::task::Poll::Ready(None),
                        }
                    })
                    .await;
                    match step {
                        Some(Ok(0)) => return Err(()),
                        Some(Ok(n)) => drained += n,
                        Some(Err(_)) => return Err(()),
                        None => break,
                    }
                }
            }

            // 2. Synchronize prompt boundary on `ATE0` -> `OK` (never repeats last CAN cmd).
            let mut synced = false;
            let mut acc = Vec::with_capacity(128);
            let mut chunk = [0u8; 256];
            for _attempt in 0..2 {
                {
                    let stream = self.client.stream_mut();
                    stream.write_all(b"ATE0\r").await.map_err(|_| ())?;
                    stream.flush().await.map_err(|_| ())?;
                }
                acc.clear();
                loop {
                    let n = self
                        .client
                        .stream_mut()
                        .read(&mut chunk)
                        .await
                        .map_err(|_| ())?;
                    if n == 0 || acc.len().saturating_add(n) > max_bytes {
                        return Err(());
                    }
                    acc.extend_from_slice(&chunk[..n]);
                    if acc.last() == Some(&b'>') {
                        let body = &acc[..acc.len() - 1];
                        let seg_start = body
                            .iter()
                            .rposition(|&b| b == b'>')
                            .map(|i| i + 1)
                            .unwrap_or(0);
                        let seg = String::from_utf8_lossy(&body[seg_start..]).to_ascii_uppercase();
                        if seg.contains("OK") {
                            synced = true;
                            break;
                        }
                        if seg.contains("STOPPED") || seg.contains('?') {
                            // `ATE0` aborted an in-progress bus search; retry once.
                            break;
                        }
                        // Otherwise a late ECU reply prompt arrived ahead of `ATE0`'s `OK`;
                        // keep reading without re-sending `ATE0`.
                    }
                }
                if synced {
                    break;
                }
            }
            if !synced {
                return Err(());
            }

            // 3. Restore normal ISO-TP framing if an extended-addressing exchange timed out.
            if restore_normal {
                for cmd in ["ATCRA", "ATAR", "ATFCSM0", "ATH0", "ATCAF1", "ATCFC1"] {
                    self.client.send_raw(cmd).await.map_err(|_| ())?;
                }
            }

            // 4. Explicitly restore the last confirmed link protocol (e.g. `ATSP6`) in case
            //    the timed-out exchange switched protocol (such as `ATSP7`) mid-flight.
            let target_link = self.client.current_link;
            self.client.reset_filter_cache();
            self.client
                .set_link_config(target_link)
                .await
                .map_err(|_| ())?;
            Ok(())
        };

        let result = with_timeout(resync_fut, delay_ms_chunks(&mut self.delay, timeout_ms)).await;
        match result {
            Ok(Ok(())) => {
                self.needs_resync = false;
                self.needs_normal_isotp_restore = false;
                Ok(())
            }
            _ => {
                self.client.reset_filter_cache();
                self.last_diag = Some(String::from("elm-resync-failed"));
                Err(TimedElmError::ResyncFailed)
            }
        }
    }

    /// Send one raw AT or hex command bounded by `timeout_ms`.
    pub async fn send_raw_timed(
        &mut self,
        cmd: &str,
        timeout_ms: u64,
    ) -> Result<String, TimedElmError<S::Error>> {
        self.resync().await?;
        match with_timeout(
            self.client.send_raw(cmd),
            delay_ms_chunks(&mut self.delay, timeout_ms),
        )
        .await
        {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(err)) => Err(TimedElmError::Elm(err)),
            Err(_) => {
                self.mark_timeout(false);
                Err(TimedElmError::Timeout)
            }
        }
    }
}

impl<S: AsyncByteStream + Unpin, D: AsyncDelay> AsyncDiagnosticBus for TimedElmBus<S, D> {
    type Error = TimedElmError<S::Error>;

    async fn exchange_pdu(
        &mut self,
        tx: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        self.resync().await?;
        let timeout_ms = self.cmd_timeout_ms;
        match with_timeout(
            self.client.exchange_ath0(tx, rx, payload),
            delay_ms_chunks(&mut self.delay, timeout_ms),
        )
        .await
        {
            Ok(Ok(pdu)) => {
                self.last_diag = None;
                Ok(pdu)
            }
            Ok(Err(AsyncElm327Error::NoData)) => {
                self.last_diag = Some(format!("{:03X}: no-data", tx.raw()));
                Err(TimedElmError::Elm(AsyncElm327Error::NoData))
            }
            Ok(Err(err)) => {
                self.last_diag = Some(format!("{:03X}: elm-err", tx.raw()));
                Err(TimedElmError::Elm(err))
            }
            Err(_) => {
                self.mark_timeout(false);
                self.last_diag = Some(format!("{:03X}: timeout", tx.raw()));
                Err(TimedElmError::Timeout)
            }
        }
    }

    async fn exchange_extended_pdu(
        &mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        self.resync().await?;
        let timeout_ms = self.cmd_timeout_ms;
        match with_timeout(
            self.client
                .exchange_extended_isotp(tx, rx, ext_addr, payload),
            delay_ms_chunks(&mut self.delay, timeout_ms),
        )
        .await
        {
            Ok(Ok(v)) => {
                self.last_diag = None;
                Ok(v)
            }
            Ok(Err(err)) => {
                self.last_diag = Some(format!("{tx:03X}:{ext_addr:02X}: elm-ext-err"));
                Err(TimedElmError::Elm(err))
            }
            Err(_) => {
                self.mark_timeout(true);
                self.last_diag = Some(format!("{tx:03X}:{ext_addr:02X}: timeout"));
                Err(TimedElmError::Timeout)
            }
        }
    }

    async fn exchange_extended_pdu_asym(
        &mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        self.resync().await?;
        let timeout_ms = self.cmd_timeout_ms;
        match with_timeout(
            self.client
                .exchange_extended_isotp_asym(tx, rx, tx_ext, rx_ext, payload),
            delay_ms_chunks(&mut self.delay, timeout_ms),
        )
        .await
        {
            Ok(Ok(v)) => {
                self.last_diag = None;
                Ok(v)
            }
            Ok(Err(err)) => {
                self.last_diag = Some(format!("{tx:03X}:{tx_ext:02X}: elm-ext-err"));
                Err(TimedElmError::Elm(err))
            }
            Err(_) => {
                self.mark_timeout(true);
                self.last_diag = Some(format!("{tx:03X}:{tx_ext:02X}: timeout"));
                Err(TimedElmError::Timeout)
            }
        }
    }

    async fn set_link_config(&mut self, link: LinkConfig) -> Result<(), Self::Error> {
        self.resync().await?;
        let timeout_ms = self.cmd_timeout_ms;
        match with_timeout(
            self.client.set_link_config(link),
            delay_ms_chunks(&mut self.delay, timeout_ms),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(TimedElmError::Elm(err)),
            Err(_) => {
                self.mark_timeout(false);
                Err(TimedElmError::Timeout)
            }
        }
    }

    fn is_no_response_error(&self, err: &Self::Error) -> bool {
        matches!(
            err,
            TimedElmError::Timeout | TimedElmError::Elm(AsyncElm327Error::NoData)
        )
    }
}

/// Parse an `ATH0` ELM327 response and strip any echoed PDU equal to `request`.
pub fn parse_elm327_ath0_without_echo(raw: &str, request: &[u8]) -> Vec<Vec<u8>> {
    parse_elm327_ath0_response(raw)
        .into_iter()
        .filter(|pdu| pdu.as_slice() != request)
        .collect()
}

/// Select the best non-echo `ATH0` reply for `request`:
/// 1. Genuine positive response (`sid + 0x40`)
/// 2. Real NRC matching the requested SID (`0x7F <sid> <nrc != 0x78>`)
/// 3. Any other non-pending NRC (`0x7F <any> <nrc != 0x78>`)
/// 4. First remaining non-echo PDU (if any)
///
/// Returns `None` if no non-echo PDU was present (e.g. adapter echoed only the command).
pub fn select_elm327_ath0_reply(raw: &str, request: &[u8]) -> Option<Vec<u8>> {
    let pdus = parse_elm327_ath0_without_echo(raw, request);
    if pdus.is_empty() {
        return None;
    }
    if let Some(&req_sid) = request.first() {
        let expected_pos = req_sid.wrapping_add(0x40);
        if let Some(pos) = pdus.iter().find(|p| p.first() == Some(&expected_pos)) {
            return Some(pos.clone());
        }
        if let Some(nrc) = pdus
            .iter()
            .find(|p| p.len() >= 3 && p[0] == 0x7F && p[1] == req_sid && p[2] != 0x78)
        {
            return Some(nrc.clone());
        }
    }
    if let Some(nrc) = pdus
        .iter()
        .find(|p| p.len() >= 3 && p[0] == 0x7F && p[2] != 0x78)
    {
        return Some(nrc.clone());
    }
    pdus.into_iter().next()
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

#[cfg(test)]
mod tests {
    use alloc::collections::VecDeque;
    use core::{
        pin::Pin,
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };

    use super::*;

    fn noop_waker() -> Waker {
        unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
            RawWaker::new(ptr, &VTABLE)
        }
        unsafe fn wake_fn(_ptr: *const ()) {}
        unsafe fn drop_fn(_ptr: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = core::pin::pin!(fut);
        for _ in 0..10_000 {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
        panic!("future stalled");
    }

    /// Scripted mock Carista/ELM327 byte stream capturing every transmitted command.
    struct ScriptedCaristaStream {
        rx_buf: VecDeque<u8>,
        cmd_acc: Vec<u8>,
        sent_cmds: Vec<String>,
        responder: fn(&str, usize) -> &'static str,
    }

    impl ScriptedCaristaStream {
        fn new(responder: fn(&str, usize) -> &'static str) -> Self {
            Self {
                rx_buf: VecDeque::new(),
                cmd_acc: Vec::new(),
                sent_cmds: Vec::new(),
                responder,
            }
        }
    }

    impl AsyncByteStream for ScriptedCaristaStream {
        type Error = core::convert::Infallible;

        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Result<usize, Self::Error>> {
            if self.rx_buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(self.rx_buf.len()).min(5);
            for slot in &mut buf[..take] {
                *slot = self.rx_buf.pop_front().unwrap();
            }
            Poll::Ready(Ok(take))
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, Self::Error>> {
            for &b in buf {
                if b == b'\r' {
                    let cmd = String::from_utf8_lossy(&self.cmd_acc).into_owned();
                    self.cmd_acc.clear();
                    let count = self.sent_cmds.iter().filter(|c| c.as_str() == cmd).count();
                    self.sent_cmds.push(cmd.clone());
                    let reply = (self.responder)(&cmd, count);
                    self.rx_buf.extend(reply.as_bytes());
                } else {
                    self.cmd_acc.push(b);
                }
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn real_carista_leaf_ze1_echoed_wire_capture_is_parsed_cleanly() {
        // Real hardware Carista BLE wire capture on Nissan Leaf ZE1 (LBC 0x79B -> 0x7BB, 21 01):
        const REAL_CAPTURE: &str =
            "2101\r01B\r0:6101FFFFF060\r1:0289FFFFF157FF\r2:FFD5081B584650\r3:86293899037A00\r\r>";
        let expected: [u8; 27] = [
            0x61, 0x01, 0xFF, 0xFF, 0xF0, 0x60, 0x02, 0x89, 0xFF, 0xFF, 0xF1, 0x57, 0xFF, 0xFF,
            0xD5, 0x08, 0x1B, 0x58, 0x46, 0x50, 0x86, 0x29, 0x38, 0x99, 0x03, 0x7A, 0x00,
        ];

        assert_eq!(
            select_elm327_ath0_reply(REAL_CAPTURE, &[0x21, 0x01]).as_deref(),
            Some(expected.as_slice())
        );

        let stream = ScriptedCaristaStream::new(|cmd, count| match cmd {
            "ATZ" => "ATZ\r\rELM327 v1.5\r\r>",
            // First ATE0 echoes itself (standard ELM327 behavior right after ATZ); second ATE0 confirms clean OK.
            "ATE0" if count == 0 => "ATE0\rOK\r\r>",
            "ATE0" => "OK\r\r>",
            "2101" => REAL_CAPTURE,
            "2102" => "2102\r\r>", // Echo only -> must become Err(NoData)!
            "1902FF" => "1902FF\r7F1911\r\r>", // Echo + real NRC 0x11 -> must return [0x7F, 0x19, 0x11]!
            _ => "OK\r\r>",
        });

        let mut client = block_on(AsyncElm327Client::init(stream)).unwrap();

        // Verify init sent ATE0 twice because the first ATE0 echoed "ATE0".
        let ate0_count = client
            .stream()
            .sent_cmds
            .iter()
            .filter(|c| c.as_str() == "ATE0")
            .count();
        assert_eq!(ate0_count, 2);

        // 1. Real Carista Leaf ZE1 capture skips echoed "2101" and returns the 27-byte 61 01 PDU!
        let pdu = block_on(client.exchange_pdu(
            CanId::Standard(0x79B),
            Some(CanId::Standard(0x7BB)),
            &[0x21, 0x01],
        ))
        .unwrap();
        assert_eq!(pdu.as_slice(), expected.as_slice());

        // 2. Echo-only reply ("2102\r\r>") MUST return Err(AsyncElm327Error::NoData)!
        let echo_only = block_on(client.exchange_pdu(
            CanId::Standard(0x79B),
            Some(CanId::Standard(0x7BB)),
            &[0x21, 0x02],
        ));
        assert_eq!(echo_only, Err(AsyncElm327Error::NoData));

        // 3. Echo + real NRC ("1902FF\r7F1911\r\r>") skips echo and returns the genuine NRC!
        let nrc = block_on(client.exchange_pdu(
            CanId::Standard(0x79B),
            Some(CanId::Standard(0x7BB)),
            &[0x19, 0x02, 0xFF],
        ))
        .unwrap();
        assert_eq!(nrc, alloc::vec![0x7F, 0x19, 0x11]);
    }

    #[test]
    fn timed_elm_bus_handles_init_echo_resilience_and_command_timeouts() {
        /// Deterministic countdown delay that stays `Poll::Pending` for `pending_polls` polls
        /// before completing, enabling zero-sleep timeout tests in `#![no_std]`.
        struct CountdownDelay {
            pending_polls: usize,
        }

        impl AsyncDelay for CountdownDelay {
            fn delay_us(&mut self, _us: u32) -> impl Future<Output = ()> + '_ {
                let mut rem = self.pending_polls;
                core::future::poll_fn(move |_cx| {
                    if rem == 0 {
                        Poll::Ready(())
                    } else {
                        rem -= 1;
                        Poll::Pending
                    }
                })
            }
        }

        /// Stream that stalls (`Poll::Pending`) on reads when a command is silent,
        /// simulating a hung ELM327 adapter or silent CAN ECU.
        struct StallingElmStream {
            rx_buf: VecDeque<u8>,
            cmd_acc: Vec<u8>,
        }

        impl AsyncByteStream for StallingElmStream {
            type Error = core::convert::Infallible;

            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<Result<usize, Self::Error>> {
                if self.rx_buf.is_empty() {
                    return Poll::Pending;
                }
                let take = buf.len().min(self.rx_buf.len());
                for slot in &mut buf[..take] {
                    *slot = self.rx_buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(take))
            }

            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, Self::Error>> {
                for &b in buf {
                    if b == b'\r' {
                        let cmd = String::from_utf8_lossy(&self.cmd_acc).into_owned();
                        self.cmd_acc.clear();
                        let reply = match cmd.as_str() {
                            "ATZ" => "", // Silent ATZ -> tolerated by TimedElmBus::init!
                            "22121A" => "22121A\r62121A0000\r\r>",
                            "229999" => "", // Silent -> must time out!
                            _ => "OK\r\r>",
                        };
                        self.rx_buf.extend(reply.as_bytes());
                    } else {
                        self.cmd_acc.push(b);
                    }
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        let stream = StallingElmStream {
            rx_buf: VecDeque::new(),
            cmd_acc: Vec::new(),
        };
        let delay = CountdownDelay { pending_polls: 4 };
        let cfg = TimedElmConfig {
            stmin_ms: 0x14,
            cmd_timeout_ms: 500,
            atz_delay_ms: 50,
            init_cmd_timeout_ms: 200,
        };
        let mut bus = block_on(TimedElmBus::init(stream, delay, cfg)).unwrap();

        // Successful echoed reply -> strips echo and clears last_diag
        let ok = block_on(bus.exchange_pdu(
            CanId::Standard(0x797),
            Some(CanId::Standard(0x79A)),
            &[0x22, 0x12, 0x1A],
        ))
        .unwrap();
        assert_eq!(ok, alloc::vec![0x62, 0x12, 0x1A, 0x00, 0x00]);
        assert!(bus.last_diag().is_none());

        // Hung command -> returns Timeout, records last_diag, and classifies as no-response
        let timed_out = block_on(bus.exchange_pdu(
            CanId::Standard(0x797),
            Some(CanId::Standard(0x79A)),
            &[0x22, 0x99, 0x99],
        ));
        assert_eq!(timed_out, Err(TimedElmError::Timeout));
        assert!(bus.is_no_response_error(&TimedElmError::Timeout));
        assert!(bus.needs_resync());
        assert!(bus.last_diag().unwrap_or("").contains("timeout"));

        // Next command resynchronizes cleanly on ATE0 -> OK and succeeds
        let recovered = block_on(bus.exchange_pdu(
            CanId::Standard(0x797),
            Some(CanId::Standard(0x79A)),
            &[0x22, 0x12, 0x1A],
        ))
        .unwrap();
        assert_eq!(recovered, alloc::vec![0x62, 0x12, 0x1A, 0x00, 0x00]);
        assert!(!bus.needs_resync());
    }

    #[test]
    fn timed_elm_bus_discards_late_reply_and_restores_normal_mode_after_ext_timeout() {
        struct CountdownDelay {
            pending_polls: usize,
        }

        impl AsyncDelay for CountdownDelay {
            fn delay_us(&mut self, _us: u32) -> impl Future<Output = ()> + '_ {
                let mut rem = self.pending_polls;
                core::future::poll_fn(move |_cx| {
                    if rem == 0 {
                        Poll::Ready(())
                    } else {
                        rem -= 1;
                        Poll::Pending
                    }
                })
            }
        }

        struct LateReplyAndModeStream {
            rx_buf: VecDeque<u8>,
            cmd_acc: Vec<u8>,
            sent_cmds: Vec<String>,
            ath1_enabled: bool,
            atcaf0_enabled: bool,
            active_header: String,
            dead: bool,
        }

        impl AsyncByteStream for LateReplyAndModeStream {
            type Error = core::convert::Infallible;

            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<Result<usize, Self::Error>> {
                if self.rx_buf.is_empty() {
                    return Poll::Pending;
                }
                let take = buf.len().min(self.rx_buf.len());
                for slot in &mut buf[..take] {
                    *slot = self.rx_buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(take))
            }

            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, Self::Error>> {
                for &b in buf {
                    if b == b'\r' {
                        let cmd = String::from_utf8_lossy(&self.cmd_acc).into_owned();
                        self.cmd_acc.clear();
                        self.sent_cmds.push(cmd.clone());
                        if self.dead {
                            continue;
                        }
                        if let Some(hdr) = cmd.strip_prefix("ATSH") {
                            self.active_header = String::from(hdr);
                            self.rx_buf.extend(b"OK\r\r>");
                            continue;
                        }
                        match cmd.as_str() {
                            "ATH1" => {
                                self.ath1_enabled = true;
                                self.rx_buf.extend(b"OK\r\r>");
                            }
                            "ATH0" => {
                                self.ath1_enabled = false;
                                self.rx_buf.extend(b"OK\r\r>");
                            }
                            "ATCAF0" => {
                                self.atcaf0_enabled = true;
                                self.rx_buf.extend(b"OK\r\r>");
                            }
                            "ATCAF1" => {
                                self.atcaf0_enabled = false;
                                self.rx_buf.extend(b"OK\r\r>");
                            }
                            // Adapter accepts ATSP7 switch internally, but its reply times out
                            // before reaching the client (leaving client's cached link at 11-bit).
                            "ATSP7" => {}
                            // ECU1 (`723`) times out on `1902FF`
                            "1902FF" if self.active_header == "723" => {}
                            // ECU2 (`707`) returns clean empty DTC list only when normal mode is active
                            "1902FF" if self.active_header == "707" => {
                                if self.ath1_enabled || self.atcaf0_enabled {
                                    self.rx_buf.extend(b"727 03 59 02 FF\r\r>");
                                } else {
                                    self.rx_buf.extend(b"5902FF\r\r>");
                                }
                            }
                            // Extended ISO-TP payload hangs after ATH1/ATCAF0/ATCFC0 were sent
                            "4002210100000000" => {}
                            _ => self.rx_buf.extend(b"OK\r\r>"),
                        }
                    } else {
                        self.cmd_acc.push(b);
                    }
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        let stream = LateReplyAndModeStream {
            rx_buf: VecDeque::new(),
            cmd_acc: Vec::new(),
            sent_cmds: Vec::new(),
            ath1_enabled: false,
            atcaf0_enabled: false,
            active_header: String::new(),
            dead: false,
        };
        let mut bus = TimedElmBus::new(
            AsyncElm327Client::new_uninitialized(stream),
            CountdownDelay { pending_polls: 4 },
            500,
        );

        // 1. ECU1 (`723`) times out on `19 02 FF`, then a late DTC reply from ECU1 arrives on the wire.
        let r1 = block_on(bus.exchange_pdu(
            CanId::Standard(0x723),
            Some(CanId::Standard(0x735)),
            &[0x19, 0x02, 0xFF],
        ));
        assert_eq!(r1, Err(TimedElmError::Timeout));
        assert!(bus.needs_resync());
        // Inject ECU1's late reply containing C1A16 AFTER the timeout fired.
        bus.stream_mut().rx_buf.extend(b"5902FF5A160009\r\r>");

        // 2. ECU2 (`707`) MUST NOT receive ECU1's late DTCs; resync discards the late reply first!
        let r2 = block_on(bus.exchange_pdu(
            CanId::Standard(0x707),
            Some(CanId::Standard(0x727)),
            &[0x19, 0x02, 0xFF],
        ))
        .unwrap();
        assert_eq!(r2, alloc::vec![0x59, 0x02, 0xFF]);

        // 3. Extended-addressing exchange times out AFTER ATH1 + ATCAF0 + ATCFC0 were sent.
        let r3 = block_on(bus.exchange_extended_pdu(0x750, 0x758, 0x40, &[0x21, 0x01]));
        assert_eq!(r3, Err(TimedElmError::Timeout));
        assert!(bus.stream().ath1_enabled);
        assert!(bus.stream().atcaf0_enabled);

        // 4. Subsequent normal exchange MUST restore ATH0 + ATCAF1 + ATCFC1 before querying ECU2!
        let r4 = block_on(bus.exchange_pdu(
            CanId::Standard(0x707),
            Some(CanId::Standard(0x727)),
            &[0x19, 0x02, 0xFF],
        ))
        .unwrap();
        assert!(!bus.stream().ath1_enabled);
        assert!(!bus.stream().atcaf0_enabled);
        assert_eq!(r4, alloc::vec![0x59, 0x02, 0xFF]);

        // 5. Timed-out 29-bit switch (`ATSP7`) must restore 11-bit (`ATSP6`) before next 11-bit exchange.
        let before_29_len = bus.stream().sent_cmds.len();
        let r_29 = block_on(bus.exchange_pdu(
            CanId::Extended(0x18DA_F110),
            Some(CanId::Extended(0x18DA_10F1)),
            &[0x19, 0x02, 0xFF],
        ));
        assert_eq!(r_29, Err(TimedElmError::Timeout));
        assert!(
            bus.stream().sent_cmds[before_29_len..]
                .iter()
                .any(|c| c == "ATSP7"),
            "expected ATSP7 to be sent before 29-bit timeout"
        );
        let after_29_len = bus.stream().sent_cmds.len();
        let r_11 = block_on(bus.exchange_pdu(
            CanId::Standard(0x707),
            Some(CanId::Standard(0x727)),
            &[0x19, 0x02, 0xFF],
        ))
        .unwrap();
        assert_eq!(r_11, alloc::vec![0x59, 0x02, 0xFF]);
        assert!(
            bus.stream().sent_cmds[after_29_len..]
                .iter()
                .any(|c| c == "ATSP6"),
            "expected ATSP6 to be restored after timed-out ATSP7 switch: {:?}",
            &bus.stream().sent_cmds[after_29_len..]
        );

        // 6. If adapter dies and resync fails after a timeout, error is ResyncFailed (fatal!).
        let r5 = block_on(bus.exchange_pdu(
            CanId::Standard(0x723),
            Some(CanId::Standard(0x735)),
            &[0x19, 0x02, 0xFF],
        ));
        assert_eq!(r5, Err(TimedElmError::Timeout));
        bus.stream_mut().dead = true;
        let r6 = block_on(bus.exchange_pdu(
            CanId::Standard(0x707),
            Some(CanId::Standard(0x727)),
            &[0x19, 0x02, 0xFF],
        ));
        assert_eq!(r6, Err(TimedElmError::ResyncFailed));
        assert!(!bus.is_no_response_error(&TimedElmError::ResyncFailed));
    }

    #[test]
    fn timed_elm_bus_init_rejects_failed_or_timed_out_mandatory_protocol_setup() {
        struct CountdownDelay {
            pending_polls: usize,
        }

        impl AsyncDelay for CountdownDelay {
            fn delay_us(&mut self, _us: u32) -> impl Future<Output = ()> + '_ {
                let mut rem = self.pending_polls;
                core::future::poll_fn(move |_cx| {
                    if rem == 0 {
                        Poll::Ready(())
                    } else {
                        rem -= 1;
                        Poll::Pending
                    }
                })
            }
        }

        struct BadInitStream {
            rx_buf: VecDeque<u8>,
            cmd_acc: Vec<u8>,
            atsp6_reply: &'static str,
        }

        impl AsyncByteStream for BadInitStream {
            type Error = core::convert::Infallible;

            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<Result<usize, Self::Error>> {
                if self.rx_buf.is_empty() {
                    return Poll::Pending;
                }
                let take = buf.len().min(self.rx_buf.len());
                for slot in &mut buf[..take] {
                    *slot = self.rx_buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(take))
            }

            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, Self::Error>> {
                for &b in buf {
                    if b == b'\r' {
                        let cmd = String::from_utf8_lossy(&self.cmd_acc).into_owned();
                        self.cmd_acc.clear();
                        let reply = match cmd.as_str() {
                            "ATSP6" => self.atsp6_reply,
                            _ => "OK\r\r>",
                        };
                        self.rx_buf.extend(reply.as_bytes());
                    } else {
                        self.cmd_acc.push(b);
                    }
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
        }

        // Case 1: ATSP6 returns `?` -> init MUST fail with CommandRejected (not accept `>`)
        let rejected = block_on(TimedElmBus::init(
            BadInitStream {
                rx_buf: VecDeque::new(),
                cmd_acc: Vec::new(),
                atsp6_reply: "?\r\r>",
            },
            CountdownDelay { pending_polls: 3 },
            TimedElmConfig::default(),
        ));
        assert!(matches!(
            rejected,
            Err(TimedElmError::Elm(AsyncElm327Error::CommandRejected { ref cmd, .. }))
                if cmd == "ATSP6"
        ));

        // Case 2: ATSP6 times out -> init MUST fail with Timeout
        let timed_out = block_on(TimedElmBus::init(
            BadInitStream {
                rx_buf: VecDeque::new(),
                cmd_acc: Vec::new(),
                atsp6_reply: "",
            },
            CountdownDelay { pending_polls: 3 },
            TimedElmConfig::default(),
        ));
        assert!(matches!(timed_out, Err(TimedElmError::Timeout)));
    }
}
