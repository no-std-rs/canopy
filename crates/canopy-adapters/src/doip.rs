//! ISO 13400-2 DoIP (Diagnostics over Internet Protocol) `#![no_std]` codec,
//! virtual gateway router, `#![no_std]` async client (`AsyncDoipClient`),
//! virtual async stream (`AsyncVirtualDoipStream`), and optional `std` TCP server/client.

use alloc::{collections::VecDeque, vec, vec::Vec};
use canopy_emu::VehicleEmulator;
use canopy_proto::{
    AsyncByteStream, AsyncDelay, AsyncDiagnosticBus, AsyncIoError, CanId, NoopDelay,
    is_response_pending, with_timeout,
};
use core::{
    pin::Pin,
    task::{Context, Poll},
};

pub const DOIP_PROTOCOL_VERSION: u8 = 0x02;
pub const DOIP_INVERSE_VERSION: u8 = 0xFD;
/// Default safety cap on a single DoIP payload length to prevent unbounded allocation.
pub const DEFAULT_MAX_DOIP_PAYLOAD_BYTES: usize = 65_536;
/// Maximum consecutive UDS `0x7F <sid> 0x78` (ResponsePending) messages skipped per exchange.
const MAX_DOIP_PENDING_RESPONSES: u8 = 16;

/// Standard ISO 13400-2 DoIP payload types.
pub mod payload_type {
    pub const GENERIC_NACK: u16 = 0x0000;
    pub const VEHICLE_ID_REQUEST: u16 = 0x0001;
    pub const VEHICLE_ID_REQUEST_EID: u16 = 0x0002;
    pub const VEHICLE_ID_REQUEST_VIN: u16 = 0x0003;
    pub const VEHICLE_ANNOUNCEMENT: u16 = 0x0004;
    pub const ROUTING_ACTIVATION_REQUEST: u16 = 0x0005;
    pub const ROUTING_ACTIVATION_RESPONSE: u16 = 0x0006;
    pub const ALIVE_CHECK_REQUEST: u16 = 0x0007;
    pub const ALIVE_CHECK_RESPONSE: u16 = 0x0008;
    pub const DIAGNOSTIC_MESSAGE: u16 = 0x8001;
    pub const DIAGNOSTIC_MESSAGE_POS_ACK: u16 = 0x8002;
    pub const DIAGNOSTIC_MESSAGE_NEG_ACK: u16 = 0x8003;
}

/// Decoded ISO 13400-2 DoIP message frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoipFrame {
    pub payload_type: u16,
    pub payload: Vec<u8>,
}

impl DoipFrame {
    pub fn new(payload_type: u16, payload: Vec<u8>) -> Self {
        Self {
            payload_type,
            payload,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.payload.len());
        out.push(DOIP_PROTOCOL_VERSION);
        out.push(DOIP_INVERSE_VERSION);
        out.extend_from_slice(&self.payload_type.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        if buf.len() < 8 {
            return None;
        }
        if (buf[0] ^ buf[1]) != 0xFF {
            return None;
        }
        let ptype = u16::from_be_bytes([buf[2], buf[3]]);
        let plen = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
        if buf.len() < 8 + plen {
            return None;
        }
        Some((
            Self {
                payload_type: ptype,
                payload: buf[8..8 + plen].to_vec(),
            },
            8 + plen,
        ))
    }
}

/// Stateful `#![no_std]` ISO 13400-2 DoIP gateway backed by a `VehicleEmulator`.
pub struct VirtualDoipGateway {
    pub vehicle: VehicleEmulator,
    pub gateway_logical_addr: u16,
    pub tester_logical_addr: Option<u16>,
    pub routing_active: bool,
}

impl VirtualDoipGateway {
    pub fn new(vehicle: VehicleEmulator) -> Self {
        Self {
            vehicle,
            gateway_logical_addr: 0x1000,
            tester_logical_addr: None,
            routing_active: false,
        }
    }

    /// Map a 16-bit DoIP target logical address to an emulated CAN ID.
    ///
    /// Supports:
    /// - `0xE400` / `0x1FFF` / `0x07DF`: functional OBD/UDS broadcast
    /// - `0x0600..=0x07EF`: direct 11-bit CAN ID
    /// - `0x1600..=0x17EF`: JLR/Volvo/VAG `0x1000 | can_id` convention (e.g. `0x17E0` -> `0x7E0`, `0x1726` -> `0x726`)
    /// - `0x1000`: primary gateway / ECM (`ecus[0]`)
    fn map_target_addr(&self, dst: u16) -> CanId {
        if matches!(dst, 0xE400 | 0x1FFF | 0x07DF) {
            return if self.vehicle.default_link.protocol
                == canopy_proto::LinkProtocol::Iso15765Can29
            {
                CanId::OBD_FUNCTIONAL_29
            } else {
                CanId::OBD_FUNCTIONAL_11
            };
        }
        if (0x0600..=0x07EF).contains(&dst) {
            return CanId::Standard(dst);
        }
        if (0x1600..=0x17EF).contains(&dst) {
            return CanId::Standard(dst & 0x0FFF);
        }
        self.vehicle
            .ecus
            .first()
            .map(|e| e.cfg.request_id)
            .unwrap_or(CanId::Standard(0x7E0))
    }

    /// Process one incoming DoIP frame and return zero or more outgoing DoIP frames.
    pub fn handle_frame(&mut self, frame: &DoipFrame) -> Vec<DoipFrame> {
        match frame.payload_type {
            payload_type::VEHICLE_ID_REQUEST
            | payload_type::VEHICLE_ID_REQUEST_EID
            | payload_type::VEHICLE_ID_REQUEST_VIN => {
                let mut payload = Vec::with_capacity(33);
                let mut vin = [b'0'; 17];
                let src = self.vehicle.vin.as_bytes();
                let n = src.len().min(17);
                vin[..n].copy_from_slice(&src[..n]);
                payload.extend_from_slice(&vin);
                payload.extend_from_slice(&self.gateway_logical_addr.to_be_bytes());
                payload.extend_from_slice(&[0xCA, 0x40, 0x00, 0x00, 0x00, 0x01]); // EID (6B)
                payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01]); // GID (6B)
                payload.push(0x00); // Further action required = none
                payload.push(0x00); // VIN/GID sync status = synchronized
                vec![DoipFrame::new(payload_type::VEHICLE_ANNOUNCEMENT, payload)]
            }
            payload_type::ROUTING_ACTIVATION_REQUEST => {
                if frame.payload.len() < 7 {
                    return vec![DoipFrame::new(payload_type::GENERIC_NACK, vec![0x02])];
                }
                let tester = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
                self.tester_logical_addr = Some(tester);
                self.routing_active = true;
                let mut resp = Vec::with_capacity(9);
                resp.extend_from_slice(&tester.to_be_bytes());
                resp.extend_from_slice(&self.gateway_logical_addr.to_be_bytes());
                resp.push(0x10); // 0x10 = Routing successfully activated
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                vec![DoipFrame::new(
                    payload_type::ROUTING_ACTIVATION_RESPONSE,
                    resp,
                )]
            }
            payload_type::ALIVE_CHECK_REQUEST => {
                let tester = self.tester_logical_addr.unwrap_or(0x0E80);
                vec![DoipFrame::new(
                    payload_type::ALIVE_CHECK_RESPONSE,
                    tester.to_be_bytes().to_vec(),
                )]
            }
            payload_type::DIAGNOSTIC_MESSAGE => {
                if frame.payload.len() < 5 {
                    return vec![DoipFrame::new(payload_type::GENERIC_NACK, vec![0x02])];
                }
                let src = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
                let dst = u16::from_be_bytes([frame.payload[2], frame.payload[3]]);
                let uds = &frame.payload[4..];
                if !self.routing_active {
                    let mut nack = Vec::with_capacity(5);
                    nack.extend_from_slice(&dst.to_be_bytes());
                    nack.extend_from_slice(&src.to_be_bytes());
                    nack.push(0x02); // Invalid source address / routing not active
                    return vec![DoipFrame::new(
                        payload_type::DIAGNOSTIC_MESSAGE_NEG_ACK,
                        nack,
                    )];
                }

                let mut out = Vec::new();
                // 1. Positive ACK (`0x8002`)
                let mut ack = Vec::with_capacity(5);
                ack.extend_from_slice(&dst.to_be_bytes());
                ack.extend_from_slice(&src.to_be_bytes());
                ack.push(0x00); // ACK code = 0x00
                out.push(DoipFrame::new(
                    payload_type::DIAGNOSTIC_MESSAGE_POS_ACK,
                    ack,
                ));

                // 2. Route UDS payload into VehicleEmulator and emit `0x8001` replies
                let can_target = self.map_target_addr(dst);
                let replies = self.vehicle.exchange_pdu(can_target, uds);
                for r in replies {
                    let mut msg = Vec::with_capacity(4 + r.payload.len());
                    msg.extend_from_slice(&dst.to_be_bytes());
                    msg.extend_from_slice(&src.to_be_bytes());
                    msg.extend_from_slice(&r.payload);
                    out.push(DoipFrame::new(payload_type::DIAGNOSTIC_MESSAGE, msg));
                }
                out
            }
            _ => vec![DoipFrame::new(payload_type::GENERIC_NACK, vec![0x01])],
        }
    }
}

/// Errors returned by [`AsyncDoipClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncDoipError<E> {
    /// Underlying [`AsyncByteStream`] transport error.
    Stream(E),
    /// Stream closed before a full DoIP header/payload arrived.
    UnexpectedEof,
    /// Protocol version and inverse protocol version bytes did not XOR to `0xFF`.
    InvalidHeader { version: u8, inverse: u8 },
    /// Incoming DoIP payload length exceeded the configured safety limit.
    PayloadTooLarge { len: usize, limit: usize },
    /// Gateway rejected routing activation (`response_code != 0x10`).
    RoutingActivationRejected { code: u8 },
    /// Gateway returned a Generic DoIP NACK (`0x0000`).
    GenericNack(u8),
    /// Gateway returned a Diagnostic Message Negative ACK (`0x8003`).
    DiagnosticNack(u8),
    /// Received an unexpected DoIP payload type.
    UnexpectedPayloadType(u16),
    /// Diagnostic message (`0x8001`) lacked the mandatory 4-byte `SA || TA` address header.
    MalformedDiagnosticMessage,
    /// Too many consecutive UDS `0x7F <sid> 0x78` (`ResponsePending`) replies.
    TooManyPendingResponses,
    /// No diagnostic response received.
    NoResponse,
}

impl<E> From<AsyncIoError<E>> for AsyncDoipError<E> {
    fn from(err: AsyncIoError<E>) -> Self {
        match err {
            AsyncIoError::Transport(e) => Self::Stream(e),
            AsyncIoError::UnexpectedEof => Self::UnexpectedEof,
        }
    }
}

/// Returns `true` if `addr` is an ISO 13400-2 functional group logical address
/// (`0xE400..=0xEFFF`) or legacy CAN functional broadcast alias (`0x1FFF` / `0x07DF`).
const fn is_functional_doip_addr(addr: u16) -> bool {
    matches!(addr, 0xE400..=0xEFFF | 0x1FFF | 0x07DF)
}

struct DoipIo<S> {
    stream: S,
    tester_addr: u16,
    max_payload_bytes: usize,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_off: usize,
}

impl<S: AsyncByteStream + Unpin> DoipIo<S> {
    /// Drain any previously queued outbound DoIP frame bytes and flush the stream.
    ///
    /// Cancellation-safe: if a future is dropped partway through writing (e.g. a response
    /// timeout firing while a backpressured `ALIVE_CHECK_RESPONSE` is in flight), `tx_buf`
    /// and `tx_off` retain the remaining bytes so the next call completes the frame cleanly
    /// without corrupting DoIP stream framing.
    async fn flush_pending_tx(&mut self) -> Result<(), AsyncDoipError<S::Error>> {
        while self.tx_off < self.tx_buf.len() {
            let n = self
                .stream
                .write(&self.tx_buf[self.tx_off..])
                .await
                .map_err(AsyncDoipError::Stream)?;
            if n == 0 {
                return Err(AsyncDoipError::UnexpectedEof);
            }
            self.tx_off += n;
        }
        if !self.tx_buf.is_empty() {
            self.stream.flush().await.map_err(AsyncDoipError::Stream)?;
            self.tx_buf.clear();
            self.tx_off = 0;
        }
        Ok(())
    }

    async fn send_frame(&mut self, frame: &DoipFrame) -> Result<(), AsyncDoipError<S::Error>> {
        self.flush_pending_tx().await?;
        self.tx_buf = frame.encode();
        self.tx_off = 0;
        self.flush_pending_tx().await
    }

    /// Cancellation-safe ISO 13400-2 frame reader backed by `self.rx_buf`.
    ///
    /// Dropping this future (e.g. via [`with_timeout`]) never discards already-received bytes.
    async fn recv_frame(&mut self) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
        let mut tmp = [0u8; 256];
        loop {
            if self.rx_buf.len() >= 8 {
                if (self.rx_buf[0] ^ self.rx_buf[1]) != 0xFF {
                    let (version, inverse) = (self.rx_buf[0], self.rx_buf[1]);
                    self.rx_buf.clear();
                    return Err(AsyncDoipError::InvalidHeader { version, inverse });
                }
                let ptype = u16::from_be_bytes([self.rx_buf[2], self.rx_buf[3]]);
                let plen = u32::from_be_bytes([
                    self.rx_buf[4],
                    self.rx_buf[5],
                    self.rx_buf[6],
                    self.rx_buf[7],
                ]) as usize;
                if plen > self.max_payload_bytes {
                    self.rx_buf.clear();
                    return Err(AsyncDoipError::PayloadTooLarge {
                        len: plen,
                        limit: self.max_payload_bytes,
                    });
                }
                if self.rx_buf.len() >= 8 + plen {
                    let payload = self.rx_buf[8..8 + plen].to_vec();
                    self.rx_buf.drain(..8 + plen);
                    return Ok(DoipFrame::new(ptype, payload));
                }
            }

            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(AsyncDoipError::Stream)?;
            if n == 0 {
                return Err(AsyncDoipError::UnexpectedEof);
            }
            self.rx_buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn recv_frame_handling_alive_check(
        &mut self,
    ) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
        self.flush_pending_tx().await?;
        loop {
            let frame = self.recv_frame().await?;
            if frame.payload_type == payload_type::ALIVE_CHECK_REQUEST {
                let rsp = DoipFrame::new(
                    payload_type::ALIVE_CHECK_RESPONSE,
                    self.tester_addr.to_be_bytes().to_vec(),
                );
                self.send_frame(&rsp).await?;
                continue;
            }
            return Ok(frame);
        }
    }

    async fn await_diagnostic_ack(
        &mut self,
        target_addr: u16,
    ) -> Result<(), AsyncDoipError<S::Error>> {
        loop {
            let ack = self.recv_frame_handling_alive_check().await?;
            match ack.payload_type {
                payload_type::DIAGNOSTIC_MESSAGE_POS_ACK => {
                    if ack.payload.len() >= 4 {
                        let ack_sa = u16::from_be_bytes([ack.payload[0], ack.payload[1]]);
                        let ack_ta = u16::from_be_bytes([ack.payload[2], ack.payload[3]]);
                        if ack_sa != target_addr || ack_ta != self.tester_addr {
                            continue;
                        }
                    }
                    return Ok(());
                }
                // Drain late secondary ECU responses left over from an earlier functional broadcast.
                payload_type::DIAGNOSTIC_MESSAGE => continue,
                payload_type::DIAGNOSTIC_MESSAGE_NEG_ACK => {
                    if ack.payload.len() >= 4 {
                        let ack_sa = u16::from_be_bytes([ack.payload[0], ack.payload[1]]);
                        let ack_ta = u16::from_be_bytes([ack.payload[2], ack.payload[3]]);
                        if ack_sa != target_addr || ack_ta != self.tester_addr {
                            continue;
                        }
                    }
                    let code = ack.payload.get(4).copied().unwrap_or(0xFF);
                    return Err(AsyncDoipError::DiagnosticNack(code));
                }
                payload_type::GENERIC_NACK => {
                    let code = ack.payload.first().copied().unwrap_or(0xFF);
                    return Err(AsyncDoipError::GenericNack(code));
                }
                other => return Err(AsyncDoipError::UnexpectedPayloadType(other)),
            }
        }
    }

    async fn await_diagnostic_reply(
        &mut self,
        target_addr: u16,
        req_sid: Option<u8>,
    ) -> Result<Vec<u8>, AsyncDoipError<S::Error>> {
        let functional = is_functional_doip_addr(target_addr);
        let mut pending_seen: u8 = 0;
        loop {
            let resp = self.recv_frame_handling_alive_check().await?;
            match resp.payload_type {
                payload_type::DIAGNOSTIC_MESSAGE => {
                    if resp.payload.len() < 4 {
                        return Err(AsyncDoipError::MalformedDiagnosticMessage);
                    }
                    let resp_sa = u16::from_be_bytes([resp.payload[0], resp.payload[1]]);
                    let resp_ta = u16::from_be_bytes([resp.payload[2], resp.payload[3]]);
                    // Always require replies addressed to our tester logical address; for physical
                    // requests also require `SA == target_addr` so delayed replies from another ECU
                    // (e.g. a prior functional broadcast) are never misattributed to `target_addr`.
                    if resp_ta != self.tester_addr || (!functional && resp_sa != target_addr) {
                        continue;
                    }
                    let reply = &resp.payload[4..];
                    if req_sid.is_some_and(|sid| is_response_pending(reply) && reply[1] == sid) {
                        pending_seen = pending_seen.saturating_add(1);
                        if pending_seen > MAX_DOIP_PENDING_RESPONSES {
                            return Err(AsyncDoipError::TooManyPendingResponses);
                        }
                        continue;
                    }
                    return Ok(reply.to_vec());
                }
                payload_type::DIAGNOSTIC_MESSAGE_NEG_ACK => {
                    if resp.payload.len() >= 4 {
                        let ack_sa = u16::from_be_bytes([resp.payload[0], resp.payload[1]]);
                        let ack_ta = u16::from_be_bytes([resp.payload[2], resp.payload[3]]);
                        if ack_sa != target_addr || ack_ta != self.tester_addr {
                            continue;
                        }
                    }
                    let code = resp.payload.get(4).copied().unwrap_or(0xFF);
                    return Err(AsyncDoipError::DiagnosticNack(code));
                }
                payload_type::GENERIC_NACK => {
                    let code = resp.payload.first().copied().unwrap_or(0xFF);
                    return Err(AsyncDoipError::GenericNack(code));
                }
                other => return Err(AsyncDoipError::UnexpectedPayloadType(other)),
            }
        }
    }
}

/// Pure `#![no_std]` async ISO 13400-2 DoIP client over any [`AsyncByteStream`].
///
/// Implements [`AsyncDiagnosticBus`] so all CANopy async scanners, garage pollers,
/// and comfort workflows run natively over DoIP with zero `std` and zero runtime lock-in.
///
/// Supply a runtime-independent [`AsyncDelay`] via [`Self::with_delay`] and
/// [`Self::with_response_timeout_us`] to bound diagnostic response waits (returning
/// [`AsyncDoipError::NoResponse`] when an ACKed target ECU does not reply).
pub struct AsyncDoipClient<S, D = NoopDelay> {
    io: DoipIo<S>,
    delay: D,
    gateway_addr: Option<u16>,
    routing_active: bool,
    logical_addr_offset: u16,
    response_timeout_us: Option<u32>,
}

impl<S> AsyncDoipClient<S, NoopDelay> {
    /// Create a new unactivated DoIP client wrapping `stream` with tester logical address
    /// `tester_addr` (ISO 13400-2 standard external test equipment range: `0x0E00..=0x0EFF`,
    /// commonly `0x0E80`).
    pub const fn new(stream: S, tester_addr: u16) -> Self {
        Self::with_delay(stream, NoopDelay, tester_addr)
    }
}

impl<S, D> AsyncDoipClient<S, D> {
    /// Create a new unactivated DoIP client with a custom runtime-independent [`AsyncDelay`]
    /// for bounded diagnostic response waits via [`Self::with_response_timeout_us`].
    pub const fn with_delay(stream: S, delay: D, tester_addr: u16) -> Self {
        Self {
            io: DoipIo {
                stream,
                tester_addr,
                max_payload_bytes: DEFAULT_MAX_DOIP_PAYLOAD_BYTES,
                rx_buf: Vec::new(),
                tx_buf: Vec::new(),
                tx_off: 0,
            },
            delay,
            gateway_addr: None,
            routing_active: false,
            logical_addr_offset: 0x0000,
            response_timeout_us: None,
        }
    }

    /// Optional bitmask ORed with 11-bit CAN IDs when mapping [`CanId::Standard`] in
    /// [`AsyncDiagnosticBus::exchange_pdu`] (e.g. `0x1000` for JLR/Volvo/VAG `0x1726` addressing).
    pub const fn with_logical_addr_offset(mut self, offset: u16) -> Self {
        self.logical_addr_offset = offset;
        self
    }

    /// Configure the maximum accepted DoIP frame payload size in bytes.
    pub fn with_max_payload_bytes(mut self, limit: usize) -> Self {
        self.io.max_payload_bytes = limit.max(64);
        self
    }

    /// Configure an optional per-exchange response timeout in microseconds (enforced via `delay`).
    ///
    /// When set, if a gateway ACKs a diagnostic request (or fails to respond) within `timeout_us`,
    /// [`Self::exchange_uds`] returns `Err(AsyncDoipError::NoResponse)` without losing stream sync.
    pub const fn with_response_timeout_us(mut self, timeout_us: Option<u32>) -> Self {
        self.response_timeout_us = timeout_us;
        self
    }

    pub const fn tester_addr(&self) -> u16 {
        self.io.tester_addr
    }

    pub const fn gateway_addr(&self) -> Option<u16> {
        self.gateway_addr
    }

    pub const fn is_routing_active(&self) -> bool {
        self.routing_active
    }

    pub const fn response_timeout_us(&self) -> Option<u32> {
        self.response_timeout_us
    }

    pub fn stream(&self) -> &S {
        &self.io.stream
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.io.stream
    }

    pub fn delay(&self) -> &D {
        &self.delay
    }

    pub fn delay_mut(&mut self) -> &mut D {
        &mut self.delay
    }

    pub fn into_inner(self) -> S {
        self.io.stream
    }

    fn map_can_id_to_logical(&self, tx: CanId) -> u16 {
        match tx {
            CanId::Standard(0x7DF) => 0xE400,
            CanId::Standard(id) => self.logical_addr_offset | id,
            CanId::Extended(id) if id == CanId::OBD_FUNCTIONAL_29.raw() => 0xE400,
            CanId::Extended(id) if (id & 0x00FF_0000) == 0x00DA_0000 => ((id >> 8) & 0xFF) as u16,
            CanId::Extended(id) => (id & 0xFFFF) as u16,
        }
    }
}

impl<S: AsyncByteStream + Unpin> AsyncDoipClient<S, NoopDelay> {
    /// Wrap `stream` and immediately perform ISO 13400-2 routing activation (`0x0005` -> `0x0006`).
    pub async fn connect_and_activate(
        stream: S,
        tester_addr: u16,
    ) -> Result<Self, AsyncDoipError<S::Error>> {
        let mut client = Self::new(stream, tester_addr);
        client.activate_routing().await?;
        Ok(client)
    }
}

impl<S: AsyncByteStream + Unpin, D: AsyncDelay> AsyncDoipClient<S, D> {
    /// Send one encoded ISO 13400-2 [`DoipFrame`] and flush the stream.
    pub async fn send_frame(&mut self, frame: &DoipFrame) -> Result<(), AsyncDoipError<S::Error>> {
        self.io.send_frame(frame).await
    }

    /// Receive one complete ISO 13400-2 [`DoipFrame`] (cancellation-safe across 1-byte fragmentation).
    pub async fn recv_frame(&mut self) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
        self.io.recv_frame().await
    }

    /// Send a DoIP Vehicle Identification Request (`0x0001`) and return the announcement frame.
    pub async fn identify_vehicle(&mut self) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
        self.io
            .send_frame(&DoipFrame::new(
                payload_type::VEHICLE_ID_REQUEST,
                Vec::new(),
            ))
            .await?;
        let resp = self.io.recv_frame_handling_alive_check().await?;
        match resp.payload_type {
            payload_type::VEHICLE_ANNOUNCEMENT => Ok(resp),
            payload_type::GENERIC_NACK => Err(AsyncDoipError::GenericNack(
                resp.payload.first().copied().unwrap_or(0),
            )),
            other => Err(AsyncDoipError::UnexpectedPayloadType(other)),
        }
    }

    /// Perform ISO 13400-2 Routing Activation (`0x0005` -> `0x0006`) and verify response code `0x10`.
    pub async fn activate_routing(&mut self) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
        let mut payload = Vec::with_capacity(7);
        payload.extend_from_slice(&self.io.tester_addr.to_be_bytes());
        payload.push(0x00); // Default activation type
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Reserved ISO bytes
        self.io
            .send_frame(&DoipFrame::new(
                payload_type::ROUTING_ACTIVATION_REQUEST,
                payload,
            ))
            .await?;

        let resp = self.io.recv_frame_handling_alive_check().await?;
        match resp.payload_type {
            payload_type::ROUTING_ACTIVATION_RESPONSE => {
                let code = resp.payload.get(4).copied().unwrap_or(0xFF);
                if code != 0x10 {
                    self.routing_active = false;
                    return Err(AsyncDoipError::RoutingActivationRejected { code });
                }
                if resp.payload.len() >= 4 {
                    self.gateway_addr =
                        Some(u16::from_be_bytes([resp.payload[2], resp.payload[3]]));
                }
                self.routing_active = true;
                Ok(resp)
            }
            payload_type::GENERIC_NACK => Err(AsyncDoipError::GenericNack(
                resp.payload.first().copied().unwrap_or(0),
            )),
            other => Err(AsyncDoipError::UnexpectedPayloadType(other)),
        }
    }

    /// Send one UDS/OBD-II PDU wrapped in a DoIP `DIAGNOSTIC_MESSAGE` (`0x8001`), verify the
    /// gateway's `DIAGNOSTIC_MESSAGE_POS_ACK` (`0x8002`), validate reply logical addresses
    /// (`TA == tester_addr`, and `SA == target_addr` for physical requests), skip any intermediate
    /// UDS `0x7F <sid> 0x78` (`ResponsePending`) frames, and return the target ECU's UDS reply.
    ///
    /// When [`Self::with_response_timeout_us`] is configured, waiting for ACK + diagnostic reply
    /// is bounded by a single runtime-independent deadline returning `Err(AsyncDoipError::NoResponse)`.
    pub async fn exchange_uds(
        &mut self,
        target_addr: u16,
        uds: &[u8],
    ) -> Result<Vec<u8>, AsyncDoipError<S::Error>> {
        let mut payload = Vec::with_capacity(4 + uds.len());
        payload.extend_from_slice(&self.io.tester_addr.to_be_bytes());
        payload.extend_from_slice(&target_addr.to_be_bytes());
        payload.extend_from_slice(uds);
        self.io
            .send_frame(&DoipFrame::new(payload_type::DIAGNOSTIC_MESSAGE, payload))
            .await?;

        let req_sid = uds.first().copied();
        let io = &mut self.io;
        let delay = &mut self.delay;
        let wait_exchange = async {
            io.await_diagnostic_ack(target_addr).await?;
            io.await_diagnostic_reply(target_addr, req_sid).await
        };

        if let Some(us) = self.response_timeout_us {
            match with_timeout(wait_exchange, delay.delay_us(us)).await {
                Ok(res) => res,
                Err(_) => Err(AsyncDoipError::NoResponse),
            }
        } else {
            wait_exchange.await
        }
    }
}

impl<S: AsyncByteStream + Unpin, D: AsyncDelay> AsyncDiagnosticBus for AsyncDoipClient<S, D> {
    type Error = AsyncDoipError<S::Error>;

    async fn exchange_pdu(
        &mut self,
        tx: CanId,
        _rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        if !self.routing_active {
            self.activate_routing().await?;
        }
        let target_addr = self.map_can_id_to_logical(tx);
        self.exchange_uds(target_addr, payload).await
    }

    fn is_no_response_error(&self, err: &Self::Error) -> bool {
        matches!(
            err,
            AsyncDoipError::NoResponse | AsyncDoipError::DiagnosticNack(_)
        )
    }
}

/// `#![no_std]` in-memory [`AsyncByteStream`] backed by [`VirtualDoipGateway`].
///
/// Supports configurable chunk fragmentation and `Poll::Pending` injection so [`AsyncDoipClient`]
/// and any [`AsyncDiagnosticBus`] consumer can be end-to-end tested with zero sockets or OS runtime.
pub struct AsyncVirtualDoipStream {
    gateway: VirtualDoipGateway,
    in_buf: Vec<u8>,
    out_buf: VecDeque<u8>,
    max_read_chunk: usize,
    max_write_chunk: usize,
    pending_per_io: usize,
    pending_remaining: usize,
    pending_yields: usize,
    frames_handled: usize,
}

impl AsyncVirtualDoipStream {
    pub fn new(gateway: VirtualDoipGateway) -> Self {
        Self {
            gateway,
            in_buf: Vec::with_capacity(256),
            out_buf: VecDeque::with_capacity(256),
            max_read_chunk: usize::MAX,
            max_write_chunk: usize::MAX,
            pending_per_io: 0,
            pending_remaining: 0,
            pending_yields: 0,
            frames_handled: 0,
        }
    }

    /// Cap bytes returned per `poll_read` call (e.g. `1` or `3` for fragmented-stream tests).
    pub fn with_max_read_chunk(mut self, max_bytes: usize) -> Self {
        self.max_read_chunk = max_bytes.max(1);
        self
    }

    /// Cap bytes accepted per `poll_write` call (for partial-write tests).
    pub fn with_max_write_chunk(mut self, max_bytes: usize) -> Self {
        self.max_write_chunk = max_bytes.max(1);
        self
    }

    /// Inject `n` `Poll::Pending` yields (waking `cx.waker()`) before each I/O completes.
    pub fn with_pending_per_io(mut self, n: usize) -> Self {
        self.pending_per_io = n;
        self.pending_remaining = n;
        self
    }

    pub fn gateway(&self) -> &VirtualDoipGateway {
        &self.gateway
    }

    pub fn gateway_mut(&mut self) -> &mut VirtualDoipGateway {
        &mut self.gateway
    }

    pub fn pending_yields(&self) -> usize {
        self.pending_yields
    }

    pub fn frames_handled(&self) -> usize {
        self.frames_handled
    }
}

impl AsyncByteStream for AsyncVirtualDoipStream {
    type Error = core::convert::Infallible;

    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        if self.pending_remaining > 0 {
            self.pending_remaining -= 1;
            self.pending_yields += 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending_remaining = self.pending_per_io;
        if self.out_buf.is_empty() {
            self.pending_yields += 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let take = buf.len().min(self.max_read_chunk).min(self.out_buf.len());
        for slot in &mut buf[..take] {
            *slot = self.out_buf.pop_front().unwrap_or(0);
        }
        Poll::Ready(Ok(take))
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>> {
        if self.pending_remaining > 0 {
            self.pending_remaining -= 1;
            self.pending_yields += 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.pending_remaining = self.pending_per_io;
        let accept = buf.len().min(self.max_write_chunk);
        self.in_buf.extend_from_slice(&buf[..accept]);
        while let Some((frame, consumed)) = DoipFrame::decode(&self.in_buf) {
            self.in_buf.drain(..consumed);
            self.frames_handled += 1;
            for reply in self.gateway.handle_frame(&frame) {
                self.out_buf.extend(reply.encode());
            }
        }
        Poll::Ready(Ok(accept))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "std")]
pub mod tcp {
    use std::io::{self, Read, Write};
    use std::net::{TcpListener, TcpStream};

    use super::{DoipFrame, VirtualDoipGateway, payload_type};

    /// Serve a live ISO 13400-2 DoIP TCP gateway on `bind_addr` (standard port 13400).
    pub fn serve_doip_tcp(
        bind_addr: &str,
        gw: &mut VirtualDoipGateway,
        once: bool,
    ) -> io::Result<()> {
        let listener = TcpListener::bind(bind_addr)?;
        eprintln!(
            "[canopy-doip] Listening on tcp://{bind_addr} (brand={}, vin={})",
            gw.vehicle.brand.display_name(),
            gw.vehicle.vin
        );
        for incoming in listener.incoming() {
            let mut stream = incoming?;
            let _ = stream.set_nodelay(true);
            let mut rx_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        rx_buf.extend_from_slice(&tmp[..n]);
                        while let Some((frame, consumed)) = DoipFrame::decode(&rx_buf) {
                            rx_buf.drain(..consumed);
                            for reply in gw.handle_frame(&frame) {
                                stream.write_all(&reply.encode())?;
                            }
                            stream.flush()?;
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::UnexpectedEof
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if once {
                break;
            }
        }
        Ok(())
    }

    /// Minimal ISO 13400-2 DoIP TCP client for testing and clean-room scanning.
    pub struct DoipClient {
        stream: TcpStream,
        tester_addr: u16,
    }

    impl DoipClient {
        pub fn connect(addr: &str, tester_addr: u16) -> io::Result<Self> {
            let stream = TcpStream::connect(addr)?;
            let _ = stream.set_nodelay(true);
            let mut client = Self {
                stream,
                tester_addr,
            };
            client.activate_routing()?;
            Ok(client)
        }

        fn send_frame(&mut self, frame: &DoipFrame) -> io::Result<()> {
            self.stream.write_all(&frame.encode())?;
            self.stream.flush()
        }

        fn recv_frame(&mut self) -> io::Result<DoipFrame> {
            let mut hdr = [0u8; 8];
            self.stream.read_exact(&mut hdr)?;
            let ptype = u16::from_be_bytes([hdr[2], hdr[3]]);
            let plen = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            let mut payload = vec![0u8; plen];
            if plen > 0 {
                self.stream.read_exact(&mut payload)?;
            }
            Ok(DoipFrame::new(ptype, payload))
        }

        pub fn identify_vehicle(&mut self) -> io::Result<DoipFrame> {
            self.send_frame(&DoipFrame::new(
                payload_type::VEHICLE_ID_REQUEST,
                Vec::new(),
            ))?;
            self.recv_frame()
        }

        pub fn activate_routing(&mut self) -> io::Result<DoipFrame> {
            let mut p = Vec::with_capacity(7);
            p.extend_from_slice(&self.tester_addr.to_be_bytes());
            p.push(0x00); // Activation type = default
            p.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            self.send_frame(&DoipFrame::new(payload_type::ROUTING_ACTIVATION_REQUEST, p))?;
            self.recv_frame()
        }

        pub fn exchange_uds(&mut self, target_addr: u16, uds: &[u8]) -> io::Result<Vec<u8>> {
            let mut p = Vec::with_capacity(4 + uds.len());
            p.extend_from_slice(&self.tester_addr.to_be_bytes());
            p.extend_from_slice(&target_addr.to_be_bytes());
            p.extend_from_slice(uds);
            self.send_frame(&DoipFrame::new(payload_type::DIAGNOSTIC_MESSAGE, p))?;
            let ack = self.recv_frame()?;
            if ack.payload_type != payload_type::DIAGNOSTIC_MESSAGE_POS_ACK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("DoIP diagnostic NACK: 0x{:04X}", ack.payload_type),
                ));
            }
            let resp = self.recv_frame()?;
            if resp.payload_type != payload_type::DIAGNOSTIC_MESSAGE || resp.payload.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DoIP response",
                ));
            }
            Ok(resp.payload[4..].to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canopy_emu::build_brand_vehicle;
    use canopy_proto::Brand;

    #[test]
    fn doip_gateway_identifies_activates_and_reads_jlr_bcm_dtcs() {
        let mut gw = VirtualDoipGateway::new(build_brand_vehicle(Brand::Jlr));
        // 1. Vehicle Identification
        let ann = gw.handle_frame(&DoipFrame::new(
            payload_type::VEHICLE_ID_REQUEST,
            Vec::new(),
        ));
        assert_eq!(ann[0].payload_type, payload_type::VEHICLE_ANNOUNCEMENT);
        assert_eq!(&ann[0].payload[..17], b"SALAK2D42CA000001");

        // 2. Routing Activation
        let mut ra = vec![0x0E, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00];
        let ra_resp = gw.handle_frame(&DoipFrame::new(
            payload_type::ROUTING_ACTIVATION_REQUEST,
            ra.clone(),
        ));
        assert_eq!(
            ra_resp[0].payload_type,
            payload_type::ROUTING_ACTIVATION_RESPONSE
        );
        assert_eq!(ra_resp[0].payload[4], 0x10);

        // 3. Diagnostic Message to JLR BCM (`0x1726` -> `0x726`) ReadDTC `19 02 AF`
        ra.clear();
        ra.extend_from_slice(&[0x0E, 0x80, 0x17, 0x26, 0x19, 0x02, 0xAF]);
        let diag = gw.handle_frame(&DoipFrame::new(payload_type::DIAGNOSTIC_MESSAGE, ra));
        assert_eq!(diag.len(), 2);
        assert_eq!(
            diag[0].payload_type,
            payload_type::DIAGNOSTIC_MESSAGE_POS_ACK
        );
        assert_eq!(diag[1].payload_type, payload_type::DIAGNOSTIC_MESSAGE);
        // 4 real LR4 BCM DTCs => 4B header + 3B UDS header + 16B DTCs = 23 bytes
        assert_eq!(diag[1].payload.len(), 4 + 3 + 4 * 4);
    }

    #[cfg(feature = "std")]
    #[test]
    fn doip_tcp_server_and_client_loopback_roundtrip() {
        use std::net::TcpListener;
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tmp.local_addr().unwrap().to_string();
        drop(tmp);

        let srv_addr = addr.clone();
        let handle = std::thread::spawn(move || {
            let mut gw = VirtualDoipGateway::new(build_brand_vehicle(Brand::Jlr));
            tcp::serve_doip_tcp(&srv_addr, &mut gw, true).unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(50));

        let mut client = tcp::DoipClient::connect(&addr, 0x0E80).unwrap();
        let vin = client.exchange_uds(0x17E0, &[0x22, 0xF1, 0x90]).unwrap();
        assert_eq!(&vin[3..], b"SALAK2D42CA000001");
        let bcm_dtcs = client.exchange_uds(0x1726, &[0x19, 0x02, 0xAF]).unwrap();
        assert_eq!(bcm_dtcs.len(), 3 + 4 * 4);
        drop(client);
        handle.join().unwrap();
    }

    #[test]
    fn async_doip_client_fragmented_end_to_end_against_virtual_gateway() {
        use core::{
            future::Future,
            sync::atomic::{AtomicUsize, Ordering},
            task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
        };

        struct WakeCount(AtomicUsize);
        impl WakeCount {
            const fn new() -> Self {
                Self(AtomicUsize::new(0))
            }
            fn waker(&'static self) -> Waker {
                unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                    RawWaker::new(ptr, &VTABLE)
                }
                unsafe fn wake_fn(ptr: *const ()) {
                    unsafe {
                        (*(ptr as *const WakeCount))
                            .0
                            .fetch_add(1, Ordering::SeqCst);
                    }
                }
                unsafe fn drop_fn(_ptr: *const ()) {}
                static VTABLE: RawWakerVTable =
                    RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
                unsafe {
                    Waker::from_raw(RawWaker::new(
                        self as *const WakeCount as *const (),
                        &VTABLE,
                    ))
                }
            }
        }
        fn drive<F: Future>(fut: F, counter: &'static WakeCount) -> (F::Output, usize) {
            counter.0.store(0, Ordering::SeqCst);
            let waker = counter.waker();
            let mut cx = Context::from_waker(&waker);
            let mut fut = core::pin::pin!(fut);
            let mut pending = 0usize;
            for _ in 0..50_000 {
                match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(out) => return (out, pending),
                    Poll::Pending => pending += 1,
                }
            }
            panic!("async DoIP future did not complete");
        }

        static WAKER: WakeCount = WakeCount::new();

        // 1-byte fragmented reads, 3-byte writes, and explicit Poll::Pending per I/O!
        let gw = VirtualDoipGateway::new(build_brand_vehicle(Brand::Jlr));
        let stream = AsyncVirtualDoipStream::new(gw)
            .with_max_read_chunk(1)
            .with_max_write_chunk(3)
            .with_pending_per_io(1);

        let mut client = AsyncDoipClient::new(stream, 0x0E80).with_logical_addr_offset(0x1000);

        // 1. Vehicle identification before routing activation
        let (ann_res, ann_pending) = drive(client.identify_vehicle(), &WAKER);
        let ann = ann_res.unwrap();
        assert!(ann_pending > 10);
        assert_eq!(WAKER.0.load(Ordering::SeqCst), ann_pending);
        assert_eq!(ann.payload_type, payload_type::VEHICLE_ANNOUNCEMENT);
        assert_eq!(&ann.payload[..17], b"SALAK2D42CA000001");

        // 2. Unactivated direct exchange_uds returns DiagnosticNack(0x02)
        let (nack_res, _) = drive(client.exchange_uds(0x17E0, &[0x22, 0xF1, 0x90]), &WAKER);
        assert_eq!(nack_res, Err(AsyncDoipError::DiagnosticNack(0x02)));
        assert!(!client.is_routing_active());

        // 3. AsyncDiagnosticBus::exchange_pdu automatically activates routing and reads ECM VIN
        let (vin_res, vin_pending) = drive(
            client.exchange_pdu(
                CanId::Standard(0x7E0),
                Some(CanId::Standard(0x7E8)),
                &[0x22, 0xF1, 0x90],
            ),
            &WAKER,
        );
        let vin = vin_res.unwrap();
        assert!(vin_pending > 20);
        assert!(client.is_routing_active());
        assert_eq!(client.gateway_addr(), Some(0x1000));
        assert_eq!(&vin[..3], &[0x62, 0xF1, 0x90]);
        assert_eq!(&vin[3..], b"SALAK2D42CA000001");

        // 4. Read JLR BCM (0x726 -> 0x1726) 4 DTCs via AsyncDiagnosticBus
        let (dtc_res, dtc_pending) = drive(
            client.exchange_pdu(
                CanId::Standard(0x726),
                Some(CanId::Standard(0x72E)),
                &[0x19, 0x02, 0xAF],
            ),
            &WAKER,
        );
        let dtcs = dtc_res.unwrap();
        assert!(dtc_pending > 10);
        assert_eq!(&dtcs[..2], &[0x59, 0x02]);
        assert_eq!(dtcs.len(), 3 + 4 * 4);
        assert!(client.stream().frames_handled() >= 5);
    }

    #[test]
    fn async_doip_client_handles_alive_check_and_response_pending() {
        use core::{
            future::Future,
            task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
        };

        fn block_on<F: Future>(fut: F) -> F::Output {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                RawWaker::new(ptr, &VTABLE)
            }
            unsafe fn wake_fn(_ptr: *const ()) {}
            unsafe fn drop_fn(_ptr: *const ()) {}
            static VTABLE: RawWakerVTable =
                RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
            let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
            let mut cx = Context::from_waker(&waker);
            let mut fut = core::pin::pin!(fut);
            for _ in 0..10_000 {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    return out;
                }
            }
            panic!("future stalled");
        }

        struct ScriptedDoipStream {
            in_buf: Vec<u8>,
            out_buf: VecDeque<u8>,
            alive_check_responses: usize,
        }

        impl AsyncByteStream for ScriptedDoipStream {
            type Error = core::convert::Infallible;

            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<Result<usize, Self::Error>> {
                if self.out_buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let take = buf.len().min(self.out_buf.len()).min(4);
                for slot in &mut buf[..take] {
                    *slot = self.out_buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(take))
            }

            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, Self::Error>> {
                self.in_buf.extend_from_slice(buf);
                while let Some((frame, consumed)) = DoipFrame::decode(&self.in_buf) {
                    self.in_buf.drain(..consumed);
                    match frame.payload_type {
                        payload_type::ROUTING_ACTIVATION_REQUEST => {
                            let resp = DoipFrame::new(
                                payload_type::ROUTING_ACTIVATION_RESPONSE,
                                vec![0x0E, 0x80, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00],
                            );
                            self.out_buf.extend(resp.encode());
                        }
                        payload_type::ALIVE_CHECK_RESPONSE => {
                            self.alive_check_responses += 1;
                        }
                        payload_type::DIAGNOSTIC_MESSAGE => {
                            // Emit ALIVE_CHECK_REQUEST -> POS_ACK -> NRC 0x78 ResponsePending -> final positive reply!
                            let frames = [
                                DoipFrame::new(payload_type::ALIVE_CHECK_REQUEST, Vec::new()),
                                DoipFrame::new(
                                    payload_type::DIAGNOSTIC_MESSAGE_POS_ACK,
                                    vec![0x17, 0x26, 0x0E, 0x80, 0x00],
                                ),
                                DoipFrame::new(
                                    payload_type::DIAGNOSTIC_MESSAGE,
                                    vec![0x17, 0x26, 0x0E, 0x80, 0x7F, 0x22, 0x78],
                                ),
                                DoipFrame::new(
                                    payload_type::DIAGNOSTIC_MESSAGE,
                                    vec![0x17, 0x26, 0x0E, 0x80, 0x62, 0xF1, 0x90, b'O', b'K'],
                                ),
                            ];
                            for f in frames {
                                self.out_buf.extend(f.encode());
                            }
                        }
                        _ => {}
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

        let stream = ScriptedDoipStream {
            in_buf: Vec::new(),
            out_buf: VecDeque::new(),
            alive_check_responses: 0,
        };
        let mut client = block_on(AsyncDoipClient::connect_and_activate(stream, 0x0E80)).unwrap();
        let reply = block_on(client.exchange_uds(0x1726, &[0x22, 0xF1, 0x90])).unwrap();
        assert_eq!(reply, vec![0x62, 0xF1, 0x90, b'O', b'K']);
        assert_eq!(client.stream().alive_check_responses, 1);
    }

    #[test]
    fn async_doip_client_filters_mismatched_logical_addresses_and_allows_functional_responders() {
        use core::{
            future::Future,
            task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
        };

        fn block_on<F: Future>(fut: F) -> F::Output {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                RawWaker::new(ptr, &VTABLE)
            }
            unsafe fn wake_fn(_ptr: *const ()) {}
            unsafe fn drop_fn(_ptr: *const ()) {}
            static VTABLE: RawWakerVTable =
                RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
            let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
            let mut cx = Context::from_waker(&waker);
            let mut fut = core::pin::pin!(fut);
            for _ in 0..10_000 {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    return out;
                }
            }
            panic!("future stalled");
        }

        struct DelayedReplyStream {
            in_buf: Vec<u8>,
            out_buf: VecDeque<u8>,
        }

        impl AsyncByteStream for DelayedReplyStream {
            type Error = core::convert::Infallible;

            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<Result<usize, Self::Error>> {
                if self.out_buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let take = buf.len().min(self.out_buf.len()).min(3);
                for slot in &mut buf[..take] {
                    *slot = self.out_buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(take))
            }

            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, Self::Error>> {
                self.in_buf.extend_from_slice(buf);
                while let Some((frame, consumed)) = DoipFrame::decode(&self.in_buf) {
                    self.in_buf.drain(..consumed);
                    match frame.payload_type {
                        payload_type::ROUTING_ACTIVATION_REQUEST => {
                            self.out_buf.extend(
                                DoipFrame::new(
                                    payload_type::ROUTING_ACTIVATION_RESPONSE,
                                    vec![0x0E, 0x80, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00],
                                )
                                .encode(),
                            );
                        }
                        payload_type::DIAGNOSTIC_MESSAGE => {
                            let dst = u16::from_be_bytes([frame.payload[2], frame.payload[3]]);
                            if dst == 0x1726 {
                                // BCM ACK followed by:
                                // 1) delayed ECM 0x17E0 DTC reply (wrong SA)
                                // 2) wrong tester 0x0E81 reply (wrong TA)
                                // 3) genuine BCM 0x1726 -> 0x0E80 reply
                                for f in [
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE_POS_ACK,
                                        vec![0x17, 0x26, 0x0E, 0x80, 0x00],
                                    ),
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE,
                                        vec![
                                            0x17, 0xE0, 0x0E, 0x80, 0x59, 0x02, 0xFF, 0x01, 0x00,
                                            0x00, 0x08,
                                        ],
                                    ),
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE,
                                        vec![
                                            0x17, 0x26, 0x0E, 0x81, 0x59, 0x02, 0xFF, 0x99, 0x99,
                                            0x00, 0x08,
                                        ],
                                    ),
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE,
                                        vec![
                                            0x17, 0x26, 0x0E, 0x80, 0x59, 0x02, 0xAF, 0xB1, 0x23,
                                            0x00, 0x09,
                                        ],
                                    ),
                                ] {
                                    self.out_buf.extend(f.encode());
                                }
                            } else if dst == 0xE400 {
                                // Functional broadcast ACK followed by physical ECM 0x17E0 responder
                                for f in [
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE_POS_ACK,
                                        vec![0xE4, 0x00, 0x0E, 0x80, 0x00],
                                    ),
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE,
                                        vec![
                                            0x17, 0xE0, 0x0E, 0x80, 0x41, 0x00, 0xBE, 0x3F, 0xA8,
                                            0x13,
                                        ],
                                    ),
                                ] {
                                    self.out_buf.extend(f.encode());
                                }
                            }
                        }
                        _ => {}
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

        let stream = DelayedReplyStream {
            in_buf: Vec::new(),
            out_buf: VecDeque::new(),
        };
        let mut client = block_on(AsyncDoipClient::connect_and_activate(stream, 0x0E80)).unwrap();

        // Physical BCM query ignores delayed ECM reply & wrong-tester reply and returns BCM's own DTC!
        let bcm = block_on(client.exchange_uds(0x1726, &[0x19, 0x02, 0xAF])).unwrap();
        assert_eq!(bcm, vec![0x59, 0x02, 0xAF, 0xB1, 0x23, 0x00, 0x09]);

        // Functional 0xE400 query accepts physical ECM 0x17E0 responder addressed to tester 0x0E80!
        let func = block_on(client.exchange_uds(0xE400, &[0x01, 0x00])).unwrap();
        assert_eq!(func, vec![0x41, 0x00, 0xBE, 0x3F, 0xA8, 0x13]);
    }

    #[test]
    fn async_doip_client_times_out_unfitted_ecu_and_scan_dtcs_continues() {
        use core::{
            future::{Future, poll_fn},
            task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
        };

        use crate::async_garage::{DtcScanTarget, scan_dtcs_async};

        struct PollBudgetDelay {
            polls_before_expire: usize,
            delays_started: usize,
        }

        impl AsyncDelay for PollBudgetDelay {
            fn delay_us(&mut self, _us: u32) -> impl Future<Output = ()> + '_ {
                self.delays_started += 1;
                let mut remaining = self.polls_before_expire;
                poll_fn(move |cx| {
                    if remaining > 0 {
                        remaining -= 1;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
            }
        }

        fn block_on<F: Future>(fut: F) -> F::Output {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                RawWaker::new(ptr, &VTABLE)
            }
            unsafe fn wake_fn(_ptr: *const ()) {}
            unsafe fn drop_fn(_ptr: *const ()) {}
            static VTABLE: RawWakerVTable =
                RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
            let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
            let mut cx = Context::from_waker(&waker);
            let mut fut = core::pin::pin!(fut);
            for _ in 0..50_000 {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    return out;
                }
            }
            panic!("future stalled");
        }

        // Query JLR gateway with unfitted 0x7A0 sandwiched between ECM (0x7E0) and BCM (0x726)!
        let gw = VirtualDoipGateway::new(build_brand_vehicle(Brand::Jlr));
        let stream = AsyncVirtualDoipStream::new(gw)
            .with_max_read_chunk(8)
            .with_pending_per_io(1);
        let delay = PollBudgetDelay {
            polls_before_expire: 32,
            delays_started: 0,
        };
        let mut client = AsyncDoipClient::with_delay(stream, delay, 0x0E80)
            .with_logical_addr_offset(0x1000)
            .with_response_timeout_us(Some(250_000));

        // Direct query to unfitted 0x7A0 (ACKed by gateway, no ECU reply) returns NoResponse!
        let unfitted = block_on(client.exchange_pdu(
            CanId::Standard(0x7A0),
            Some(CanId::Standard(0x7A8)),
            &[0x19, 0x02, 0xFF],
        ));
        assert_eq!(unfitted, Err(AsyncDoipError::NoResponse));

        // Multi-ECU scan marks 0x7A0 offline and continues to read BCM's 4 DTCs cleanly!
        let targets = [
            DtcScanTarget::normal_11("ECM", 0x7E0, 0x7E8),
            DtcScanTarget::normal_11("Unfitted-7A0", 0x7A0, 0x7A8),
            DtcScanTarget::normal_11("BCM", 0x726, 0x72E),
        ];
        let report = block_on(scan_dtcs_async(&mut client, &targets)).unwrap();
        assert_eq!(report.online_ecus, 2);
        assert!(report.ecus[0].online);
        assert!(!report.ecus[1].online);
        assert!(report.ecus[2].online);
        assert_eq!(report.ecus[2].dtcs.len(), 4);
        assert!(client.delay().delays_started >= 4);
    }

    #[test]
    fn async_doip_client_preserves_partial_alive_check_write_across_timeout() {
        use core::{
            future::{Future, poll_fn},
            task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
        };

        struct StepDelay(usize);
        impl AsyncDelay for StepDelay {
            fn delay_us(&mut self, _us: u32) -> impl Future<Output = ()> + '_ {
                let mut rem = self.0;
                poll_fn(move |cx| {
                    if rem > 0 {
                        rem -= 1;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
            }
        }

        fn block_on<F: Future>(fut: F) -> F::Output {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                RawWaker::new(ptr, &VTABLE)
            }
            unsafe fn wake_fn(_ptr: *const ()) {}
            unsafe fn drop_fn(_ptr: *const ()) {}
            static VTABLE: RawWakerVTable =
                RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
            let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
            let mut cx = Context::from_waker(&waker);
            let mut fut = core::pin::pin!(fut);
            for _ in 0..50_000 {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    return out;
                }
            }
            panic!("future stalled");
        }

        /// Backpressured DoIP stream that stalls writes partway through the first
        /// `ALIVE_CHECK_RESPONSE` so the exchange timeout cancels it mid-frame, then
        /// resumes accepting bytes and validates every decoded frame remains intact.
        struct BackpressuredAliveCheckStream {
            in_buf: Vec<u8>,
            out_buf: VecDeque<u8>,
            decoded_types: Vec<u16>,
            stall_after_partial_alive_rsp: bool,
            partial_bytes_accepted: usize,
        }

        impl AsyncByteStream for BackpressuredAliveCheckStream {
            type Error = core::convert::Infallible;

            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<Result<usize, Self::Error>> {
                if self.out_buf.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let take = buf.len().min(self.out_buf.len());
                for slot in &mut buf[..take] {
                    *slot = self.out_buf.pop_front().unwrap();
                }
                Poll::Ready(Ok(take))
            }

            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize, Self::Error>> {
                if self.stall_after_partial_alive_rsp {
                    if self.partial_bytes_accepted == 0 {
                        // Accept only 4 bytes of the 10-byte ALIVE_CHECK_RESPONSE, then stall until timeout!
                        let take = buf.len().min(4);
                        self.in_buf.extend_from_slice(&buf[..take]);
                        self.partial_bytes_accepted = take;
                        return Poll::Ready(Ok(take));
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }

                self.in_buf.extend_from_slice(buf);
                while let Some((frame, consumed)) = DoipFrame::decode(&self.in_buf) {
                    self.in_buf.drain(..consumed);
                    self.decoded_types.push(frame.payload_type);
                    match frame.payload_type {
                        payload_type::ROUTING_ACTIVATION_REQUEST => {
                            self.out_buf.extend(
                                DoipFrame::new(
                                    payload_type::ROUTING_ACTIVATION_RESPONSE,
                                    vec![0x0E, 0x80, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00],
                                )
                                .encode(),
                            );
                        }
                        payload_type::DIAGNOSTIC_MESSAGE => {
                            let dst = u16::from_be_bytes([frame.payload[2], frame.payload[3]]);
                            if dst == 0x17A0 {
                                // Emit POS_ACK + ALIVE_CHECK_REQUEST, then backpressure the alive-check reply!
                                self.out_buf.extend(
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE_POS_ACK,
                                        vec![0x17, 0xA0, 0x0E, 0x80, 0x00],
                                    )
                                    .encode(),
                                );
                                self.out_buf.extend(
                                    DoipFrame::new(payload_type::ALIVE_CHECK_REQUEST, Vec::new())
                                        .encode(),
                                );
                                self.stall_after_partial_alive_rsp = true;
                            } else if dst == 0x1726 {
                                self.out_buf.extend(
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE_POS_ACK,
                                        vec![0x17, 0x26, 0x0E, 0x80, 0x00],
                                    )
                                    .encode(),
                                );
                                self.out_buf.extend(
                                    DoipFrame::new(
                                        payload_type::DIAGNOSTIC_MESSAGE,
                                        vec![0x17, 0x26, 0x0E, 0x80, 0x62, 0xF1, 0x90, b'O', b'K'],
                                    )
                                    .encode(),
                                );
                            }
                        }
                        _ => {}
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

        let stream = BackpressuredAliveCheckStream {
            in_buf: Vec::new(),
            out_buf: VecDeque::new(),
            decoded_types: Vec::new(),
            stall_after_partial_alive_rsp: false,
            partial_bytes_accepted: 0,
        };
        let mut client = AsyncDoipClient::with_delay(stream, StepDelay(6), 0x0E80)
            .with_response_timeout_us(Some(100_000));
        block_on(client.activate_routing()).unwrap();

        // First exchange times out mid-way through writing ALIVE_CHECK_RESPONSE (4 of 10 bytes sent)!
        let r1 = block_on(client.exchange_uds(0x17A0, &[0x19, 0x02, 0xFF]));
        assert_eq!(r1, Err(AsyncDoipError::NoResponse));
        assert_eq!(client.stream().partial_bytes_accepted, 4);

        // Relieve backpressure: next exchange MUST finish the interrupted ALIVE_CHECK_RESPONSE
        // cleanly before sending the new BCM request, with zero framing corruption!
        client.stream_mut().stall_after_partial_alive_rsp = false;
        let r2 = block_on(client.exchange_uds(0x1726, &[0x22, 0xF1, 0x90])).unwrap();
        assert_eq!(r2, vec![0x62, 0xF1, 0x90, b'O', b'K']);
        assert_eq!(
            client.stream().decoded_types,
            vec![
                payload_type::ROUTING_ACTIVATION_REQUEST,
                payload_type::DIAGNOSTIC_MESSAGE,
                payload_type::ALIVE_CHECK_RESPONSE,
                payload_type::DIAGNOSTIC_MESSAGE,
            ]
        );
    }
}
