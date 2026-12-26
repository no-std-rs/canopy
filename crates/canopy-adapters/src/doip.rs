//! ISO 13400-2 DoIP (Diagnostics over Internet Protocol) `#![no_std]` codec,
//! virtual gateway router, `#![no_std]` async client (`AsyncDoipClient`),
//! virtual async stream (`AsyncVirtualDoipStream`), and optional `std` TCP server/client.

use alloc::{collections::VecDeque, vec, vec::Vec};
use canopy_emu::VehicleEmulator;
use canopy_proto::{AsyncByteStream, AsyncDiagnosticBus, AsyncIoError, CanId, is_response_pending};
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

/// Pure `#![no_std]` async ISO 13400-2 DoIP client over any [`AsyncByteStream`].
///
/// Implements [`AsyncDiagnosticBus`] so all CANopy async scanners, garage pollers,
/// and comfort workflows run natively over DoIP with zero `std` and zero runtime lock-in.
pub struct AsyncDoipClient<S> {
    stream: S,
    tester_addr: u16,
    gateway_addr: Option<u16>,
    routing_active: bool,
    logical_addr_offset: u16,
    max_payload_bytes: usize,
}

impl<S> AsyncDoipClient<S> {
    /// Create a new unactivated DoIP client wrapping `stream` with tester logical address
    /// `tester_addr` (ISO 13400-2 standard external test equipment range: `0x0E00..=0x0EFF`,
    /// commonly `0x0E80`).
    pub const fn new(stream: S, tester_addr: u16) -> Self {
        Self {
            stream,
            tester_addr,
            gateway_addr: None,
            routing_active: false,
            logical_addr_offset: 0x0000,
            max_payload_bytes: DEFAULT_MAX_DOIP_PAYLOAD_BYTES,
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
        self.max_payload_bytes = limit.max(64);
        self
    }

    pub const fn tester_addr(&self) -> u16 {
        self.tester_addr
    }

    pub const fn gateway_addr(&self) -> Option<u16> {
        self.gateway_addr
    }

    pub const fn is_routing_active(&self) -> bool {
        self.routing_active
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

impl<S: AsyncByteStream + Unpin> AsyncDoipClient<S> {
    /// Wrap `stream` and immediately perform ISO 13400-2 routing activation (`0x0005` -> `0x0006`).
    pub async fn connect_and_activate(
        stream: S,
        tester_addr: u16,
    ) -> Result<Self, AsyncDoipError<S::Error>> {
        let mut client = Self::new(stream, tester_addr);
        client.activate_routing().await?;
        Ok(client)
    }

    /// Send one encoded ISO 13400-2 [`DoipFrame`] and flush the stream.
    pub async fn send_frame(&mut self, frame: &DoipFrame) -> Result<(), AsyncDoipError<S::Error>> {
        let encoded = frame.encode();
        self.stream.write_all(&encoded).await?;
        self.stream.flush().await.map_err(AsyncDoipError::Stream)?;
        Ok(())
    }

    /// Receive one complete ISO 13400-2 [`DoipFrame`] (safe across 1-byte stream fragmentation).
    pub async fn recv_frame(&mut self) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
        let mut hdr = [0u8; 8];
        self.stream.read_exact(&mut hdr).await?;
        if (hdr[0] ^ hdr[1]) != 0xFF {
            return Err(AsyncDoipError::InvalidHeader {
                version: hdr[0],
                inverse: hdr[1],
            });
        }
        let ptype = u16::from_be_bytes([hdr[2], hdr[3]]);
        let plen = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if plen > self.max_payload_bytes {
            return Err(AsyncDoipError::PayloadTooLarge {
                len: plen,
                limit: self.max_payload_bytes,
            });
        }
        let mut payload = vec![0u8; plen];
        if plen > 0 {
            self.stream.read_exact(&mut payload).await?;
        }
        Ok(DoipFrame::new(ptype, payload))
    }

    /// Receive the next non-alive-check frame, automatically answering ISO 13400-2
    /// `ALIVE_CHECK_REQUEST` (`0x0007`) keep-alives inline.
    async fn recv_frame_handling_alive_check(
        &mut self,
    ) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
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

    /// Send a DoIP Vehicle Identification Request (`0x0001`) and return the announcement frame.
    pub async fn identify_vehicle(&mut self) -> Result<DoipFrame, AsyncDoipError<S::Error>> {
        self.send_frame(&DoipFrame::new(
            payload_type::VEHICLE_ID_REQUEST,
            Vec::new(),
        ))
        .await?;
        let resp = self.recv_frame_handling_alive_check().await?;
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
        payload.extend_from_slice(&self.tester_addr.to_be_bytes());
        payload.push(0x00); // Default activation type
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Reserved ISO bytes
        self.send_frame(&DoipFrame::new(
            payload_type::ROUTING_ACTIVATION_REQUEST,
            payload,
        ))
        .await?;

        let resp = self.recv_frame_handling_alive_check().await?;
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
    /// gateway's `DIAGNOSTIC_MESSAGE_POS_ACK` (`0x8002`), skip any intermediate UDS
    /// `0x7F <sid> 0x78` (`ResponsePending`) frames, and return the target ECU's UDS reply.
    pub async fn exchange_uds(
        &mut self,
        target_addr: u16,
        uds: &[u8],
    ) -> Result<Vec<u8>, AsyncDoipError<S::Error>> {
        let mut payload = Vec::with_capacity(4 + uds.len());
        payload.extend_from_slice(&self.tester_addr.to_be_bytes());
        payload.extend_from_slice(&target_addr.to_be_bytes());
        payload.extend_from_slice(uds);
        self.send_frame(&DoipFrame::new(payload_type::DIAGNOSTIC_MESSAGE, payload))
            .await?;

        // Wait for the gateway's ACK (`0x8002`/`0x8003`), draining any late secondary
        // `DIAGNOSTIC_MESSAGE` (`0x8001`) frames left over from a prior functional (`0xE400`) broadcast.
        loop {
            let ack = self.recv_frame_handling_alive_check().await?;
            match ack.payload_type {
                payload_type::DIAGNOSTIC_MESSAGE_POS_ACK => break,
                payload_type::DIAGNOSTIC_MESSAGE => continue,
                payload_type::DIAGNOSTIC_MESSAGE_NEG_ACK => {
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

        let req_sid = uds.first().copied();
        let mut pending_seen: u8 = 0;
        loop {
            let resp = self.recv_frame_handling_alive_check().await?;
            match resp.payload_type {
                payload_type::DIAGNOSTIC_MESSAGE => {
                    if resp.payload.len() < 4 {
                        return Err(AsyncDoipError::MalformedDiagnosticMessage);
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

impl<S: AsyncByteStream + Unpin> AsyncDiagnosticBus for AsyncDoipClient<S> {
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
}
