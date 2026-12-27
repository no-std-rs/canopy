//! `#![no_std]` async BLE ATT/GATT ELM327 transport (`AsyncBleGattStream` & `AsyncBleGattElm327`).
//!
//! Implements the Bluetooth Core Spec (Vol 3, Part F) ATT client state machine directly over any
//! [`AsyncDatagram`] (e.g. Linux `BTPROTO_L2CAP` `SOCK_SEQPACKET` CID `0x0004`, `rzero` native BLE,
//! or an embedded HCI/L2CAP stack) or any [`AsyncByteStream`] via [`PacketizedStreamDatagram`] /
//! [`LengthPrefixedAttDatagram`].
//!
//! Automatically discovers and subscribes to all 3 major BLE ELM327 UART profiles:
//! - **Carista / Veepeak / Vgate (`0xFFF0`)**: Service `0xFFF0`, Notify `0xFFF1`, Write `0xFFF2`
//! - **OBDLink CX / Vgate iCar Pro (`0x18F0`)**: Service `0x18F0`, Notify `0x2AF0`, Write `0x2AF1`
//! - **HM-10 / JDY-08 BLE UART (`0xFFE0`)**: Service `0xFFE0`, Notify + Write `0xFFE1`

use alloc::{collections::VecDeque, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use canopy_proto::{AsyncByteStream, AsyncDatagram, AsyncDiagnosticBus, CanId};

use crate::async_elm327::{AsyncElm327Client, AsyncElm327Error};

/// ATT opcodes (Bluetooth Core Spec Vol 3, Part F, Section 3.4.8).
pub mod att {
    pub const OP_ERROR_RSP: u8 = 0x01;
    pub const OP_EXCHANGE_MTU_REQ: u8 = 0x02;
    pub const OP_EXCHANGE_MTU_RSP: u8 = 0x03;
    pub const OP_FIND_INFO_REQ: u8 = 0x04;
    pub const OP_FIND_INFO_RSP: u8 = 0x05;
    pub const OP_READ_BY_TYPE_REQ: u8 = 0x08;
    pub const OP_READ_BY_TYPE_RSP: u8 = 0x09;
    pub const OP_READ_BY_GROUP_TYPE_REQ: u8 = 0x10;
    pub const OP_READ_BY_GROUP_TYPE_RSP: u8 = 0x11;
    pub const OP_WRITE_REQ: u8 = 0x12;
    pub const OP_WRITE_RSP: u8 = 0x13;
    pub const OP_HANDLE_VALUE_NTF: u8 = 0x1B;
    pub const OP_HANDLE_VALUE_IND: u8 = 0x1D;
    pub const OP_HANDLE_VALUE_CFM: u8 = 0x1E;
    pub const OP_WRITE_CMD: u8 = 0x52;

    pub const ERR_ATTRIBUTE_NOT_FOUND: u8 = 0x0A;

    pub const UUID_PRIMARY_SERVICE: u16 = 0x2800;
    pub const UUID_CHARACTERISTIC: u16 = 0x2803;
    pub const UUID_CCCD: u16 = 0x2902;

    pub const PROP_WRITE_NO_RSP: u8 = 0x04;
    pub const PROP_WRITE: u8 = 0x08;
    pub const PROP_NOTIFY: u8 = 0x10;
    pub const PROP_INDICATE: u8 = 0x20;

    pub const DEFAULT_MTU: u16 = 23;
    pub const PREFERRED_MTU: u16 = 247;
}

/// Supported BLE GATT ELM327 UART service/characteristic profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleElm327Profile {
    /// Carista, Veepeak, Vgate, generic ELM327 BLE (`0xFFF0`: notify `0xFFF1`, write `0xFFF2`).
    CaristaFff0,
    /// OBDLink CX, Vgate iCar Pro, BimmerLink (`0x18F0`: notify `0x2AF0`, write `0x2AF1`).
    ObdLink18f0,
    /// HM-10 / JDY-08 single-characteristic BLE UART (`0xFFE0`: notify + write `0xFFE1`).
    Hm10Ffe0,
}

impl BleElm327Profile {
    pub const ALL: &'static [Self] = &[Self::CaristaFff0, Self::ObdLink18f0, Self::Hm10Ffe0];

    pub const fn service_uuid(self) -> u16 {
        match self {
            Self::CaristaFff0 => 0xFFF0,
            Self::ObdLink18f0 => 0x18F0,
            Self::Hm10Ffe0 => 0xFFE0,
        }
    }

    pub const fn notify_uuid(self) -> u16 {
        match self {
            Self::CaristaFff0 => 0xFFF1,
            Self::ObdLink18f0 => 0x2AF0,
            Self::Hm10Ffe0 => 0xFFE1,
        }
    }

    pub const fn write_uuid(self) -> u16 {
        match self {
            Self::CaristaFff0 => 0xFFF2,
            Self::ObdLink18f0 => 0x2AF1,
            Self::Hm10Ffe0 => 0xFFE1,
        }
    }

    pub const fn from_service_uuid(uuid: u16) -> Option<Self> {
        match uuid {
            0xFFF0 => Some(Self::CaristaFff0),
            0x18F0 => Some(Self::ObdLink18f0),
            0xFFE0 => Some(Self::Hm10Ffe0),
            _ => None,
        }
    }
}

/// Discovered GATT attribute handles for an ELM327 BLE peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleGattHandles {
    pub service_start: u16,
    pub service_end: u16,
    pub notify_handle: u16,
    pub write_handle: u16,
    pub cccd_handle: Option<u16>,
    /// True when the write characteristic supports `ATT_WRITE_CMD` (`0x52`, Write Without Response).
    pub write_without_response: bool,
}

/// Errors produced during BLE ATT/GATT discovery or streaming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleGattError<E> {
    /// Underlying datagram/stream transport error.
    Transport(E),
    /// Transport closed cleanly before expected ATT response.
    UnexpectedEof,
    /// Received malformed or unexpected ATT PDU.
    InvalidAttPdu(u8),
    /// Remote GATT server returned an ATT Error Response.
    AttError {
        req_opcode: u8,
        handle: u16,
        code: u8,
    },
    /// No supported ELM327 GATT service (`0xFFF0`, `0x18F0`, or `0xFFE0`) was found.
    ServiceNotFound,
    /// Service was found, but required notify/write characteristics were missing.
    CharacteristicsNotFound,
}

/// Errors produced by [`AsyncBleGattElm327`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncBleElm327Error<E> {
    Gatt(BleGattError<E>),
    Elm(AsyncElm327Error<BleGattError<E>>),
}

impl<E> From<BleGattError<E>> for AsyncBleElm327Error<E> {
    fn from(err: BleGattError<E>) -> Self {
        Self::Gatt(err)
    }
}

impl<E> From<AsyncElm327Error<BleGattError<E>>> for AsyncBleElm327Error<E> {
    fn from(err: AsyncElm327Error<BleGattError<E>>) -> Self {
        Self::Elm(err)
    }
}

/// Adapts a packetized [`AsyncByteStream`] (such as Linux `BTPROTO_L2CAP` `SOCK_SEQPACKET`
/// where one `read`/`write` corresponds to one ATT PDU) to [`AsyncDatagram`].
pub struct PacketizedStreamDatagram<S> {
    stream: S,
}

impl<S> PacketizedStreamDatagram<S> {
    pub const fn new(stream: S) -> Self {
        Self { stream }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncByteStream + Unpin> AsyncDatagram for PacketizedStreamDatagram<S> {
    type Error = S::Error;

    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pkt: &[u8],
    ) -> Poll<Result<(), Self::Error>> {
        match Pin::new(&mut self.stream).poll_write(cx, pkt) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_recv(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
}

/// Adapts a raw unframed [`AsyncByteStream`] into [`AsyncDatagram`] using a 2-byte little-endian
/// length prefix per ATT PDU (useful over serial/USB/pipe bridges carrying ATT PDUs).
pub struct LengthPrefixedAttDatagram<S> {
    stream: S,
    tx_buf: Vec<u8>,
    tx_off: usize,
    rx_hdr: [u8; 2],
    rx_hdr_off: usize,
    rx_body: Vec<u8>,
    rx_body_len: usize,
    rx_body_off: usize,
}

impl<S> LengthPrefixedAttDatagram<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            tx_buf: Vec::new(),
            tx_off: 0,
            rx_hdr: [0u8; 2],
            rx_hdr_off: 0,
            rx_body: Vec::new(),
            rx_body_len: 0,
            rx_body_off: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncByteStream + Unpin> LengthPrefixedAttDatagram<S> {
    fn poll_drain_tx(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), canopy_proto::AsyncIoError<S::Error>>> {
        while self.tx_off < self.tx_buf.len() {
            match Pin::new(&mut self.stream).poll_write(cx, &self.tx_buf[self.tx_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(canopy_proto::AsyncIoError::UnexpectedEof));
                }
                Poll::Ready(Ok(n)) => self.tx_off += n,
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(canopy_proto::AsyncIoError::Transport(e)));
                }
            }
        }
        if !self.tx_buf.is_empty() {
            match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    self.tx_buf.clear();
                    self.tx_off = 0;
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(canopy_proto::AsyncIoError::Transport(e)));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncByteStream + Unpin> AsyncDatagram for LengthPrefixedAttDatagram<S> {
    type Error = canopy_proto::AsyncIoError<S::Error>;

    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pkt: &[u8],
    ) -> Poll<Result<(), Self::Error>> {
        // First drain & flush any previously accepted (e.g. cancelled) datagram before
        // accepting the new `pkt`, so cancelling during flush can never discard a subsequent send.
        if !self.tx_buf.is_empty() {
            match self.poll_drain_tx(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }

        let len = (pkt.len().min(u16::MAX as usize)) as u16;
        self.tx_buf.reserve(2 + len as usize);
        self.tx_buf.extend_from_slice(&len.to_le_bytes());
        self.tx_buf.extend_from_slice(&pkt[..len as usize]);
        self.tx_off = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_drain_tx(cx)
    }

    fn poll_recv(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        while self.rx_hdr_off < 2 {
            let this = &mut *self;
            match Pin::new(&mut this.stream).poll_read(cx, &mut this.rx_hdr[this.rx_hdr_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    if this.rx_hdr_off == 0 {
                        return Poll::Ready(Ok(0));
                    }
                    return Poll::Ready(Err(Self::Error::UnexpectedEof));
                }
                Poll::Ready(Ok(n)) => this.rx_hdr_off += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Self::Error::Transport(e))),
            }
        }
        if self.rx_body.is_empty() {
            let len = u16::from_le_bytes(self.rx_hdr) as usize;
            self.rx_body_len = len;
            self.rx_body.resize(len, 0);
            self.rx_body_off = 0;
        }
        while self.rx_body_off < self.rx_body_len {
            let this = &mut *self;
            match Pin::new(&mut this.stream)
                .poll_read(cx, &mut this.rx_body[this.rx_body_off..this.rx_body_len])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(Self::Error::UnexpectedEof)),
                Poll::Ready(Ok(n)) => this.rx_body_off += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Self::Error::Transport(e))),
            }
        }
        let copy_len = self.rx_body_len.min(buf.len());
        buf[..copy_len].copy_from_slice(&self.rx_body[..copy_len]);
        self.rx_hdr_off = 0;
        self.rx_body.clear();
        self.rx_body_len = 0;
        self.rx_body_off = 0;
        Poll::Ready(Ok(copy_len))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfmState {
    None,
    Send,
    Flush,
}

/// `#![no_std]` async BLE ATT/GATT UART byte stream implementing [`AsyncByteStream`].
///
/// Wraps any [`AsyncDatagram`] carrying raw ATT PDUs, performs MTU negotiation, GATT service &
/// characteristic discovery, and CCCD notification subscription, then presents a clean byte stream
/// directly consumable by [`AsyncElm327Client`].
pub struct AsyncBleGattStream<T> {
    transport: T,
    profile: BleElm327Profile,
    handles: BleGattHandles,
    mtu: u16,
    rx_queue: VecDeque<u8>,
    pdu_scratch: [u8; 517],
    cfm_state: CfmState,
    /// True when an `ATT_WRITE_REQ` (`0x12`) has been transmitted and its `ATT_WRITE_RSP` (`0x13`)
    /// has not yet been received. Kept separate from any caller write buffer so cancelling a
    /// pending write never loses data or returns a stale byte count for a subsequent buffer.
    awaiting_write_rsp: bool,
}

impl<T> AsyncBleGattStream<T> {
    /// Construct a stream directly from pre-discovered GATT handles (e.g. from BlueZ/OS).
    pub fn from_handles(
        transport: T,
        profile: BleElm327Profile,
        handles: BleGattHandles,
        mtu: u16,
    ) -> Self {
        Self {
            transport,
            profile,
            handles,
            mtu: mtu.max(att::DEFAULT_MTU),
            rx_queue: VecDeque::with_capacity(256),
            pdu_scratch: [0u8; 517],
            cfm_state: CfmState::None,
            awaiting_write_rsp: false,
        }
    }

    pub fn profile(&self) -> BleElm327Profile {
        self.profile
    }

    pub fn handles(&self) -> BleGattHandles {
        self.handles
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Maximum application payload bytes per ATT write command/request (`mtu - 3`).
    pub fn att_payload_mtu(&self) -> usize {
        (self.mtu as usize).saturating_sub(3).max(20)
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn into_inner(self) -> T {
        self.transport
    }
}

impl<T: AsyncDatagram + Unpin> AsyncBleGattStream<T> {
    /// Perform full async ATT MTU negotiation, GATT primary service discovery
    /// (`0xFFF0` / `0x18F0` / `0xFFE0`), characteristic discovery (`0xFFF1`/`0xFFF2`,
    /// `0x2AF0`/`0x2AF1`, or `0xFFE1`), CCCD (`0x2902`) discovery, and enable notifications.
    pub async fn connect(mut transport: T) -> Result<Self, BleGattError<T::Error>> {
        let mut scratch = [0u8; 517];

        // 1. Exchange MTU (best-effort; falls back to 23 if unsupported)
        let mtu = match att_exchange_mtu(&mut transport, att::PREFERRED_MTU, &mut scratch).await {
            Ok(m) => m.clamp(att::DEFAULT_MTU, 517),
            Err(BleGattError::AttError { .. }) => att::DEFAULT_MTU,
            Err(e) => return Err(e),
        };

        // 2. Discover primary services (UUID 0x2800) and select highest-priority ELM327 profile
        let (profile, svc_start, svc_end) =
            discover_elm_service(&mut transport, &mut scratch).await?;

        // 3. Discover characteristics (UUID 0x2803) inside the chosen service
        let (notify_handle, write_handle, write_without_response, notify_props) =
            discover_elm_characteristics(&mut transport, profile, svc_start, svc_end, &mut scratch)
                .await?;

        // 4. Discover CCCD (UUID 0x2902) for the notify characteristic and subscribe
        let cccd_handle =
            discover_cccd(&mut transport, notify_handle, svc_end, &mut scratch).await?;
        if let Some(cccd) = cccd_handle {
            let cccd_val: [u8; 2] = if (notify_props & att::PROP_NOTIFY) != 0 {
                [0x01, 0x00] // Enable Notifications
            } else {
                [0x02, 0x00] // Enable Indications
            };
            att_write_request(&mut transport, cccd, &cccd_val, &mut scratch).await?;
        }

        let handles = BleGattHandles {
            service_start: svc_start,
            service_end: svc_end,
            notify_handle,
            write_handle,
            cccd_handle,
            write_without_response,
        };
        Ok(Self::from_handles(transport, profile, handles, mtu))
    }

    /// Process one incoming ATT PDU. Returns `true` if a Write Response (`0x13`) was received.
    fn handle_incoming_pdu(&mut self, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        let op = self.pdu_scratch[0];
        match op {
            att::OP_HANDLE_VALUE_NTF if len >= 3 => {
                let h = u16::from_le_bytes([self.pdu_scratch[1], self.pdu_scratch[2]]);
                if h == self.handles.notify_handle {
                    self.rx_queue.extend(&self.pdu_scratch[3..len]);
                }
                false
            }
            att::OP_HANDLE_VALUE_IND if len >= 3 => {
                let h = u16::from_le_bytes([self.pdu_scratch[1], self.pdu_scratch[2]]);
                if h == self.handles.notify_handle {
                    self.rx_queue.extend(&self.pdu_scratch[3..len]);
                }
                self.cfm_state = CfmState::Send;
                false
            }
            att::OP_WRITE_RSP => true,
            _ => false,
        }
    }

    /// Send and flush any pending `ATT_HANDLE_VALUE_CFM` (`0x1E`), retaining state across
    /// `Poll::Pending` so buffered datagram transports always complete confirmation delivery.
    fn poll_drive_cfm(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BleGattError<T::Error>>> {
        if self.cfm_state == CfmState::Send {
            let cfm = [att::OP_HANDLE_VALUE_CFM];
            match Pin::new(&mut self.transport).poll_send(cx, &cfm) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => self.cfm_state = CfmState::Flush,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(BleGattError::Transport(e))),
            }
        }
        if self.cfm_state == CfmState::Flush {
            match Pin::new(&mut self.transport).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => self.cfm_state = CfmState::None,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(BleGattError::Transport(e))),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Poll incoming ATT PDUs until the in-flight `ATT_WRITE_RSP` (`0x13`) arrives,
    /// flushing the underlying transport first and buffering any interleaved notifications.
    fn poll_wait_write_rsp(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), BleGattError<T::Error>>> {
        if self.awaiting_write_rsp {
            match Pin::new(&mut self.transport).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(BleGattError::Transport(e))),
                Poll::Ready(Ok(())) => {}
            }
        }
        while self.awaiting_write_rsp {
            match self.poll_drive_cfm(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            match Pin::new(&mut self.transport).poll_recv(cx, &mut self.pdu_scratch) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.awaiting_write_rsp = false;
                    return Poll::Ready(Err(BleGattError::Transport(e)));
                }
                Poll::Ready(Ok(0)) => {
                    self.awaiting_write_rsp = false;
                    return Poll::Ready(Err(BleGattError::UnexpectedEof));
                }
                Poll::Ready(Ok(n)) => {
                    if self.pdu_scratch[0] == att::OP_ERROR_RSP && n >= 5 {
                        let err = BleGattError::AttError {
                            req_opcode: self.pdu_scratch[1],
                            handle: u16::from_le_bytes([self.pdu_scratch[2], self.pdu_scratch[3]]),
                            code: self.pdu_scratch[4],
                        };
                        self.awaiting_write_rsp = false;
                        return Poll::Ready(Err(err));
                    }
                    if self.handle_incoming_pdu(n) {
                        self.awaiting_write_rsp = false;
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncDatagram + Unpin> AsyncByteStream for AsyncBleGattStream<T> {
    type Error = BleGattError<T::Error>;

    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        // Complete any pending Handle Value Confirmation send + flush before advancing.
        match self.poll_drive_cfm(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        if !self.rx_queue.is_empty() {
            let take = buf.len().min(self.rx_queue.len());
            for slot in &mut buf[..take] {
                *slot = self.rx_queue.pop_front().unwrap_or(0);
            }
            return Poll::Ready(Ok(take));
        }

        loop {
            let this = &mut *self;
            match Pin::new(&mut this.transport).poll_recv(cx, &mut this.pdu_scratch) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(BleGattError::Transport(e))),
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                Poll::Ready(Ok(n)) => {
                    if this.awaiting_write_rsp
                        && this.pdu_scratch[0] == att::OP_ERROR_RSP
                        && n >= 5
                        && this.pdu_scratch[1] == att::OP_WRITE_REQ
                    {
                        this.awaiting_write_rsp = false;
                        return Poll::Ready(Err(BleGattError::AttError {
                            req_opcode: this.pdu_scratch[1],
                            handle: u16::from_le_bytes([this.pdu_scratch[2], this.pdu_scratch[3]]),
                            code: this.pdu_scratch[4],
                        }));
                    }
                    if this.handle_incoming_pdu(n) {
                        this.awaiting_write_rsp = false;
                    }
                    if this.cfm_state != CfmState::None {
                        // Drive confirmation send/flush; if Pending, state is retained for next poll.
                        if let Poll::Ready(Err(e)) = this.poll_drive_cfm(cx) {
                            return Poll::Ready(Err(e));
                        }
                    }
                    if !this.rx_queue.is_empty() {
                        let take = buf.len().min(this.rx_queue.len());
                        for slot in &mut buf[..take] {
                            *slot = this.rx_queue.pop_front().unwrap_or(0);
                        }
                        return Poll::Ready(Ok(take));
                    }
                }
            }
        }
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Wait for any previous ATT_WRITE_REQ acknowledgment before transmitting the next chunk.
        if self.awaiting_write_rsp {
            match self.poll_wait_write_rsp(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }

        let max_chunk = self.att_payload_mtu().min(514);
        let take = buf.len().min(max_chunk);
        let opcode = if self.handles.write_without_response {
            att::OP_WRITE_CMD
        } else {
            att::OP_WRITE_REQ
        };

        let mut pdu = [0u8; 517];
        pdu[0] = opcode;
        let [h_lo, h_hi] = self.handles.write_handle.to_le_bytes();
        pdu[1] = h_lo;
        pdu[2] = h_hi;
        pdu[3..3 + take].copy_from_slice(&buf[..take]);

        match Pin::new(&mut self.transport).poll_send(cx, &pdu[..3 + take]) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(BleGattError::Transport(e))),
            Poll::Ready(Ok(())) => {
                if !self.handles.write_without_response {
                    self.awaiting_write_rsp = true;
                }
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.poll_drive_cfm(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut self.transport).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(BleGattError::Transport(e))),
            Poll::Ready(Ok(())) => {}
        }
        self.poll_wait_write_rsp(cx)
    }
}

/// Complete `#![no_std]` async BLE GATT ELM327 diagnostic adapter.
///
/// Combines [`AsyncBleGattStream`] (ATT MTU + GATT discovery + CCCD subscription) with
/// [`AsyncElm327Client`] (`ATZ`/`ATE0`/`ATFCSH`/`ATH0`) and implements [`AsyncDiagnosticBus`].
pub struct AsyncBleGattElm327<T> {
    client: AsyncElm327Client<AsyncBleGattStream<T>>,
}

impl<T: AsyncDatagram + Unpin> AsyncBleGattElm327<T> {
    /// Discover GATT services (`0xFFF0`, `0x18F0`, or `0xFFE0`), enable notifications, and
    /// initialize the ELM327/STN protocol layer.
    pub async fn connect_and_init(transport: T) -> Result<Self, AsyncBleElm327Error<T::Error>> {
        let stream = AsyncBleGattStream::connect(transport).await?;
        let client = AsyncElm327Client::init(stream).await?;
        Ok(Self { client })
    }

    /// Initialize ELM327 over pre-discovered BLE GATT handles.
    pub async fn from_handles_and_init(
        transport: T,
        profile: BleElm327Profile,
        handles: BleGattHandles,
        mtu: u16,
    ) -> Result<Self, AsyncBleElm327Error<T::Error>> {
        let stream = AsyncBleGattStream::from_handles(transport, profile, handles, mtu);
        let client = AsyncElm327Client::init(stream).await?;
        Ok(Self { client })
    }

    pub fn profile(&self) -> BleElm327Profile {
        self.client.stream().profile()
    }

    pub fn handles(&self) -> BleGattHandles {
        self.client.stream().handles()
    }

    pub fn mtu(&self) -> u16 {
        self.client.stream().mtu()
    }

    pub fn elm_client(&self) -> &AsyncElm327Client<AsyncBleGattStream<T>> {
        &self.client
    }

    pub fn elm_client_mut(&mut self) -> &mut AsyncElm327Client<AsyncBleGattStream<T>> {
        &mut self.client
    }

    pub fn into_inner(self) -> T {
        self.client.into_inner().into_inner()
    }
}

impl<T: AsyncDatagram + Unpin> AsyncDiagnosticBus for AsyncBleGattElm327<T> {
    type Error = AsyncElm327Error<BleGattError<T::Error>>;

    fn exchange_pdu<'a>(
        &'a mut self,
        tx: CanId,
        rx: Option<CanId>,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + 'a {
        self.client.exchange_pdu(tx, rx, payload)
    }

    fn exchange_extended_pdu<'a>(
        &'a mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        self.client.exchange_extended_pdu(tx, rx, ext_addr, payload)
    }

    fn exchange_extended_pdu_asym<'a>(
        &'a mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        self.client
            .exchange_extended_pdu_asym(tx, rx, tx_ext, rx_ext, payload)
    }

    fn set_link_config<'a>(
        &'a mut self,
        link: canopy_proto::LinkConfig,
    ) -> impl Future<Output = Result<(), Self::Error>> + 'a {
        self.client.set_link_config(link)
    }

    fn is_no_response_error(&self, err: &Self::Error) -> bool {
        self.client.is_no_response_error(err)
    }
}

// === ATT discovery helpers ===

async fn att_roundtrip<T: AsyncDatagram + Unpin>(
    transport: &mut T,
    req: &[u8],
    expected_rsp: u8,
    scratch: &mut [u8; 517],
) -> Result<usize, BleGattError<T::Error>> {
    transport.send(req).await.map_err(BleGattError::Transport)?;
    loop {
        let n = transport
            .recv(scratch)
            .await
            .map_err(BleGattError::Transport)?;
        if n == 0 {
            return Err(BleGattError::UnexpectedEof);
        }
        let op = scratch[0];
        if op == expected_rsp {
            return Ok(n);
        }
        if op == att::OP_ERROR_RSP && n >= 5 {
            return Err(BleGattError::AttError {
                req_opcode: scratch[1],
                handle: u16::from_le_bytes([scratch[2], scratch[3]]),
                code: scratch[4],
            });
        }
        // Ignore asynchronous notifications/indications received during discovery.
        if op == att::OP_HANDLE_VALUE_NTF {
            continue;
        }
        if op == att::OP_HANDLE_VALUE_IND {
            let _ = transport.send(&[att::OP_HANDLE_VALUE_CFM]).await;
            continue;
        }
        return Err(BleGattError::InvalidAttPdu(op));
    }
}

async fn att_exchange_mtu<T: AsyncDatagram + Unpin>(
    transport: &mut T,
    client_mtu: u16,
    scratch: &mut [u8; 517],
) -> Result<u16, BleGattError<T::Error>> {
    let [lo, hi] = client_mtu.to_le_bytes();
    let req = [att::OP_EXCHANGE_MTU_REQ, lo, hi];
    let n = att_roundtrip(transport, &req, att::OP_EXCHANGE_MTU_RSP, scratch).await?;
    if n < 3 {
        return Err(BleGattError::InvalidAttPdu(att::OP_EXCHANGE_MTU_RSP));
    }
    let server_mtu = u16::from_le_bytes([scratch[1], scratch[2]]);
    Ok(client_mtu.min(server_mtu).max(att::DEFAULT_MTU))
}

async fn discover_elm_service<T: AsyncDatagram + Unpin>(
    transport: &mut T,
    scratch: &mut [u8; 517],
) -> Result<(BleElm327Profile, u16, u16), BleGattError<T::Error>> {
    let mut start_handle: u16 = 0x0001;
    let mut best: Option<(usize, BleElm327Profile, u16, u16)> = None;

    while start_handle != 0 {
        let [s_lo, s_hi] = start_handle.to_le_bytes();
        let [u_lo, u_hi] = att::UUID_PRIMARY_SERVICE.to_le_bytes();
        let req = [
            att::OP_READ_BY_GROUP_TYPE_REQ,
            s_lo,
            s_hi,
            0xFF,
            0xFF,
            u_lo,
            u_hi,
        ];
        let n = match att_roundtrip(transport, &req, att::OP_READ_BY_GROUP_TYPE_RSP, scratch).await
        {
            Ok(n) => n,
            Err(BleGattError::AttError {
                code: att::ERR_ATTRIBUTE_NOT_FOUND,
                ..
            }) => break,
            Err(e) => return Err(e),
        };
        if n < 2 {
            return Err(BleGattError::InvalidAttPdu(att::OP_READ_BY_GROUP_TYPE_RSP));
        }
        let entry_len = scratch[1] as usize;
        if entry_len < 6 {
            return Err(BleGattError::InvalidAttPdu(att::OP_READ_BY_GROUP_TYPE_RSP));
        }
        let mut off = 2usize;
        let mut last_end = start_handle;
        while off + entry_len <= n {
            let s = u16::from_le_bytes([scratch[off], scratch[off + 1]]);
            let e = u16::from_le_bytes([scratch[off + 2], scratch[off + 3]]);
            last_end = e;
            if entry_len == 6 {
                let uuid16 = u16::from_le_bytes([scratch[off + 4], scratch[off + 5]]);
                if let Some(prof) = BleElm327Profile::from_service_uuid(uuid16) {
                    let rank = BleElm327Profile::ALL
                        .iter()
                        .position(|&p| p == prof)
                        .unwrap_or(usize::MAX);
                    if best.is_none_or(|(best_rank, ..)| rank < best_rank) {
                        best = Some((rank, prof, s, e));
                    }
                }
            }
            off += entry_len;
        }
        if last_end == 0xFFFF {
            break;
        }
        start_handle = last_end.saturating_add(1);
    }

    best.map(|(_, p, s, e)| (p, s, e))
        .ok_or(BleGattError::ServiceNotFound)
}

async fn discover_elm_characteristics<T: AsyncDatagram + Unpin>(
    transport: &mut T,
    profile: BleElm327Profile,
    svc_start: u16,
    svc_end: u16,
    scratch: &mut [u8; 517],
) -> Result<(u16, u16, bool, u8), BleGattError<T::Error>> {
    let mut start_handle = svc_start;
    let mut notify_handle: Option<(u16, u8)> = None;
    let mut write_handle: Option<(u16, bool)> = None;

    while start_handle <= svc_end {
        let [s_lo, s_hi] = start_handle.to_le_bytes();
        let [e_lo, e_hi] = svc_end.to_le_bytes();
        let [u_lo, u_hi] = att::UUID_CHARACTERISTIC.to_le_bytes();
        let req = [att::OP_READ_BY_TYPE_REQ, s_lo, s_hi, e_lo, e_hi, u_lo, u_hi];
        let n = match att_roundtrip(transport, &req, att::OP_READ_BY_TYPE_RSP, scratch).await {
            Ok(n) => n,
            Err(BleGattError::AttError {
                code: att::ERR_ATTRIBUTE_NOT_FOUND,
                ..
            }) => break,
            Err(e) => return Err(e),
        };
        if n < 2 {
            return Err(BleGattError::InvalidAttPdu(att::OP_READ_BY_TYPE_RSP));
        }
        let entry_len = scratch[1] as usize;
        if entry_len < 7 {
            return Err(BleGattError::InvalidAttPdu(att::OP_READ_BY_TYPE_RSP));
        }
        let mut off = 2usize;
        let mut last_decl = start_handle;
        while off + entry_len <= n {
            let decl_h = u16::from_le_bytes([scratch[off], scratch[off + 1]]);
            let props = scratch[off + 2];
            let val_h = u16::from_le_bytes([scratch[off + 3], scratch[off + 4]]);
            last_decl = decl_h;
            if entry_len == 7 {
                let uuid16 = u16::from_le_bytes([scratch[off + 5], scratch[off + 6]]);
                if uuid16 == profile.notify_uuid()
                    && (props & (att::PROP_NOTIFY | att::PROP_INDICATE)) != 0
                {
                    notify_handle = Some((val_h, props));
                }
                if uuid16 == profile.write_uuid()
                    && (props & (att::PROP_WRITE | att::PROP_WRITE_NO_RSP)) != 0
                {
                    let wnr = (props & att::PROP_WRITE_NO_RSP) != 0;
                    write_handle = Some((val_h, wnr));
                }
            }
            off += entry_len;
        }
        if last_decl >= svc_end || last_decl == 0xFFFF {
            break;
        }
        start_handle = last_decl.saturating_add(1);
    }

    match (notify_handle, write_handle) {
        (Some((nh, nprops)), Some((wh, wnr))) => Ok((nh, wh, wnr, nprops)),
        _ => Err(BleGattError::CharacteristicsNotFound),
    }
}

async fn discover_cccd<T: AsyncDatagram + Unpin>(
    transport: &mut T,
    notify_val_handle: u16,
    svc_end: u16,
    scratch: &mut [u8; 517],
) -> Result<Option<u16>, BleGattError<T::Error>> {
    let mut start_handle = notify_val_handle.saturating_add(1);
    while start_handle <= svc_end {
        let [s_lo, s_hi] = start_handle.to_le_bytes();
        let [e_lo, e_hi] = svc_end.to_le_bytes();
        let req = [att::OP_FIND_INFO_REQ, s_lo, s_hi, e_lo, e_hi];
        let n = match att_roundtrip(transport, &req, att::OP_FIND_INFO_RSP, scratch).await {
            Ok(n) => n,
            Err(BleGattError::AttError {
                code: att::ERR_ATTRIBUTE_NOT_FOUND,
                ..
            }) => return Ok(None),
            Err(e) => return Err(e),
        };
        if n < 2 {
            return Err(BleGattError::InvalidAttPdu(att::OP_FIND_INFO_RSP));
        }
        let fmt = scratch[1];
        let step = match fmt {
            0x01 => 4usize,  // 16-bit UUIDs
            0x02 => 18usize, // 128-bit UUIDs
            _ => return Err(BleGattError::InvalidAttPdu(att::OP_FIND_INFO_RSP)),
        };
        let mut off = 2usize;
        let mut last_h = start_handle;
        while off + step <= n {
            let h = u16::from_le_bytes([scratch[off], scratch[off + 1]]);
            last_h = h;
            if fmt == 0x01 {
                let uuid16 = u16::from_le_bytes([scratch[off + 2], scratch[off + 3]]);
                if uuid16 == att::UUID_CCCD {
                    return Ok(Some(h));
                }
                // Stop scanning descriptors if we hit the next characteristic declaration.
                if uuid16 == att::UUID_CHARACTERISTIC {
                    return Ok(None);
                }
            }
            off += step;
        }
        if last_h >= svc_end || last_h == 0xFFFF {
            break;
        }
        start_handle = last_h.saturating_add(1);
    }
    Ok(None)
}

async fn att_write_request<T: AsyncDatagram + Unpin>(
    transport: &mut T,
    handle: u16,
    value: &[u8],
    scratch: &mut [u8; 517],
) -> Result<(), BleGattError<T::Error>> {
    let mut req = Vec::with_capacity(3 + value.len());
    req.push(att::OP_WRITE_REQ);
    req.extend_from_slice(&handle.to_le_bytes());
    req.extend_from_slice(value);
    let _ = att_roundtrip(transport, &req, att::OP_WRITE_RSP, scratch).await?;
    Ok(())
}

// === Pure #![no_std] Bluetooth MAC & GATT declaration helpers ===

/// Parsed BLE GATT Characteristic Declaration (`0x2803`) entry from an ATT
/// `READ_BY_TYPE_RSP` (`0x09`) packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GattCharDecl {
    pub decl_handle: u16,
    pub props: u8,
    pub val_handle: u16,
    /// 16-bit UUID (either native 2-byte UUID or extracted from Bluetooth Base 128-bit UUID).
    pub uuid16: Option<u16>,
}

/// Parse a Bluetooth MAC string (`"00:22:77:06:EE:3D"`, `"ble://00:22:77:06:EE:3D"`,
/// or `"bt://00:22:77:06:EE:3D"`) into little-endian `bdaddr_t` wire order.
pub fn parse_bt_mac(input: &str) -> Option<[u8; 6]> {
    let trimmed = input.trim();
    let mac = trimmed
        .strip_prefix("ble://")
        .or_else(|| trimmed.strip_prefix("bt://"))
        .unwrap_or(trimmed);
    let mut bytes = [0u8; 6];
    let mut count = 0usize;
    for part in mac.split(':') {
        if count >= 6 || part.len() != 2 {
            return None;
        }
        bytes[5 - count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count == 6 { Some(bytes) } else { None }
}

/// Score a BlueZ `/var/lib/bluetooth/<adapter>/<peer>/info` snippet for likelihood of being
/// a known BLE/BR-EDR OBD-II ELM327 adapter (`0` = unrelated device, higher = stronger match).
pub fn score_obd_bt_info(info_text: &str) -> u8 {
    let lower = info_text.to_ascii_lowercase();
    let mut score = 0u8;
    if lower.contains("carista") {
        score = score.saturating_add(40);
    }
    if lower.contains("obd")
        || lower.contains("veepeak")
        || lower.contains("vlink")
        || lower.contains("icar")
        || lower.contains("elm327")
        || lower.contains("konnwei")
        || lower.contains("viecar")
    {
        score = score.saturating_add(20);
    }
    if lower.contains("0000fff0-0000-1000-8000-00805f9b34fb")
        || lower.contains("000018f0-0000-1000-8000-00805f9b34fb")
        || lower.contains("0000ffe0-0000-1000-8000-00805f9b34fb")
    {
        score = score.saturating_add(30);
    }
    score
}

/// Parse an ATT `READ_BY_TYPE_RSP` (`0x09`) payload for GATT Characteristic Declarations (`0x2803`),
/// supporting both 16-bit UUID entries (7 bytes) and 128-bit Bluetooth Base UUID entries (21 bytes).
pub fn parse_att_char_declarations(pkt: &[u8]) -> Vec<GattCharDecl> {
    let mut out = Vec::new();
    if pkt.len() < 2 || pkt[0] != att::OP_READ_BY_TYPE_RSP {
        return out;
    }
    let item_len = pkt[1] as usize;
    if item_len < 7 {
        return out;
    }
    let mut pos = 2usize;
    while pos + item_len <= pkt.len() {
        let item = &pkt[pos..pos + item_len];
        let decl_handle = u16::from_le_bytes([item[0], item[1]]);
        let props = item[2];
        let val_handle = u16::from_le_bytes([item[3], item[4]]);
        let uuid16 = if item_len == 7 {
            Some(u16::from_le_bytes([item[5], item[6]]))
        } else if item_len == 21 {
            const BASE_PREFIX: [u8; 12] = [
                0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00,
            ];
            if item[5..17] == BASE_PREFIX && item[19] == 0x00 && item[20] == 0x00 {
                Some(u16::from_le_bytes([item[17], item[18]]))
            } else {
                None
            }
        } else {
            None
        };
        out.push(GattCharDecl {
            decl_handle,
            props,
            val_handle,
            uuid16,
        });
        pos += item_len;
    }
    out
}

/// Select `(profile, notify_handle, notify_props, write_handle, write_props)` from discovered
/// GATT characteristics for Carista (`FFF1`/`FFF2`), OBDLink (`2AF0`/`2AF1`), or HM-10 (`FFE1`).
pub fn select_elm_ble_handles(
    chars: &[GattCharDecl],
) -> Option<(BleElm327Profile, u16, u8, u16, u8)> {
    let fff1 = chars.iter().find(|c| c.uuid16 == Some(0xFFF1));
    let fff2 = chars.iter().find(|c| c.uuid16 == Some(0xFFF2));
    if let (Some(n), Some(w)) = (fff1, fff2) {
        return Some((
            BleElm327Profile::CaristaFff0,
            n.val_handle,
            n.props,
            w.val_handle,
            w.props,
        ));
    }
    let n2af0 = chars.iter().find(|c| c.uuid16 == Some(0x2AF0));
    let w2af1 = chars.iter().find(|c| c.uuid16 == Some(0x2AF1));
    if let (Some(n), Some(w)) = (n2af0, w2af1) {
        return Some((
            BleElm327Profile::ObdLink18f0,
            n.val_handle,
            n.props,
            w.val_handle,
            w.props,
        ));
    }
    if let Some(c) = chars.iter().find(|c| c.uuid16 == Some(0xFFE1)) {
        return Some((
            BleElm327Profile::Hm10Ffe0,
            c.val_handle,
            c.props,
            c.val_handle,
            c.props,
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ble_mac_parser_gatt_char_scan_and_info_scoring_work() {
        assert_eq!(
            parse_bt_mac("00:22:77:06:EE:3D"),
            Some([0x3D, 0xEE, 0x06, 0x77, 0x22, 0x00])
        );
        assert_eq!(
            parse_bt_mac("ble://00:22:77:06:EE:3D"),
            Some([0x3D, 0xEE, 0x06, 0x77, 0x22, 0x00])
        );
        assert_eq!(
            parse_bt_mac("bt://00:22:77:06:EE:3D"),
            Some([0x3D, 0xEE, 0x06, 0x77, 0x22, 0x00])
        );
        assert_eq!(parse_bt_mac("192.168.0.10:35000"), None);
        assert_eq!(parse_bt_mac("/dev/rfcomm0"), None);

        // 16-bit Carista FFF1/FFF2 characteristic declaration response
        let pkt16 = [
            0x09u8, 7, 0x51, 0x00, 0x30, 0x52, 0x00, 0xF1, 0xFF, 0x54, 0x00, 0x0C, 0x55, 0x00,
            0xF2, 0xFF,
        ];
        let chars16 = parse_att_char_declarations(&pkt16);
        assert_eq!(chars16.len(), 2);
        assert_eq!(
            select_elm_ble_handles(&chars16),
            Some((BleElm327Profile::CaristaFff0, 0x0052, 0x30, 0x0055, 0x0C))
        );

        // 128-bit Base UUID HM-10 FFE1 characteristic declaration response
        let pkt128 = [
            0x09u8, 21, 0x10, 0x00, 0x1C, 0x11, 0x00, 0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00, 0x00,
            0x80, 0x00, 0x10, 0x00, 0x00, 0xE1, 0xFF, 0x00, 0x00,
        ];
        let chars128 = parse_att_char_declarations(&pkt128);
        assert_eq!(chars128.len(), 1);
        assert_eq!(
            select_elm_ble_handles(&chars128),
            Some((BleElm327Profile::Hm10Ffe0, 0x0011, 0x1C, 0x0011, 0x1C))
        );

        let carista_info =
            "[General]\nName=Carista\nServices=0000fff0-0000-1000-8000-00805f9b34fb;\n";
        let earbuds_info = "[General]\nName=Headset\n";
        assert!(score_obd_bt_info(carista_info) >= 70);
        assert_eq!(score_obd_bt_info(earbuds_info), 0);
    }
}
