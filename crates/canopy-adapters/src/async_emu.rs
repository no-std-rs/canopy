//! `#![no_std]` async wrappers around `canopy-emu`'s [`VehicleEmulator`] and [`VirtualElm327`].
//!
//! Enables full end-to-end async protocol, ISO-TP, ELM327, garage telemetry, and comfort
//! customization testing with zero hardware and deterministic `Poll::Pending` injection.

use alloc::{collections::VecDeque, vec::Vec};
use core::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll},
};

use canopy_emu::VehicleEmulator;
use canopy_proto::{AsyncByteStream, AsyncCanBus, AsyncDiagnosticBus, CanFrame, CanId};

use crate::elm327::VirtualElm327;

/// Errors returned by [`AsyncVehicleEmulatorBus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsyncEmuError {
    /// No emulated ECU responded to the requested CAN ID / payload.
    NoResponse,
}

/// `#![no_std]` async diagnostic & CAN bus adapter backed by [`VehicleEmulator`].
///
/// Implements both:
/// - [`AsyncDiagnosticBus`] (`AsyncUdsTransport`) for direct PDU / extended-PDU exchanges
/// - [`AsyncCanBus`] so [`canopy_proto::AsyncIsoTp`] can run full ISO-TP framing on top!
pub struct AsyncVehicleEmulatorBus {
    emu: VehicleEmulator,
    rx_frames: VecDeque<CanFrame>,
    exchange_count: usize,
    pending_polls_per_op: usize,
    can_pending_remaining: usize,
}

impl AsyncVehicleEmulatorBus {
    /// Wrap a [`VehicleEmulator`] with immediate (`0` pending polls) async completion.
    pub fn new(emu: VehicleEmulator) -> Self {
        Self {
            emu,
            rx_frames: VecDeque::new(),
            exchange_count: 0,
            pending_polls_per_op: 0,
            can_pending_remaining: 0,
        }
    }

    /// Inject `n` `Poll::Pending` yields (with explicit `cx.waker().wake_by_ref()`) before each
    /// async operation completes — ideal for testing executor wakeup & cancellation paths.
    pub fn with_pending_polls(mut self, n: usize) -> Self {
        self.pending_polls_per_op = n;
        self.can_pending_remaining = n;
        self
    }

    pub fn emulator(&self) -> &VehicleEmulator {
        &self.emu
    }

    pub fn emulator_mut(&mut self) -> &mut VehicleEmulator {
        &mut self.emu
    }

    pub fn into_inner(self) -> VehicleEmulator {
        self.emu
    }

    /// Total number of `exchange_pdu` / `exchange_extended_pdu` calls executed on this bus.
    pub fn exchange_count(&self) -> usize {
        self.exchange_count
    }

    /// Reset [`Self::exchange_count`] back to zero.
    pub fn reset_exchange_count(&mut self) {
        self.exchange_count = 0;
    }

    async fn yield_configured_pending(&self) {
        let mut remaining = self.pending_polls_per_op;
        poll_fn(move |cx| {
            if remaining > 0 {
                remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }
}

impl AsyncDiagnosticBus for AsyncVehicleEmulatorBus {
    type Error = AsyncEmuError;

    async fn exchange_pdu(
        &mut self,
        tx: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        self.yield_configured_pending().await;
        self.exchange_count += 1;
        let replies = self.emu.exchange_pdu(tx, payload);
        let matched = match rx {
            Some(rx_id) => replies
                .into_iter()
                .find(|r| r.response_id == rx_id)
                .map(|r| r.payload),
            None => replies.into_iter().next().map(|r| r.payload),
        };
        matched.ok_or(AsyncEmuError::NoResponse)
    }

    async fn exchange_extended_pdu(
        &mut self,
        tx: u16,
        _rx: u16,
        ext_addr: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        self.yield_configured_pending().await;
        self.exchange_count += 1;
        Ok(self
            .emu
            .exchange_extended_pdu(CanId::Standard(tx), ext_addr, payload)
            .map(|r| r.payload))
    }

    async fn exchange_extended_pdu_asym(
        &mut self,
        tx: u16,
        _rx: u16,
        tx_ext: u8,
        _rx_ext: u8,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        self.yield_configured_pending().await;
        self.exchange_count += 1;
        Ok(self
            .emu
            .exchange_extended_pdu(CanId::Standard(tx), tx_ext, payload)
            .map(|r| r.payload))
    }

    fn is_no_response_error(&self, err: &Self::Error) -> bool {
        matches!(err, AsyncEmuError::NoResponse)
    }
}

impl AsyncCanBus for AsyncVehicleEmulatorBus {
    type Error = AsyncEmuError;

    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        frame: &CanFrame,
    ) -> Poll<Result<(), Self::Error>> {
        if self.can_pending_remaining > 0 {
            self.can_pending_remaining -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.can_pending_remaining = self.pending_polls_per_op;
        let out = self.emu.exchange_can_frame(frame);
        self.rx_frames.extend(out);
        Poll::Ready(Ok(()))
    }

    fn poll_recv(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<CanFrame, Self::Error>> {
        if self.can_pending_remaining > 0 {
            self.can_pending_remaining -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.can_pending_remaining = self.pending_polls_per_op;
        if let Some(frame) = self.rx_frames.pop_front() {
            Poll::Ready(Ok(frame))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// `#![no_std]` [`AsyncByteStream`] backed by [`VirtualElm327`].
///
/// Supports configurable read/write chunk fragmentation and `Poll::Pending` injection so
/// [`crate::AsyncElm327Client`] can be end-to-end tested against all 28 emulated vehicle brands.
pub struct AsyncVirtualElm327Stream {
    elm: VirtualElm327,
    cmd_line: Vec<u8>,
    out_buf: VecDeque<u8>,
    max_read_chunk: usize,
    max_write_chunk: usize,
    pending_per_io: usize,
    pending_remaining: usize,
    pending_yields: usize,
    commands_handled: usize,
}

impl AsyncVirtualElm327Stream {
    pub fn new(elm: VirtualElm327) -> Self {
        Self {
            elm,
            cmd_line: Vec::with_capacity(64),
            out_buf: VecDeque::new(),
            max_read_chunk: usize::MAX,
            max_write_chunk: usize::MAX,
            pending_per_io: 0,
            pending_remaining: 0,
            pending_yields: 0,
            commands_handled: 0,
        }
    }

    /// Cap the bytes returned per `poll_read` call (e.g. `1` or `3` for fragmented-stream tests).
    pub fn with_max_read_chunk(mut self, max_bytes: usize) -> Self {
        self.max_read_chunk = max_bytes.max(1);
        self
    }

    /// Cap the bytes accepted per `poll_write` call (for partial-write tests).
    pub fn with_max_write_chunk(mut self, max_bytes: usize) -> Self {
        self.max_write_chunk = max_bytes.max(1);
        self
    }

    /// Inject `n` `Poll::Pending` cycles before each read/write succeeds.
    pub fn with_pending_per_io(mut self, n: usize) -> Self {
        self.pending_per_io = n;
        self.pending_remaining = n;
        self
    }

    pub fn elm(&self) -> &VirtualElm327 {
        &self.elm
    }

    pub fn elm_mut(&mut self) -> &mut VirtualElm327 {
        &mut self.elm
    }

    pub fn pending_yields(&self) -> usize {
        self.pending_yields
    }

    pub fn commands_handled(&self) -> usize {
        self.commands_handled
    }
}

impl AsyncByteStream for AsyncVirtualElm327Stream {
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
        for &b in &buf[..accept] {
            if b == b'\r' || b == b'\n' {
                if self.cmd_line.is_empty() && b == b'\n' {
                    continue;
                }
                let line = alloc::string::String::from_utf8_lossy(&self.cmd_line).into_owned();
                self.cmd_line.clear();
                let resp = self.elm.handle_line(&line);
                self.commands_handled += 1;
                self.out_buf.extend(resp.as_bytes());
            } else if self.cmd_line.len() < 1024 {
                self.cmd_line.push(b);
            }
        }
        Poll::Ready(Ok(accept))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}
