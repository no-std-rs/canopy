//! Zero-allocation `#![no_std]` async transport traits and future combinators.
//!
//! Built purely on [`core::future::Future`] and [`core::task::Poll`] with zero external
//! dependencies and zero runtime lock-in. Any `#![no_std]` or `std` executor (`rzero`,
//! Embassy, Tokio via a tiny wrapper, Linux `epoll`/`io_uring`, bare-metal DMA UART/CAN)
//! can implement these traits cleanly.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{
    future::{Future, poll_fn},
    pin::Pin,
    task::{Context, Poll},
};

use crate::can::CanFrame;
#[cfg(feature = "alloc")]
use crate::can::CanId;
#[cfg(feature = "alloc")]
use crate::link::LinkConfig;

/// Error returned by higher-level [`AsyncByteStream`] convenience operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsyncIoError<E> {
    /// Underlying stream/transport error.
    Transport(E),
    /// Peer closed the stream cleanly (`0` bytes read or written) before completion.
    UnexpectedEof,
}

impl<E> From<E> for AsyncIoError<E> {
    fn from(err: E) -> Self {
        Self::Transport(err)
    }
}

/// Error returned by [`with_timeout`] when the timeout future completes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutError;

/// Minimal `#![no_std]` non-blocking byte stream trait (UART, TCP, BLE GATT UART, RFCOMM, pipes).
///
/// Poll-based methods are inherently cancellation-safe and zero-allocation.
pub trait AsyncByteStream {
    type Error;

    /// Attempt to read bytes into `buf`.
    ///
    /// Returns `Poll::Ready(Ok(0))` on EOF, `Poll::Ready(Ok(n))` when `n > 0` bytes were read,
    /// or `Poll::Pending` after registering `cx.waker()` for wakeup.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>>;

    /// Attempt to write bytes from `buf`.
    ///
    /// Returns `Poll::Ready(Ok(n))` for the number of bytes accepted, or `Poll::Pending`
    /// when backpressured after registering `cx.waker()`.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>>;

    /// Flush buffered output bytes to the underlying transport.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>>;

    /// Read at least one byte (or `0` on EOF) into `buf`. Cancellation-safe.
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, Self::Error>> + 'a
    where
        Self: Unpin,
    {
        poll_fn(move |cx| Pin::new(&mut *self).poll_read(cx, buf))
    }

    /// Read the exact number of bytes required to fill `buf`.
    #[allow(async_fn_in_trait)]
    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), AsyncIoError<Self::Error>>
    where
        Self: Unpin,
    {
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = self
                .read(&mut buf[offset..])
                .await
                .map_err(AsyncIoError::Transport)?;
            if n == 0 {
                return Err(AsyncIoError::UnexpectedEof);
            }
            offset += n;
        }
        Ok(())
    }

    /// Write at least one byte from `buf`. Cancellation-safe.
    fn write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<usize, Self::Error>> + 'a
    where
        Self: Unpin,
    {
        poll_fn(move |cx| Pin::new(&mut *self).poll_write(cx, buf))
    }

    /// Write all bytes from `buf` to the stream.
    #[allow(async_fn_in_trait)]
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), AsyncIoError<Self::Error>>
    where
        Self: Unpin,
    {
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = self
                .write(&buf[offset..])
                .await
                .map_err(AsyncIoError::Transport)?;
            if n == 0 {
                return Err(AsyncIoError::UnexpectedEof);
            }
            offset += n;
        }
        Ok(())
    }

    /// Flush the stream. Cancellation-safe.
    fn flush(&mut self) -> impl Future<Output = Result<(), Self::Error>> + '_
    where
        Self: Unpin,
    {
        poll_fn(move |cx| Pin::new(&mut *self).poll_flush(cx))
    }
}

impl<T: AsyncByteStream + Unpin + ?Sized> AsyncByteStream for &mut T {
    type Error = T::Error;

    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        Pin::new(&mut **self).poll_read(cx, buf)
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>> {
        Pin::new(&mut **self).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut **self).poll_flush(cx)
    }
}

/// Minimal `#![no_std]` non-blocking packet/datagram transport (e.g. BLE L2CAP ATT CID `0x0004`).
pub trait AsyncDatagram {
    type Error;

    /// Attempt to send one complete datagram packet.
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pkt: &[u8],
    ) -> Poll<Result<(), Self::Error>>;

    /// Attempt to receive one complete datagram packet into `buf`.
    ///
    /// Returns the number of bytes written into `buf` (`0` indicates peer closed / EOF).
    fn poll_recv(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>>;

    /// Flush any buffered outgoing datagram bytes to the underlying transport.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    /// Send and flush one complete datagram packet. Cancellation-safe.
    #[allow(async_fn_in_trait)]
    async fn send(&mut self, pkt: &[u8]) -> Result<(), Self::Error>
    where
        Self: Unpin,
    {
        poll_fn(|cx| Pin::new(&mut *self).poll_send(cx, pkt)).await?;
        poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }

    /// Flush buffered outgoing datagrams. Cancellation-safe.
    fn flush(&mut self) -> impl Future<Output = Result<(), Self::Error>> + '_
    where
        Self: Unpin,
    {
        poll_fn(move |cx| Pin::new(&mut *self).poll_flush(cx))
    }

    /// Receive one complete datagram packet into `buf`. Cancellation-safe.
    fn recv<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, Self::Error>> + 'a
    where
        Self: Unpin,
    {
        poll_fn(move |cx| Pin::new(&mut *self).poll_recv(cx, buf))
    }
}

impl<T: AsyncDatagram + Unpin + ?Sized> AsyncDatagram for &mut T {
    type Error = T::Error;

    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pkt: &[u8],
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut **self).poll_send(cx, pkt)
    }

    fn poll_recv(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        Pin::new(&mut **self).poll_recv(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut **self).poll_flush(cx)
    }
}

/// Minimal `#![no_std]` async delay provider for ISO-TP `STmin` pacing and frame timeouts.
pub trait AsyncDelay {
    /// Sleep asynchronously for at least `us` microseconds without blocking the executor thread.
    fn delay_us(&mut self, us: u32) -> impl Future<Output = ()> + '_;
}

/// Zero-overhead delay that completes immediately (ideal for deterministic unit tests and emulators).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDelay;

impl AsyncDelay for NoopDelay {
    fn delay_us(&mut self, _us: u32) -> impl Future<Output = ()> + '_ {
        core::future::ready(())
    }
}

impl<T: AsyncDelay + ?Sized> AsyncDelay for &mut T {
    fn delay_us(&mut self, us: u32) -> impl Future<Output = ()> + '_ {
        (**self).delay_us(us)
    }
}

/// Zero-allocation `#![no_std]` non-blocking CAN / CAN-FD bus trait.
///
/// Poll-based `poll_send` and `poll_recv` are cancellation-safe and support racing with
/// [`with_timeout`] or any reactor timer without losing frames.
pub trait AsyncCanBus {
    type Error;

    /// Attempt to enqueue one CAN/CAN-FD frame for transmission.
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        frame: &CanFrame,
    ) -> Poll<Result<(), Self::Error>>;

    /// Attempt to receive the next CAN/CAN-FD frame from the bus.
    fn poll_recv(self: Pin<&mut Self>, cx: &mut Context<'_>)
    -> Poll<Result<CanFrame, Self::Error>>;

    /// Asynchronously transmit one CAN frame. Cancellation-safe.
    fn send_frame<'a>(
        &'a mut self,
        frame: &'a CanFrame,
    ) -> impl Future<Output = Result<(), Self::Error>> + 'a
    where
        Self: Unpin,
    {
        poll_fn(move |cx| Pin::new(&mut *self).poll_send(cx, frame))
    }

    /// Asynchronously receive one CAN frame. Cancellation-safe.
    fn recv_frame(&mut self) -> impl Future<Output = Result<CanFrame, Self::Error>> + '_
    where
        Self: Unpin,
    {
        poll_fn(move |cx| Pin::new(&mut *self).poll_recv(cx))
    }

    /// Receive one CAN frame, aborting with `Err(TimeoutError)` if `timeout` finishes first.
    ///
    /// Because `poll_recv` is cancellation-safe, dropping this future on timeout never loses a frame.
    fn recv_frame_with_timeout<'a, T>(
        &'a mut self,
        timeout: T,
    ) -> impl Future<Output = Result<Result<CanFrame, Self::Error>, TimeoutError>> + 'a
    where
        Self: Unpin,
        T: Future<Output = ()> + 'a,
    {
        with_timeout(self.recv_frame(), timeout)
    }
}

impl<T: AsyncCanBus + Unpin + ?Sized> AsyncCanBus for &mut T {
    type Error = T::Error;

    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        frame: &CanFrame,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut **self).poll_send(cx, frame)
    }

    fn poll_recv(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<CanFrame, Self::Error>> {
        Pin::new(&mut **self).poll_recv(cx)
    }
}

/// Future combinator returned by [`with_timeout`].
pub struct WithTimeout<F, T> {
    future: F,
    timeout: T,
}

impl<F: Future, T: Future<Output = ()>> Future for WithTimeout<F, T> {
    type Output = Result<F::Output, TimeoutError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: We never move `future` or `timeout` out of `self`; both remain structurally pinned.
        let (future, timeout) = unsafe {
            let this = self.get_unchecked_mut();
            (
                Pin::new_unchecked(&mut this.future),
                Pin::new_unchecked(&mut this.timeout),
            )
        };
        if let Poll::Ready(val) = future.poll(cx) {
            return Poll::Ready(Ok(val));
        }
        if timeout.poll(cx).is_ready() {
            return Poll::Ready(Err(TimeoutError));
        }
        Poll::Pending
    }
}

/// Race `future` against a `timeout` future with zero heap allocation.
///
/// Polls `future` first on each wakeup so an immediately-ready result always wins.
pub fn with_timeout<F: Future, T: Future<Output = ()>>(future: F, timeout: T) -> WithTimeout<F, T> {
    WithTimeout { future, timeout }
}

/// High-level `#![no_std]` (`alloc`) async OBD-II / UDS / KWP2000 diagnostic transport.
///
/// Implemented by [`crate::AsyncIsoTp`], `AsyncElm327Client`, `AsyncBleGattElm327`,
/// and `AsyncVehicleEmulatorBus`.
#[cfg(feature = "alloc")]
pub trait AsyncDiagnosticBus {
    type Error;

    /// Send one application-layer OBD-II / UDS / KWP2000 PDU to `tx` (optionally filtering
    /// responses from `rx`) and return the reassembled reply payload.
    fn exchange_pdu<'a>(
        &'a mut self,
        tx: CanId,
        rx: Option<CanId>,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + 'a;

    /// Optional ISO 15765-2 Extended Addressing exchange (e.g. Toyota `0x750 -> 0x758`,
    /// `ext_addr = 0x40` Main Body or `0xB5` Smart Key).
    ///
    /// Transports that do not support extended addressing inherit the default `Ok(None)`.
    fn exchange_extended_pdu<'a>(
        &'a mut self,
        _tx: u16,
        _rx: u16,
        _ext_addr: u8,
        _payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        core::future::ready(Ok(None))
    }

    /// Optional asymmetric ISO 15765-2 Extended Addressing exchange (e.g. BMW `0x6F1:<ec> ->
    /// 0x6<ec>:F1` where `tx_ext != rx_ext`, or Toyota symmetric `tx_ext == rx_ext`).
    ///
    /// Defaults to calling [`Self::exchange_extended_pdu`] when `tx_ext == rx_ext`, otherwise `Ok(None)`.
    fn exchange_extended_pdu_asym<'a>(
        &'a mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        async move {
            if tx_ext == rx_ext {
                self.exchange_extended_pdu(tx, rx, tx_ext, payload).await
            } else {
                Ok(None)
            }
        }
    }

    /// Optionally switch physical bus / link protocol (HS-CAN, MS-CAN 125k, SW-CAN 33.3k, 29-bit).
    ///
    /// Single-bus transports inherit the default no-op `Ok(())`.
    fn set_link_config<'a>(
        &'a mut self,
        _link: LinkConfig,
    ) -> impl Future<Output = Result<(), Self::Error>> + 'a {
        core::future::ready(Ok(()))
    }

    /// Returns `true` when `err` indicates that no ECU replied (e.g. ELM327 `NO DATA`,
    /// ISO-TP RX timeout, or DoIP diagnostic NACK) rather than a fatal transport disconnect.
    ///
    /// High-level multi-ECU scanners use this to fall back across protocols or mark an ECU
    /// offline without aborting the entire vehicle scan.
    fn is_no_response_error(&self, _err: &Self::Error) -> bool {
        false
    }
}

/// Alias for [`AsyncDiagnosticBus`] for callers preferring UDS transport terminology.
#[cfg(feature = "alloc")]
pub use AsyncDiagnosticBus as AsyncUdsTransport;

#[cfg(feature = "alloc")]
impl<T: AsyncDiagnosticBus + ?Sized> AsyncDiagnosticBus for &mut T {
    type Error = T::Error;

    fn exchange_pdu<'a>(
        &'a mut self,
        tx: CanId,
        rx: Option<CanId>,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + 'a {
        (**self).exchange_pdu(tx, rx, payload)
    }

    fn exchange_extended_pdu<'a>(
        &'a mut self,
        tx: u16,
        rx: u16,
        ext_addr: u8,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        (**self).exchange_extended_pdu(tx, rx, ext_addr, payload)
    }

    fn exchange_extended_pdu_asym<'a>(
        &'a mut self,
        tx: u16,
        rx: u16,
        tx_ext: u8,
        rx_ext: u8,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + 'a {
        (**self).exchange_extended_pdu_asym(tx, rx, tx_ext, rx_ext, payload)
    }

    fn set_link_config<'a>(
        &'a mut self,
        link: LinkConfig,
    ) -> impl Future<Output = Result<(), Self::Error>> + 'a {
        (**self).set_link_config(link)
    }

    fn is_no_response_error(&self, err: &Self::Error) -> bool {
        (**self).is_no_response_error(err)
    }
}
