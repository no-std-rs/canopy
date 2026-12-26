//! Pure `#![no_std]`, zero-allocation async ISO 15765-2 (ISO-TP) transport engine.
//!
//! Drives single-frame and multi-frame (`SF`/`FF`/`FC`/`CF`) exchanges over any [`AsyncCanBus`]
//! with non-blocking `STmin` pacing via [`AsyncDelay`], Flow Control `Wait` handling,
//! optional per-frame timeouts, and automatic skipping of UDS `0x7F <sid> 0x78`
//! (`ResponsePending`) interim frames without ever blocking an OS thread.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "alloc")]
use crate::async_io::AsyncDiagnosticBus;
use crate::{
    async_io::{AsyncCanBus, AsyncDelay, NoopDelay, with_timeout},
    can::{CanFrame, CanId},
    isotp::{FlowStatus, IsoTpError, IsoTpRx, IsoTpTx, RxOutcome},
    uds::NegativeResponseCode,
};

/// Convert an ISO 15765-2 `STmin` byte into microseconds.
///
/// - `0x00..=0x7F`: `0..=127` milliseconds (`st_min * 1_000` us)
/// - `0xF1..=0xF9`: `100..=900` microseconds (`(st_min - 0xF0) * 100` us)
/// - Reserved values: clamped to `127_000` us (127 ms) per ISO 15765-2.
pub const fn st_min_to_us(st_min: u8) -> u32 {
    match st_min {
        0x00..=0x7F => (st_min as u32) * 1_000,
        0xF1..=0xF9 => ((st_min - 0xF0) as u32) * 100,
        _ => 127_000,
    }
}

/// Configuration parameters for [`AsyncIsoTp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncIsoTpConfig {
    /// Padding byte for classic CAN / CAN-FD frames (typically `0x55`, `0xCC`, or `0x00`).
    pub pad: u8,
    /// Flow Control Block Size (`BS`) advertised when receiving multi-frame PDUs (`0` = unlimited).
    pub rx_block_size: u8,
    /// Flow Control `STmin` advertised when receiving multi-frame PDUs (`0x00` = no delay).
    pub rx_st_min: u8,
    /// Maximum consecutive UDS `0x7F <sid> 0x78` (`ResponsePending`) PDUs before aborting.
    pub max_pending_responses: u8,
    /// Maximum consecutive ISO-TP `FlowStatus::Wait` frames before aborting.
    pub max_fc_wait: u8,
    /// Transmit using CAN-FD ISO-TP framing (`next_frame_fd`) instead of 8-byte classic CAN.
    pub use_can_fd: bool,
    /// Maximum CAN-FD frame length (`8..=64`) when `use_can_fd` is enabled.
    pub fd_max_dl: usize,
    /// Optional per-frame RX timeout in microseconds (enforced via [`AsyncDelay`]).
    pub rx_timeout_us: Option<u32>,
}

impl Default for AsyncIsoTpConfig {
    fn default() -> Self {
        Self {
            pad: 0x55,
            rx_block_size: 0,
            rx_st_min: 0,
            max_pending_responses: 16,
            max_fc_wait: 10,
            use_can_fd: false,
            fd_max_dl: 64,
            rx_timeout_us: None,
        }
    }
}

/// Errors produced by [`AsyncIsoTp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsyncIsoTpError<E> {
    /// Underlying CAN bus I/O error.
    Bus(E),
    /// ISO 15765-2 framing / sequence / capacity error.
    IsoTp(IsoTpError),
    /// Empty request payload passed to `send_pdu`.
    EmptyPayload,
    /// Timed out waiting for a Flow Control or response frame.
    Timeout,
    /// Peer sent more consecutive `FlowStatus::Wait` frames than `max_fc_wait`.
    FlowWaitExceeded,
    /// Peer sent more consecutive UDS `0x7F xx 0x78` frames than `max_pending_responses`.
    TooManyPendingResponses,
}

impl<E> From<IsoTpError> for AsyncIsoTpError<E> {
    fn from(err: IsoTpError) -> Self {
        Self::IsoTp(err)
    }
}

/// Non-blocking, zero-allocation `#![no_std]` ISO-TP transport engine.
///
/// The internal reassembly buffer size `N` defaults to `4096` bytes (ISO 15765-2 classic max),
/// keeping the entire state machine on the stack or static RAM with zero heap allocation.
pub struct AsyncIsoTp<B, D = NoopDelay, const N: usize = 4096> {
    bus: B,
    delay: D,
    config: AsyncIsoTpConfig,
    rx: IsoTpRx<N>,
}

impl<B, const N: usize> AsyncIsoTp<B, NoopDelay, N> {
    /// Create an `AsyncIsoTp` engine with [`NoopDelay`] and default configuration.
    pub const fn new(bus: B) -> Self {
        Self::with_delay_and_config(
            bus,
            NoopDelay,
            AsyncIsoTpConfig {
                pad: 0x55,
                rx_block_size: 0,
                rx_st_min: 0,
                max_pending_responses: 16,
                max_fc_wait: 10,
                use_can_fd: false,
                fd_max_dl: 64,
                rx_timeout_us: None,
            },
        )
    }
}

impl<B, D, const N: usize> AsyncIsoTp<B, D, N> {
    /// Create an `AsyncIsoTp` engine with a custom [`AsyncDelay`] and [`AsyncIsoTpConfig`].
    pub const fn with_delay_and_config(bus: B, delay: D, config: AsyncIsoTpConfig) -> Self {
        Self {
            bus,
            delay,
            config,
            rx: IsoTpRx::new(),
        }
    }

    pub fn config(&self) -> &AsyncIsoTpConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut AsyncIsoTpConfig {
        &mut self.config
    }

    pub fn bus(&self) -> &B {
        &self.bus
    }

    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    pub fn delay(&self) -> &D {
        &self.delay
    }

    pub fn delay_mut(&mut self) -> &mut D {
        &mut self.delay
    }

    pub fn into_inner(self) -> (B, D) {
        (self.bus, self.delay)
    }
}

impl<B, D, const N: usize> AsyncIsoTp<B, D, N>
where
    B: AsyncCanBus + Unpin,
    D: AsyncDelay,
{
    /// Receive the next CAN frame matching `predicate`, keeping a single `rx_timeout_us`
    /// deadline active across discarded unrelated frames so busy shared buses cannot starve timeouts.
    async fn recv_matching_frame<F>(
        &mut self,
        mut predicate: F,
    ) -> Result<CanFrame, AsyncIsoTpError<B::Error>>
    where
        F: FnMut(&CanFrame) -> bool,
    {
        let bus = &mut self.bus;
        let delay = &mut self.delay;
        let recv_loop = async {
            loop {
                let frame = bus.recv_frame().await.map_err(AsyncIsoTpError::Bus)?;
                if predicate(&frame) {
                    return Ok(frame);
                }
            }
        };
        if let Some(us) = self.config.rx_timeout_us {
            match with_timeout(recv_loop, delay.delay_us(us)).await {
                Ok(res) => res,
                Err(_) => Err(AsyncIsoTpError::Timeout),
            }
        } else {
            recv_loop.await
        }
    }

    async fn wait_flow_control(
        &mut self,
        rx_id: CanId,
    ) -> Result<(u8, u32), AsyncIsoTpError<B::Error>> {
        let mut wait_count: u8 = 0;
        loop {
            let frame = self
                .recv_matching_frame(|f| {
                    f.id == rx_id && f.payload().first().is_some_and(|b| (b >> 4) == 0x3)
                })
                .await?;
            let mut fc_parser = IsoTpRx::<8>::new();
            match fc_parser.push_frame(&frame) {
                Ok(RxOutcome::FlowControl {
                    status: FlowStatus::ContinueToSend,
                    block_size,
                    st_min,
                }) => {
                    return Ok((block_size, st_min_to_us(st_min)));
                }
                Ok(RxOutcome::FlowControl {
                    status: FlowStatus::Wait,
                    ..
                }) => {
                    wait_count = wait_count.saturating_add(1);
                    if wait_count > self.config.max_fc_wait {
                        return Err(AsyncIsoTpError::FlowWaitExceeded);
                    }
                }
                Ok(RxOutcome::FlowControl {
                    status: FlowStatus::Overflow,
                    ..
                }) => {
                    return Err(AsyncIsoTpError::IsoTp(IsoTpError::FlowOverflow));
                }
                _ => {
                    // Malformed FC frame; continue waiting under next deadline.
                }
            }
        }
    }

    fn next_tx_frame(&self, tx: &mut IsoTpTx<'_>) -> Option<CanFrame> {
        if self.config.use_can_fd {
            tx.next_frame_fd(self.config.fd_max_dl)
        } else {
            tx.next_frame()
        }
    }

    /// Transmit one ISO-TP PDU (single-frame or multi-frame FF/FC/CF with `STmin` pacing).
    pub async fn send_pdu(
        &mut self,
        tx_id: CanId,
        rx_id: CanId,
        payload: &[u8],
    ) -> Result<(), AsyncIsoTpError<B::Error>> {
        if payload.is_empty() {
            return Err(AsyncIsoTpError::EmptyPayload);
        }
        let mut tx = IsoTpTx::new(tx_id, payload, self.config.pad);
        let first = self
            .next_tx_frame(&mut tx)
            .ok_or(AsyncIsoTpError::EmptyPayload)?;
        self.bus
            .send_frame(&first)
            .await
            .map_err(AsyncIsoTpError::Bus)?;

        // Peek whether any consecutive frames remain.
        let Some(mut next_cf) = self.next_tx_frame(&mut tx) else {
            return Ok(());
        };

        // Multi-frame transfer: await initial Flow Control from peer.
        let (mut block_size, mut st_min_us) = self.wait_flow_control(rx_id).await?;
        let mut sent_in_block: u8 = 0;

        loop {
            if st_min_us > 0 {
                self.delay.delay_us(st_min_us).await;
            }
            self.bus
                .send_frame(&next_cf)
                .await
                .map_err(AsyncIsoTpError::Bus)?;
            sent_in_block = sent_in_block.wrapping_add(1);

            let Some(following) = self.next_tx_frame(&mut tx) else {
                return Ok(());
            };
            next_cf = following;

            if block_size != 0 && sent_in_block >= block_size {
                let (bs, st) = self.wait_flow_control(rx_id).await?;
                block_size = bs;
                st_min_us = st;
                sent_in_block = 0;
            }
        }
    }

    /// Receive one reassembled ISO-TP PDU into `out` (zero heap allocation).
    ///
    /// When `rx_filter` is `Some(id)`, only frames with `frame.id == id` are accepted and Flow
    /// Control frames are sent on `tx_id`. When `rx_filter` is `None`, matches the standard
    /// response CAN ID (or `0x7E8..=0x7EF` for OBD functional `0x7DF`) and derives the physical
    /// Flow Control TX ID automatically.
    pub async fn recv_pdu_into(
        &mut self,
        tx_id: CanId,
        rx_filter: Option<CanId>,
        out: &mut [u8],
    ) -> Result<(CanId, usize), AsyncIsoTpError<B::Error>> {
        self.rx.reset();
        let mut locked_rx: Option<CanId> = rx_filter;
        let mut cf_in_block: u8 = 0;

        loop {
            let frame = self
                .recv_matching_frame(|f| {
                    let id_ok = match locked_rx {
                        Some(expected) => f.id == expected,
                        None => matches_implicit_rx(tx_id, f.id),
                    };
                    // Ignore stray Flow Control frames while waiting for response data.
                    let not_fc = f.payload().first().is_none_or(|b| (b >> 4) != 0x3);
                    id_ok && not_fc
                })
                .await?;

            match self.rx.push_frame(&frame)? {
                RxOutcome::Complete(len) => {
                    if out.len() < len {
                        return Err(AsyncIsoTpError::IsoTp(IsoTpError::BufferTooSmall));
                    }
                    out[..len].copy_from_slice(self.rx.payload());
                    return Ok((frame.id, len));
                }
                RxOutcome::NeedFlowControl { .. } => {
                    locked_rx = Some(frame.id);
                    cf_in_block = 0;
                    let fc_tx = derive_fc_tx_id(tx_id, frame.id);
                    let fc = IsoTpTx::flow_control_cts(
                        fc_tx,
                        self.config.rx_block_size,
                        self.config.rx_st_min,
                        self.config.pad,
                    );
                    self.bus
                        .send_frame(&fc)
                        .await
                        .map_err(AsyncIsoTpError::Bus)?;
                }
                RxOutcome::InProgress { .. } => {
                    if self.config.rx_block_size != 0 {
                        cf_in_block = cf_in_block.wrapping_add(1);
                        if cf_in_block >= self.config.rx_block_size {
                            cf_in_block = 0;
                            let fc_tx = derive_fc_tx_id(tx_id, frame.id);
                            let fc = IsoTpTx::flow_control_cts(
                                fc_tx,
                                self.config.rx_block_size,
                                self.config.rx_st_min,
                                self.config.pad,
                            );
                            self.bus
                                .send_frame(&fc)
                                .await
                                .map_err(AsyncIsoTpError::Bus)?;
                        }
                    }
                }
                RxOutcome::FlowControl { .. } => {
                    // Ignore stray FC frames while waiting for response data.
                }
            }
        }
    }

    /// Execute one complete UDS/OBD-II request-response exchange into `response_buf` with zero heap allocation.
    ///
    /// Automatically skips intermediate UDS `0x7F <req_sid> 0x78` (`ResponsePending`) frames
    /// up to `config.max_pending_responses`.
    pub async fn exchange_pdu_into(
        &mut self,
        tx_id: CanId,
        rx_filter: Option<CanId>,
        request: &[u8],
        response_buf: &mut [u8],
    ) -> Result<(CanId, usize), AsyncIsoTpError<B::Error>> {
        let fc_rx_id = rx_filter.unwrap_or_else(|| derive_default_rx_id(tx_id));
        self.send_pdu(tx_id, fc_rx_id, request).await?;

        let req_sid = request[0];
        let mut pending_seen: u8 = 0;
        loop {
            let (resp_id, n) = self.recv_pdu_into(tx_id, rx_filter, response_buf).await?;
            if is_response_pending(&response_buf[..n], req_sid) {
                pending_seen = pending_seen.saturating_add(1);
                if pending_seen > self.config.max_pending_responses {
                    return Err(AsyncIsoTpError::TooManyPendingResponses);
                }
                continue;
            }
            return Ok((resp_id, n));
        }
    }
}

#[cfg(feature = "alloc")]
impl<B, D, const N: usize> AsyncDiagnosticBus for AsyncIsoTp<B, D, N>
where
    B: AsyncCanBus + Unpin,
    D: AsyncDelay,
{
    type Error = AsyncIsoTpError<B::Error>;

    async fn exchange_pdu(
        &mut self,
        tx: CanId,
        rx: Option<CanId>,
        payload: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let mut buf = alloc::vec![0u8; N];
        let (_, len) = self.exchange_pdu_into(tx, rx, payload, &mut buf).await?;
        buf.truncate(len);
        Ok(buf)
    }

    fn is_no_response_error(&self, err: &Self::Error) -> bool {
        matches!(err, AsyncIsoTpError::Timeout)
    }
}

const fn is_response_pending(pdu: &[u8], req_sid: u8) -> bool {
    pdu.len() >= 3
        && pdu[0] == 0x7F
        && pdu[1] == req_sid
        && pdu[2] == NegativeResponseCode::RequestCorrectlyReceivedResponsePending as u8
}

const fn derive_default_rx_id(tx: CanId) -> CanId {
    match tx {
        CanId::Standard(0x7DF) => CanId::Standard(0x7E8),
        CanId::Standard(id) if id <= 0x7F7 => CanId::Standard(id + 8),
        CanId::Standard(id) => CanId::Standard(id),
        CanId::Extended(id) if (id & 0x00FF_0000) == 0x00DA_0000 => {
            let ta = (id >> 8) & 0xFF;
            let sa = id & 0xFF;
            CanId::Extended((id & 0xFFFF_0000) | (sa << 8) | ta)
        }
        CanId::Extended(id) => CanId::Extended(id.saturating_add(8)),
    }
}

const fn matches_implicit_rx(tx: CanId, candidate: CanId) -> bool {
    match (tx, candidate) {
        (CanId::Standard(0x7DF), CanId::Standard(id)) => id >= 0x7E8 && id <= 0x7EF,
        (CanId::Extended(tx_id), CanId::Extended(cand_id))
            if (tx_id & 0xFFFF_FF00) == 0x18DB_3300 =>
        {
            let tester_sa = tx_id & 0xFF;
            (cand_id & 0xFFFF_FF00) == (0x18DA_0000 | (tester_sa << 8))
        }
        _ => {
            candidate.raw() == derive_default_rx_id(tx).raw()
                && candidate.is_extended() == tx.is_extended()
        }
    }
}

const fn derive_fc_tx_id(tx: CanId, rx_seen: CanId) -> CanId {
    match (tx, rx_seen) {
        (CanId::Standard(0x7DF), CanId::Standard(rx)) if rx >= 0x7E8 && rx <= 0x7EF => {
            CanId::Standard(rx - 8)
        }
        (CanId::Extended(tx_id), CanId::Extended(rx))
            if (tx_id & 0xFFFF_FF00) == 0x18DB_3300
                && (rx & 0xFFFF_FF00) == (0x18DA_0000 | ((tx_id & 0xFF) << 8)) =>
        {
            let sa = rx & 0xFF;
            let ta = (rx >> 8) & 0xFF;
            CanId::Extended(0x18DA_0000 | (sa << 8) | ta)
        }
        _ => tx,
    }
}

#[cfg(test)]
mod tests {
    use core::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };

    use super::*;

    /// Tiny `#![no_std]` counting `Waker` so tests verify explicit `Poll::Pending` -> wakeup -> `Poll::Ready`.
    struct WakeCounter(AtomicUsize);

    impl WakeCounter {
        const fn new() -> Self {
            Self(AtomicUsize::new(0))
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }

        fn waker(&'static self) -> Waker {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                RawWaker::new(ptr, &VTABLE)
            }
            unsafe fn wake_fn(ptr: *const ()) {
                unsafe {
                    (*(ptr as *const WakeCounter))
                        .0
                        .fetch_add(1, Ordering::SeqCst);
                }
            }
            unsafe fn drop_fn(_ptr: *const ()) {}
            static VTABLE: RawWakerVTable =
                RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
            let raw = RawWaker::new(self as *const WakeCounter as *const (), &VTABLE);
            // SAFETY: VTABLE functions uphold RawWaker contract for `&'static WakeCounter`.
            unsafe { Waker::from_raw(raw) }
        }
    }

    /// Fixed-capacity mock CAN bus that deliberately yields `Poll::Pending` before each frame.
    struct PendingCanBus {
        rx_queue: [Option<CanFrame>; 32],
        rx_head: usize,
        rx_tail: usize,
        tx_log: [Option<CanFrame>; 32],
        tx_len: usize,
        pending_remaining: usize,
        pending_per_op: usize,
        pending_count: usize,
        /// Optional automatic peer reply generator triggered when a matching frame is sent.
        auto_fc: Option<(CanId, u8, u8)>, // (fc_id, block_size, st_min)
        auto_fc_every_cf: u8,
        cf_seen: u8,
    }

    impl PendingCanBus {
        fn new(pending_per_op: usize) -> Self {
            Self {
                rx_queue: [None; 32],
                rx_head: 0,
                rx_tail: 0,
                tx_log: [None; 32],
                tx_len: 0,
                pending_remaining: pending_per_op,
                pending_per_op,
                pending_count: 0,
                auto_fc: None,
                auto_fc_every_cf: 0,
                cf_seen: 0,
            }
        }

        fn push_rx(&mut self, frame: CanFrame) {
            self.rx_queue[self.rx_tail] = Some(frame);
            self.rx_tail = (self.rx_tail + 1) % self.rx_queue.len();
        }

        fn pop_rx(&mut self) -> Option<CanFrame> {
            let f = self.rx_queue[self.rx_head].take()?;
            self.rx_head = (self.rx_head + 1) % self.rx_queue.len();
            Some(f)
        }
    }

    impl AsyncCanBus for PendingCanBus {
        type Error = &'static str;

        fn poll_send(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            frame: &CanFrame,
        ) -> Poll<Result<(), Self::Error>> {
            if self.pending_remaining > 0 {
                self.pending_remaining -= 1;
                self.pending_count += 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.pending_remaining = self.pending_per_op;
            let idx = self.tx_len;
            self.tx_log[idx] = Some(*frame);
            self.tx_len += 1;

            if let Some((fc_id, bs, st_min)) = self.auto_fc {
                let pci = frame.payload()[0] >> 4;
                if pci == 0x1 {
                    self.cf_seen = 0;
                    self.push_rx(IsoTpTx::flow_control_cts(fc_id, bs, st_min, 0x55));
                } else if pci == 0x2 && self.auto_fc_every_cf > 0 {
                    self.cf_seen += 1;
                    if self.cf_seen >= self.auto_fc_every_cf {
                        self.cf_seen = 0;
                        self.push_rx(IsoTpTx::flow_control_cts(fc_id, bs, st_min, 0x55));
                    }
                }
            }
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<CanFrame, Self::Error>> {
            if self.pending_remaining > 0 {
                self.pending_remaining -= 1;
                self.pending_count += 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.pending_remaining = self.pending_per_op;
            if let Some(frame) = self.pop_rx() {
                Poll::Ready(Ok(frame))
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// Recording delay that yields `Poll::Pending` once per call and logs every `delay_us`.
    struct RecordingDelay {
        delays: [u32; 16],
        len: usize,
        pending_count: usize,
    }

    impl RecordingDelay {
        const fn new() -> Self {
            Self {
                delays: [0; 16],
                len: 0,
                pending_count: 0,
            }
        }
    }

    impl AsyncDelay for RecordingDelay {
        fn delay_us(&mut self, us: u32) -> impl Future<Output = ()> + '_ {
            let mut yielded = false;
            core::future::poll_fn(move |cx| {
                if !yielded {
                    yielded = true;
                    self.pending_count += 1;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    if self.len < self.delays.len() {
                        self.delays[self.len] = us;
                        self.len += 1;
                    }
                    Poll::Ready(())
                }
            })
        }
    }

    fn poll_to_completion<F: Future>(fut: F, counter: &'static WakeCounter) -> (F::Output, usize) {
        let waker = counter.waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = core::pin::pin!(fut);
        let mut polls = 0usize;
        loop {
            polls += 1;
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return (out, polls);
            }
            assert!(polls < 2000, "future did not complete within 2000 polls");
        }
    }

    #[test]
    fn st_min_conversion_matches_iso_15765_2() {
        assert_eq!(st_min_to_us(0x00), 0);
        assert_eq!(st_min_to_us(0x14), 20_000);
        assert_eq!(st_min_to_us(0x7F), 127_000);
        assert_eq!(st_min_to_us(0xF1), 100);
        assert_eq!(st_min_to_us(0xF5), 500);
        assert_eq!(st_min_to_us(0xF9), 900);
        assert_eq!(st_min_to_us(0x80), 127_000);
    }

    #[test]
    fn async_isotp_multiframe_tx_with_stmin_bs_and_response_pending() {
        static WAKE: WakeCounter = WakeCounter::new();

        let tx_id = CanId::Standard(0x79B);
        let rx_id = CanId::Standard(0x7BB);

        let mut bus = PendingCanBus::new(1);
        // Peer replies to FF with FC(BS=2, STmin=0xF5 = 500us), then FC again after 2 CFs.
        bus.auto_fc = Some((rx_id, 2, 0xF5));
        bus.auto_fc_every_cf = 2;

        // Preload unrelated CAN traffic + 2 UDS 0x7F 0x2E 0x78 ResponsePending frames + multi-frame reply
        bus.push_rx(CanFrame::new_classic(CanId::Standard(0x123), &[0xAA, 0xBB]).unwrap());

        let delay = RecordingDelay::new();
        let mut iso =
            AsyncIsoTp::<_, _, 256>::with_delay_and_config(bus, delay, AsyncIsoTpConfig::default());

        // 22-byte request => FF (6B) + 3 CFs (7B + 7B + 2B), with BS=2 requiring 2 FC handshakes!
        let mut req = [0u8; 22];
        req[0] = 0x2E;
        req[1] = 0xF1;
        req[2] = 0x90;
        for (i, b) in req[3..].iter_mut().enumerate() {
            *b = b'A' + (i as u8);
        }

        // First send the multi-frame request and verify STmin delays + pending polls.
        let (send_res, send_polls) = poll_to_completion(iso.send_pdu(tx_id, rx_id, &req), &WAKE);
        assert_eq!(send_res, Ok(()));
        assert!(send_polls > 8, "expected multiple Poll::Pending cycles");
        assert!(WAKE.count() > 0);
        // 3 consecutive frames => 3 STmin delays of 500us each!
        assert_eq!(iso.delay().len, 3);
        assert_eq!(&iso.delay().delays[..3], &[500, 500, 500]);
        assert_eq!(iso.bus().tx_len, 4); // FF + 3 CFs

        // Now enqueue two 0x7F 0x21 0x78 ResponsePending frames followed by a 20-byte multi-frame reply!
        let pending_frame = CanFrame::new_padded(rx_id, &[0x03, 0x7F, 0x21, 0x78], 0x55).unwrap();
        iso.bus_mut().push_rx(pending_frame);
        iso.bus_mut().push_rx(pending_frame);

        let mut reply_payload = [0u8; 20];
        reply_payload[0] = 0x61;
        reply_payload[1] = 0x01;
        for (i, b) in reply_payload[2..].iter_mut().enumerate() {
            *b = 0x10 + (i as u8);
        }
        let mut reply_tx = IsoTpTx::new(rx_id, &reply_payload, 0x55);
        while let Some(f) = reply_tx.next_frame() {
            iso.bus_mut().push_rx(f);
        }
        iso.bus_mut().auto_fc = None;

        let mut out = [0u8; 64];
        let (exch_res, exch_polls) = poll_to_completion(
            iso.exchange_pdu_into(tx_id, Some(rx_id), &[0x21, 0x01], &mut out),
            &WAKE,
        );
        let (got_rx, got_len) = exch_res.unwrap();
        assert!(exch_polls > 5);
        assert_eq!(got_rx, rx_id);
        assert_eq!(got_len, 20);
        assert_eq!(&out[..got_len], &reply_payload);

        // Verify Flow Control CTS was transmitted on tx_id (0x79B) after the reply First Frame!
        let sent_fc = iso.bus().tx_log[..iso.bus().tx_len]
            .iter()
            .flatten()
            .any(|f| f.id == tx_id && f.payload()[0] == 0x30);
        assert!(sent_fc, "expected Flow Control CTS sent on 0x79B");
    }

    #[test]
    fn async_isotp_timeout_fires_cleanly_without_blocking() {
        static WAKE_TO: WakeCounter = WakeCounter::new();

        let bus = PendingCanBus::new(0); // Empty RX queue => always Poll::Pending
        let delay = RecordingDelay::new();
        let cfg = AsyncIsoTpConfig {
            rx_timeout_us: Some(50_000),
            ..AsyncIsoTpConfig::default()
        };
        let mut iso = AsyncIsoTp::<_, _, 64>::with_delay_and_config(bus, delay, cfg);
        let mut buf = [0u8; 64];
        let (res, polls) = poll_to_completion(
            iso.recv_pdu_into(
                CanId::Standard(0x7E0),
                Some(CanId::Standard(0x7E8)),
                &mut buf,
            ),
            &WAKE_TO,
        );
        assert_eq!(res, Err(AsyncIsoTpError::Timeout));
        assert!(polls >= 2);
        assert_eq!(iso.delay().delays[0], 50_000);
    }

    #[test]
    fn async_isotp_timeout_does_not_reset_on_unrelated_bus_traffic() {
        static WAKE_BUSY: WakeCounter = WakeCounter::new();

        /// Bus that endlessly produces unrelated CAN ID `0x123` frames on alternating polls.
        struct NoisyBus {
            toggle: bool,
        }

        impl AsyncCanBus for NoisyBus {
            type Error = &'static str;

            fn poll_send(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _frame: &CanFrame,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn poll_recv(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<CanFrame, Self::Error>> {
                self.toggle = !self.toggle;
                if self.toggle {
                    Poll::Ready(Ok(CanFrame::new_classic(
                        CanId::Standard(0x123),
                        &[0x01, 0x02],
                    )
                    .unwrap()))
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }

        struct TwoPollDelay;
        impl AsyncDelay for TwoPollDelay {
            fn delay_us(&mut self, _us: u32) -> impl core::future::Future<Output = ()> + '_ {
                let mut left = 2u8;
                core::future::poll_fn(move |cx| {
                    if left > 0 {
                        left -= 1;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
            }
        }

        let cfg = AsyncIsoTpConfig {
            rx_timeout_us: Some(10_000),
            ..AsyncIsoTpConfig::default()
        };
        let mut iso = AsyncIsoTp::<_, _, 64>::with_delay_and_config(
            NoisyBus { toggle: false },
            TwoPollDelay,
            cfg,
        );
        let mut buf = [0u8; 64];
        let (res, polls) = poll_to_completion(
            iso.recv_pdu_into(
                CanId::Standard(0x7E0),
                Some(CanId::Standard(0x7E8)),
                &mut buf,
            ),
            &WAKE_BUSY,
        );
        assert_eq!(res, Err(AsyncIsoTpError::Timeout));
        assert!(
            polls <= 10,
            "timeout should fire quickly despite unrelated traffic, took {polls} polls"
        );
    }

    #[test]
    fn async_isotp_functional_29bit_ignores_replies_for_other_testers() {
        static WAKE_29: WakeCounter = WakeCounter::new();

        let mut bus = PendingCanBus::new(0);
        // Reply addressed to another tester (0xF9) must be skipped; only 0x18DAF110 matches 0x18DB33F1!
        bus.push_rx(
            CanFrame::new_padded(
                CanId::Extended(0x18DA_F910),
                &[0x03, 0x41, 0x0D, 0x55],
                0x55,
            )
            .unwrap(),
        );
        bus.push_rx(
            CanFrame::new_padded(
                CanId::Extended(0x18DA_F110),
                &[0x03, 0x41, 0x0D, 0x00],
                0x55,
            )
            .unwrap(),
        );

        let mut iso = AsyncIsoTp::<_, _, 64>::new(bus);
        let mut out = [0u8; 32];
        let (res, _) = poll_to_completion(
            iso.exchange_pdu_into(CanId::OBD_FUNCTIONAL_29, None, &[0x01, 0x0D], &mut out),
            &WAKE_29,
        );
        let (rx_id, len) = res.unwrap();
        assert_eq!(rx_id, CanId::Extended(0x18DA_F110));
        assert_eq!(&out[..len], &[0x41, 0x0D, 0x00]);
    }
}
