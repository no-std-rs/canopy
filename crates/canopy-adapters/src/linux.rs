//! Pure `#![no_std]` Linux / Android non-blocking OBD-II / UDS transports.
//!
//! Zero OS threads, zero `std`, zero `rzero-*` dependencies — built strictly on `core`,
//! `alloc`, and `libc` (`default-features = false`):
//! - [`PollReactor`] + [`MonotonicDelay`]: single-threaded `poll(2)` interest & `CLOCK_MONOTONIC`
//!   deadline tracker implementing [`canopy_proto::AsyncDelay`].
//! - [`NonBlockingFdStream`]: `O_NONBLOCK` serial (`termios`), TCP IPv4, or raw fd [`AsyncByteStream`].
//! - [`NonBlockingSocketCanStream`]: `O_NONBLOCK` `AF_CAN` `SOCK_RAW` [`canopy_proto::AsyncCanBus`]
//!   (classic CAN 2.0 + CAN-FD, defined in [`crate::socketcan`]).
//! - [`NonBlockingL2capDatagram`] + [`NonBlockingBleAttStream`]: `AF_BLUETOOTH` `BTPROTO_L2CAP`
//!   `SOCK_SEQPACKET` ATT `CID 0x0004` BLE GATT UART stream with 16-bit and 128-bit Base UUID
//!   characteristic fallback discovery.
//! - [`NonBlockingL2capRfcommStream`]: `AF_BLUETOOTH` `BTPROTO_L2CAP` `PSM 0x0003` + GSM 07.10
//!   RFCOMM multiplexer stream (works even on kernels without `CONFIG_BT_RFCOMM`).

#![cfg(all(feature = "linux", any(target_os = "linux", target_os = "android")))]

use alloc::{collections::VecDeque, format, rc::Rc, string::String, vec::Vec};
use core::{
    cell::RefCell,
    fmt,
    future::{Future, poll_fn},
    mem,
    pin::Pin,
    task::{Context, Poll},
};

use canopy_proto::{AsyncByteStream, AsyncDatagram, AsyncDelay, with_timeout};

use crate::{
    async_ble_gatt::{
        AsyncBleGattStream, BleGattError, BleGattHandles, GattCharDecl, att,
        parse_att_char_declarations, parse_bt_mac, score_obd_bt_info, select_elm_ble_handles,
    },
    rfcomm::{
        DEFAULT_INITIAL_CREDITS, DEFAULT_RFCOMM_MTU, L2capRfcommMultiplexer, RfcommMuxEvent,
        server_channel_to_dlci,
    },
};

pub use crate::socketcan::NonBlockingSocketCanStream;

// ============================================================================
// Linux Bluetooth UAPI constants & #[repr(C)] kernel structs (no external crate)
// ============================================================================

const AF_BLUETOOTH: u16 = 31;
const BTPROTO_L2CAP: libc::c_int = 0;
const SOL_BLUETOOTH: libc::c_int = 274;
const BT_SECURITY: libc::c_int = 4;
const BT_SECURITY_LOW: u8 = 1;
const BDADDR_BREDR: u8 = 0x00;
const BDADDR_LE_PUBLIC: u8 = 0x01;
const BDADDR_LE_RANDOM: u8 = 0x02;
const PSM_RFCOMM: u16 = 0x0003;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SockAddrL2 {
    l2_family: u16,
    l2_psm: u16,
    l2_bdaddr: [u8; 6],
    l2_cid: u16,
    l2_bdaddr_type: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BtSecurity {
    level: u8,
    key_size: u8,
}

const _: () = {
    assert!(mem::size_of::<SockAddrL2>() == 14);
    assert!(mem::size_of::<BtSecurity>() == 2);
};

// ============================================================================
// Minimal `#![no_std]` OwnedFd, Errno, and Monotonic Clock Primitives
// ============================================================================

/// Minimal `#![no_std]` RAII owner for a Linux file descriptor (closes on [`Drop`]).
#[derive(Debug)]
pub struct OwnedFd(libc::c_int);

impl OwnedFd {
    /// Take ownership of an open raw file descriptor.
    ///
    /// # Safety
    /// `fd` must be a valid, open file descriptor that is not owned elsewhere.
    pub unsafe fn from_raw_fd(fd: libc::c_int) -> Self {
        Self(fd)
    }

    pub const fn as_raw_fd(&self) -> libc::c_int {
        self.0
    }

    /// Release ownership without closing the file descriptor.
    pub fn into_raw_fd(self) -> libc::c_int {
        let fd = self.0;
        mem::forget(self);
        fd
    }

    /// Duplicate the file descriptor with `FD_CLOEXEC`.
    pub fn try_clone(&self) -> Result<Self, LinuxIoError> {
        let dup = unsafe { libc::fcntl(self.0, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            Err(LinuxIoError::Os(last_errno()))
        } else {
            Ok(Self(dup))
        }
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// Errors returned by `#![no_std]` Linux non-blocking transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxIoError {
    /// Raw POSIX / Linux `errno` value.
    Os(i32),
    /// Peer closed the stream or returned an unexpected short write.
    Closed,
    /// Non-blocking connect or protocol handshake exceeded its deadline.
    Timeout,
    /// Invalid address, interface name, or parameter.
    InvalidInput(&'static str),
    /// Higher-level transport/protocol error message.
    Message(String),
}

impl fmt::Display for LinuxIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Os(errno) => write!(f, "os errno {errno}"),
            Self::Closed => f.write_str("stream closed"),
            Self::Timeout => f.write_str("operation timed out"),
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

pub(crate) fn last_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        *libc::__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *libc::__errno_location()
    }
}

/// Current Linux `CLOCK_MONOTONIC` timestamp in microseconds.
pub fn monotonic_now_us() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000)
}

/// Current Linux `CLOCK_MONOTONIC` timestamp in milliseconds.
pub fn monotonic_now_ms() -> u64 {
    monotonic_now_us() / 1_000
}

// ============================================================================
// Single-Threaded `#![no_std]` PollReactor & MonotonicDelay
// ============================================================================

/// Single-threaded `poll(2)` interest & monotonic deadline tracker shared between
/// an event loop and active non-blocking CANopy streams/futures.
#[derive(Debug, Default)]
pub struct PollReactor {
    watch_fd: Option<libc::c_int>,
    watch_events: libc::c_short,
    ready_fd: Option<libc::c_int>,
    ready_revents: libc::c_short,
    deadline_ms: Option<u64>,
}

impl PollReactor {
    pub const fn new() -> Self {
        Self {
            watch_fd: None,
            watch_events: 0,
            ready_fd: None,
            ready_revents: 0,
            deadline_ms: None,
        }
    }

    pub fn reset_interests(&mut self) {
        self.watch_fd = None;
        self.watch_events = 0;
        self.deadline_ms = None;
    }

    pub fn want_read(&mut self, fd: libc::c_int) {
        if self.watch_fd == Some(fd) {
            self.watch_events |= libc::POLLIN;
        } else {
            self.watch_fd = Some(fd);
            self.watch_events = libc::POLLIN;
        }
    }

    pub fn want_write(&mut self, fd: libc::c_int) {
        if self.watch_fd == Some(fd) {
            self.watch_events |= libc::POLLOUT;
        } else {
            self.watch_fd = Some(fd);
            self.watch_events = libc::POLLOUT;
        }
    }

    pub fn want_deadline_ms(&mut self, target_ms: u64) {
        self.deadline_ms = Some(match self.deadline_ms {
            Some(cur) => cur.min(target_ms),
            None => target_ms,
        });
    }

    pub const fn watch_fd(&self) -> Option<libc::c_int> {
        self.watch_fd
    }

    pub const fn watch_events(&self) -> libc::c_short {
        self.watch_events
    }

    pub const fn deadline_ms(&self) -> Option<u64> {
        self.deadline_ms
    }

    /// Append the currently watched fd/events (if any) to `pfds` for `libc::poll`.
    pub fn collect_poll_fds(&self, pfds: &mut Vec<libc::pollfd>) {
        if let Some(fd) = self.watch_fd {
            pfds.push(libc::pollfd {
                fd,
                events: self.watch_events,
                revents: 0,
            });
        }
    }

    /// Feed `libc::poll` results back into the reactor before re-polling active futures.
    pub fn notify_poll_ready(&mut self, pfds: &[libc::pollfd]) {
        let Some(target) = self.watch_fd else {
            return;
        };
        for pfd in pfds {
            if pfd.fd == target && pfd.revents != 0 {
                self.ready_fd = Some(target);
                self.ready_revents = pfd.revents;
                break;
            }
        }
    }

    pub fn take_ready_revents(&mut self, fd: libc::c_int) -> libc::c_short {
        if self.ready_fd == Some(fd) {
            self.ready_fd = None;
            let rev = self.ready_revents;
            self.ready_revents = 0;
            rev
        } else {
            0
        }
    }
}

/// `#![no_std]` non-blocking monotonic [`AsyncDelay`] wired into [`PollReactor`].
#[derive(Clone, Debug)]
pub struct MonotonicDelay {
    reactor: Rc<RefCell<PollReactor>>,
}

impl MonotonicDelay {
    pub fn new(reactor: Rc<RefCell<PollReactor>>) -> Self {
        Self { reactor }
    }

    pub fn reactor(&self) -> &Rc<RefCell<PollReactor>> {
        &self.reactor
    }
}

impl AsyncDelay for MonotonicDelay {
    fn delay_us(&mut self, us: u32) -> impl Future<Output = ()> + '_ {
        let target_us = monotonic_now_us().saturating_add(u64::from(us));
        let reactor = Rc::clone(&self.reactor);
        poll_fn(move |_cx| {
            let now = monotonic_now_us();
            if now >= target_us {
                Poll::Ready(())
            } else {
                reactor
                    .borrow_mut()
                    .want_deadline_ms(target_us.div_ceil(1_000));
                Poll::Pending
            }
        })
    }
}

/// Asynchronously wait for `ms` milliseconds using `CLOCK_MONOTONIC` and `reactor`.
pub async fn delay_ms(reactor: &Rc<RefCell<PollReactor>>, ms: u64) {
    let target_ms = monotonic_now_ms().saturating_add(ms);
    let reactor = Rc::clone(reactor);
    poll_fn(move |_cx| {
        if monotonic_now_ms() >= target_ms {
            Poll::Ready(())
        } else {
            reactor.borrow_mut().want_deadline_ms(target_ms);
            Poll::Pending
        }
    })
    .await;
}

/// Race `fut` against a `timeout_ms` monotonic deadline registered on `reactor`.
pub async fn with_deadline_ms<F: Future>(
    reactor: &Rc<RefCell<PollReactor>>,
    timeout_ms: u64,
    fut: F,
) -> Option<F::Output> {
    with_timeout(fut, delay_ms(reactor, timeout_ms)).await.ok()
}

/// Non-blocking `connect(2)` state machine for `SOCK_NONBLOCK` sockets (`AF_INET`, `AF_BLUETOOTH`).
async fn connect_nonblocking_socket(
    fd: libc::c_int,
    addr_ptr: *const libc::sockaddr,
    addr_len: libc::socklen_t,
    timeout_ms: u64,
    reactor: &Rc<RefCell<PollReactor>>,
    err_prefix: &str,
) -> Result<(), LinuxIoError> {
    let rc = unsafe { libc::connect(fd, addr_ptr, addr_len) };
    if rc == 0 {
        return Ok(());
    }
    let err = last_errno();
    if err != libc::EINPROGRESS {
        return Err(LinuxIoError::Os(err));
    }
    await_nonblocking_connect_complete(fd, timeout_ms, reactor, err_prefix).await
}

async fn await_nonblocking_connect_complete(
    fd: libc::c_int,
    timeout_ms: u64,
    reactor: &Rc<RefCell<PollReactor>>,
    err_prefix: &str,
) -> Result<(), LinuxIoError> {
    let reactor_c = Rc::clone(reactor);
    let wait_res = with_deadline_ms(
        reactor,
        timeout_ms,
        poll_fn(move |_cx| {
            let mut so_err: libc::c_int = 0;
            let mut so_len = mem::size_of_val(&so_err) as libc::socklen_t;
            let grc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut so_err as *mut libc::c_int).cast(),
                    &mut so_len,
                )
            };
            if grc != 0 {
                return Poll::Ready(Err(LinuxIoError::Os(last_errno())));
            }
            if so_err != 0 {
                return Poll::Ready(Err(LinuxIoError::Os(so_err)));
            }

            let rev = reactor_c.borrow_mut().take_ready_revents(fd);
            if (rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP)) != 0 {
                return Poll::Ready(Ok(()));
            }
            let mut peer: libc::sockaddr_storage = unsafe { mem::zeroed() };
            let mut peer_len = mem::size_of_val(&peer) as libc::socklen_t;
            if unsafe {
                libc::getpeername(
                    fd,
                    (&mut peer as *mut libc::sockaddr_storage).cast(),
                    &mut peer_len,
                )
            } == 0
            {
                return Poll::Ready(Ok(()));
            }

            reactor_c.borrow_mut().want_write(fd);
            Poll::Pending
        }),
    )
    .await;

    match wait_res {
        Some(Ok(())) => Ok(()),
        Some(Err(e)) => Err(e),
        None => {
            let _ = err_prefix;
            Err(LinuxIoError::Timeout)
        }
    }
}

fn parse_ipv4_host_port(addr: &str) -> Option<([u8; 4], u16)> {
    let (host, port_str) = addr.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    if host.eq_ignore_ascii_case("localhost") {
        return Some(([127, 0, 0, 1], port));
    }
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count >= 4 {
            return None;
        }
        octets[count] = part.parse().ok()?;
        count += 1;
    }
    if count == 4 {
        Some((octets, port))
    } else {
        None
    }
}

// ============================================================================
// NonBlockingFdStream (Serial / TCP IPv4 / Non-blocking Raw FD)
// ============================================================================

/// `O_NONBLOCK` Linux TCP / serial / raw-fd byte stream implementing [`AsyncByteStream`].
pub struct NonBlockingFdStream {
    fd: OwnedFd,
    reactor: Rc<RefCell<PollReactor>>,
    is_socket: bool,
    alive: bool,
}

fn is_socket_fd(fd: libc::c_int) -> bool {
    let mut ty: libc::c_int = 0;
    let mut len = mem::size_of_val(&ty) as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut ty as *mut libc::c_int).cast(),
            &mut len,
        ) == 0
    }
}

impl NonBlockingFdStream {
    /// Wrap an already-open non-blocking [`OwnedFd`].
    ///
    /// Automatically detects socket fds (via `SO_TYPE`) so writes use `send(..., MSG_NOSIGNAL)`
    /// to avoid raising `SIGPIPE` in `#![no_std]` hosts.
    pub fn from_owned_fd(fd: OwnedFd, reactor: Rc<RefCell<PollReactor>>) -> Self {
        let is_socket = is_socket_fd(fd.as_raw_fd());
        Self {
            fd,
            reactor,
            is_socket,
            alive: true,
        }
    }

    /// Connect non-blockingly to an IPv4 TCP endpoint (`ip`, `port`) with `timeout_ms`.
    pub async fn connect_tcp_v4(
        ip: [u8; 4],
        port: u16,
        timeout_ms: u64,
        reactor: Rc<RefCell<PollReactor>>,
    ) -> Result<Self, LinuxIoError> {
        let raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(LinuxIoError::Os(last_errno()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let nodelay: libc::c_int = 1;
        let _ = unsafe {
            libc::setsockopt(
                raw,
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                (&nodelay as *const libc::c_int).cast(),
                mem::size_of_val(&nodelay) as libc::socklen_t,
            )
        };
        let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_port = port.to_be();
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip),
        };
        connect_nonblocking_socket(
            raw,
            (&sin as *const libc::sockaddr_in).cast(),
            mem::size_of_val(&sin) as libc::socklen_t,
            timeout_ms,
            &reactor,
            "elm-tcp-connect",
        )
        .await?;
        Ok(Self {
            fd,
            reactor,
            is_socket: true,
            alive: true,
        })
    }

    /// Connect non-blockingly to an IPv4 `host:port` (or `localhost:port`) TCP ELM327 adapter.
    pub async fn connect_tcp(
        addr: &str,
        timeout_ms: u64,
        reactor: Rc<RefCell<PollReactor>>,
    ) -> Result<Self, LinuxIoError> {
        let (ip, port) =
            parse_ipv4_host_port(addr).ok_or(LinuxIoError::InvalidInput("invalid ipv4:port"))?;
        Self::connect_tcp_v4(ip, port, timeout_ms, reactor).await
    }

    fn baud_to_speed(baud: u32) -> Result<libc::speed_t, LinuxIoError> {
        match baud {
            9_600 => Ok(libc::B9600),
            19_200 => Ok(libc::B19200),
            38_400 => Ok(libc::B38400),
            57_600 => Ok(libc::B57600),
            115_200 => Ok(libc::B115200),
            230_400 => Ok(libc::B230400),
            460_800 => Ok(libc::B460800),
            500_000 => Ok(libc::B500000),
            576_000 => Ok(libc::B576000),
            921_600 => Ok(libc::B921600),
            1_000_000 => Ok(libc::B1000000),
            1_500_000 => Ok(libc::B1500000),
            2_000_000 => Ok(libc::B2000000),
            _ => Err(LinuxIoError::InvalidInput("unsupported serial baud rate")),
        }
    }

    /// Open a Linux serial device (`/dev/ttyUSB0`, `/dev/rfcomm0`, PTY, etc.) in raw
    /// `O_NONBLOCK` mode at `baud`.
    ///
    /// Returns [`LinuxIoError::InvalidInput`] if `baud` is not a supported standard rate.
    pub fn open_serial(
        path: &str,
        baud: u32,
        reactor: Rc<RefCell<PollReactor>>,
    ) -> Result<Self, LinuxIoError> {
        if path.contains('\0') {
            return Err(LinuxIoError::InvalidInput("serial path contains NUL"));
        }
        let speed = Self::baud_to_speed(baud)?;
        let mut cpath = Vec::with_capacity(path.len() + 1);
        cpath.extend_from_slice(path.as_bytes());
        cpath.push(0);
        let raw = unsafe {
            libc::open(
                cpath.as_ptr().cast(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(LinuxIoError::Os(last_errno()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut tio: libc::termios = unsafe { mem::zeroed() };
        if unsafe { libc::tcgetattr(raw, &mut tio) } == 0 {
            unsafe {
                libc::cfmakeraw(&mut tio);
                tio.c_cflag &= !libc::CRTSCTS;
                tio.c_cflag |= libc::CLOCAL | libc::CREAD;
                libc::cfsetispeed(&mut tio, speed);
                libc::cfsetospeed(&mut tio, speed);
                libc::tcsetattr(raw, libc::TCSANOW, &tio);
            }
        }
        Ok(Self {
            fd,
            reactor,
            is_socket: false,
            alive: true,
        })
    }

    pub const fn is_alive(&self) -> bool {
        self.alive
    }

    pub const fn is_socket(&self) -> bool {
        self.is_socket
    }

    pub const fn raw_fd(&self) -> libc::c_int {
        self.fd.as_raw_fd()
    }

    pub fn into_owned_fd(self) -> OwnedFd {
        self.fd
    }
}

impl AsyncByteStream for NonBlockingFdStream {
    type Error = LinuxIoError;

    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        let raw = self.fd.as_raw_fd();
        let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            return Poll::Ready(Ok(n as usize));
        }
        if n == 0 {
            self.alive = false;
            return Poll::Ready(Ok(0));
        }
        let err = last_errno();
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
            self.reactor.borrow_mut().want_read(raw);
            return Poll::Pending;
        }
        self.alive = false;
        Poll::Ready(Err(LinuxIoError::Os(err)))
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>> {
        let raw = self.fd.as_raw_fd();
        let n = if self.is_socket {
            unsafe { libc::send(raw, buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL) }
        } else {
            unsafe { libc::write(raw, buf.as_ptr().cast(), buf.len()) }
        };
        if n >= 0 {
            return Poll::Ready(Ok(n as usize));
        }
        let err = last_errno();
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
            self.reactor.borrow_mut().want_write(raw);
            return Poll::Pending;
        }
        self.alive = false;
        Poll::Ready(Err(LinuxIoError::Os(err)))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

// ============================================================================
// NonBlockingL2capDatagram & NonBlockingBleAttStream (BLE GATT ATT CID 0x0004)
// ============================================================================

/// Non-blocking Linux `AF_BLUETOOTH` L2CAP `SOCK_SEQPACKET` datagram transport
/// (used by [`NonBlockingBleAttStream`] over ATT CID `0x0004`).
pub struct NonBlockingL2capDatagram {
    fd: OwnedFd,
    reactor: Rc<RefCell<PollReactor>>,
    alive: bool,
}

impl NonBlockingL2capDatagram {
    pub fn from_owned_fd(fd: OwnedFd, reactor: Rc<RefCell<PollReactor>>) -> Self {
        Self {
            fd,
            reactor,
            alive: true,
        }
    }

    pub const fn is_alive(&self) -> bool {
        self.alive
    }

    pub const fn raw_fd(&self) -> libc::c_int {
        self.fd.as_raw_fd()
    }

    pub fn into_owned_fd(self) -> OwnedFd {
        self.fd
    }
}

impl AsyncDatagram for NonBlockingL2capDatagram {
    type Error = LinuxIoError;

    fn poll_send(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        pkt: &[u8],
    ) -> Poll<Result<(), Self::Error>> {
        let raw = self.fd.as_raw_fd();
        let n = unsafe { libc::send(raw, pkt.as_ptr().cast(), pkt.len(), libc::MSG_NOSIGNAL) };
        if n == pkt.len() as isize {
            return Poll::Ready(Ok(()));
        }
        if n < 0 {
            let err = last_errno();
            if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                self.reactor.borrow_mut().want_write(raw);
                return Poll::Pending;
            }
            self.alive = false;
            return Poll::Ready(Err(LinuxIoError::Os(err)));
        }
        self.alive = false;
        Poll::Ready(Err(LinuxIoError::Closed))
    }

    fn poll_recv(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        let raw = self.fd.as_raw_fd();
        let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            return Poll::Ready(Ok(n as usize));
        }
        if n == 0 {
            self.alive = false;
            return Poll::Ready(Ok(0));
        }
        let err = last_errno();
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
            self.reactor.borrow_mut().want_read(raw);
            return Poll::Pending;
        }
        self.alive = false;
        Poll::Ready(Err(LinuxIoError::Os(err)))
    }
}

/// Zero-thread `#![no_std]` non-blocking BLE GATT ATT (`CID 0x0004`) byte stream
/// implementing [`AsyncByteStream`] on top of [`AsyncBleGattStream`].
pub struct NonBlockingBleAttStream {
    inner: AsyncBleGattStream<NonBlockingL2capDatagram>,
}

impl NonBlockingBleAttStream {
    /// Fixed L2CAP Attribute Protocol channel identifier (`0x0004`).
    pub const ATT_CID: u16 = 4;

    pub fn is_alive(&self) -> bool {
        self.inner.transport().alive
    }

    pub fn inner(&self) -> &AsyncBleGattStream<NonBlockingL2capDatagram> {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut AsyncBleGattStream<NonBlockingL2capDatagram> {
        &mut self.inner
    }

    pub fn into_inner(self) -> AsyncBleGattStream<NonBlockingL2capDatagram> {
        self.inner
    }

    /// Connect to a BLE ELM327 adapter by MAC address (trying `LE_PUBLIC` then `LE_RANDOM`),
    /// discover GATT services/characteristics (with 128-bit Base UUID `0x2803` fallback),
    /// and subscribe to notifications.
    pub async fn connect(
        mac_str: &str,
        timeout_ms: u64,
        reactor: Rc<RefCell<PollReactor>>,
    ) -> Result<Self, LinuxIoError> {
        let bdaddr =
            parse_bt_mac(mac_str).ok_or(LinuxIoError::InvalidInput("invalid bluetooth mac"))?;
        let mut last_err = LinuxIoError::Message(String::from("ble-l2cap-connect-failed"));
        for addr_type in [BDADDR_LE_PUBLIC, BDADDR_LE_RANDOM] {
            match Self::connect_l2cap_att(bdaddr, addr_type, timeout_ms, Rc::clone(&reactor)).await
            {
                Ok(fd) => {
                    let dgram = NonBlockingL2capDatagram::from_owned_fd(fd, Rc::clone(&reactor));
                    match Self::from_datagram(dgram, &reactor).await {
                        Ok(stream) => return Ok(stream),
                        Err(e) => last_err = e,
                    }
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Perform GATT discovery and CCCD subscription over an already-connected L2CAP ATT datagram.
    pub async fn from_datagram(
        dgram: NonBlockingL2capDatagram,
        reactor: &Rc<RefCell<PollReactor>>,
    ) -> Result<Self, LinuxIoError> {
        let inner = Self::discover_gatt(dgram, reactor).await?;
        Ok(Self { inner })
    }

    async fn connect_l2cap_att(
        remote_bdaddr: [u8; 6],
        addr_type: u8,
        timeout_ms: u64,
        reactor: Rc<RefCell<PollReactor>>,
    ) -> Result<OwnedFd, LinuxIoError> {
        let raw = unsafe {
            libc::socket(
                libc::c_int::from(AF_BLUETOOTH),
                libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                BTPROTO_L2CAP,
            )
        };
        if raw < 0 {
            return Err(LinuxIoError::Os(last_errno()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let sec = BtSecurity {
            level: BT_SECURITY_LOW,
            key_size: 0,
        };
        let _ = unsafe {
            libc::setsockopt(
                raw,
                SOL_BLUETOOTH,
                BT_SECURITY,
                (&sec as *const BtSecurity).cast(),
                mem::size_of_val(&sec) as libc::socklen_t,
            )
        };
        let local = SockAddrL2 {
            l2_family: AF_BLUETOOTH,
            l2_psm: 0,
            l2_bdaddr: [0u8; 6],
            l2_cid: Self::ATT_CID.to_le(),
            l2_bdaddr_type: BDADDR_LE_PUBLIC,
        };
        if unsafe {
            libc::bind(
                raw,
                (&local as *const SockAddrL2).cast(),
                mem::size_of_val(&local) as libc::socklen_t,
            )
        } < 0
        {
            return Err(LinuxIoError::Os(last_errno()));
        }
        let remote = SockAddrL2 {
            l2_family: AF_BLUETOOTH,
            l2_psm: 0,
            l2_bdaddr: remote_bdaddr,
            l2_cid: Self::ATT_CID.to_le(),
            l2_bdaddr_type: addr_type,
        };
        connect_nonblocking_socket(
            raw,
            (&remote as *const SockAddrL2).cast(),
            mem::size_of_val(&remote) as libc::socklen_t,
            timeout_ms,
            &reactor,
            "ble-connect",
        )
        .await?;
        Ok(fd)
    }

    async fn discover_gatt(
        dgram: NonBlockingL2capDatagram,
        reactor: &Rc<RefCell<PollReactor>>,
    ) -> Result<AsyncBleGattStream<NonBlockingL2capDatagram>, LinuxIoError> {
        let fallback_fd = dgram.fd.try_clone().ok();
        match with_deadline_ms(reactor, 3_500, AsyncBleGattStream::connect(dgram)).await {
            Some(Ok(stream)) => Ok(stream),
            Some(Err(BleGattError::ServiceNotFound | BleGattError::CharacteristicsNotFound)) => {
                if let Some(fd) = fallback_fd {
                    let fallback_dgram =
                        NonBlockingL2capDatagram::from_owned_fd(fd, Rc::clone(reactor));
                    Self::discover_gatt_by_char_scan(fallback_dgram, reactor).await
                } else {
                    Err(LinuxIoError::Message(String::from(
                        "ble-gatt-fallback-dup-failed",
                    )))
                }
            }
            Some(Err(err)) => Err(LinuxIoError::Message(format!("ble-gatt-connect({err:?})"))),
            None => Err(LinuxIoError::Timeout),
        }
    }

    async fn att_roundtrip_async(
        dgram: &mut NonBlockingL2capDatagram,
        reactor: &Rc<RefCell<PollReactor>>,
        req: &[u8],
        expected_rsp: u8,
        timeout_ms: u64,
    ) -> Option<Vec<u8>> {
        with_deadline_ms(reactor, timeout_ms, dgram.send(req))
            .await?
            .ok()?;
        let mut scratch = [0u8; 517];
        for _ in 0..8 {
            let n = with_deadline_ms(reactor, timeout_ms, dgram.recv(&mut scratch))
                .await?
                .ok()?;
            if n == 0 {
                return None;
            }
            match scratch[0] {
                op if op == expected_rsp => return Some(scratch[..n].to_vec()),
                att::OP_ERROR_RSP => return Some(scratch[..n].to_vec()),
                att::OP_HANDLE_VALUE_IND => {
                    let _ = with_deadline_ms(reactor, 200, dgram.send(&[att::OP_HANDLE_VALUE_CFM]))
                        .await;
                }
                _ => {}
            }
        }
        None
    }

    async fn discover_gatt_by_char_scan(
        mut dgram: NonBlockingL2capDatagram,
        reactor: &Rc<RefCell<PollReactor>>,
    ) -> Result<AsyncBleGattStream<NonBlockingL2capDatagram>, LinuxIoError> {
        let mut mtu: u16 = att::DEFAULT_MTU;
        if let Some(rsp) = Self::att_roundtrip_async(
            &mut dgram,
            reactor,
            &[att::OP_EXCHANGE_MTU_REQ, 0xF7, 0x00],
            att::OP_EXCHANGE_MTU_RSP,
            500,
        )
        .await
            && rsp.len() >= 3
            && rsp[0] == att::OP_EXCHANGE_MTU_RSP
        {
            mtu = u16::from_le_bytes([rsp[1], rsp[2]]).clamp(att::DEFAULT_MTU, att::PREFERRED_MTU);
        }

        let mut chars: Vec<GattCharDecl> = Vec::new();
        let mut start_handle: u16 = 0x0001;
        for _ in 0..32 {
            let [s_lo, s_hi] = start_handle.to_le_bytes();
            let req = [att::OP_READ_BY_TYPE_REQ, s_lo, s_hi, 0xFF, 0xFF, 0x03, 0x28];
            let Some(rsp) =
                Self::att_roundtrip_async(&mut dgram, reactor, &req, att::OP_READ_BY_TYPE_RSP, 600)
                    .await
            else {
                break;
            };
            if rsp.first() == Some(&att::OP_ERROR_RSP) {
                break;
            }
            let batch = parse_att_char_declarations(&rsp);
            if batch.is_empty() {
                break;
            }
            let mut max_h = start_handle;
            for c in batch {
                max_h = max_h.max(c.decl_handle).max(c.val_handle);
                chars.push(c);
            }
            if max_h == u16::MAX {
                break;
            }
            start_handle = max_h.saturating_add(1);
        }

        let Some((profile, notify_h, notify_props, write_h, write_props)) =
            select_elm_ble_handles(&chars)
        else {
            return Err(LinuxIoError::Message(format!(
                "ble-no-elm-uart-chars(found={})",
                chars.len()
            )));
        };

        let desc_end = chars
            .iter()
            .filter(|c| c.decl_handle > notify_h)
            .map(|c| c.decl_handle.saturating_sub(1))
            .min()
            .unwrap_or(u16::MAX);

        let mut cccd_handle: Option<u16> = None;
        let mut cur_h = notify_h.saturating_add(1);
        for _ in 0..16 {
            if cur_h > desc_end || cur_h == 0 {
                break;
            }
            let [ns_lo, ns_hi] = cur_h.to_le_bytes();
            let [ne_lo, ne_hi] = desc_end.to_le_bytes();
            let Some(rsp) = Self::att_roundtrip_async(
                &mut dgram,
                reactor,
                &[att::OP_FIND_INFO_REQ, ns_lo, ns_hi, ne_lo, ne_hi],
                att::OP_FIND_INFO_RSP,
                500,
            )
            .await
            else {
                break;
            };
            if rsp.len() < 2 || rsp[0] != att::OP_FIND_INFO_RSP {
                break;
            }
            let fmt = rsp[1];
            let step = match fmt {
                0x01 => 4usize,  // 16-bit UUIDs
                0x02 => 18usize, // 128-bit UUIDs
                _ => break,
            };
            let mut pos = 2usize;
            let mut last_h = cur_h;
            let mut stop_scan = false;
            while pos + step <= rsp.len() {
                let h = u16::from_le_bytes([rsp[pos], rsp[pos + 1]]);
                last_h = h;
                if fmt == 0x01 {
                    let uuid = u16::from_le_bytes([rsp[pos + 2], rsp[pos + 3]]);
                    if uuid == att::UUID_CCCD {
                        cccd_handle = Some(h);
                        stop_scan = true;
                        break;
                    }
                    if uuid == att::UUID_CHARACTERISTIC {
                        stop_scan = true;
                        break;
                    }
                }
                pos += step;
            }
            if stop_scan || pos == 2 || last_h >= desc_end || last_h == u16::MAX {
                break;
            }
            cur_h = last_h.saturating_add(1);
        }

        if let Some(cccd) = cccd_handle {
            let cccd_val: [u8; 2] = if (notify_props & att::PROP_NOTIFY) != 0 {
                [0x01, 0x00]
            } else {
                [0x02, 0x00]
            };
            let [c_lo, c_hi] = cccd.to_le_bytes();
            let wr = [att::OP_WRITE_REQ, c_lo, c_hi, cccd_val[0], cccd_val[1]];
            match Self::att_roundtrip_async(&mut dgram, reactor, &wr, att::OP_WRITE_RSP, 600).await
            {
                Some(rsp) if rsp.first() == Some(&att::OP_WRITE_RSP) => {}
                _ => {
                    return Err(LinuxIoError::Message(format!(
                        "ble-cccd-enable-failed(h=0x{cccd:04x})"
                    )));
                }
            }
        }

        let handles = BleGattHandles {
            service_start: 1,
            service_end: 0xFFFF,
            notify_handle: notify_h,
            write_handle: write_h,
            cccd_handle,
            write_without_response: (write_props & att::PROP_WRITE_NO_RSP) != 0,
        };
        Ok(AsyncBleGattStream::from_handles(
            dgram, profile, handles, mtu,
        ))
    }
}

impl AsyncByteStream for NonBlockingBleAttStream {
    type Error = LinuxIoError;

    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_read(cx, buf)
            .map_err(|e| LinuxIoError::Message(format!("ble-read({e:?})")))
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map_err(|e| LinuxIoError::Message(format!("ble-write({e:?})")))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(|e| LinuxIoError::Message(format!("ble-flush({e:?})")))
    }
}

// ============================================================================
// NonBlockingL2capRfcommStream (Classic BR/EDR L2CAP PSM 0x0003 + GSM 07.10)
// ============================================================================

/// Zero-thread `#![no_std]` non-blocking Classic BR/EDR L2CAP `PSM 0x0003` +
/// GSM 07.10 RFCOMM byte stream implementing [`AsyncByteStream`].
pub struct NonBlockingL2capRfcommStream {
    fd: OwnedFd,
    reactor: Rc<RefCell<PollReactor>>,
    mux: L2capRfcommMultiplexer,
    channel: u8,
    dlci: u8,
    rx_queue: VecDeque<u8>,
    tx_queue: VecDeque<Vec<u8>>,
    alive: bool,
}

impl NonBlockingL2capRfcommStream {
    /// Connect over Classic BR/EDR L2CAP `PSM 0x0003` to `mac_str` and open RFCOMM `channel`.
    pub async fn connect_rfcomm(
        mac_str: &str,
        channel: u8,
        timeout_ms: u64,
        reactor: Rc<RefCell<PollReactor>>,
    ) -> Result<Self, LinuxIoError> {
        let bdaddr =
            parse_bt_mac(mac_str).ok_or(LinuxIoError::InvalidInput("invalid bluetooth mac"))?;
        let raw = unsafe {
            libc::socket(
                libc::c_int::from(AF_BLUETOOTH),
                libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                BTPROTO_L2CAP,
            )
        };
        if raw < 0 {
            return Err(LinuxIoError::Os(last_errno()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let sec = BtSecurity {
            level: BT_SECURITY_LOW,
            key_size: 0,
        };
        let _ = unsafe {
            libc::setsockopt(
                raw,
                SOL_BLUETOOTH,
                BT_SECURITY,
                (&sec as *const BtSecurity).cast(),
                mem::size_of_val(&sec) as libc::socklen_t,
            )
        };
        let local = SockAddrL2 {
            l2_family: AF_BLUETOOTH,
            l2_psm: 0,
            l2_bdaddr: [0u8; 6],
            l2_cid: 0,
            l2_bdaddr_type: BDADDR_BREDR,
        };
        let _ = unsafe {
            libc::bind(
                raw,
                (&local as *const SockAddrL2).cast(),
                mem::size_of_val(&local) as libc::socklen_t,
            )
        };
        let remote = SockAddrL2 {
            l2_family: AF_BLUETOOTH,
            l2_psm: PSM_RFCOMM.to_le(),
            l2_bdaddr: bdaddr,
            l2_cid: 0,
            l2_bdaddr_type: BDADDR_BREDR,
        };
        connect_nonblocking_socket(
            raw,
            (&remote as *const SockAddrL2).cast(),
            mem::size_of_val(&remote) as libc::socklen_t,
            timeout_ms,
            &reactor,
            "rfcomm-connect",
        )
        .await?;

        Self::from_connected_fd(fd, channel, reactor).await
    }

    /// Perform the GSM 07.10 DLCI 0 + PN + SABM + MSC handshake over an already-connected
    /// non-blocking `SOCK_SEQPACKET` file descriptor.
    pub async fn from_connected_fd(
        fd: OwnedFd,
        channel: u8,
        reactor: Rc<RefCell<PollReactor>>,
    ) -> Result<Self, LinuxIoError> {
        let dlci = server_channel_to_dlci(channel);
        let mut s = Self {
            fd,
            reactor,
            mux: L2capRfcommMultiplexer::new_client(),
            channel,
            dlci,
            rx_queue: VecDeque::with_capacity(512),
            tx_queue: VecDeque::new(),
            alive: true,
        };
        s.open_channel().await?;
        Ok(s)
    }

    pub const fn is_alive(&self) -> bool {
        self.alive
    }

    pub const fn raw_fd(&self) -> libc::c_int {
        self.fd.as_raw_fd()
    }

    pub const fn channel(&self) -> u8 {
        self.channel
    }

    pub const fn dlci(&self) -> u8 {
        self.dlci
    }

    pub fn mux(&self) -> &L2capRfcommMultiplexer {
        &self.mux
    }

    async fn send_pkt(&mut self, pkt: &[u8], timeout_ms: u64) -> bool {
        let raw = self.fd.as_raw_fd();
        let reactor = Rc::clone(&self.reactor);
        let res = with_deadline_ms(
            &reactor,
            timeout_ms,
            poll_fn(|_cx| {
                let n =
                    unsafe { libc::send(raw, pkt.as_ptr().cast(), pkt.len(), libc::MSG_NOSIGNAL) };
                if n == pkt.len() as isize {
                    return Poll::Ready(Ok(()));
                }
                if n < 0 {
                    let err = last_errno();
                    if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                        reactor.borrow_mut().want_write(raw);
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Err(()))
            }),
        )
        .await;
        if matches!(res, Some(Ok(()))) {
            true
        } else {
            self.alive = false;
            false
        }
    }

    async fn recv_pkt(&mut self, timeout_ms: u64) -> Option<Vec<u8>> {
        let raw = self.fd.as_raw_fd();
        let reactor = Rc::clone(&self.reactor);
        let mut buf = [0u8; 1024];
        let res = with_deadline_ms(
            &reactor,
            timeout_ms,
            poll_fn(|_cx| {
                let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    return Poll::Ready(Some(buf[..n as usize].to_vec()));
                }
                if n == 0 {
                    return Poll::Ready(None);
                }
                let err = last_errno();
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                    reactor.borrow_mut().want_read(raw);
                    return Poll::Pending;
                }
                Poll::Ready(None)
            }),
        )
        .await;
        match res {
            Some(Some(pkt)) => Some(pkt),
            Some(None) => {
                self.alive = false;
                None
            }
            None => None,
        }
    }

    async fn flush_mux_tx(&mut self, timeout_ms: u64) -> bool {
        for pkt in self.mux.take_outgoing() {
            if !self.send_pkt(&pkt, timeout_ms).await {
                return false;
            }
        }
        true
    }

    async fn open_channel(&mut self) -> Result<(), LinuxIoError> {
        // 1. Open RFCOMM Multiplexer (DLCI 0) via SABM -> expect UA.
        self.mux.open_mux();
        if !self.flush_mux_tx(600).await {
            return Err(LinuxIoError::Message(String::from(
                "rfcomm-sabm0-write-failed",
            )));
        }
        for _ in 0..8 {
            let Some(pkt) = self.recv_pkt(700).await else {
                break;
            };
            let _ = self.mux.feed_l2cap_packet(&pkt);
            let _ = self.flush_mux_tx(300).await;
            if self.mux.is_mux_open() {
                break;
            }
        }
        if !self.mux.is_mux_open() {
            return Err(LinuxIoError::Message(String::from("rfcomm-sabm0-no-ua")));
        }

        // 2. Parameter Negotiation (PN) + SABM on data DLCI (with credit flow).
        self.dlci =
            self.mux
                .open_channel(self.channel, DEFAULT_RFCOMM_MTU, DEFAULT_INITIAL_CREDITS);
        if !self.flush_mux_tx(600).await {
            return Err(LinuxIoError::Message(String::from(
                "rfcomm-pn-write-failed",
            )));
        }
        let mut opened = false;
        let mut sent_fallback_sabm = false;
        for _ in 0..16 {
            let Some(pkt) = self.recv_pkt(700).await else {
                if !sent_fallback_sabm {
                    sent_fallback_sabm = true;
                    self.mux.send_channel_sabm(self.dlci);
                    if !self.flush_mux_tx(600).await {
                        return Err(LinuxIoError::Message(String::from(
                            "rfcomm-sabm-ch-write-failed",
                        )));
                    }
                    continue;
                }
                break;
            };
            let events = self.mux.feed_l2cap_packet(&pkt);
            if !self.flush_mux_tx(600).await {
                return Err(LinuxIoError::Message(String::from(
                    "rfcomm-sabm-ch-write-failed",
                )));
            }
            for ev in events {
                match ev {
                    RfcommMuxEvent::ChannelOpened { dlci, .. } if dlci == self.dlci => {
                        opened = true;
                    }
                    RfcommMuxEvent::Data { dlci, payload, .. } if dlci == self.dlci => {
                        self.rx_queue.extend(payload);
                    }
                    RfcommMuxEvent::MuxClosed
                    | RfcommMuxEvent::ChannelRejected { .. }
                    | RfcommMuxEvent::ChannelClosed { .. } => {
                        return Err(LinuxIoError::Message(String::from(
                            "rfcomm-sabm-ch-rejected",
                        )));
                    }
                    _ => {}
                }
            }
            if opened {
                break;
            }
        }
        if !opened {
            return Err(LinuxIoError::Message(String::from("rfcomm-sabm-ch-no-ua")));
        }

        // 3. Drain immediate peer MSC / initial credits / banner bytes.
        for _ in 0..4 {
            let Some(pkt) = self.recv_pkt(120).await else {
                break;
            };
            let events = self.mux.feed_l2cap_packet(&pkt);
            let _ = self.flush_mux_tx(300).await;
            for ev in events {
                if let RfcommMuxEvent::Data { dlci, payload, .. } = ev
                    && dlci == self.dlci
                {
                    self.rx_queue.extend(payload);
                }
            }
        }
        Ok(())
    }

    fn poll_flush_tx(&mut self) -> Poll<Result<(), LinuxIoError>> {
        let raw = self.fd.as_raw_fd();
        while let Some(pkt) = self.tx_queue.front() {
            let n = unsafe { libc::send(raw, pkt.as_ptr().cast(), pkt.len(), libc::MSG_NOSIGNAL) };
            if n == pkt.len() as isize {
                self.tx_queue.pop_front();
                continue;
            }
            if n < 0 {
                let err = last_errno();
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                    self.reactor.borrow_mut().want_write(raw);
                    return Poll::Pending;
                }
                self.alive = false;
                return Poll::Ready(Err(LinuxIoError::Os(err)));
            }
            self.alive = false;
            return Poll::Ready(Err(LinuxIoError::Closed));
        }
        Poll::Ready(Ok(()))
    }
    /// Read one incoming L2CAP packet to process peer credit grants or control frames
    /// while preserving any interleaved peer RX data in `rx_queue`.
    ///
    /// Returns `Poll::Ready(Ok(()))` when a packet was processed, `Poll::Pending` when the
    /// socket would block (after registering `POLLIN` on the reactor), or `Err` on EOF/close/OS error.
    fn poll_pump_rx_for_tx(&mut self) -> Poll<Result<(), LinuxIoError>> {
        let raw = self.fd.as_raw_fd();
        let mut pkt = [0u8; 1024];
        let n = unsafe { libc::read(raw, pkt.as_mut_ptr().cast(), pkt.len()) };
        if n == 0 {
            self.alive = false;
            return Poll::Ready(Err(LinuxIoError::Closed));
        }
        if n < 0 {
            let err = last_errno();
            if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                self.reactor.borrow_mut().want_read(raw);
                return Poll::Pending;
            }
            self.alive = false;
            return Poll::Ready(Err(LinuxIoError::Os(err)));
        }
        let events = self.mux.feed_l2cap_packet(&pkt[..n as usize]);
        let outgoing = self.mux.take_outgoing();
        self.tx_queue.extend(outgoing);
        let mut closed = false;
        for ev in events {
            match ev {
                RfcommMuxEvent::Data { dlci, payload, .. } if dlci == self.dlci => {
                    self.rx_queue.extend(payload);
                }
                RfcommMuxEvent::MuxClosed => closed = true,
                RfcommMuxEvent::ChannelClosed { dlci, .. }
                | RfcommMuxEvent::ChannelRejected { dlci, .. }
                    if dlci == self.dlci =>
                {
                    closed = true;
                }
                _ => {}
            }
        }
        if closed {
            self.alive = false;
            return Poll::Ready(Err(LinuxIoError::Closed));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncByteStream for NonBlockingL2capRfcommStream {
    type Error = LinuxIoError;

    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, Self::Error>> {
        if let Poll::Ready(Err(e)) = self.poll_flush_tx() {
            return Poll::Ready(Err(e));
        }
        if !self.rx_queue.is_empty() {
            let take = buf.len().min(self.rx_queue.len());
            for slot in &mut buf[..take] {
                *slot = self.rx_queue.pop_front().unwrap_or(0);
            }
            return Poll::Ready(Ok(take));
        }
        let raw = self.fd.as_raw_fd();
        let mut pkt = [0u8; 1024];
        loop {
            let n = unsafe { libc::read(raw, pkt.as_mut_ptr().cast(), pkt.len()) };
            if n == 0 {
                self.alive = false;
                return Poll::Ready(Ok(0));
            }
            if n < 0 {
                let err = last_errno();
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                    self.reactor.borrow_mut().want_read(raw);
                    return Poll::Pending;
                }
                self.alive = false;
                return Poll::Ready(Err(LinuxIoError::Os(err)));
            }
            let events = self.mux.feed_l2cap_packet(&pkt[..n as usize]);
            let outgoing = self.mux.take_outgoing();
            self.tx_queue.extend(outgoing);
            let _ = self.poll_flush_tx();
            let mut closed = false;
            for ev in events {
                match ev {
                    RfcommMuxEvent::Data { dlci, payload, .. } if dlci == self.dlci => {
                        self.rx_queue.extend(payload);
                    }
                    RfcommMuxEvent::MuxClosed => closed = true,
                    RfcommMuxEvent::ChannelClosed { dlci, .. }
                    | RfcommMuxEvent::ChannelRejected { dlci, .. }
                        if dlci == self.dlci =>
                    {
                        closed = true;
                    }
                    _ => {}
                }
            }
            if !self.rx_queue.is_empty() {
                let take = buf.len().min(self.rx_queue.len());
                for slot in &mut buf[..take] {
                    *slot = self.rx_queue.pop_front().unwrap_or(0);
                }
                return Poll::Ready(Ok(take));
            }
            if closed {
                self.alive = false;
                return Poll::Ready(Ok(0));
            }
        }
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Self::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match self.poll_flush_tx() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            let mtu = self
                .mux
                .dlci_stats(self.dlci)
                .map(|s| usize::from(s.mtu))
                .unwrap_or(127)
                .clamp(23, 512);
            let take = buf.len().min(mtu);
            let dlci = self.dlci;
            match self.mux.send_data(dlci, &buf[..take]) {
                Ok(()) => {
                    let outgoing = self.mux.take_outgoing();
                    self.tx_queue.extend(outgoing);
                    return match self.poll_flush_tx() {
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
                    };
                }
                Err("rfcomm-dlci-tx-queue-full") => {
                    // Per-DLCI credit queue is full: pump incoming L2CAP packets for credit
                    // replenishments and apply Poll::Pending backpressure instead of closing.
                    match self.poll_pump_rx_for_tx() {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => continue,
                    }
                }
                Err(_) => {
                    self.alive = false;
                    return Poll::Ready(Err(LinuxIoError::Closed));
                }
            }
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        loop {
            match self.poll_flush_tx() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            let has_pending_mux_tx = self
                .mux
                .dlci_stats(self.dlci)
                .is_some_and(|s| s.queued_tx_frames > 0);
            if !has_pending_mux_tx {
                return Poll::Ready(Ok(()));
            }
            match self.poll_pump_rx_for_tx() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
    }
}

// ============================================================================
// Pure `#![no_std]` BlueZ Paired OBD-II Adapter Discovery Helper
// ============================================================================

fn read_dir_entries(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cpath = Vec::with_capacity(path.len() + 1);
    cpath.extend_from_slice(path.as_bytes());
    cpath.push(0);
    let dir = unsafe { libc::opendir(cpath.as_ptr().cast()) };
    if dir.is_null() {
        return out;
    }
    loop {
        let ent = unsafe { libc::readdir(dir) };
        if ent.is_null() {
            break;
        }
        let name_ptr = unsafe { (*ent).d_name.as_ptr() };
        let len = unsafe { libc::strlen(name_ptr) };
        let bytes = unsafe { core::slice::from_raw_parts(name_ptr.cast::<u8>(), len) };
        if let Ok(name) = core::str::from_utf8(bytes)
            && name != "."
            && name != ".."
        {
            out.push(String::from(name));
        }
    }
    unsafe { libc::closedir(dir) };
    out
}

fn read_small_file(path: &str) -> Option<String> {
    let mut cpath = Vec::with_capacity(path.len() + 1);
    cpath.extend_from_slice(path.as_bytes());
    cpath.push(0);
    let raw = unsafe { libc::open(cpath.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut buf = [0u8; 4096];
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return None;
    }
    String::from_utf8(buf[..n as usize].to_vec()).ok()
}

/// Scan `/var/lib/bluetooth/<adapter>/<peer>/info` in pure `#![no_std]` to discover
/// previously seen Bluetooth OBD-II adapters (sorted highest priority first).
pub fn discover_known_obd_ble_macs() -> Vec<String> {
    let mut scored: Vec<(u8, String)> = Vec::new();
    for adapter in read_dir_entries("/var/lib/bluetooth") {
        if parse_bt_mac(&adapter).is_none() {
            continue;
        }
        let adapter_dir = format!("/var/lib/bluetooth/{adapter}");
        for peer in read_dir_entries(&adapter_dir) {
            if parse_bt_mac(&peer).is_none() {
                continue;
            }
            let info_path = format!("{adapter_dir}/{peer}/info");
            if let Some(text) = read_small_file(&info_path) {
                let score = score_obd_bt_info(&text);
                if score > 0 {
                    scored.push((score, peer));
                }
            }
        }
    }
    scored.sort_by_key(|a| core::cmp::Reverse(a.0));
    let mut out = Vec::new();
    for (_, mac) in scored {
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&mac))
        {
            out.push(mac);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use core::{
        pin::pin,
        task::{RawWaker, RawWakerVTable, Waker},
    };

    use canopy_db::GarageVehicle;
    use canopy_emu::{EmulatorMode, build_brand_vehicle};
    use canopy_proto::{AsyncDiagnosticBus, CanId};

    use super::*;
    use crate::{
        AsyncElm327Client, TimedElmBus, TimedElmConfig, VirtualElm327,
        async_ble_gatt::BleElm327Profile,
    };

    fn noop_waker() -> Waker {
        unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
            RawWaker::new(ptr, &VTABLE)
        }
        unsafe fn noop(_ptr: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, noop, noop, noop);
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
    }

    #[test]
    fn nonblocking_rfcomm_async_stream_handshakes_and_exchanges_elm_zero_thread() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let client_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let reactor = Rc::new(RefCell::new(PollReactor::new()));

        let mut connect_fut = pin!(NonBlockingL2capRfcommStream::from_connected_fd(
            client_fd,
            1,
            Rc::clone(&reactor),
        ));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut stream: Option<NonBlockingL2capRfcommStream> = None;

        let mut peer_mux = L2capRfcommMultiplexer::new_server(&[1]);
        let mut buf = [0u8; 512];
        for _ in 0..40 {
            if stream.is_none()
                && let Poll::Ready(res) = connect_fut.as_mut().poll(&mut cx)
            {
                stream = Some(res.expect("rfcomm handshake must succeed"));
                break;
            }
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let _ = peer_mux.feed_l2cap_packet(&buf[..n as usize]);
                for pkt in peer_mux.take_outgoing() {
                    let _ =
                        unsafe { libc::write(peer_fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
                }
            }
            if stream.is_none() && reactor.borrow().deadline_ms().is_some() {
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 15_000_000,
                };
                unsafe { libc::nanosleep(&ts, core::ptr::null_mut()) };
            }
        }

        let rf = stream.expect("rfcomm stream connected");
        assert!(rf.is_alive());
        assert_eq!(rf.channel(), 1);
        assert_eq!(rf.dlci(), 2);
        assert!(rf.mux().dlci_stats(rf.dlci()).unwrap().credit_flow);

        let mut elm = AsyncElm327Client::new_uninitialized(rf);
        let mut cmd_fut = pin!(elm.send_raw("ATI"));
        let mut reply: Option<String> = None;
        for _ in 0..16 {
            if let Poll::Ready(r) = cmd_fut.as_mut().poll(&mut cx) {
                reply = Some(r.expect("ATI reply"));
                break;
            }
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                for ev in peer_mux.feed_l2cap_packet(&buf[..n as usize]) {
                    if let RfcommMuxEvent::Data {
                        dlci: 2, payload, ..
                    } = ev
                        && payload == b"ATI\r"
                    {
                        peer_mux.send_data(2, b"ELM327 v1.5\r\r>").unwrap();
                    }
                }
                for pkt in peer_mux.take_outgoing() {
                    let _ =
                        unsafe { libc::write(peer_fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
                }
            }
        }
        assert!(reply.as_deref().unwrap_or("").contains("ELM327"));
    }

    #[test]
    fn nonblocking_fd_stream_tcp_and_timed_elm_bus_roundtrip_zero_thread() {
        let listen_raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(listen_raw >= 0);
        let listen_fd = unsafe { OwnedFd::from_raw_fd(listen_raw) };
        let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_port = 0;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        };
        assert_eq!(
            unsafe {
                libc::bind(
                    listen_raw,
                    (&sin as *const libc::sockaddr_in).cast(),
                    mem::size_of_val(&sin) as libc::socklen_t,
                )
            },
            0
        );
        assert_eq!(unsafe { libc::listen(listen_raw, 2) }, 0);
        let mut bound: libc::sockaddr_in = unsafe { mem::zeroed() };
        let mut blen = mem::size_of_val(&bound) as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockname(
                    listen_raw,
                    (&mut bound as *mut libc::sockaddr_in).cast(),
                    &mut blen,
                )
            },
            0
        );
        let port = u16::from_be(bound.sin_port);

        let mut emu = build_brand_vehicle(GarageVehicle::LeafZe1.brand());
        emu.mode = EmulatorMode::StrictReadOnly;
        let mut virtual_elm = VirtualElm327::new(emu);

        let reactor = Rc::new(RefCell::new(PollReactor::new()));
        let addr = format!("127.0.0.1:{port}");
        let mut client_fut = pin!(async {
            let stream =
                NonBlockingFdStream::connect_tcp(&addr, 2_000, Rc::clone(&reactor)).await?;
            let delay = MonotonicDelay::new(Rc::clone(&reactor));
            let mut bus = TimedElmBus::init(stream, delay, TimedElmConfig::default())
                .await
                .map_err(|e| LinuxIoError::Message(format!("{e:?}")))?;
            let pdu = bus
                .exchange_pdu(
                    CanId::Standard(0x79B),
                    Some(CanId::Standard(0x7BB)),
                    &[0x21, 0x01],
                )
                .await
                .map_err(|e| LinuxIoError::Message(format!("{e:?}")))?;
            Ok::<Vec<u8>, LinuxIoError>(pdu)
        });

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut server_fd: Option<OwnedFd> = None;
        let mut line_buf = Vec::new();
        let mut rbuf = [0u8; 256];
        let mut pfds = Vec::new();
        let mut result: Option<Result<Vec<u8>, LinuxIoError>> = None;

        for _ in 0..80 {
            if server_fd.is_none() {
                let acc = unsafe {
                    libc::accept4(
                        listen_fd.as_raw_fd(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if acc >= 0 {
                    server_fd = Some(unsafe { OwnedFd::from_raw_fd(acc) });
                }
            }
            if let Some(ref sfd) = server_fd {
                let n =
                    unsafe { libc::read(sfd.as_raw_fd(), rbuf.as_mut_ptr().cast(), rbuf.len()) };
                if n > 0 {
                    for &b in &rbuf[..n as usize] {
                        if b == b'\r' || b == b'\n' {
                            if !line_buf.is_empty() {
                                let cmd = String::from_utf8_lossy(&line_buf).into_owned();
                                line_buf.clear();
                                let resp = virtual_elm.handle_line(&cmd);
                                let _ = unsafe {
                                    libc::write(sfd.as_raw_fd(), resp.as_ptr().cast(), resp.len())
                                };
                            }
                        } else {
                            line_buf.push(b);
                        }
                    }
                }
            }

            reactor.borrow_mut().reset_interests();
            if let Poll::Ready(out) = client_fut.as_mut().poll(&mut cx) {
                result = Some(out);
                break;
            }
            pfds.clear();
            reactor.borrow().collect_poll_fds(&mut pfds);
            if !pfds.is_empty() {
                let _ = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 5) };
                reactor.borrow_mut().notify_poll_ready(&pfds);
            }
        }

        let pdu = result
            .expect("future must finish")
            .expect("Leaf ZE1 21 01 exchange must succeed");
        assert!(pdu.len() >= 20);
        assert_eq!(&pdu[..2], &[0x61, 0x01]);
    }

    #[test]
    fn nonblocking_ble_att_stream_discovers_carista_and_exchanges_elm_over_socketpair() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let client_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let reactor = Rc::new(RefCell::new(PollReactor::new()));
        let dgram = NonBlockingL2capDatagram::from_owned_fd(client_fd, Rc::clone(&reactor));

        let mut ble_fut = pin!(async {
            let stream = NonBlockingBleAttStream::from_datagram(dgram, &reactor).await?;
            assert_eq!(stream.inner().profile(), BleElm327Profile::CaristaFff0);
            let mut elm = AsyncElm327Client::new_uninitialized(stream);
            elm.send_raw("ATI")
                .await
                .map_err(|e| LinuxIoError::Message(format!("{e:?}")))
        });

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 517];
        let mut result: Option<Result<String, LinuxIoError>> = None;

        for _ in 0..40 {
            if let Poll::Ready(out) = ble_fut.as_mut().poll(&mut cx) {
                result = Some(out);
                break;
            }
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let req = &buf[..n as usize];
                let rsp: Vec<u8> = match req[0] {
                    att::OP_EXCHANGE_MTU_REQ => alloc::vec![att::OP_EXCHANGE_MTU_RSP, 0xF7, 0x00],
                    att::OP_READ_BY_GROUP_TYPE_REQ => {
                        let start = u16::from_le_bytes([req[1], req[2]]);
                        if start == 1 {
                            // Service 0xFFF0: handles 0x0010..=0x0016
                            alloc::vec![
                                att::OP_READ_BY_GROUP_TYPE_RSP,
                                6,
                                0x10,
                                0x00,
                                0x16,
                                0x00,
                                0xF0,
                                0xFF
                            ]
                        } else {
                            alloc::vec![
                                att::OP_ERROR_RSP,
                                att::OP_READ_BY_GROUP_TYPE_REQ,
                                req[1],
                                req[2],
                                att::ERR_ATTRIBUTE_NOT_FOUND
                            ]
                        }
                    }
                    att::OP_READ_BY_TYPE_REQ => {
                        let start = u16::from_le_bytes([req[1], req[2]]);
                        if start <= 0x0010 {
                            alloc::vec![
                                att::OP_READ_BY_TYPE_RSP,
                                7,
                                0x11,
                                0x00,
                                att::PROP_NOTIFY,
                                0x12,
                                0x00,
                                0xF1,
                                0xFF,
                                0x14,
                                0x00,
                                att::PROP_WRITE_NO_RSP | att::PROP_WRITE,
                                0x15,
                                0x00,
                                0xF2,
                                0xFF
                            ]
                        } else {
                            alloc::vec![
                                att::OP_ERROR_RSP,
                                att::OP_READ_BY_TYPE_REQ,
                                req[1],
                                req[2],
                                att::ERR_ATTRIBUTE_NOT_FOUND
                            ]
                        }
                    }
                    att::OP_FIND_INFO_REQ => {
                        alloc::vec![att::OP_FIND_INFO_RSP, 0x01, 0x13, 0x00, 0x02, 0x29]
                    }
                    att::OP_WRITE_REQ => alloc::vec![att::OP_WRITE_RSP],
                    att::OP_WRITE_CMD if req.len() >= 3 => {
                        if &req[3..] == b"ATI\r" {
                            let mut ntf = alloc::vec![att::OP_HANDLE_VALUE_NTF, 0x12, 0x00];
                            ntf.extend_from_slice(b"ELM327 v1.5\r\r>");
                            ntf
                        } else {
                            Vec::new()
                        }
                    }
                    _ => Vec::new(),
                };
                if !rsp.is_empty() {
                    let _ =
                        unsafe { libc::write(peer_fd.as_raw_fd(), rsp.as_ptr().cast(), rsp.len()) };
                }
            }
        }

        let reply = result
            .expect("BLE future must complete")
            .expect("BLE ATT ELM327 exchange must succeed");
        assert!(reply.contains("ELM327"));
    }

    #[test]
    fn nonblocking_rfcomm_flush_waits_for_peer_credits_and_delivers_queued_data() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let client_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let reactor = Rc::new(RefCell::new(PollReactor::new()));

        let mut connect_fut = pin!(NonBlockingL2capRfcommStream::from_connected_fd(
            client_fd,
            1,
            Rc::clone(&reactor),
        ));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut peer_mux = L2capRfcommMultiplexer::new_server(&[1]);
        let mut buf = [0u8; 512];
        let mut stream = None;
        for _ in 0..40 {
            if let Poll::Ready(res) = connect_fut.as_mut().poll(&mut cx) {
                stream = Some(res.expect("rfcomm handshake"));
                break;
            }
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let _ = peer_mux.feed_l2cap_packet(&buf[..n as usize]);
                for pkt in peer_mux.take_outgoing() {
                    let _ =
                        unsafe { libc::write(peer_fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
                }
            }
            if stream.is_none() && reactor.borrow().deadline_ms().is_some() {
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 15_000_000,
                };
                unsafe { libc::nanosleep(&ts, core::ptr::null_mut()) };
            }
        }
        let mut rf = stream.expect("connected");
        let initial_credits = rf.mux().dlci_stats(rf.dlci()).unwrap().tx_credits;
        assert!(initial_credits > 0);

        // Exhaust all initial peer credits without letting peer replenish yet, then queue 1 more frame.
        for _ in 0..initial_credits {
            assert!(matches!(
                Pin::new(&mut rf).poll_write(&mut cx, b"X"),
                Poll::Ready(Ok(1))
            ));
        }
        assert_eq!(rf.mux().dlci_stats(rf.dlci()).unwrap().tx_credits, 0);

        // This write is accepted into the multiplexer's credit-blocked per-DLCI queue.
        assert!(matches!(
            Pin::new(&mut rf).poll_write(&mut cx, b"QUEUED\r"),
            Poll::Ready(Ok(7))
        ));
        assert_eq!(rf.mux().dlci_stats(rf.dlci()).unwrap().queued_tx_frames, 1);

        // `poll_flush` MUST stay `Poll::Pending` while queued mux data awaits credits!
        assert!(matches!(
            Pin::new(&mut rf).poll_flush(&mut cx),
            Poll::Pending
        ));

        // Let peer drain the first frames (triggering credit replenishment back to client).
        let mut peer_received = Vec::new();
        for _ in 0..16 {
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                for ev in peer_mux.feed_l2cap_packet(&buf[..n as usize]) {
                    if let RfcommMuxEvent::Data {
                        dlci: 2, payload, ..
                    } = ev
                    {
                        peer_received.extend_from_slice(&payload);
                    }
                }
                for pkt in peer_mux.take_outgoing() {
                    let _ =
                        unsafe { libc::write(peer_fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
                }
            }
            if matches!(Pin::new(&mut rf).poll_flush(&mut cx), Poll::Ready(Ok(()))) {
                break;
            }
        }
        // Drain final unblocked frame on peer side.
        for _ in 0..8 {
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                for ev in peer_mux.feed_l2cap_packet(&buf[..n as usize]) {
                    if let RfcommMuxEvent::Data {
                        dlci: 2, payload, ..
                    } = ev
                    {
                        peer_received.extend_from_slice(&payload);
                    }
                }
            }
        }
        assert_eq!(rf.mux().dlci_stats(rf.dlci()).unwrap().queued_tx_frames, 0);
        assert!(peer_received.ends_with(b"QUEUED\r"));
    }

    #[test]
    fn open_serial_rejects_unsupported_baud_rates() {
        assert_eq!(
            NonBlockingFdStream::baud_to_speed(115_200),
            Ok(libc::B115200)
        );
        assert_eq!(
            NonBlockingFdStream::baud_to_speed(921_600),
            Ok(libc::B921600)
        );
        let reactor = Rc::new(RefCell::new(PollReactor::new()));
        let err = NonBlockingFdStream::open_serial("/dev/null", 12_345, reactor)
            .err()
            .expect("unsupported baud rate must fail");
        assert_eq!(
            err,
            LinuxIoError::InvalidInput("unsupported serial baud rate")
        );
    }

    #[test]
    fn nonblocking_rfcomm_write_applies_backpressure_when_credit_queue_fills() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let client_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let reactor = Rc::new(RefCell::new(PollReactor::new()));

        let mut connect_fut = pin!(NonBlockingL2capRfcommStream::from_connected_fd(
            client_fd,
            1,
            Rc::clone(&reactor),
        ));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut peer_mux = L2capRfcommMultiplexer::new_server(&[1]);
        let mut buf = [0u8; 512];
        let mut stream = None;
        for _ in 0..40 {
            if let Poll::Ready(res) = connect_fut.as_mut().poll(&mut cx) {
                stream = Some(res.expect("rfcomm handshake"));
                break;
            }
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let _ = peer_mux.feed_l2cap_packet(&buf[..n as usize]);
                for pkt in peer_mux.take_outgoing() {
                    let _ =
                        unsafe { libc::write(peer_fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
                }
            }
            if stream.is_none() && reactor.borrow().deadline_ms().is_some() {
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 15_000_000,
                };
                unsafe { libc::nanosleep(&ts, core::ptr::null_mut()) };
            }
        }
        let mut rf = stream.expect("connected");

        // Send 80 frames (> 7 initial credits + 64-frame queue = 71).
        // First 71 writes succeed; 72nd MUST return Poll::Pending (NOT Err(Closed)) until peer drains & grants credits.
        let mut sent = 0usize;
        let mut saw_backpressure = false;
        let mut peer_frames = 0usize;
        for _ in 0..400 {
            if sent < 80 {
                match Pin::new(&mut rf).poll_write(&mut cx, b"F") {
                    Poll::Ready(Ok(1)) => sent += 1,
                    Poll::Pending => saw_backpressure = true,
                    other => panic!("unexpected write outcome at frame {sent}: {other:?}"),
                }
            } else if matches!(Pin::new(&mut rf).poll_flush(&mut cx), Poll::Ready(Ok(())))
                && peer_frames == 80
            {
                break;
            }
            if saw_backpressure || sent == 80 {
                for _ in 0..8 {
                    let n = unsafe {
                        libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                    };
                    if n <= 0 {
                        break;
                    }
                    for ev in peer_mux.feed_l2cap_packet(&buf[..n as usize]) {
                        if let RfcommMuxEvent::Data { dlci: 2, .. } = ev {
                            peer_frames += 1;
                        }
                    }
                    for pkt in peer_mux.take_outgoing() {
                        let _ = unsafe {
                            libc::write(peer_fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len())
                        };
                    }
                }
            }
        }
        assert!(
            saw_backpressure,
            "expected Poll::Pending backpressure on 72nd frame"
        );
        assert!(rf.is_alive());
        assert_eq!(sent, 80);
        assert_eq!(peer_frames, 80);
    }

    #[test]
    fn nonblocking_fd_stream_socket_write_returns_epipe_with_msg_nosignal() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let client_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let reactor = Rc::new(RefCell::new(PollReactor::new()));
        let mut stream = NonBlockingFdStream::from_owned_fd(client_fd, reactor);
        assert!(stream.is_socket());

        drop(peer_fd);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let res = Pin::new(&mut stream).poll_write(&mut cx, b"ATZ\r");
        assert_eq!(res, Poll::Ready(Err(LinuxIoError::Os(libc::EPIPE))));
        assert!(!stream.is_alive());
    }

    #[test]
    fn open_serial_clears_inherited_crtscts_flow_control_on_pty() {
        let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        assert!(master_raw >= 0);
        let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };
        assert_eq!(unsafe { libc::grantpt(master_fd.as_raw_fd()) }, 0);
        assert_eq!(unsafe { libc::unlockpt(master_fd.as_raw_fd()) }, 0);

        let mut name_buf = [0 as libc::c_char; 128];
        assert_eq!(
            unsafe {
                libc::ptsname_r(master_fd.as_raw_fd(), name_buf.as_mut_ptr(), name_buf.len())
            },
            0
        );
        let name_len = unsafe { libc::strlen(name_buf.as_ptr()) };
        let slave_path = core::str::from_utf8(unsafe {
            core::slice::from_raw_parts(name_buf.as_ptr().cast::<u8>(), name_len)
        })
        .expect("utf8 pty path");

        // Pre-configure the slave PTY with CRTSCTS enabled.
        let pre_raw = unsafe { libc::open(name_buf.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
        assert!(pre_raw >= 0);
        let pre_fd = unsafe { OwnedFd::from_raw_fd(pre_raw) };
        let mut tio: libc::termios = unsafe { mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(pre_fd.as_raw_fd(), &mut tio) }, 0);
        tio.c_cflag |= libc::CRTSCTS;
        assert_eq!(
            unsafe { libc::tcsetattr(pre_fd.as_raw_fd(), libc::TCSANOW, &tio) },
            0
        );

        let reactor = Rc::new(RefCell::new(PollReactor::new()));
        let stream = NonBlockingFdStream::open_serial(slave_path, 115_200, reactor)
            .expect("open_serial must succeed on PTY");
        let mut after: libc::termios = unsafe { mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(stream.raw_fd(), &mut after) }, 0);
        assert_eq!(after.c_cflag & libc::CRTSCTS, 0);
        assert_ne!(after.c_cflag & libc::CLOCAL, 0);
        assert_ne!(after.c_cflag & libc::CREAD, 0);
    }

    #[test]
    fn nonblocking_ble_fallback_paginates_128bit_descriptor_to_find_cccd() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let client_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let reactor = Rc::new(RefCell::new(PollReactor::new()));
        let dgram = NonBlockingL2capDatagram::from_owned_fd(client_fd, Rc::clone(&reactor));

        let mut ble_fut = pin!(NonBlockingBleAttStream::from_datagram(dgram, &reactor));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 517];
        let mut written_handles: Vec<u16> = Vec::new();
        let mut result: Option<Result<NonBlockingBleAttStream, LinuxIoError>> = None;

        for _ in 0..48 {
            if let Poll::Ready(out) = ble_fut.as_mut().poll(&mut cx) {
                result = Some(out);
                break;
            }
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let req = &buf[..n as usize];
                let rsp: Vec<u8> = match req[0] {
                    att::OP_EXCHANGE_MTU_REQ => alloc::vec![att::OP_EXCHANGE_MTU_RSP, 0xF7, 0x00],
                    // Primary service discovery fails so fallback 0x2803 char scan runs.
                    att::OP_READ_BY_GROUP_TYPE_REQ => alloc::vec![
                        att::OP_ERROR_RSP,
                        att::OP_READ_BY_GROUP_TYPE_REQ,
                        req[1],
                        req[2],
                        att::ERR_ATTRIBUTE_NOT_FOUND
                    ],
                    // Return 128-bit Base UUID HM-10 FFE1 characteristic: decl=2, val=3.
                    att::OP_READ_BY_TYPE_REQ => {
                        let start = u16::from_le_bytes([req[1], req[2]]);
                        if start <= 2 {
                            alloc::vec![
                                att::OP_READ_BY_TYPE_RSP,
                                21,
                                0x02,
                                0x00,
                                att::PROP_NOTIFY | att::PROP_WRITE_NO_RSP,
                                0x03,
                                0x00,
                                0xFB,
                                0x34,
                                0x9B,
                                0x5F,
                                0x80,
                                0x00,
                                0x00,
                                0x80,
                                0x00,
                                0x10,
                                0x00,
                                0x00,
                                0xE1,
                                0xFF,
                                0x00,
                                0x00,
                            ]
                        } else {
                            alloc::vec![
                                att::OP_ERROR_RSP,
                                att::OP_READ_BY_TYPE_REQ,
                                req[1],
                                req[2],
                                att::ERR_ATTRIBUTE_NOT_FOUND
                            ]
                        }
                    }
                    // Handle 4 is a custom 128-bit descriptor (format 0x02); handle 5 is CCCD 0x2902 (format 0x01).
                    att::OP_FIND_INFO_REQ => {
                        let start = u16::from_le_bytes([req[1], req[2]]);
                        if start <= 4 {
                            alloc::vec![
                                att::OP_FIND_INFO_RSP,
                                0x02,
                                0x04,
                                0x00,
                                1,
                                2,
                                3,
                                4,
                                5,
                                6,
                                7,
                                8,
                                9,
                                10,
                                11,
                                12,
                                13,
                                14,
                                15,
                                16
                            ]
                        } else if start == 5 {
                            alloc::vec![att::OP_FIND_INFO_RSP, 0x01, 0x05, 0x00, 0x02, 0x29]
                        } else {
                            alloc::vec![
                                att::OP_ERROR_RSP,
                                att::OP_FIND_INFO_REQ,
                                req[1],
                                req[2],
                                att::ERR_ATTRIBUTE_NOT_FOUND
                            ]
                        }
                    }
                    att::OP_WRITE_REQ if req.len() >= 3 => {
                        let h = u16::from_le_bytes([req[1], req[2]]);
                        written_handles.push(h);
                        if h == 5 {
                            alloc::vec![att::OP_WRITE_RSP]
                        } else {
                            alloc::vec![att::OP_ERROR_RSP, att::OP_WRITE_REQ, req[1], req[2], 0x03]
                        }
                    }
                    _ => Vec::new(),
                };
                if !rsp.is_empty() {
                    let _ =
                        unsafe { libc::write(peer_fd.as_raw_fd(), rsp.as_ptr().cast(), rsp.len()) };
                }
            }
        }

        let stream = result
            .expect("BLE fallback discovery must complete")
            .expect("BLE fallback must paginate past 128-bit descriptor to CCCD handle 5");
        assert_eq!(stream.inner().handles().cccd_handle, Some(5));
        assert_eq!(written_handles, alloc::vec![5]);
    }
}
