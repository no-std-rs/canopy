//! Linux SocketCAN (`AF_CAN` / `SOCK_RAW`, CAN 2.0 & CAN-FD) adapters.
//!
//! - With the `linux` feature (`#![no_std]`-compatible, zero `std`): provides
//!   [`NonBlockingSocketCanStream`] implementing [`canopy_proto::AsyncCanBus`].
//! - With the `std` feature: provides the blocking [`SocketCanBus`] handle and
//!   [`serve_socketcan`] emulator bridge.

#![cfg(all(
    any(feature = "std", feature = "linux"),
    any(target_os = "linux", target_os = "android")
))]

use core::mem;

use canopy_proto::{CanFrame, CanId};

const AF_CAN: i32 = 29;
const CAN_RAW: i32 = 1;
const SOL_CAN_RAW: i32 = 101;
const CAN_RAW_FD_FRAMES: i32 = 5;
const CAN_EFF_FLAG: u32 = 0x8000_0000;
const CAN_EFF_MASK: u32 = 0x1FFF_FFFF;
const CAN_SFF_MASK: u32 = 0x0000_07FF;
const CLASSIC_CAN_FRAME_SIZE: usize = 16;

#[repr(C)]
struct SockAddrCan {
    can_family: u16,
    can_ifindex: i32,
    rx_id: u32,
    tx_id: u32,
}

#[repr(C)]
struct LinuxCanFdFrame {
    can_id: u32,
    len: u8,
    flags: u8,
    __res0: u8,
    __res1: u8,
    data: [u8; 64],
}

fn encode_linux_can_frame(frame: &CanFrame, fd_enabled: bool) -> (LinuxCanFdFrame, usize) {
    let raw = LinuxCanFdFrame {
        can_id: match frame.id {
            CanId::Standard(v) => (v as u32) & CAN_SFF_MASK,
            CanId::Extended(v) => (v & CAN_EFF_MASK) | CAN_EFF_FLAG,
        },
        len: frame.len,
        flags: 0,
        __res0: 0,
        __res1: 0,
        data: frame.data,
    };
    let sz = if frame.is_fd && fd_enabled {
        mem::size_of::<LinuxCanFdFrame>()
    } else {
        CLASSIC_CAN_FRAME_SIZE
    };
    (raw, sz)
}

fn decode_linux_can_frame(raw: &LinuxCanFdFrame, n: usize) -> Option<CanFrame> {
    if n < CLASSIC_CAN_FRAME_SIZE {
        return None;
    }
    let is_fd = n == mem::size_of::<LinuxCanFdFrame>();
    let id = if (raw.can_id & CAN_EFF_FLAG) != 0 {
        CanId::Extended(raw.can_id & CAN_EFF_MASK)
    } else {
        CanId::Standard((raw.can_id & CAN_SFF_MASK) as u16)
    };
    let len = (raw.len as usize).min(if is_fd { 64 } else { 8 });
    if is_fd {
        CanFrame::new_fd(id, &raw.data[..len])
    } else {
        CanFrame::new_classic(id, &raw.data[..len])
    }
}

// ============================================================================
// `#![no_std]` Non-Blocking `AsyncCanBus` SocketCAN Stream (`feature = "linux"`)
// ============================================================================

#[cfg(feature = "linux")]
mod async_stream {
    use alloc::{rc::Rc, vec::Vec};
    use core::{
        cell::RefCell,
        mem,
        pin::Pin,
        task::{Context, Poll},
    };

    use canopy_proto::{AsyncCanBus, CanFrame};

    use super::{
        AF_CAN, CAN_RAW, CAN_RAW_FD_FRAMES, CLASSIC_CAN_FRAME_SIZE, LinuxCanFdFrame, SOL_CAN_RAW,
        SockAddrCan, decode_linux_can_frame, encode_linux_can_frame,
    };
    use crate::linux::{LinuxIoError, OwnedFd, PollReactor, last_errno};

    /// Pure `#![no_std]` `O_NONBLOCK` Linux `AF_CAN` raw socket implementing [`AsyncCanBus`].
    ///
    /// Supports both classic CAN 2.0 (16-byte `struct can_frame`) and 64-byte CAN-FD
    /// (`struct canfd_frame`) frames without `std` or blocking threads.
    pub struct NonBlockingSocketCanStream {
        fd: OwnedFd,
        fd_enabled: bool,
        reactor: Rc<RefCell<PollReactor>>,
    }

    impl NonBlockingSocketCanStream {
        /// Open a Linux SocketCAN interface (`can0`, `vcan0`, etc.) in `O_NONBLOCK` mode.
        pub fn open(iface: &str, reactor: Rc<RefCell<PollReactor>>) -> Result<Self, LinuxIoError> {
            if iface.contains('\0') {
                return Err(LinuxIoError::InvalidInput("interface name contains NUL"));
            }
            let mut cname = Vec::with_capacity(iface.len() + 1);
            cname.extend_from_slice(iface.as_bytes());
            cname.push(0);
            let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr().cast()) } as i32;
            if ifindex == 0 {
                return Err(LinuxIoError::InvalidInput("socketcan interface not found"));
            }
            let raw = unsafe {
                libc::socket(
                    AF_CAN,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    CAN_RAW,
                )
            };
            if raw < 0 {
                return Err(LinuxIoError::Os(last_errno()));
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let enable: libc::c_int = 1;
            let fd_enabled = unsafe {
                libc::setsockopt(
                    raw,
                    SOL_CAN_RAW,
                    CAN_RAW_FD_FRAMES,
                    (&enable as *const libc::c_int).cast(),
                    mem::size_of_val(&enable) as libc::socklen_t,
                ) == 0
            };
            let addr = SockAddrCan {
                can_family: AF_CAN as u16,
                can_ifindex: ifindex,
                rx_id: 0,
                tx_id: 0,
            };
            let rc = unsafe {
                libc::bind(
                    raw,
                    (&addr as *const SockAddrCan).cast(),
                    mem::size_of_val(&addr) as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(LinuxIoError::Os(last_errno()));
            }
            Ok(Self {
                fd,
                fd_enabled,
                reactor,
            })
        }

        /// Wrap an already-open non-blocking CAN socket or mock `SOCK_SEQPACKET` fd.
        pub fn from_owned_fd(
            fd: OwnedFd,
            fd_enabled: bool,
            reactor: Rc<RefCell<PollReactor>>,
        ) -> Self {
            Self {
                fd,
                fd_enabled,
                reactor,
            }
        }

        pub const fn raw_fd(&self) -> libc::c_int {
            self.fd.as_raw_fd()
        }

        pub const fn fd_enabled(&self) -> bool {
            self.fd_enabled
        }

        pub fn into_owned_fd(self) -> OwnedFd {
            self.fd
        }

        /// Non-blocking single-frame read attempt without registering poll interest.
        pub fn try_recv_frame(&self) -> Option<CanFrame> {
            let mut raw: LinuxCanFdFrame = unsafe { mem::zeroed() };
            let read_len = if self.fd_enabled {
                mem::size_of::<LinuxCanFdFrame>()
            } else {
                CLASSIC_CAN_FRAME_SIZE
            };
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    (&mut raw as *mut LinuxCanFdFrame).cast(),
                    read_len,
                )
            };
            if n < CLASSIC_CAN_FRAME_SIZE as isize {
                return None;
            }
            decode_linux_can_frame(&raw, n as usize)
        }
    }

    impl AsyncCanBus for NonBlockingSocketCanStream {
        type Error = LinuxIoError;

        fn poll_send(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            frame: &CanFrame,
        ) -> Poll<Result<(), Self::Error>> {
            let (raw_frame, sz) = encode_linux_can_frame(frame, self.fd_enabled);
            let raw_fd = self.fd.as_raw_fd();
            let n = unsafe {
                libc::send(
                    raw_fd,
                    (&raw_frame as *const LinuxCanFdFrame).cast(),
                    sz,
                    libc::MSG_NOSIGNAL,
                )
            };
            if n == sz as isize {
                return Poll::Ready(Ok(()));
            }
            if n < 0 {
                let err = last_errno();
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                    self.reactor.borrow_mut().want_write(raw_fd);
                    return Poll::Pending;
                }
                return Poll::Ready(Err(LinuxIoError::Os(err)));
            }
            Poll::Ready(Err(LinuxIoError::Closed))
        }

        fn poll_recv(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<CanFrame, Self::Error>> {
            let mut raw_frame: LinuxCanFdFrame = unsafe { mem::zeroed() };
            let raw_fd = self.fd.as_raw_fd();
            let read_len = if self.fd_enabled {
                mem::size_of::<LinuxCanFdFrame>()
            } else {
                CLASSIC_CAN_FRAME_SIZE
            };
            let n = unsafe {
                libc::read(
                    raw_fd,
                    (&mut raw_frame as *mut LinuxCanFdFrame).cast(),
                    read_len,
                )
            };
            if n >= CLASSIC_CAN_FRAME_SIZE as isize {
                if let Some(frame) = decode_linux_can_frame(&raw_frame, n as usize) {
                    return Poll::Ready(Ok(frame));
                }
                return Poll::Pending;
            }
            if n < 0 {
                let err = last_errno();
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                    self.reactor.borrow_mut().want_read(raw_fd);
                    return Poll::Pending;
                }
                return Poll::Ready(Err(LinuxIoError::Os(err)));
            }
            Poll::Ready(Err(LinuxIoError::Closed))
        }
    }

    #[cfg(test)]
    mod tests {
        use core::task::{RawWaker, RawWakerVTable, Waker};

        use canopy_proto::CanId;

        use super::*;

        fn noop_waker() -> Waker {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                RawWaker::new(ptr, &VTABLE)
            }
            unsafe fn noop(_ptr: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
        }

        #[test]
        fn nonblocking_socketcan_roundtrips_classic_and_canfd_and_registers_poll_interest() {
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
            let reactor_a = Rc::new(RefCell::new(PollReactor::new()));
            let reactor_b = Rc::new(RefCell::new(PollReactor::new()));
            let mut tx_bus = NonBlockingSocketCanStream::from_owned_fd(
                unsafe { OwnedFd::from_raw_fd(sv[0]) },
                true,
                Rc::clone(&reactor_a),
            );
            let mut rx_bus = NonBlockingSocketCanStream::from_owned_fd(
                unsafe { OwnedFd::from_raw_fd(sv[1]) },
                true,
                Rc::clone(&reactor_b),
            );

            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);

            // Empty socket -> Poll::Pending and reactor records read interest on rx_bus.raw_fd()
            assert!(matches!(
                Pin::new(&mut rx_bus).poll_recv(&mut cx),
                Poll::Pending
            ));
            assert_eq!(reactor_b.borrow().watch_fd(), Some(rx_bus.raw_fd()));
            assert_eq!(reactor_b.borrow().watch_events(), libc::POLLIN);

            // Classic 11-bit CAN 2.0 frame roundtrip
            let classic =
                CanFrame::new_classic(CanId::Standard(0x79B), &[0x02, 0x21, 0x01, 0, 0, 0, 0, 0])
                    .unwrap();
            assert!(matches!(
                Pin::new(&mut tx_bus).poll_send(&mut cx, &classic),
                Poll::Ready(Ok(()))
            ));
            let got_classic = match Pin::new(&mut rx_bus).poll_recv(&mut cx) {
                Poll::Ready(Ok(f)) => f,
                other => panic!("expected classic frame, got {other:?}"),
            };
            assert_eq!(got_classic.id, CanId::Standard(0x79B));
            assert!(!got_classic.is_fd);
            assert_eq!(got_classic.payload(), &[0x02, 0x21, 0x01, 0, 0, 0, 0, 0]);

            // 29-bit CAN-FD 12-byte frame roundtrip
            let fd_payload = [0x10, 0x0A, 0x22, 0xF1, 0x90, 1, 2, 3, 4, 5, 6, 7];
            let canfd = CanFrame::new_fd(CanId::Extended(0x18DA_F110), &fd_payload).unwrap();
            assert!(matches!(
                Pin::new(&mut tx_bus).poll_send(&mut cx, &canfd),
                Poll::Ready(Ok(()))
            ));
            let got_fd = rx_bus.try_recv_frame().expect("expected CAN-FD frame");
            assert_eq!(got_fd.id, CanId::Extended(0x18DA_F110));
            assert!(got_fd.is_fd);
            assert_eq!(got_fd.payload(), &fd_payload);
        }
    }
}

#[cfg(feature = "linux")]
pub use async_stream::NonBlockingSocketCanStream;

// ============================================================================
// Blocking `std` SocketCAN Handle & Emulator Server (`feature = "std"`)
// ============================================================================

#[cfg(all(feature = "std", target_os = "linux"))]
mod std_bus {
    use std::{ffi::CString, io, mem, os::fd::RawFd};

    use canopy_emu::VehicleEmulator;
    use canopy_proto::CanFrame;

    use super::{
        AF_CAN, CAN_RAW, CAN_RAW_FD_FRAMES, CLASSIC_CAN_FRAME_SIZE, LinuxCanFdFrame, SOL_CAN_RAW,
        SockAddrCan, decode_linux_can_frame, encode_linux_can_frame,
    };

    const SOCK_RAW: i32 = 3;

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const SockAddrCan, addrlen: u32) -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const i32, optlen: u32) -> i32;
        fn if_nametoindex(ifname: *const core::ffi::c_char) -> u32;
        fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
    }

    /// Live Linux SocketCAN raw socket handle (supports both classic CAN 2.0 and 64-byte CAN-FD).
    pub struct SocketCanBus {
        fd: RawFd,
        fd_enabled: bool,
    }

    impl SocketCanBus {
        pub fn open(ifname: &str) -> io::Result<Self> {
            let cname = CString::new(ifname).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name")
            })?;
            let idx = unsafe { if_nametoindex(cname.as_ptr()) };
            if idx == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "SocketCAN interface '{ifname}' not found (hint: `sudo modprobe vcan && sudo ip link add dev {ifname} type vcan && sudo ip link set up {ifname}`)"
                    ),
                ));
            }
            let fd = unsafe { socket(AF_CAN, SOCK_RAW, CAN_RAW) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let enable: i32 = 1;
            let fd_enabled = unsafe {
                setsockopt(
                    fd,
                    SOL_CAN_RAW,
                    CAN_RAW_FD_FRAMES,
                    &enable,
                    mem::size_of::<i32>() as u32,
                ) == 0
            };
            let addr = SockAddrCan {
                can_family: AF_CAN as u16,
                can_ifindex: idx as i32,
                rx_id: 0,
                tx_id: 0,
            };
            let rc = unsafe { bind(fd, &addr, mem::size_of::<SockAddrCan>() as u32) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { close(fd) };
                return Err(err);
            }
            Ok(Self { fd, fd_enabled })
        }

        pub fn read_frame(&self) -> io::Result<CanFrame> {
            let mut raw = LinuxCanFdFrame {
                can_id: 0,
                len: 0,
                flags: 0,
                __res0: 0,
                __res1: 0,
                data: [0u8; 64],
            };
            let n = unsafe {
                read(
                    self.fd,
                    (&mut raw as *mut LinuxCanFdFrame).cast::<core::ffi::c_void>(),
                    mem::size_of::<LinuxCanFdFrame>(),
                )
            };
            if n < CLASSIC_CAN_FRAME_SIZE as isize {
                return Err(io::Error::last_os_error());
            }
            decode_linux_can_frame(&raw, n as usize)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid CAN frame"))
        }

        pub fn write_frame(&self, frame: &CanFrame) -> io::Result<()> {
            let (raw, sz) = encode_linux_can_frame(frame, self.fd_enabled);
            let n = unsafe {
                write(
                    self.fd,
                    (&raw as *const LinuxCanFdFrame).cast::<core::ffi::c_void>(),
                    sz,
                )
            };
            if n != sz as isize {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for SocketCanBus {
        fn drop(&mut self) {
            unsafe { close(self.fd) };
        }
    }

    /// Serve a live `VehicleEmulator` directly over a Linux SocketCAN interface (`vcan0` / `can0`).
    pub fn serve_socketcan(ifname: &str, vehicle: &mut VehicleEmulator) -> io::Result<()> {
        let bus = SocketCanBus::open(ifname)?;
        eprintln!(
            "[canopy-socketcan] Bridging {ifname} (fd={}) to {} ({})",
            bus.fd_enabled,
            vehicle.brand.display_name(),
            vehicle.vin
        );
        loop {
            let rx = bus.read_frame()?;
            for tx in vehicle.exchange_can_frame(&rx) {
                bus.write_frame(&tx)?;
            }
        }
    }
}

#[cfg(all(feature = "std", target_os = "linux"))]
pub use std_bus::{SocketCanBus, serve_socketcan};
