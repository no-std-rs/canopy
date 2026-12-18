//! Zero-dependency Linux SocketCAN (`AF_CAN` / `SOCK_RAW`, CAN 2.0 & CAN-FD) adapter.
//!
//! Bridges any Linux `vcan0` / `can0` network interface directly to a `VehicleEmulator`.

#![cfg(all(feature = "std", target_os = "linux"))]

use std::ffi::CString;
use std::io;
use std::mem;
use std::os::fd::RawFd;

use canopy_emu::VehicleEmulator;
use canopy_proto::{CanFrame, CanId};

const AF_CAN: i32 = 29;
const SOCK_RAW: i32 = 3;
const CAN_RAW: i32 = 1;
const SOL_CAN_RAW: i32 = 101;
const CAN_RAW_FD_FRAMES: i32 = 5;
const CAN_EFF_FLAG: u32 = 0x8000_0000;
const CAN_EFF_MASK: u32 = 0x1FFF_FFFF;
const CAN_SFF_MASK: u32 = 0x0000_07FF;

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

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockAddrCan, addrlen: u32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const i32, optlen: u32) -> i32;
    fn if_nametoindex(ifname: *const i8) -> u32;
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
        let cname = CString::new(ifname)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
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
        if n < 16 {
            return Err(io::Error::last_os_error());
        }
        let is_fd = n as usize == mem::size_of::<LinuxCanFdFrame>();
        let id = if (raw.can_id & CAN_EFF_FLAG) != 0 {
            CanId::Extended(raw.can_id & CAN_EFF_MASK)
        } else {
            CanId::Standard((raw.can_id & CAN_SFF_MASK) as u16)
        };
        let len = (raw.len as usize).min(if is_fd { 64 } else { 8 });
        let frame = if is_fd {
            CanFrame::new_fd(id, &raw.data[..len]).unwrap()
        } else {
            CanFrame::new_classic(id, &raw.data[..len]).unwrap()
        };
        Ok(frame)
    }

    pub fn write_frame(&self, frame: &CanFrame) -> io::Result<()> {
        let mut raw = LinuxCanFdFrame {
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
        let sz = if frame.is_fd && self.fd_enabled {
            mem::size_of::<LinuxCanFdFrame>()
        } else {
            16 // sizeof(struct can_frame)
        };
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
        let _ = &mut raw;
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
