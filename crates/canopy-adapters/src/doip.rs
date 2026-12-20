//! ISO 13400-2 DoIP (Diagnostics over Internet Protocol) `#![no_std]` codec,
//! virtual gateway router, and optional `std` TCP server/client.

use alloc::{vec, vec::Vec};
use canopy_emu::VehicleEmulator;
use canopy_proto::CanId;

pub const DOIP_PROTOCOL_VERSION: u8 = 0x02;
pub const DOIP_INVERSE_VERSION: u8 = 0xFD;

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
}
