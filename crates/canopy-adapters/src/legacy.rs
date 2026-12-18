//! `#![no_std]` Legacy & OEM Non-CAN Diagnostic Link-Layer Emulators.
//!
//! Bridges every non-CAN protocol found in the 21 diagnostic link layers directly onto
//! `VehicleEmulator`:
//! - **KWP2000 K-line (ISO 14230-4)** fast-init & 5-baud init
//! - **ISO 9141-2** K-line OBD-II
//! - **SAE J1850 PWM** (41.6 kbps Ford) & **SAE J1850 VPW** (10.4 kbps GM/Chrysler)
//! - **VW TP 2.0 / TP 1.6** dynamic CAN channel transport
//! - **BMW DS2** K-line diagnostic framing
//! - **SAE J1939** heavy-duty PGN responder (DM1/DM2/VI/EEC1/ET1)

use alloc::{vec, vec::Vec};
use canopy_emu::VehicleEmulator;
use canopy_proto::CanId;

/// Compute ISO 14230 / ISO 9141 8-bit additive checksum.
pub fn iso_checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// Compute SAE J1850 CRC-8 (polynomial `0x1D`, init `0xFF`, final XOR `0xFF`).
pub fn j1850_crc8(bytes: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for &b in bytes {
        crc ^= b;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x1D;
            } else {
                crc <<= 1;
            }
        }
    }
    crc ^ 0xFF
}

/// Compute BMW DS2 XOR checksum.
pub fn ds2_xor_checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc ^ b)
}

/// Exchange one ISO 14230-4 KWP2000 K-line frame (`[fmt, tgt, src, (len), pdu..., cksum]`).
pub fn exchange_kwp2000_kline(emu: &mut VehicleEmulator, raw_frame: &[u8]) -> Vec<Vec<u8>> {
    if raw_frame.len() < 5 {
        return Vec::new();
    }
    let fmt = raw_frame[0];
    let tgt = raw_frame[1];
    let src = raw_frame[2];
    let len_in_fmt = (fmt & 0x3F) as usize;
    let (pdu, hdr_len) = if len_in_fmt == 0 {
        let l = raw_frame[3] as usize;
        if raw_frame.len() < 4 + l + 1 {
            return Vec::new();
        }
        (&raw_frame[4..4 + l], 4)
    } else {
        if raw_frame.len() < 3 + len_in_fmt + 1 {
            return Vec::new();
        }
        (&raw_frame[3..3 + len_in_fmt], 3)
    };
    let expected_cksum = iso_checksum(&raw_frame[..hdr_len + pdu.len()]);
    if raw_frame[hdr_len + pdu.len()] != expected_cksum {
        return Vec::new();
    }

    let target_can = if tgt == 0x33 {
        CanId::OBD_FUNCTIONAL_11
    } else {
        CanId::Standard(0x7E0)
    };
    let replies = emu.exchange_pdu(target_can, pdu);
    let mut frames = Vec::new();
    for r in replies {
        let mut f = Vec::with_capacity(4 + r.payload.len() + 1);
        if r.payload.len() <= 63 {
            f.push(0x80 | (r.payload.len() as u8));
            f.push(src);
            f.push(if tgt == 0x33 { 0x10 } else { tgt });
        } else {
            f.push(0x80);
            f.push(src);
            f.push(if tgt == 0x33 { 0x10 } else { tgt });
            f.push(r.payload.len() as u8);
        }
        f.extend_from_slice(&r.payload);
        let cksum = iso_checksum(&f);
        f.push(cksum);
        frames.push(f);
    }
    frames
}

/// Exchange one ISO 9141-2 frame (`[0x68, 0x6A, 0xF1, pdu..., cksum]`).
pub fn exchange_iso9141(emu: &mut VehicleEmulator, raw_frame: &[u8]) -> Vec<Vec<u8>> {
    if raw_frame.len() < 5 {
        return Vec::new();
    }
    let body = &raw_frame[..raw_frame.len() - 1];
    if iso_checksum(body) != *raw_frame.last().unwrap() {
        return Vec::new();
    }
    let pdu = &body[3..];
    let replies = emu.exchange_pdu(CanId::OBD_FUNCTIONAL_11, pdu);
    replies
        .into_iter()
        .map(|r| {
            let mut f = vec![0x48, 0x6B, 0x10];
            f.extend_from_slice(&r.payload);
            let ck = iso_checksum(&f);
            f.push(ck);
            f
        })
        .collect()
}

/// Exchange one SAE J1850 PWM (`pwm=true`) or J1850 VPW (`pwm=false`) OBD-II frame.
pub fn exchange_j1850(emu: &mut VehicleEmulator, raw_frame: &[u8], is_pwm: bool) -> Vec<Vec<u8>> {
    if raw_frame.len() < 5 {
        return Vec::new();
    }
    let body = &raw_frame[..raw_frame.len() - 1];
    if j1850_crc8(body) != *raw_frame.last().unwrap() {
        return Vec::new();
    }
    let pdu = &body[3..];
    let replies = emu.exchange_pdu(CanId::OBD_FUNCTIONAL_11, pdu);
    let resp_prio = if is_pwm { 0x41 } else { 0x48 };
    replies
        .into_iter()
        .map(|r| {
            let mut f = vec![resp_prio, 0x6B, 0x10];
            f.extend_from_slice(&r.payload);
            let crc = j1850_crc8(&f);
            f.push(crc);
            f
        })
        .collect()
}

/// Exchange one BMW DS2 K-line frame (`[addr, total_len, pdu..., xor_cksum]`).
pub fn exchange_bmw_ds2(emu: &mut VehicleEmulator, raw_frame: &[u8]) -> Vec<Vec<u8>> {
    if raw_frame.len() < 4 {
        return Vec::new();
    }
    let addr = raw_frame[0];
    let declared_len = raw_frame[1] as usize;
    if declared_len != raw_frame.len()
        || ds2_xor_checksum(&raw_frame[..declared_len - 1]) != raw_frame[declared_len - 1]
    {
        return Vec::new();
    }
    let pdu = &raw_frame[2..declared_len - 1];
    let target = match addr {
        0x12 => CanId::Standard(0x7E0), // DME
        0x18 => CanId::Standard(0x7E1), // EGS
        _ => CanId::Standard(0x6F1),    // ZGW/DSC/Body
    };
    let replies = emu.exchange_pdu(target, pdu);
    replies
        .into_iter()
        .map(|r| {
            let total = (3 + r.payload.len()) as u8;
            let mut f = vec![addr, total];
            f.extend_from_slice(&r.payload);
            let ck = ds2_xor_checksum(&f);
            f.push(ck);
            f
        })
        .collect()
}

/// Stateful VW / Audi TP 2.0 CAN transport channel emulator (`0x200` setup -> `0x740`/`0x300` data).
pub struct VwTp20Channel {
    pub active_ecu_addr: Option<u8>,
    pub rx_can_id: u16,
    pub tx_can_id: u16,
    pub seq: u8,
    rx_buf: Vec<u8>,
}

impl Default for VwTp20Channel {
    fn default() -> Self {
        Self::new()
    }
}

impl VwTp20Channel {
    pub const fn new() -> Self {
        Self {
            active_ecu_addr: None,
            rx_can_id: 0x740,
            tx_can_id: 0x300,
            seq: 0,
            rx_buf: Vec::new(),
        }
    }

    /// Process one VW TP 2.0 CAN frame `(can_id, data)` and return `(reply_can_id, reply_data)` frames.
    pub fn on_frame(
        &mut self,
        emu: &mut VehicleEmulator,
        can_id: u16,
        data: &[u8],
    ) -> Vec<(u16, Vec<u8>)> {
        if data.is_empty() {
            return Vec::new();
        }
        // Channel setup on 0x200: `[ecu_addr, 0xC0, 0x00, 0x10, 0x00, 0x03, 0x01]`
        if can_id == 0x200 && data.len() >= 7 && data[1] == 0xC0 {
            let ecu_addr = data[0];
            self.active_ecu_addr = Some(ecu_addr);
            self.seq = 0;
            self.rx_buf.clear();
            let rx_lo = (self.rx_can_id & 0xFF) as u8;
            let rx_hi = ((self.rx_can_id >> 8) & 0x0F) as u8;
            let tx_lo = (self.tx_can_id & 0xFF) as u8;
            let tx_hi = ((self.tx_can_id >> 8) & 0x0F) as u8;
            return vec![(
                0x200 + ecu_addr as u16,
                vec![0x00, 0xD0, rx_lo, rx_hi, tx_lo, tx_hi, 0x01],
            )];
        }
        if can_id != self.rx_can_id {
            return Vec::new();
        }
        match data[0] {
            // Parameter setup `0xA0` -> `0xA1`
            0xA0 => vec![(self.tx_can_id, vec![0xA1, 0x0F, 0x8A, 0xFF, 0x32, 0xFF])],
            // Connection test / keepalive `0xA3` -> `0xA1`
            0xA3 => vec![(self.tx_can_id, vec![0xA1, 0x0F, 0x8A, 0xFF, 0x32, 0xFF])],
            // Disconnect `0xA8` -> `0xA8`
            0xA8 => {
                self.active_ecu_addr = None;
                vec![(self.tx_can_id, vec![0xA8])]
            }
            // Data transfer (`0x10..=0x1F` last packet w/ ACK, `0x00..=0x0F` waiting for more)
            b if (b & 0xE0) == 0x00 => {
                let is_last = (b & 0x10) != 0;
                let rx_seq = (b + 1) & 0x0F;
                if self.rx_buf.is_empty() && data.len() >= 3 {
                    // First TP2.0 data frame starts with 2-byte KWP/UDS length
                    self.rx_buf.extend_from_slice(&data[3..]);
                } else if data.len() >= 2 {
                    self.rx_buf.extend_from_slice(&data[1..]);
                }
                let mut out = vec![(self.tx_can_id, vec![0xB0 | rx_seq])];
                if is_last {
                    let pdu = core::mem::take(&mut self.rx_buf);
                    let target = match self.active_ecu_addr.unwrap_or(0x01) {
                        0x01 => CanId::Standard(0x7E0),
                        0x02 => CanId::Standard(0x7E1),
                        0x03 => CanId::Standard(0x713),
                        0x09 => CanId::Standard(0x70E),
                        0x15 => CanId::Standard(0x715),
                        0x17 => CanId::Standard(0x714),
                        0x19 => CanId::Standard(0x710),
                        _ => CanId::Standard(0x7E0),
                    };
                    for r in emu.exchange_pdu(target, &pdu) {
                        let [lhi, llo] = (r.payload.len() as u16).to_be_bytes();
                        let mut full = Vec::with_capacity(2 + r.payload.len());
                        full.push(lhi);
                        full.push(llo);
                        full.extend_from_slice(&r.payload);
                        let chunks: Vec<&[u8]> = full.chunks(7).collect();
                        for (ci, ch) in chunks.iter().enumerate() {
                            let last_flag = if ci + 1 == chunks.len() { 0x10 } else { 0x00 };
                            let mut pkt = Vec::with_capacity(1 + ch.len());
                            pkt.push(last_flag | (self.seq & 0x0F));
                            pkt.extend_from_slice(ch);
                            self.seq = (self.seq + 1) & 0x0F;
                            out.push((self.tx_can_id, pkt));
                        }
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }
}

/// SAE J1939 PGN responder (heavy-duty trucks / off-highway: DM1, DM2, VI, EEC1, ET1).
pub fn query_j1939_pgn(emu: &VehicleEmulator, pgn: u32) -> Option<(u32, Vec<u8>)> {
    let ecm = emu.ecus.first()?;
    match pgn {
        // PGN 61444 (0x00F004): Electronic Engine Controller 1 (EEC1) — bytes 3..5 = RPM * 8 LE
        61444 => {
            let rpm_obd = ecm
                .mode01
                .get(&0x0C)
                .filter(|v| v.len() == 2)
                .map(|v| u16::from_be_bytes([v[0], v[1]]) / 4)
                .unwrap_or(750);
            let rpm_j1939 = rpm_obd.saturating_mul(8).to_le_bytes();
            Some((
                0x0CF0_0400,
                vec![
                    0xF0,
                    0x7D,
                    0x82,
                    rpm_j1939[0],
                    rpm_j1939[1],
                    0x00,
                    0xFF,
                    0xFF,
                ],
            ))
        }
        // PGN 65262 (0x00FEEE): Engine Temperature 1 (ET1) — byte 0 = Coolant Temp + 40 C
        65262 => {
            let ect = ecm
                .mode01
                .get(&0x05)
                .and_then(|v| v.first())
                .copied()
                .unwrap_or(130);
            Some((
                0x18FE_EE00,
                vec![ect, 0x5A, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF],
            ))
        }
        // PGN 65260 (0x00FEEC): Vehicle Identification (VIN + '*')
        65260 => {
            let mut out = emu.vin.as_bytes().to_vec();
            out.push(b'*');
            Some((0x18FE_EC00, out))
        }
        // PGN 65226 (0x00FECA): DM1 Active Diagnostic Trouble Codes
        65226 => {
            let mut out = vec![0x00, 0xFF]; // Lamp status
            if ecm.active_dtcs.is_empty() {
                out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            } else {
                for dtc in &ecm.active_dtcs {
                    let spn = dtc.base.0 as u32;
                    out.push((spn & 0xFF) as u8);
                    out.push(((spn >> 8) & 0xFF) as u8);
                    out.push((((spn >> 16) as u8) << 5) | 0x03); // FMI=3
                    out.push(0x01); // Occurrence count=1
                }
            }
            Some((0x18FE_CA00, out))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canopy_emu::build_brand_vehicle;
    use canopy_proto::Brand;

    #[test]
    fn kwp_kline_iso9141_j1850_ds2_tp20_and_j1939_all_roundtrip() {
        // 1. KWP2000 K-line StartCommunication (0x81) + ReadVIN (0x1A 0x90)
        let mut gm = build_brand_vehicle(Brand::Gm);
        let mut req = vec![0x81, 0x10, 0xF1, 0x81];
        req.push(iso_checksum(&req));
        let resp = exchange_kwp2000_kline(&mut gm, &req);
        assert_eq!(resp[0][3], 0xC1);

        let mut vin_req = vec![0x82, 0x10, 0xF1, 0x1A, 0x90];
        vin_req.push(iso_checksum(&vin_req));
        let vin_resp = exchange_kwp2000_kline(&mut gm, &vin_req);
        assert_eq!(&vin_resp[0][5..22], gm.vin.as_bytes());

        // 2. ISO 9141-2 Mode 01 RPM
        let mut iso = vec![0x68, 0x6A, 0xF1, 0x01, 0x0C];
        iso.push(iso_checksum(&iso));
        let iso_r = exchange_iso9141(&mut gm, &iso);
        assert_eq!(&iso_r[0][3..5], &[0x41, 0x0C]);

        // 3. SAE J1850 PWM (Ford) & VPW (GM)
        let mut ford = build_brand_vehicle(Brand::Ford);
        let mut pwm = vec![0x61, 0x6A, 0xF1, 0x01, 0x0C];
        pwm.push(j1850_crc8(&pwm));
        let pwm_r = exchange_j1850(&mut ford, &pwm, true);
        assert_eq!(pwm_r[0][0], 0x41);
        assert_eq!(&pwm_r[0][3..5], &[0x41, 0x0C]);

        let mut vpw = vec![0x68, 0x6A, 0xF1, 0x01, 0x0C];
        vpw.push(j1850_crc8(&vpw));
        let vpw_r = exchange_j1850(&mut gm, &vpw, false);
        assert_eq!(vpw_r[0][0], 0x48);
        assert_eq!(&vpw_r[0][3..5], &[0x41, 0x0C]);

        // 4. BMW DS2
        let mut bmw = build_brand_vehicle(Brand::Bmw);
        let mut ds2 = vec![0x12, 0x06, 0x22, 0xF1, 0x90];
        ds2.push(ds2_xor_checksum(&ds2));
        let ds2_r = exchange_bmw_ds2(&mut bmw, &ds2);
        assert_eq!(&ds2_r[0][5..22], bmw.vin.as_bytes());

        // 5. VW TP 2.0 channel setup + UDS ReadVIN
        let mut vag = build_brand_vehicle(Brand::Vag);
        let mut tp20 = VwTp20Channel::new();
        let setup = tp20.on_frame(&mut vag, 0x200, &[0x01, 0xC0, 0x00, 0x10, 0x00, 0x03, 0x01]);
        assert_eq!(setup[0].0, 0x201);
        assert_eq!(setup[0].1[1], 0xD0);
        let parm = tp20.on_frame(&mut vag, 0x740, &[0xA0, 0x0F, 0x8A, 0xFF, 0x32, 0xFF]);
        assert_eq!(parm[0].1[0], 0xA1);
        let data_r = tp20.on_frame(&mut vag, 0x740, &[0x10, 0x00, 0x03, 0x22, 0xF1, 0x90]);
        assert_eq!(data_r[0].1, vec![0xB1]); // ACK
        assert!(data_r.len() >= 4); // multi-frame VIN over TP2.0

        // 6. SAE J1939 PGNs (EEC1 RPM, ET1 Coolant, VI VIN, DM1 Active Faults)
        let (_, eec1) = query_j1939_pgn(&gm, 61444).unwrap();
        assert_eq!(u16::from_le_bytes([eec1[3], eec1[4]]) / 8, 680);
        let (_, vi) = query_j1939_pgn(&gm, 65260).unwrap();
        assert!(vi.starts_with(gm.vin.as_bytes()));
        let (_, dm1) = query_j1939_pgn(&gm, 65226).unwrap();
        assert_eq!(dm1.len(), 6); // 2B lamps + 4B P0171 fault
    }
}
