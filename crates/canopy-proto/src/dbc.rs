//! Pure `#![no_std]`, zero-allocation passive CAN / CAN-FD DBC signal decoder.
//!
//! Compatible with standard Vector DBC (`BO_` / `SG_`) signal definitions as used across
//! `commaai/opendbc` (both Intel `@1` little-endian and Motorola `@0` big-endian sawtooth
//! bit numbering, signed/unsigned, up to 64-bit CAN-FD frames).

use crate::can::CanFrame;

/// Compact zero-alloc specification of one passive CAN DBC signal (`SG_`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbcSignalSpec {
    /// Start bit in standard DBC notation:
    /// - Intel (`big_endian == false`): LSB bit index `byte * 8 + bit_in_byte`
    /// - Motorola (`big_endian == true`): MSB bit index `byte * 8 + bit_in_byte`
    pub start_bit: u16,
    /// Signal width in bits (`1..=64`).
    pub bit_len: u8,
    /// `true` = Motorola (`@0` big-endian), `false` = Intel (`@1` little-endian).
    pub big_endian: bool,
    /// `true` = two's-complement signed (`-`), `false` = unsigned (`+`).
    pub signed: bool,
    /// Fixed-point rational scale numerator (`value = raw * scale_num / scale_den + offset_milli / 1000`).
    pub scale_num: i32,
    /// Fixed-point rational scale denominator (non-zero).
    pub scale_den: i32,
    /// Fixed-point offset in milli-units (offset × 1000).
    pub offset_milli: i32,
}

impl DbcSignalSpec {
    /// Extract the raw unsigned bitfield (1..=64 bits) from a CAN / CAN-FD payload.
    pub fn extract_raw_u64(&self, data: &[u8]) -> Option<u64> {
        let len = self.bit_len as usize;
        if len == 0 || len > 64 {
            return None;
        }
        let mut raw: u64 = 0;
        if !self.big_endian {
            // Intel little-endian: start_bit is LSB, bits increase linearly across bytes
            let start = self.start_bit as usize;
            let last_byte = (start + len - 1) / 8;
            if last_byte >= data.len() {
                return None;
            }
            for i in 0..len {
                let bit_pos = start + i;
                let byte_idx = bit_pos / 8;
                let bit_in_byte = bit_pos % 8;
                let bit = ((data[byte_idx] >> bit_in_byte) & 1) as u64;
                raw |= bit << i;
            }
        } else {
            // Motorola big-endian (DBC sawtooth numbering): start_bit is MSB, walks downward within
            // each byte (bit 7..0), then wraps to bit 7 of the next byte (`byte_idx + 1`).
            let mut byte_idx = (self.start_bit as usize) / 8;
            let mut bit_in_byte = (self.start_bit as usize) % 8;
            for _ in 0..len {
                let b = *data.get(byte_idx)?;
                let bit = ((b >> bit_in_byte) & 1) as u64;
                raw = (raw << 1) | bit;
                if bit_in_byte == 0 {
                    byte_idx += 1;
                    bit_in_byte = 7;
                } else {
                    bit_in_byte -= 1;
                }
            }
        }
        Some(raw)
    }

    /// Extract the signed or unsigned raw integer sample from a CAN / CAN-FD frame.
    pub fn extract_raw_i64(&self, frame: &CanFrame) -> Option<i64> {
        let u = self.extract_raw_u64(frame.payload())?;
        if !self.signed || self.bit_len >= 64 {
            Some(u as i64)
        } else {
            let sign_bit = 1u64 << (self.bit_len - 1);
            if (u & sign_bit) != 0 {
                let mask = !((1u64 << self.bit_len) - 1);
                Some((u | mask) as i64)
            } else {
                Some(u as i64)
            }
        }
    }

    /// Pure integer `#![no_std]` engineering value in milli-units (value × 1000).
    pub fn decode_milli(&self, frame: &CanFrame) -> Option<i64> {
        let sample = self.extract_raw_i64(frame)?;
        let den = if self.scale_den == 0 {
            1
        } else {
            self.scale_den as i64
        };
        let scaled = sample
            .checked_mul(self.scale_num as i64)?
            .checked_mul(1000)?
            / den;
        scaled.checked_add(self.offset_milli as i64)
    }

    /// Floating-point convenience decoder built atop `decode_milli`.
    pub fn decode_f32(&self, frame: &CanFrame) -> Option<f32> {
        Some(self.decode_milli(frame)? as f32 / 1000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::can::CanId;

    #[test]
    fn decodes_motorola_and_intel_signed_unsigned_dbc_signals() {
        // Real commaai/opendbc Toyota STEER_ANGLE_SENSOR (BO_ 37):
        //   SG_ STEER_ANGLE : 3|12@0- (1.5,0)  (Motorola 12-bit signed starting at byte 0 bit 3)
        // Raw bytes: [0x0F, 0xF0, ...] -> bits [0.3..0.0]=0xF, [1.7..1.0]=0xF0 -> 0xFF0 = -16 -> -24.0 deg
        let f_mot =
            CanFrame::new_classic(CanId::Standard(37), &[0x0F, 0xF0, 0, 0, 0, 0, 0, 0]).unwrap();
        let steer = DbcSignalSpec {
            start_bit: 3,
            bit_len: 12,
            big_endian: true,
            signed: true,
            scale_num: 3,
            scale_den: 2,
            offset_milli: 0,
        };
        assert_eq!(steer.extract_raw_i64(&f_mot), Some(-16));
        assert_eq!(steer.decode_milli(&f_mot), Some(-24_000));
        assert_eq!(steer.decode_f32(&f_mot), Some(-24.0));

        // Real Intel little-endian unsigned 16-bit signal (e.g. VW / Hyundai):
        //   SG_ WHEEL_SPEED_FL : 16|16@1+ (0.01,-67.67)
        // Raw bytes at [2..4] = [0x88, 0x13] -> little-endian 0x1388 = 5000 -> 50.00 - 67.67 = -17.67
        let f_int =
            CanFrame::new_classic(CanId::Standard(0x100), &[0, 0, 0x88, 0x13, 0, 0, 0, 0]).unwrap();
        let ws = DbcSignalSpec {
            start_bit: 16,
            bit_len: 16,
            big_endian: false,
            signed: false,
            scale_num: 1,
            scale_den: 100,
            offset_milli: -67_670,
        };
        assert_eq!(ws.extract_raw_i64(&f_int), Some(5000));
        assert_eq!(ws.decode_milli(&f_int), Some(-17_670));
        assert_eq!(ws.decode_f32(&f_int), Some(-17.67));

        // CAN-FD 64-byte frame signal at byte 40
        let mut fd_buf = [0u8; 64];
        fd_buf[40] = 0x12;
        fd_buf[41] = 0x34;
        let f_fd = CanFrame::new_fd(CanId::Standard(0x200), &fd_buf).unwrap();
        let fd_sig = DbcSignalSpec {
            start_bit: 40 * 8 + 7,
            bit_len: 16,
            big_endian: true,
            signed: false,
            scale_num: 1,
            scale_den: 1,
            offset_milli: 0,
        };
        assert_eq!(fd_sig.extract_raw_i64(&f_fd), Some(0x1234));
    }
}
