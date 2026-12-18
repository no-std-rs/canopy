//! Pure `#![no_std]`, zero-allocation ISO 15765-2 (ISO-TP) segmentation and reassembly.

use crate::can::{CanFrame, CanId};

/// ISO-TP Flow Control status nibble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowStatus {
    ContinueToSend = 0x0,
    Wait = 0x1,
    Overflow = 0x2,
}

impl FlowStatus {
    pub const fn from_nibble(n: u8) -> Option<Self> {
        match n & 0x0F {
            0x0 => Some(Self::ContinueToSend),
            0x1 => Some(Self::Wait),
            0x2 => Some(Self::Overflow),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsoTpError {
    EmptyFrame,
    InvalidPci(u8),
    UnexpectedConsecutiveFrame,
    SequenceMismatch { expected: u8, got: u8 },
    PayloadTooLarge { declared: usize, capacity: usize },
    BufferTooSmall,
    FlowOverflow,
}

/// Result of feeding one CAN frame into an `IsoTpRx` reassembler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxOutcome {
    /// Complete payload of `len` bytes is ready in the reassembler buffer.
    Complete(usize),
    /// First Frame accepted; caller should transmit a Flow Control frame.
    NeedFlowControl { total_len: usize },
    /// Consecutive Frame accepted; waiting for more frames.
    InProgress { received: usize, total_len: usize },
    /// Frame was a Flow Control frame (intended for TX side, not RX data).
    FlowControl {
        status: FlowStatus,
        block_size: u8,
        st_min: u8,
    },
}

/// Fixed-buffer ISO-TP reassembler (works on stack or static memory with zero heap).
#[derive(Debug, Clone)]
pub struct IsoTpRx<const N: usize> {
    buf: [u8; N],
    expected_len: usize,
    received_len: usize,
    next_seq: u8,
    active: bool,
}

impl<const N: usize> Default for IsoTpRx<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IsoTpRx<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            expected_len: 0,
            received_len: 0,
            next_seq: 1,
            active: false,
        }
    }

    pub fn reset(&mut self) {
        self.expected_len = 0;
        self.received_len = 0;
        self.next_seq = 1;
        self.active = false;
    }

    pub fn payload(&self) -> &[u8] {
        &self.buf[..self.received_len]
    }

    /// Feed a classic CAN (up to 8-byte) or CAN-FD ISO-TP frame.
    pub fn push_frame(&mut self, frame: &CanFrame) -> Result<RxOutcome, IsoTpError> {
        let p = frame.payload();
        if p.is_empty() {
            return Err(IsoTpError::EmptyFrame);
        }
        let pci_type = p[0] >> 4;
        match pci_type {
            // Single Frame (SF)
            0x0 => {
                self.reset();
                let (sf_len, data_start) = if (p[0] & 0x0F) == 0 && p.len() >= 2 {
                    (p[1] as usize, 2)
                } else {
                    ((p[0] & 0x0F) as usize, 1)
                };
                if sf_len == 0 || data_start + sf_len > p.len() {
                    return Err(IsoTpError::InvalidPci(p[0]));
                }
                if sf_len > N {
                    return Err(IsoTpError::PayloadTooLarge {
                        declared: sf_len,
                        capacity: N,
                    });
                }
                self.buf[..sf_len].copy_from_slice(&p[data_start..data_start + sf_len]);
                self.expected_len = sf_len;
                self.received_len = sf_len;
                Ok(RxOutcome::Complete(sf_len))
            }
            // First Frame (FF)
            0x1 => {
                self.reset();
                if p.len() < 2 {
                    return Err(IsoTpError::InvalidPci(p[0]));
                }
                let raw_len = (((p[0] & 0x0F) as usize) << 8) | (p[1] as usize);
                let (total_len, data_start) = if raw_len == 0 {
                    if p.len() < 6 {
                        return Err(IsoTpError::InvalidPci(p[0]));
                    }
                    let ext = u32::from_be_bytes([p[2], p[3], p[4], p[5]]) as usize;
                    (ext, 6)
                } else {
                    (raw_len, 2)
                };
                if total_len > N {
                    return Err(IsoTpError::PayloadTooLarge {
                        declared: total_len,
                        capacity: N,
                    });
                }
                let avail = (p.len() - data_start).min(total_len);
                self.buf[..avail].copy_from_slice(&p[data_start..data_start + avail]);
                self.expected_len = total_len;
                self.received_len = avail;
                self.next_seq = 1;
                self.active = true;
                if self.received_len >= self.expected_len {
                    self.active = false;
                    Ok(RxOutcome::Complete(self.expected_len))
                } else {
                    Ok(RxOutcome::NeedFlowControl { total_len })
                }
            }
            // Consecutive Frame (CF)
            0x2 => {
                if !self.active {
                    return Err(IsoTpError::UnexpectedConsecutiveFrame);
                }
                let seq = p[0] & 0x0F;
                if seq != self.next_seq {
                    self.reset();
                    return Err(IsoTpError::SequenceMismatch {
                        expected: self.next_seq,
                        got: seq,
                    });
                }
                let remaining = self.expected_len - self.received_len;
                let avail = (p.len() - 1).min(remaining);
                self.buf[self.received_len..self.received_len + avail]
                    .copy_from_slice(&p[1..1 + avail]);
                self.received_len += avail;
                self.next_seq = (self.next_seq + 1) & 0x0F;
                if self.received_len >= self.expected_len {
                    self.active = false;
                    Ok(RxOutcome::Complete(self.expected_len))
                } else {
                    Ok(RxOutcome::InProgress {
                        received: self.received_len,
                        total_len: self.expected_len,
                    })
                }
            }
            // Flow Control (FC)
            0x3 => {
                if p.len() < 3 {
                    return Err(IsoTpError::InvalidPci(p[0]));
                }
                let status =
                    FlowStatus::from_nibble(p[0] & 0x0F).ok_or(IsoTpError::InvalidPci(p[0]))?;
                Ok(RxOutcome::FlowControl {
                    status,
                    block_size: p[1],
                    st_min: p[2],
                })
            }
            _ => Err(IsoTpError::InvalidPci(p[0])),
        }
    }
}

/// Zero-allocation ISO-TP segmented frame iterator for classic 8-byte CAN.
pub struct IsoTpTx<'a> {
    id: CanId,
    payload: &'a [u8],
    offset: usize,
    seq: u8,
    pad: u8,
    started: bool,
}

impl<'a> IsoTpTx<'a> {
    pub const fn new(id: CanId, payload: &'a [u8], pad: u8) -> Self {
        Self {
            id,
            payload,
            offset: 0,
            seq: 1,
            pad,
            started: false,
        }
    }

    /// Build a standard ISO-TP Flow Control (CTS) frame.
    pub fn flow_control_cts(id: CanId, block_size: u8, st_min: u8, pad: u8) -> CanFrame {
        let bytes = [0x30, block_size, st_min];
        CanFrame::new_padded(id, &bytes, pad).expect("3 <= 8")
    }

    /// Round a CAN-FD byte length up to the next valid ISO 11898-1 DLC length (8,12,16,20,24,32,48,64).
    pub const fn round_fd_len(n: usize) -> usize {
        match n {
            0..=8 => 8,
            9..=12 => 12,
            13..=16 => 16,
            17..=20 => 20,
            21..=24 => 24,
            25..=32 => 32,
            33..=48 => 48,
            _ => 64,
        }
    }

    /// Produce the next CAN-FD ISO-TP frame (up to 64 bytes per frame), or `None` when done.
    pub fn next_frame_fd(&mut self, max_dl: usize) -> Option<CanFrame> {
        let cap = Self::round_fd_len(max_dl.clamp(8, 64));
        if self.payload.is_empty() {
            return None;
        }
        if !self.started {
            self.started = true;
            if self.payload.len() <= 7 {
                let mut raw = [self.pad; 8];
                raw[0] = self.payload.len() as u8;
                raw[1..1 + self.payload.len()].copy_from_slice(self.payload);
                self.offset = self.payload.len();
                return CanFrame::new_fd(self.id, &raw);
            } else if self.payload.len() <= cap - 2 {
                // ISO 15765-2:2016 CAN-FD Single Frame: [0x00, len, data...]
                let flen = Self::round_fd_len(2 + self.payload.len());
                let mut raw = [self.pad; 64];
                raw[0] = 0x00;
                raw[1] = self.payload.len() as u8;
                raw[2..2 + self.payload.len()].copy_from_slice(self.payload);
                self.offset = self.payload.len();
                return CanFrame::new_fd(self.id, &raw[..flen]);
            } else {
                let mut raw = [self.pad; 64];
                let total = self.payload.len();
                if total <= 4095 {
                    raw[0] = 0x10 | ((total >> 8) as u8 & 0x0F);
                    raw[1] = (total & 0xFF) as u8;
                    let chunk = cap - 2;
                    raw[2..2 + chunk].copy_from_slice(&self.payload[..chunk]);
                    self.offset = chunk;
                } else {
                    raw[0] = 0x10;
                    raw[1] = 0x00;
                    raw[2..6].copy_from_slice(&(total as u32).to_be_bytes());
                    let chunk = cap - 6;
                    raw[6..6 + chunk].copy_from_slice(&self.payload[..chunk]);
                    self.offset = chunk;
                }
                return CanFrame::new_fd(self.id, &raw[..cap]);
            }
        }
        if self.offset >= self.payload.len() {
            return None;
        }
        let mut raw = [self.pad; 64];
        raw[0] = 0x20 | (self.seq & 0x0F);
        let chunk = (self.payload.len() - self.offset).min(cap - 1);
        raw[1..1 + chunk].copy_from_slice(&self.payload[self.offset..self.offset + chunk]);
        self.offset += chunk;
        self.seq = (self.seq + 1) & 0x0F;
        let flen = Self::round_fd_len(1 + chunk);
        CanFrame::new_fd(self.id, &raw[..flen])
    }

    /// Produce the next 8-byte classic CAN ISO-TP frame, or `None` when done.
    pub fn next_frame(&mut self) -> Option<CanFrame> {
        if self.payload.is_empty() {
            return None;
        }
        if !self.started {
            self.started = true;
            if self.payload.len() <= 7 {
                let mut raw = [self.pad; 8];
                raw[0] = self.payload.len() as u8;
                raw[1..1 + self.payload.len()].copy_from_slice(self.payload);
                self.offset = self.payload.len();
                return CanFrame::new_classic(self.id, &raw);
            } else {
                let mut raw = [self.pad; 8];
                let total = self.payload.len();
                if total <= 4095 {
                    raw[0] = 0x10 | ((total >> 8) as u8 & 0x0F);
                    raw[1] = (total & 0xFF) as u8;
                    raw[2..8].copy_from_slice(&self.payload[..6]);
                    self.offset = 6;
                } else {
                    raw[0] = 0x10;
                    raw[1] = 0x00;
                    let be = (total as u32).to_be_bytes();
                    raw[2..6].copy_from_slice(&be);
                    raw[6..8].copy_from_slice(&self.payload[..2]);
                    self.offset = 2;
                }
                return CanFrame::new_classic(self.id, &raw);
            }
        }
        if self.offset >= self.payload.len() {
            return None;
        }
        let mut raw = [self.pad; 8];
        raw[0] = 0x20 | (self.seq & 0x0F);
        let chunk = (self.payload.len() - self.offset).min(7);
        raw[1..1 + chunk].copy_from_slice(&self.payload[self.offset..self.offset + chunk]);
        self.offset += chunk;
        self.seq = (self.seq + 1) & 0x0F;
        CanFrame::new_classic(self.id, &raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_frame_roundtrip() {
        let id = CanId::Standard(0x7E8);
        let msg = [0x41, 0x0C, 0x1A, 0xF8];
        let mut tx = IsoTpTx::new(id, &msg, 0x55);
        let f = tx.next_frame().unwrap();
        assert!(tx.next_frame().is_none());

        let mut rx = IsoTpRx::<64>::new();
        assert_eq!(rx.push_frame(&f), Ok(RxOutcome::Complete(4)));
        assert_eq!(rx.payload(), &msg);
    }

    #[test]
    fn multi_frame_vin_roundtrip() {
        let id = CanId::Standard(0x7E8);
        let mut msg = [0u8; 20];
        msg[0] = 0x49;
        msg[1] = 0x02;
        msg[2] = 0x01;
        msg[3..20].copy_from_slice(b"SALAK2D40CA000001");

        let mut tx = IsoTpTx::new(id, &msg, 0x55);
        let mut rx = IsoTpRx::<64>::new();
        let f0 = tx.next_frame().unwrap();
        assert_eq!(
            rx.push_frame(&f0),
            Ok(RxOutcome::NeedFlowControl { total_len: 20 })
        );
        let f1 = tx.next_frame().unwrap();
        assert_eq!(
            rx.push_frame(&f1),
            Ok(RxOutcome::InProgress {
                received: 13,
                total_len: 20
            })
        );
        let f2 = tx.next_frame().unwrap();
        assert_eq!(rx.push_frame(&f2), Ok(RxOutcome::Complete(20)));
        assert!(tx.next_frame().is_none());
        assert_eq!(rx.payload(), &msg);
    }

    #[test]
    fn can_fd_single_and_multiframe_roundtrip() {
        let id = CanId::Standard(0x7E8);
        // 32-byte payload fits in one CAN-FD SF (00 20 ...)
        let sf_msg = [0x62u8; 32];
        let mut tx = IsoTpTx::new(id, &sf_msg, 0xCC);
        let f = tx.next_frame_fd(64).unwrap();
        assert!(f.is_fd && f.len == 48);
        assert!(tx.next_frame_fd(64).is_none());
        let mut rx = IsoTpRx::<512>::new();
        assert_eq!(rx.push_frame(&f), Ok(RxOutcome::Complete(32)));
        assert_eq!(rx.payload(), &sf_msg);

        // 256-byte CCF block segments over 64-byte CAN-FD frames
        let ccf: [u8; 256] = core::array::from_fn(|i| (i as u8).wrapping_mul(3));
        let mut tx2 = IsoTpTx::new(id, &ccf, 0xCC);
        let mut rx2 = IsoTpRx::<512>::new();
        let mut frames = 0;
        let mut last = None;
        while let Some(fr) = tx2.next_frame_fd(64) {
            frames += 1;
            last = Some(rx2.push_frame(&fr).unwrap());
        }
        assert_eq!(frames, 5); // 62 + 63 + 63 + 63 + 5 = 256
        assert_eq!(last, Some(RxOutcome::Complete(256)));
        assert_eq!(rx2.payload(), &ccf);
    }
}
