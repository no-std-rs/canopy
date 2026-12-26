//! Zero-allocation CAN 2.0 and CAN-FD frame types.

/// 11-bit standard or 29-bit extended CAN arbitration identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CanId {
    Standard(u16),
    Extended(u32),
}

impl CanId {
    /// Standard 11-bit OBD-II functional broadcast address (`0x7DF`).
    pub const OBD_FUNCTIONAL_11: Self = Self::Standard(0x7DF);
    /// Standard 29-bit OBD-II functional broadcast address (`0x18DB33F1`).
    pub const OBD_FUNCTIONAL_29: Self = Self::Extended(0x18DB_33F1);

    pub const fn standard(id: u16) -> Option<Self> {
        if id <= 0x7FF {
            Some(Self::Standard(id))
        } else {
            None
        }
    }

    pub const fn extended(id: u32) -> Option<Self> {
        if id <= 0x1FFF_FFFF {
            Some(Self::Extended(id))
        } else {
            None
        }
    }

    pub const fn raw(self) -> u32 {
        match self {
            Self::Standard(v) => v as u32,
            Self::Extended(v) => v,
        }
    }

    pub const fn is_extended(self) -> bool {
        matches!(self, Self::Extended(_))
    }

    /// Split into ELM327 / STN2120 TX header components `(optional_atcp_priority, header_value)`.
    ///
    /// - 11-bit standard CAN: `(None, id11)` -> send `ATSH{id11:03X}`.
    /// - 29-bit extended CAN: `(Some((id >> 24) & 0x1F), id & 0x00FF_FFFF)` -> real ELM327/STN
    ///   adapters reject 8-hex `ATSH` and require `ATCP{prio:02X}` followed by 6-hex `ATSH{low24:06X}`.
    pub const fn elm327_tx_header_parts(self) -> (Option<u8>, u32) {
        match self {
            Self::Standard(id) => (None, id as u32),
            Self::Extended(id) => (Some(((id >> 24) & 0x1F) as u8), id & 0x00FF_FFFF),
        }
    }
}

/// Fixed-capacity CAN / CAN-FD frame (up to 64 data bytes, zero heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanFrame {
    pub id: CanId,
    pub len: u8,
    pub is_fd: bool,
    pub data: [u8; 64],
}

impl CanFrame {
    /// Create a classic CAN 2.0 frame (0..=8 bytes).
    pub fn new_classic(id: CanId, payload: &[u8]) -> Option<Self> {
        if payload.len() > 8 {
            return None;
        }
        let mut data = [0u8; 64];
        data[..payload.len()].copy_from_slice(payload);
        Some(Self {
            id,
            len: payload.len() as u8,
            is_fd: false,
            data,
        })
    }

    /// Create an 8-byte classic CAN frame padded with `pad` (typically `0x55` or `0x00` or `0xCC`).
    pub fn new_padded(id: CanId, payload: &[u8], pad: u8) -> Option<Self> {
        if payload.len() > 8 {
            return None;
        }
        let mut data = [0u8; 64];
        for b in &mut data[..8] {
            *b = pad;
        }
        data[..payload.len()].copy_from_slice(payload);
        Some(Self {
            id,
            len: 8,
            is_fd: false,
            data,
        })
    }

    /// Create a CAN-FD frame (0..=64 bytes).
    pub fn new_fd(id: CanId, payload: &[u8]) -> Option<Self> {
        if payload.len() > 64 {
            return None;
        }
        let mut data = [0u8; 64];
        data[..payload.len()].copy_from_slice(payload);
        Some(Self {
            id,
            len: payload.len() as u8,
            is_fd: true,
            data,
        })
    }

    pub fn payload(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }
}
