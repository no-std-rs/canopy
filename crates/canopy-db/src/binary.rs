//! Immutable zero-copy binary knowledge container (`CNDB` v1 & v2).
//!
//! Layout (little-endian, packed, binary-searchable in-place directly from flash or `mmap`):
//! - Header (v1 = 32 bytes; v2 = 48 bytes):
//!   - `[0..4]`:   Magic `b"CNDB"`
//!   - `[4..6]`:   Version `u16` (`1` or `2`)
//!   - `[6..8]`:   Brand ID `u16`
//!   - `[8..12]`:  `ecu_count: u32`
//!   - `[12..16]`: `dtc_count: u32`
//!   - `[16..20]`: `ecu_table_off: u32`
//!   - `[20..24]`: `dtc_table_off: u32`
//!   - `[24..28]`: `str_pool_off: u32`
//!   - `[28..32]`: `str_pool_len: u32`
//!   - (v2 only `[32..48]`):
//!     - `[32..36]`: `did_count: u32`
//!     - `[36..40]`: `did_table_off: u32`
//!     - `[40..44]`: `formula_count: u32`
//!     - `[44..48]`: `formula_table_off: u32`
//! - ECU table (`ecu_count * 20` bytes, sorted by `req_id`)
//! - DTC table (`dtc_count * 12` bytes, sorted by `(code, ftb)`)
//! - DID table (`did_count * 16` bytes, sorted by `did_id`):
//!   - `did_id: u16`, `flags: u16`, `byte_len: u16`, `formula_idx: u16`, `name_off: u32`, `name_len: u32`
//! - Formula table (`formula_count * 16` bytes, indexed by `formula_idx`):
//!   - `kind: u8`, `byte_offset: u8`, `bit_shift: u8`, `bit_mask: u8`, `scale_num: i32`, `scale_den: i32`, `offset_milli: i32`
//! - String pool: UTF-8 bytes

use canopy_proto::{CanId, Dtc};

pub const MAGIC: &[u8; 4] = b"CNDB";
pub const VERSION_V1: u16 = 1;
pub const VERSION: u16 = 2;
const HEADER_LEN_V1: usize = 32;
const HEADER_LEN_V2: usize = 48;
const ECU_ENTRY_LEN: usize = 20;
const DTC_ENTRY_LEN: usize = 12;
const DID_ENTRY_LEN: usize = 16;
const FORMULA_ENTRY_LEN: usize = 16;

/// DID capability bitflags stored in `DidRecord::flags`.
pub mod did_flags {
    pub const READABLE: u16 = 1 << 0;
    pub const WRITABLE: u16 = 1 << 1;
    pub const IO_CONTROL: u16 = 1 << 2;
    pub const ROUTINE: u16 = 1 << 3;
    pub const SECURITY_GATED: u16 = 1 << 4;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u16),
    OutOfBounds,
    InvalidUtf8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcuRecord<'a> {
    pub request_id: CanId,
    pub response_id: CanId,
    pub is_extended: bool,
    pub name: &'a str,
    pub subsystem: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtcRecord<'a> {
    pub dtc: Dtc,
    pub failure_type: u8,
    pub description: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DidRecord<'a> {
    pub did_id: u16,
    pub flags: u16,
    pub byte_len: u16,
    pub formula_idx: Option<u16>,
    pub name: &'a str,
}

/// Fixed-point live-data scaling formula kind (UDS/KWP/SAE J1979 linear & bitfield formulas).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FormulaKind {
    LinearU8 = 0,
    LinearU16Be = 1,
    LinearI16Be = 2,
    Bitfield = 3,
    LinearU24Be = 4,
    LinearU32Be = 5,
}

impl FormulaKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::LinearU8),
            1 => Some(Self::LinearU16Be),
            2 => Some(Self::LinearI16Be),
            3 => Some(Self::Bitfield),
            4 => Some(Self::LinearU24Be),
            5 => Some(Self::LinearU32Be),
            _ => None,
        }
    }
}

/// 16-byte zero-copy fixed-point live-data scaling formula (`value = raw * scale_num / scale_den + offset_milli / 1000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormulaRecord {
    pub kind: FormulaKind,
    pub byte_offset: u8,
    pub bit_shift: u8,
    pub bit_mask: u8,
    pub scale_num: i32,
    pub scale_den: i32,
    pub offset_milli: i32,
}

impl FormulaRecord {
    /// Pure integer `#![no_std]` evaluation returning scaled milli-units (value × 1000).
    pub fn evaluate_milli(&self, raw: &[u8]) -> Option<i64> {
        let off = self.byte_offset as usize;
        let sample: i64 = match self.kind {
            FormulaKind::LinearU8 => *raw.get(off)? as i64,
            FormulaKind::LinearU16Be => {
                let hi = *raw.get(off)? as u16;
                let lo = *raw.get(off + 1)? as u16;
                ((hi << 8) | lo) as i64
            }
            FormulaKind::LinearI16Be => {
                let hi = *raw.get(off)?;
                let lo = *raw.get(off + 1)?;
                i16::from_be_bytes([hi, lo]) as i64
            }
            FormulaKind::Bitfield => {
                let b = *raw.get(off)?;
                ((b >> self.bit_shift) & self.bit_mask) as i64
            }
            FormulaKind::LinearU24Be => {
                let b0 = *raw.get(off)? as u32;
                let b1 = *raw.get(off + 1)? as u32;
                let b2 = *raw.get(off + 2)? as u32;
                ((b0 << 16) | (b1 << 8) | b2) as i64
            }
            FormulaKind::LinearU32Be => {
                let b0 = *raw.get(off)?;
                let b1 = *raw.get(off + 1)?;
                let b2 = *raw.get(off + 2)?;
                let b3 = *raw.get(off + 3)?;
                u32::from_be_bytes([b0, b1, b2, b3]) as i64
            }
        };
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

    /// Floating-point convenience evaluator built atop `evaluate_milli`.
    pub fn evaluate_f32(&self, raw: &[u8]) -> Option<f32> {
        Some(self.evaluate_milli(raw)? as f32 / 1000.0)
    }
}

/// Zero-copy view over an immutable `CNDB` v1/v2 binary image in flash or RAM.
#[derive(Debug, Clone, Copy)]
pub struct KnowledgeDb<'a> {
    bytes: &'a [u8],
    version: u16,
    brand_id: u16,
    ecu_count: usize,
    dtc_count: usize,
    did_count: usize,
    formula_count: usize,
    ecu_off: usize,
    dtc_off: usize,
    did_off: usize,
    formula_off: usize,
    str_off: usize,
    str_len: usize,
}

impl<'a> KnowledgeDb<'a> {
    pub fn open(bytes: &'a [u8]) -> Result<Self, DbError> {
        if bytes.len() < HEADER_LEN_V1 {
            return Err(DbError::TooShort);
        }
        if &bytes[0..4] != MAGIC {
            return Err(DbError::BadMagic);
        }
        let version = read_u16(bytes, 4);
        if version != VERSION_V1 && version != VERSION {
            return Err(DbError::UnsupportedVersion(version));
        }
        if version == VERSION && bytes.len() < HEADER_LEN_V2 {
            return Err(DbError::TooShort);
        }
        let brand_id = read_u16(bytes, 6);
        let ecu_count = read_u32(bytes, 8) as usize;
        let dtc_count = read_u32(bytes, 12) as usize;
        let ecu_off = read_u32(bytes, 16) as usize;
        let dtc_off = read_u32(bytes, 20) as usize;
        let str_off = read_u32(bytes, 24) as usize;
        let str_len = read_u32(bytes, 28) as usize;

        let (did_count, did_off, formula_count, formula_off) = if version >= VERSION {
            (
                read_u32(bytes, 32) as usize,
                read_u32(bytes, 36) as usize,
                read_u32(bytes, 40) as usize,
                read_u32(bytes, 44) as usize,
            )
        } else {
            (0, 0, 0, 0)
        };

        let ecu_end = ecu_off
            .checked_add(
                ecu_count
                    .checked_mul(ECU_ENTRY_LEN)
                    .ok_or(DbError::OutOfBounds)?,
            )
            .ok_or(DbError::OutOfBounds)?;
        let dtc_end = dtc_off
            .checked_add(
                dtc_count
                    .checked_mul(DTC_ENTRY_LEN)
                    .ok_or(DbError::OutOfBounds)?,
            )
            .ok_or(DbError::OutOfBounds)?;
        let did_end = did_off
            .checked_add(
                did_count
                    .checked_mul(DID_ENTRY_LEN)
                    .ok_or(DbError::OutOfBounds)?,
            )
            .ok_or(DbError::OutOfBounds)?;
        let formula_end = formula_off
            .checked_add(
                formula_count
                    .checked_mul(FORMULA_ENTRY_LEN)
                    .ok_or(DbError::OutOfBounds)?,
            )
            .ok_or(DbError::OutOfBounds)?;
        let str_end = str_off.checked_add(str_len).ok_or(DbError::OutOfBounds)?;

        if ecu_end > bytes.len()
            || dtc_end > bytes.len()
            || did_end > bytes.len()
            || formula_end > bytes.len()
            || str_end > bytes.len()
        {
            return Err(DbError::OutOfBounds);
        }

        Ok(Self {
            bytes,
            version,
            brand_id,
            ecu_count,
            dtc_count,
            did_count,
            formula_count,
            ecu_off,
            dtc_off,
            did_off,
            formula_off,
            str_off,
            str_len,
        })
    }

    pub const fn version(&self) -> u16 {
        self.version
    }

    pub const fn brand_id(&self) -> u16 {
        self.brand_id
    }

    pub const fn ecu_count(&self) -> usize {
        self.ecu_count
    }

    pub const fn dtc_count(&self) -> usize {
        self.dtc_count
    }

    pub const fn did_count(&self) -> usize {
        self.did_count
    }

    pub const fn formula_count(&self) -> usize {
        self.formula_count
    }

    pub fn ecu_at(&self, index: usize) -> Option<EcuRecord<'a>> {
        if index >= self.ecu_count {
            return None;
        }
        let base = self.ecu_off + index * ECU_ENTRY_LEN;
        let req_raw = read_u32(self.bytes, base);
        let resp_raw = read_u32(self.bytes, base + 4);
        let flags = read_u32(self.bytes, base + 8);
        let name_off = read_u32(self.bytes, base + 12) as usize;
        let name_len = read_u16(self.bytes, base + 16) as usize;
        let subsys_len = read_u16(self.bytes, base + 18) as usize;

        let is_ext = (flags & 1) != 0;
        let request_id = if is_ext {
            CanId::Extended(req_raw)
        } else {
            CanId::Standard(req_raw as u16)
        };
        let response_id = if is_ext {
            CanId::Extended(resp_raw)
        } else {
            CanId::Standard(resp_raw as u16)
        };
        let name = self.read_str(name_off, name_len)?;
        let subsystem = self.read_str(name_off.checked_add(name_len)?, subsys_len)?;
        Some(EcuRecord {
            request_id,
            response_id,
            is_extended: is_ext,
            name,
            subsystem,
        })
    }

    pub fn did_at(&self, index: usize) -> Option<DidRecord<'a>> {
        if index >= self.did_count {
            return None;
        }
        let base = self.did_off + index * DID_ENTRY_LEN;
        let did_id = read_u16(self.bytes, base);
        let flags = read_u16(self.bytes, base + 2);
        let byte_len = read_u16(self.bytes, base + 4);
        let f_raw = read_u16(self.bytes, base + 6);
        let name_off = read_u32(self.bytes, base + 8) as usize;
        let name_len = read_u32(self.bytes, base + 12) as usize;
        let name = self.read_str(name_off, name_len)?;
        Some(DidRecord {
            did_id,
            flags,
            byte_len,
            formula_idx: if f_raw == u16::MAX { None } else { Some(f_raw) },
            name,
        })
    }

    /// O(log N) binary search for a DID entry in flash/mmap with zero allocation.
    pub fn lookup_did(&self, did_id: u16) -> Option<DidRecord<'a>> {
        let mut lo = 0usize;
        let mut hi = self.did_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let base = self.did_off + mid * DID_ENTRY_LEN;
            let m_id = read_u16(self.bytes, base);
            if m_id == did_id {
                return self.did_at(mid);
            } else if m_id < did_id {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// Zero-copy lookup of a fixed-point live-data formula record by index.
    pub fn formula_at(&self, index: usize) -> Option<FormulaRecord> {
        if index >= self.formula_count {
            return None;
        }
        let base = self.formula_off + index * FORMULA_ENTRY_LEN;
        let kind = FormulaKind::from_u8(self.bytes[base])?;
        Some(FormulaRecord {
            kind,
            byte_offset: self.bytes[base + 1],
            bit_shift: self.bytes[base + 2],
            bit_mask: self.bytes[base + 3],
            scale_num: read_i32(self.bytes, base + 4),
            scale_den: read_i32(self.bytes, base + 8),
            offset_milli: read_i32(self.bytes, base + 12),
        })
    }

    /// O(log N) binary search for a DTC (with exact FTB or generic FTB=0 fallback).
    pub fn lookup_dtc(&self, dtc: Dtc, failure_type: u8) -> Option<DtcRecord<'a>> {
        if let Some(exact) = self.binary_search_dtc(dtc.0, failure_type) {
            return Some(exact);
        }
        if failure_type != 0 {
            return self.binary_search_dtc(dtc.0, 0);
        }
        None
    }

    fn binary_search_dtc(&self, code: u16, ftb: u8) -> Option<DtcRecord<'a>> {
        let mut lo = 0usize;
        let mut hi = self.dtc_count;
        let target = ((code as u32) << 8) | (ftb as u32);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let base = self.dtc_off + mid * DTC_ENTRY_LEN;
            let m_code = read_u16(self.bytes, base);
            let m_ftb = self.bytes[base + 2];
            let m_key = ((m_code as u32) << 8) | (m_ftb as u32);
            if m_key == target {
                let desc_off = read_u32(self.bytes, base + 4) as usize;
                let desc_len = read_u32(self.bytes, base + 8) as usize;
                let description = self.read_str(desc_off, desc_len)?;
                return Some(DtcRecord {
                    dtc: Dtc(m_code),
                    failure_type: m_ftb,
                    description,
                });
            } else if m_key < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    fn read_str(&self, rel_off: usize, len: usize) -> Option<&'a str> {
        let end = rel_off.checked_add(len)?;
        if end > self.str_len {
            return None;
        }
        let slice = &self.bytes[self.str_off + rel_off..self.str_off + end];
        core::str::from_utf8(slice).ok()
    }
}

#[cfg(feature = "alloc")]
pub struct KnowledgeDbBuilder {
    brand_id: u16,
    ecus: alloc::vec::Vec<(u32, u32, u32, alloc::string::String, alloc::string::String)>,
    dtcs: alloc::vec::Vec<(u16, u8, alloc::string::String)>,
    dids: alloc::vec::Vec<(u16, u16, u16, u16, alloc::string::String)>,
    formulas: alloc::vec::Vec<FormulaRecord>,
}

#[cfg(feature = "alloc")]
impl KnowledgeDbBuilder {
    pub fn new(brand_id: u16) -> Self {
        Self {
            brand_id,
            ecus: alloc::vec::Vec::new(),
            dtcs: alloc::vec::Vec::new(),
            dids: alloc::vec::Vec::new(),
            formulas: alloc::vec::Vec::new(),
        }
    }

    pub fn add_ecu(&mut self, req: CanId, resp: CanId, name: &str, subsystem: &str) {
        let flags = if req.is_extended() { 1 } else { 0 };
        self.ecus.push((
            req.raw(),
            resp.raw(),
            flags,
            alloc::string::String::from(name),
            alloc::string::String::from(subsystem),
        ));
    }

    pub fn add_dtc(&mut self, dtc: Dtc, failure_type: u8, description: &str) {
        self.dtcs.push((
            dtc.0,
            failure_type,
            alloc::string::String::from(description),
        ));
    }

    /// Add a fixed-point live-data scaling formula and return its table index.
    pub fn add_formula(&mut self, formula: FormulaRecord) -> u16 {
        let idx = self.formulas.len() as u16;
        self.formulas.push(formula);
        idx
    }

    /// Add a UDS DID record (`flags` from `did_flags::*`, optional `formula_idx`).
    pub fn add_did(
        &mut self,
        did_id: u16,
        flags: u16,
        byte_len: u16,
        formula_idx: Option<u16>,
        name: &str,
    ) {
        self.dids.push((
            did_id,
            flags,
            byte_len,
            formula_idx.unwrap_or(u16::MAX),
            alloc::string::String::from(name),
        ));
    }

    /// Compile sorted, deduplicated zero-copy `CNDB` v2 bytes.
    pub fn build(mut self) -> alloc::vec::Vec<u8> {
        self.ecus.sort_by_key(|e| e.0);
        self.dtcs
            .sort_by_key(|d| ((d.0 as u32) << 8) | (d.1 as u32));
        self.dtcs
            .dedup_by_key(|d| ((d.0 as u32) << 8) | (d.1 as u32));
        self.dids.sort_by_key(|d| d.0);
        // Merge flags if the same DID was registered from both read/write/IO scans
        let mut merged_dids: alloc::vec::Vec<(u16, u16, u16, u16, alloc::string::String)> =
            alloc::vec::Vec::with_capacity(self.dids.len());
        for d in self.dids {
            if let Some(last) = merged_dids.last_mut()
                && last.0 == d.0
            {
                last.1 |= d.1;
                if last.2 == 0 {
                    last.2 = d.2;
                }
                if last.3 == u16::MAX {
                    last.3 = d.3;
                }
                if last.4.is_empty() {
                    last.4 = d.4;
                }
                continue;
            }
            merged_dids.push(d);
        }

        let mut str_pool = alloc::vec::Vec::new();
        let mut ecu_table = alloc::vec::Vec::with_capacity(self.ecus.len() * ECU_ENTRY_LEN);
        for (req, resp, flags, name, subsys) in &self.ecus {
            let off = str_pool.len() as u32;
            str_pool.extend_from_slice(name.as_bytes());
            str_pool.extend_from_slice(subsys.as_bytes());
            ecu_table.extend_from_slice(&req.to_le_bytes());
            ecu_table.extend_from_slice(&resp.to_le_bytes());
            ecu_table.extend_from_slice(&flags.to_le_bytes());
            ecu_table.extend_from_slice(&off.to_le_bytes());
            ecu_table.extend_from_slice(&(name.len() as u16).to_le_bytes());
            ecu_table.extend_from_slice(&(subsys.len() as u16).to_le_bytes());
        }

        let mut dtc_table = alloc::vec::Vec::with_capacity(self.dtcs.len() * DTC_ENTRY_LEN);
        for (code, ftb, desc) in &self.dtcs {
            let off = str_pool.len() as u32;
            str_pool.extend_from_slice(desc.as_bytes());
            dtc_table.extend_from_slice(&code.to_le_bytes());
            dtc_table.push(*ftb);
            dtc_table.push(0);
            dtc_table.extend_from_slice(&off.to_le_bytes());
            dtc_table.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        }

        let mut did_table = alloc::vec::Vec::with_capacity(merged_dids.len() * DID_ENTRY_LEN);
        for (did_id, flags, byte_len, formula_idx, name) in &merged_dids {
            let off = str_pool.len() as u32;
            str_pool.extend_from_slice(name.as_bytes());
            did_table.extend_from_slice(&did_id.to_le_bytes());
            did_table.extend_from_slice(&flags.to_le_bytes());
            did_table.extend_from_slice(&byte_len.to_le_bytes());
            did_table.extend_from_slice(&formula_idx.to_le_bytes());
            did_table.extend_from_slice(&off.to_le_bytes());
            did_table.extend_from_slice(&(name.len() as u32).to_le_bytes());
        }

        let mut formula_table =
            alloc::vec::Vec::with_capacity(self.formulas.len() * FORMULA_ENTRY_LEN);
        for f in &self.formulas {
            formula_table.push(f.kind as u8);
            formula_table.push(f.byte_offset);
            formula_table.push(f.bit_shift);
            formula_table.push(f.bit_mask);
            formula_table.extend_from_slice(&f.scale_num.to_le_bytes());
            formula_table.extend_from_slice(&f.scale_den.to_le_bytes());
            formula_table.extend_from_slice(&f.offset_milli.to_le_bytes());
        }

        let ecu_off = HEADER_LEN_V2 as u32;
        let dtc_off = ecu_off + ecu_table.len() as u32;
        let did_off = dtc_off + dtc_table.len() as u32;
        let formula_off = did_off + did_table.len() as u32;
        let str_off = formula_off + formula_table.len() as u32;

        let mut out = alloc::vec::Vec::with_capacity(str_off as usize + str_pool.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.brand_id.to_le_bytes());
        out.extend_from_slice(&(self.ecus.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.dtcs.len() as u32).to_le_bytes());
        out.extend_from_slice(&ecu_off.to_le_bytes());
        out.extend_from_slice(&dtc_off.to_le_bytes());
        out.extend_from_slice(&str_off.to_le_bytes());
        out.extend_from_slice(&(str_pool.len() as u32).to_le_bytes());
        out.extend_from_slice(&(merged_dids.len() as u32).to_le_bytes());
        out.extend_from_slice(&did_off.to_le_bytes());
        out.extend_from_slice(&(self.formulas.len() as u32).to_le_bytes());
        out.extend_from_slice(&formula_off.to_le_bytes());
        out.extend_from_slice(&ecu_table);
        out.extend_from_slice(&dtc_table);
        out.extend_from_slice(&did_table);
        out.extend_from_slice(&formula_table);
        out.extend_from_slice(&str_pool);
        out
    }
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn build_and_zero_copy_query_cndb_v2() {
        let mut b = KnowledgeDbBuilder::new(1);
        b.add_ecu(
            CanId::Standard(0x7E0),
            CanId::Standard(0x7E8),
            "ECM",
            "powertrain",
        );
        b.add_ecu(
            CanId::Standard(0x726),
            CanId::Standard(0x72E),
            "BCM",
            "body",
        );
        b.add_dtc(
            Dtc::parse("P0137").unwrap(),
            0x00,
            "O2 Sensor Low Voltage B1S2",
        );
        b.add_dtc(
            Dtc::parse("B1163").unwrap(),
            0x15,
            "Left Mirror Heater Output",
        );
        let f_rpm = b.add_formula(FormulaRecord {
            kind: FormulaKind::LinearU16Be,
            byte_offset: 0,
            bit_shift: 0,
            bit_mask: 0xFF,
            scale_num: 1,
            scale_den: 4,
            offset_milli: 0,
        });
        let f_temp = b.add_formula(FormulaRecord {
            kind: FormulaKind::LinearU8,
            byte_offset: 0,
            bit_shift: 0,
            bit_mask: 0xFF,
            scale_num: 1,
            scale_den: 1,
            offset_milli: -40_000,
        });
        b.add_did(0xF40C, did_flags::READABLE, 2, Some(f_rpm), "Engine RPM");
        b.add_did(0xF405, did_flags::READABLE, 1, Some(f_temp), "Coolant Temp");
        b.add_did(
            0xDE02,
            did_flags::READABLE | did_flags::WRITABLE | did_flags::SECURITY_GATED,
            256,
            None,
            "CCF",
        );
        let bytes = b.build();

        let db = KnowledgeDb::open(&bytes).expect("valid cndb v2");
        assert_eq!(db.version(), 2);
        assert_eq!(db.ecu_count(), 2);
        assert_eq!(db.dtc_count(), 2);
        assert_eq!(db.did_count(), 3);
        assert_eq!(db.formula_count(), 2);
        assert_eq!(db.ecu_at(0).unwrap().name, "BCM");
        assert_eq!(db.ecu_at(1).unwrap().name, "ECM");
        let rec = db.lookup_dtc(Dtc::parse("B1163").unwrap(), 0x15).unwrap();
        assert_eq!(rec.description, "Left Mirror Heater Output");
        let did = db.lookup_did(0xF40C).unwrap();
        assert_eq!(did.name, "Engine RPM");
        let formula = db.formula_at(did.formula_idx.unwrap() as usize).unwrap();
        assert_eq!(formula.evaluate_milli(&[0x0B, 0xB8]), Some(750_000));
        assert_eq!(formula.evaluate_f32(&[0x0B, 0xB8]), Some(750.0));
        let f2 = db
            .formula_at(db.lookup_did(0xF405).unwrap().formula_idx.unwrap() as usize)
            .unwrap();
        assert_eq!(f2.evaluate_milli(&[130]), Some(90_000));
    }
}
