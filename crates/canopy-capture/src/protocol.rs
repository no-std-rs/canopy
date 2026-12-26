//! Quirk-free `#![no_std]` (+ `alloc`) high-level diagnostic protocol operations.
//!
//! Encodes verified real-vehicle protocol quirks in one reusable library surface so consumers
//! (CLI, host apps, embedded tools) never have to re-implement per-car workarounds:
//! - Automatic bus/link switching, 29-bit `ATCP` headers, and symmetric (Toyota `0x750`) /
//!   asymmetric (BMW `0x6F1:<ec> -> 0x6<ec>:F1`) ISO 15765-2 extended addressing via [`EcuAddress`]
//! - Brand-aware UDS (`0x10 0x03`/`0x01`) & KWP2000 (`0x10 0xC0`/`0x89`/`0x92`/`0x81`) session
//!   management with automatic `NRC 0x7E`/`0x7F` (KWP P3 timeout) re-open & retry
//! - Toyota `0xA8 0x03` Customize TLV protocol (compressed `0x21` wire read -> mask expansion ->
//!   full expanded `0x3B` write -> readback verification)
//! - Multi-protocol DTC clear (`0x14 FF FF FF` UDS -> `0x14 FF 00` KWP -> `0x04` OBD)
//! - Read-modify-write UDS (`0x22`/`0x2E`) & KWP (`0x21`/`0x3B`) feature-option helpers

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use canopy_db::{
    OptionStorage, brand_protocol_profile, find_toyota_a8_mask, toyota_expand_for_a8_mask,
};
use canopy_proto::{
    AddressingMode, Brand, CanId, EcuAddress, LinkConfig, UdsResponse, is_session_timeout_nrc,
    parse_uds_response,
};

/// Transport trait supporting both read and gated write/session exchanges across any bus.
pub trait DiagnosticBus {
    /// Switch physical bus / link protocol (HS-CAN, MS-CAN 125k, SW-CAN 33.3k, 29-bit, K-line).
    fn set_link_config(&mut self, _link: LinkConfig) -> Result<(), String> {
        Ok(())
    }

    /// Configure explicit ISO-TP TX/RX CAN ID pair for non-standard offsets (e.g. Nissan `+0x20`).
    fn set_isotp_pair(&mut self, _tx: CanId, _rx: Option<CanId>) -> Result<(), String> {
        Ok(())
    }

    /// Exchange a normal-addressed OBD-II/UDS/KWP PDU and return all `(response_id, payload)` replies.
    fn exchange(&mut self, target: CanId, payload: &[u8]) -> Result<Vec<(CanId, Vec<u8>)>, String>;

    /// Exchange an ISO 15765-2 Extended Addressing PDU (Toyota `tx_ext == rx_ext` or BMW `tx_ext != rx_ext`).
    fn exchange_extended(
        &mut self,
        _tx: u16,
        _rx: u16,
        _tx_ext: u8,
        _rx_ext: u8,
        _payload: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }

    /// Universal quirk-free exchange using a complete [`EcuAddress`].
    fn exchange_addressed(
        &mut self,
        addr: &EcuAddress,
        payload: &[u8],
    ) -> Result<Vec<(CanId, Vec<u8>)>, String> {
        self.set_link_config(addr.link)?;
        match addr.addressing {
            AddressingMode::Normal => {
                self.set_isotp_pair(addr.tx_id, Some(addr.rx_id))?;
                self.exchange(addr.tx_id, payload)
            }
            AddressingMode::Extended { tx_ext, rx_ext } => {
                let (CanId::Standard(tx), CanId::Standard(rx)) = (addr.tx_id, addr.rx_id) else {
                    return Err("Extended ISO-TP addressing requires 11-bit CAN IDs".to_string());
                };
                Ok(self
                    .exchange_extended(tx, rx, tx_ext, rx_ext, payload)?
                    .into_iter()
                    .map(|p| (addr.rx_id, p))
                    .collect())
            }
        }
    }
}

/// Format a negative or unexpected UDS/KWP response into a human-readable diagnostic string.
pub fn describe_unexpected_reply(resp: &[u8]) -> String {
    match parse_uds_response(resp) {
        UdsResponse::Negative {
            nrc: Some(known),
            raw_nrc,
            ..
        } => format!("NRC 0x{raw_nrc:02X} ({})", known.name()),
        UdsResponse::Negative { raw_nrc, .. } => format!("NRC 0x{raw_nrc:02X} (NegativeResponse)"),
        UdsResponse::ResponsePending { .. } => "NRC 0x78 (ResponsePending)".to_string(),
        _ => format!("Unexpected reply {:02X?}", resp),
    }
}

/// Exchange one PDU with `addr` and return the first reply payload (if any).
pub fn exchange_one<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    Ok(bus
        .exchange_addressed(addr, payload)?
        .into_iter()
        .next()
        .map(|(_, p)| p))
}

/// Open an extended diagnostic session (`0x10 <subfunc>`) using `preferred` (if supplied),
/// falling back to the brand's verified KWP/UDS session and finally standard UDS `0x10 0x03`.
///
/// Returns `Ok(Some(accepted_subfunc))` if accepted, or `Ok(None)` if the ECU ignored all attempts.
pub fn open_diagnostic_session<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    brand: Brand,
    preferred: Option<u8>,
) -> Result<Option<u8>, String> {
    let profile_sub = brand_protocol_profile(brand).extended_session_subfunc();
    let mut candidates = [0u8; 3];
    let mut count = 0usize;
    for sub in [preferred, Some(profile_sub), Some(0x03)]
        .into_iter()
        .flatten()
    {
        if !candidates[..count].contains(&sub) {
            candidates[count] = sub;
            count += 1;
        }
    }
    for &sub in &candidates[..count] {
        if let Some(resp) = exchange_one(bus, addr, &[0x10, sub])?
            && resp.len() >= 2
            && resp[0] == 0x50
        {
            return Ok(Some(sub));
        }
    }
    Ok(None)
}

/// Best-effort return to default diagnostic session (`0x10 0x81` for KWP brands, `0x10 0x01` for UDS).
pub fn close_diagnostic_session<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    brand: Brand,
) {
    let sub = brand_protocol_profile(brand).default_session_subfunc();
    let _ = exchange_one(bus, addr, &[0x10, sub]);
}

/// Send `pdu` to `addr`; if the ECU replies with `NRC 0x7E` / `0x7F` (KWP/UDS P3 session timeout),
/// automatically re-open `0x10 <session_subfunc>` once and retry `pdu`.
pub fn exchange_with_session_retry<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    session_subfunc: u8,
    pdu: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    let resp = exchange_one(bus, addr, pdu)?;
    if resp.as_deref().is_some_and(is_session_timeout_nrc) {
        let _ = exchange_one(bus, addr, &[0x10, session_subfunc]);
        return exchange_one(bus, addr, pdu);
    }
    Ok(resp)
}

/// Read a UDS Data Identifier (`0x22 <hi> <lo>`) from `addr`.
pub fn read_uds_did<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    did: u16,
) -> Result<Vec<u8>, String> {
    let [hi, lo] = did.to_be_bytes();
    let Some(resp) = exchange_one(bus, addr, &[0x22, hi, lo])? else {
        return Err(format!(
            "No response from 0x{:X} for DID 0x{did:04X}",
            addr.tx_id.raw()
        ));
    };
    if resp.len() >= 3 && resp[0] == 0x62 && resp[1] == hi && resp[2] == lo {
        Ok(resp[3..].to_vec())
    } else {
        Err(format!(
            "DID 0x{did:04X} read failed: {}",
            describe_unexpected_reply(&resp)
        ))
    }
}

/// Read a KWP2000 Local Identifier (`0x21 <lid>`) from `addr`.
pub fn read_kwp_local<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    lid: u8,
) -> Result<Vec<u8>, String> {
    let Some(resp) = exchange_one(bus, addr, &[0x21, lid])? else {
        return Err(format!(
            "No response from 0x{:X} for KWP 21 {lid:02X}",
            addr.tx_id.raw()
        ));
    };
    if resp.len() >= 2 && resp[0] == 0x61 && resp[1] == lid {
        Ok(resp[2..].to_vec())
    } else {
        Err(format!(
            "KWP 21 {lid:02X} read failed: {}",
            describe_unexpected_reply(&resp)
        ))
    }
}

/// Query Toyota's `0xA8 0x03` Customize TLV support table (`0xE8 0x03 <lid> <mask...>...`).
pub fn toyota_a8_read_table<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
) -> Result<Vec<u8>, String> {
    let Some(resp) = exchange_one(bus, addr, &[0xA8, 0x03])? else {
        return Err(format!(
            "No response from 0x{:X} for Toyota A8 03",
            addr.tx_id.raw()
        ));
    };
    if resp.len() >= 2 && resp[0] == 0xE8 && resp[1] == 0x03 {
        Ok(resp)
    } else {
        Err(format!(
            "Toyota A8 03 failed: {}",
            describe_unexpected_reply(&resp)
        ))
    }
}

/// Read Toyota KWP `0x21 <lid>` and transparently expand it against the ECU's `A8 03` bitmask.
///
/// Hardware-verified Toyota quirk: `0x21 <lid>` omits zero-mask bytes on the wire, whereas
/// bitfield offsets and `0x3B <lid>` writes operate on the full expanded mask length.
pub fn toyota_a8_read_expanded<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    lid: u8,
    a8_table: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let wire = read_kwp_local(bus, addr, lid)?;
    if let Some(tbl) = a8_table
        && let Some(mask) = find_toyota_a8_mask(tbl, lid)
    {
        let mut expanded = vec![0u8; mask.len()];
        if toyota_expand_for_a8_mask(&wire, mask, &mut expanded).is_some() {
            return Ok(expanded);
        }
    }
    Ok(wire)
}

/// Write a Toyota `0x3B <lid> <expanded...>` Customize block and read back + expand to verify.
///
/// Enforces the hardware-verified rule that `expanded.len()` must match the `A8 03` mask length
/// (including zero-mask bytes) so real ECUs never reject with `NRC 0x12`.
pub fn toyota_a8_write_expanded<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    lid: u8,
    expanded: &[u8],
    a8_table: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(tbl) = a8_table
        && let Some(mask) = find_toyota_a8_mask(tbl, lid)
        && expanded.len() != mask.len()
    {
        return Err(format!(
            "Toyota A8 03 0x3B(0x{lid:02X}) requires {} expanded bytes (got {})",
            mask.len(),
            expanded.len()
        ));
    }
    let mut wpdu = Vec::with_capacity(2 + expanded.len());
    wpdu.push(0x3B);
    wpdu.push(lid);
    wpdu.extend_from_slice(expanded);
    let Some(resp) = exchange_one(bus, addr, &wpdu)? else {
        return Err(format!(
            "No response from 0x{:X} on Toyota 3B {lid:02X}",
            addr.tx_id.raw()
        ));
    };
    if resp.len() >= 2 && resp[0] == 0x7B && resp[1] == lid {
        Ok(toyota_a8_read_expanded(bus, addr, lid, a8_table).ok())
    } else {
        Err(describe_unexpected_reply(&resp))
    }
}

/// Clear DTCs on `addr` using automatic protocol fallback:
/// UDS `0x14 FF FF FF` -> KWP2000 `0x14 FF 00` -> OBD-II Mode `0x04`.
pub fn clear_ecu_dtcs<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    brand: Brand,
) -> Result<(), String> {
    let attempts: &[(&[u8], u8)] = &[
        (&[0x14, 0xFF, 0xFF, 0xFF], 0x54),
        (&[0x14, 0xFF, 0x00], 0x54),
        (&[0x04], 0x44),
    ];
    let mut last_err = String::from("No response to DTC clear");
    for &(pdu, expected_pos) in attempts {
        let resp = exchange_one(bus, addr, pdu)?;
        let resp = if resp.as_deref().is_some_and(is_session_timeout_nrc) {
            let _ = open_diagnostic_session(bus, addr, brand, None);
            exchange_one(bus, addr, pdu)?
        } else {
            resp
        };
        if let Some(r) = resp {
            if r.first() == Some(&expected_pos) {
                return Ok(());
            }
            last_err = describe_unexpected_reply(&r);
        }
    }
    Err(last_err)
}

/// Read an `OptionStorage` block (`UdsDidBit` or `KwpLocalBit`) and decode its boolean bit.
pub fn read_option_bit<B: DiagnosticBus + ?Sized>(
    bus: &mut B,
    addr: &EcuAddress,
    storage: OptionStorage,
) -> Result<(Vec<u8>, Option<bool>), String> {
    let (body, off, mask) = match storage {
        OptionStorage::UdsDidBit {
            did,
            byte_offset,
            bit_mask,
            ..
        } => (
            read_uds_did(bus, addr, did)?,
            byte_offset as usize,
            bit_mask,
        ),
        OptionStorage::KwpLocalBit {
            lid,
            byte_offset,
            bit_mask,
            ..
        } => (
            read_kwp_local(bus, addr, lid)?,
            byte_offset as usize,
            bit_mask,
        ),
    };
    let enabled = body.get(off).map(|&b| (b & mask) != 0);
    Ok((body, enabled))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CanopyScanner, EcuTarget, ReadOnlyBus};

    struct MockQuirkBus {
        session_open: bool,
        session_expired_once: bool,
        kwp_only: bool,
        reject_ff_mask: bool,
        cleared: bool,
        a8_mask: Vec<u8>,
        wire_lid12: Vec<u8>,
    }

    impl MockQuirkBus {
        fn handle(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
            match payload {
                [0x09, 0x02] => None, // Simulate EV with no Mode 09
                [0x22, 0xF1, 0x90] => Some(b"\x62\xF1\x90\x00SJNFAAZE1U0123456\xFF".to_vec()),
                [0x10, sub] => {
                    self.session_open = true;
                    Some(vec![0x50, *sub])
                }
                [0x19, 0x02, 0xFF] => {
                    if self.kwp_only {
                        Some(vec![0x7F, 0x19, 0x11])
                    } else if !self.session_open {
                        Some(vec![0x7F, 0x19, 0x7F])
                    } else if self.reject_ff_mask {
                        Some(vec![0x7F, 0x19, 0x12])
                    } else {
                        Some(vec![0x59, 0x02, 0xFF, 0x01, 0x23, 0x00, 0x09])
                    }
                }
                [0x19, 0x02, 0x0D] => Some(vec![0x59, 0x02, 0x0D, 0x04, 0x20, 0x00, 0x08]),
                [0x18, 0x02, 0xFF, 0x00] => Some(vec![0x58, 0x01, 0x12, 0x34, 0x08]),
                [0x3B, 0x18, 0x01] => {
                    if !self.session_expired_once {
                        self.session_expired_once = true;
                        Some(vec![0x7F, 0x3B, 0x7F])
                    } else {
                        Some(vec![0x7B, 0x18])
                    }
                }
                [0xA8, 0x03] => Some(self.a8_mask.clone()),
                [0x21, 0x12] => {
                    let mut r = vec![0x61, 0x12];
                    r.extend_from_slice(&self.wire_lid12);
                    Some(r)
                }
                [0x3B, 0x12, rest @ ..] => {
                    // Toyota A8 03 mask for LID 0x12 is [0xE0, 0x00, 0x07] -> requires 3 expanded bytes!
                    if rest.len() != 3 {
                        return Some(vec![0x7F, 0x3B, 0x12]);
                    }
                    // Store compressed (skipping zero-mask byte 1)
                    self.wire_lid12 = vec![rest[0] & 0xE0, rest[2] & 0x07];
                    Some(vec![0x7B, 0x12])
                }
                [0x14, 0xFF, 0xFF, 0xFF] => Some(vec![0x7F, 0x14, 0x13]),
                [0x14, 0xFF, 0x00] => {
                    self.cleared = true;
                    Some(vec![0x54])
                }
                _ => None,
            }
        }
    }

    impl ReadOnlyBus for MockQuirkBus {
        fn exchange(
            &mut self,
            target: CanId,
            payload: &[u8],
        ) -> Result<Vec<(CanId, Vec<u8>)>, String> {
            Ok(self
                .handle(payload)
                .into_iter()
                .map(|p| (target, p))
                .collect())
        }
        fn exchange_extended(
            &mut self,
            _tx: u16,
            _rx: u16,
            _tx_ext: u8,
            _rx_ext: u8,
            payload: &[u8],
        ) -> Result<Option<Vec<u8>>, String> {
            Ok(self.handle(payload))
        }
    }

    impl DiagnosticBus for MockQuirkBus {
        fn exchange(
            &mut self,
            target: CanId,
            payload: &[u8],
        ) -> Result<Vec<(CanId, Vec<u8>)>, String> {
            ReadOnlyBus::exchange(self, target, payload)
        }
        fn exchange_extended(
            &mut self,
            tx: u16,
            rx: u16,
            tx_ext: u8,
            rx_ext: u8,
            payload: &[u8],
        ) -> Result<Option<Vec<u8>>, String> {
            ReadOnlyBus::exchange_extended(self, tx, rx, tx_ext, rx_ext, payload)
        }
    }

    #[test]
    fn scanner_handles_vin_and_dtc_quirk_fallbacks() {
        let addr = EcuAddress::normal_11(0x745, 0x765);
        let targets = [EcuTarget::from_address("BCM", "Body", addr)];

        // 1. EV VIN fallback (Mode 09 missing -> UDS 0x22 F190 with NUL/0xFF padding stripped)
        //    + NRC 0x7F session auto-open + Toyota 0xFF -> 0x0D OEM mask fallback
        let bus = MockQuirkBus {
            session_open: false,
            session_expired_once: false,
            kwp_only: false,
            reject_ff_mask: true,
            cleared: false,
            a8_mask: Vec::new(),
            wire_lid12: Vec::new(),
        };
        let mut sc = CanopyScanner::new(bus);
        let vin = sc
            .read_vin(Brand::Toyota, CanId::OBD_FUNCTIONAL_11, &targets)
            .unwrap();
        assert_eq!(vin.as_deref(), Some("SJNFAAZE1U0123456"));
        let dtcs = sc.read_ecu_dtcs(Brand::Toyota, &addr).unwrap();
        assert_eq!(dtcs.len(), 1);
        assert_eq!(dtcs[0].base.to_be_bytes(), [0x04, 0x20]);

        // 2. KWP-only ECU falls back cleanly to 0x18 0x02 FF 00 on Nissan
        let mut sc2 = CanopyScanner::new(MockQuirkBus {
            session_open: true,
            session_expired_once: false,
            kwp_only: true,
            reject_ff_mask: false,
            cleared: false,
            a8_mask: Vec::new(),
            wire_lid12: Vec::new(),
        });
        let kwp_dtcs = sc2.read_ecu_dtcs(Brand::Nissan, &addr).unwrap();
        assert_eq!(kwp_dtcs.len(), 1);
        assert_eq!(kwp_dtcs[0].base.to_be_bytes(), [0x12, 0x34]);
    }

    #[test]
    fn protocol_handles_session_retry_toyota_a8_and_clear_fallback() {
        let mut bus = MockQuirkBus {
            session_open: false,
            session_expired_once: false,
            kwp_only: false,
            reject_ff_mask: false,
            cleared: false,
            // E8 03 | LID=0x12, len=3, mask=[E0, 00, 07]
            a8_mask: vec![0xE8, 0x03, 0x12, 0x03, 0xE0, 0x00, 0x07],
            wire_lid12: vec![0x20, 0x05],
        };
        let bcm = EcuAddress::normal_11(0x745, 0x765);
        // KWP P3 NRC 0x7F timeout auto-recovers
        let ack = exchange_with_session_retry(&mut bus, &bcm, 0xC0, &[0x3B, 0x18, 0x01])
            .unwrap()
            .unwrap();
        assert_eq!(ack, vec![0x7B, 0x18]);

        // Toyota A8 03 expanded read/write on extended gateway 0x750:40
        let toy_mb = EcuAddress::toyota_gateway(0x750, 0x758, 0x40);
        let tbl = toyota_a8_read_table(&mut bus, &toy_mb).unwrap();
        let exp = toyota_a8_read_expanded(&mut bus, &toy_mb, 0x12, Some(&tbl)).unwrap();
        assert_eq!(exp, vec![0x20, 0x00, 0x05]);
        // Short (compressed) 2-byte write is caught client-side before sending!
        assert!(
            toyota_a8_write_expanded(&mut bus, &toy_mb, 0x12, &[0x40, 0x03], Some(&tbl)).is_err()
        );
        // Full 3-byte expanded write succeeds and reads back expanded!
        let rb = toyota_a8_write_expanded(&mut bus, &toy_mb, 0x12, &[0x40, 0x00, 0x03], Some(&tbl))
            .unwrap()
            .unwrap();
        assert_eq!(rb, vec![0x40, 0x00, 0x03]);

        // Clear DTC falls back UDS 14 FF FF FF (NRC 0x13) -> KWP 14 FF 00 (0x54)
        clear_ecu_dtcs(&mut bus, &bcm, Brand::Nissan).unwrap();
        assert!(bus.cleared);
    }
}
