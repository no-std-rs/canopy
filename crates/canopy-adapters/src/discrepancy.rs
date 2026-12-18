//! Zero-dependency `#![no_std]` JSONL formatters for emulator traces and discrepancies.

use alloc::{format, string::String, vec::Vec};
use canopy_emu::{DiscrepancyRecord, TraceEntry};

use crate::elm327::ElmExchangeRecord;

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Serialize one `DiscrepancyRecord` as a single JSONL line (no trailing newline).
pub fn format_discrepancy_jsonl(rec: &DiscrepancyRecord) -> String {
    let ecu = match &rec.ecu_name {
        Some(n) => format!("\"{}\"", escape_json(n)),
        None => String::from("null"),
    };
    let sid = match rec.service_id {
        Some(s) => format!("\"0x{s:02X}\""),
        None => String::from("null"),
    };
    format!(
        "{{\"seq\":{},\"kind\":\"{}\",\"request_id\":\"0x{:X}\",\"ecu\":{},\"sid\":{},\"detail\":\"{}\",\"req\":\"{}\",\"resp\":\"{}\"}}",
        rec.seq,
        rec.kind.as_str(),
        rec.request_id.raw(),
        ecu,
        sid,
        escape_json(&rec.detail),
        hex_bytes(&rec.request_bytes),
        hex_bytes(&rec.response_bytes),
    )
}

/// Serialize one `TraceEntry` as a single JSONL line (no trailing newline).
pub fn format_trace_jsonl(entry: &TraceEntry) -> String {
    let resp_id = match entry.response_id {
        Some(id) => format!("\"0x{:X}\"", id.raw()),
        None => String::from("null"),
    };
    let ecu = match &entry.ecu_name {
        Some(n) => format!("\"{}\"", escape_json(n)),
        None => String::from("null"),
    };
    let disc = match entry.discrepancy {
        Some(k) => format!("\"{}\"", k.as_str()),
        None => String::from("null"),
    };
    format!(
        "{{\"seq\":{},\"req_id\":\"0x{:X}\",\"resp_id\":{},\"ecu\":{},\"req\":\"{}\",\"resp\":\"{}\",\"discrepancy\":{}}}",
        entry.seq,
        entry.request_id.raw(),
        resp_id,
        ecu,
        hex_bytes(&entry.request_bytes),
        hex_bytes(&entry.response_bytes),
        disc,
    )
}

/// Serialize an entire discrepancy list to newline-delimited JSONL.
pub fn render_discrepancies(records: &[DiscrepancyRecord]) -> String {
    let lines: Vec<String> = records.iter().map(format_discrepancy_jsonl).collect();
    lines.join("\n")
}

/// Serialize one raw ELM327 AT/OBD exchange line as JSONL.
pub fn format_elm_exchange_jsonl(rec: &ElmExchangeRecord) -> String {
    let rx_filt = match rec.rx_filter {
        Some(id) => format!("\"0x{:X}\"", id.raw()),
        None => String::from("null"),
    };
    format!(
        "{{\"seq\":{},\"tx_header\":\"0x{:X}\",\"rx_filter\":{},\"headers\":{},\"cmd\":\"{}\",\"resp\":\"{}\",\"unknown\":{}}}",
        rec.seq,
        rec.tx_header.raw(),
        rx_filt,
        rec.headers_on,
        escape_json(&rec.command),
        escape_json(&rec.response),
        rec.unknown_command,
    )
}
