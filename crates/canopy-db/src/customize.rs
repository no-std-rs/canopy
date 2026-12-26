//! Clean-room `#![no_std]` zero-alloc vehicle comfort customization catalog.
//!
//! Stores verified KWP2000 (`0x21` read / `0x3B` write) comfort work-support settings
//! (locks, chimes/answer-back, wipers, lighting, windows, mirrors) with bitfield readback
//! descriptors so `canopy customize` can read current values, snapshot pre-write backups,
//! apply parked-only changes, verify readback, and restore cleanly.

use crate::garage::GarageVehicle;

/// One selectable mode/value for a comfort customization setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomizeMode {
    /// CLI-friendly value slug (e.g. `"off"`, `"on"`, `"vh-speed"`, `"p-range"`, `"mode1"`).
    pub slug: &'static str,
    /// Human-readable description of the mode.
    pub label: &'static str,
    /// Single-byte parameter written via `0x3B <write_lid> <write_val>`.
    pub write_val: u8,
    /// Expected extracted bitfield value from `read_lid` when this mode is active (if readable).
    pub read_val: Option<u8>,
}

/// KWP2000 `0x21 <read_lid>` bitfield readback descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KwpBitfieldRead {
    /// KWP2000 `0x21` local identifier (e.g. `0x01` on Leaf ZE1 BCM).
    pub read_lid: u8,
    /// 0-based byte offset inside the payload AFTER `0x61 <read_lid>` (full-PDU offset minus 2).
    pub data_offset: u8,
    /// Right-shift applied before masking.
    pub bit_shift: u8,
    /// Mask applied after right-shifting (`0x01`, `0x03`, `0x07`, `0xFF`, etc.).
    pub bit_mask: u8,
}

impl KwpBitfieldRead {
    /// Extract the raw bitfield value from a `0x61 <read_lid>` data body (header already stripped).
    pub const fn extract(&self, body: &[u8]) -> Option<u8> {
        let idx = self.data_offset as usize;
        if idx >= body.len() {
            return None;
        }
        Some((body[idx] >> self.bit_shift) & self.bit_mask)
    }

    /// Write a bitfield value into a mutable `0x61 <read_lid>` data body (for emulator mirroring).
    pub fn apply(&self, body: &mut [u8], value: u8) -> bool {
        let idx = self.data_offset as usize;
        if idx >= body.len() {
            return false;
        }
        let shifted_mask = self.bit_mask.wrapping_shl(self.bit_shift as u32);
        let shifted_val = (value & self.bit_mask).wrapping_shl(self.bit_shift as u32);
        body[idx] = (body[idx] & !shifted_mask) | (shifted_val & shifted_mask);
        true
    }
}

/// Wire write framing strategy for a `ComfortSettingSpec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComfortWriteStyle {
    /// Nissan KWP2000 work-support style: write a single parameter byte `0x3B <write_lid> <write_val>`.
    SingleByte,
    /// Toyota KWP-over-CAN `A8 03` Read-Modify-Write style:
    /// - Reads (`0x21 <lid>`) omit bytes whose `A8 03` mask byte is `0x00`.
    /// - Writes (`0x3B <lid> <expanded...>`) require the full `A8 03` mask length with `0x00`
    ///   re-inserted at zero-mask slots.
    /// - `read.data_offset` is indexed in **expanded `A8 03` coordinates**, so a single catalog
    ///   definition works across trims regardless of which intermediate mask bytes are `0x00`.
    ToyotaA8Rmw,
}

/// Find the `A8 03` support mask bytes for `target_lid` inside a Toyota `0xE8 0x03 ...` TLV payload
/// (accepts either the full PDU starting with `[0xE8, 0x03, ...]` or the bare TLV body).
pub fn find_toyota_a8_mask(a803_reply: &[u8], target_lid: u8) -> Option<&[u8]> {
    let body = if a803_reply.len() >= 2 && a803_reply[0] == 0xE8 && a803_reply[1] == 0x03 {
        &a803_reply[2..]
    } else {
        a803_reply
    };
    let mut i = 0;
    while i + 2 <= body.len() {
        let lid = body[i];
        let len = body[i + 1] as usize;
        i += 2;
        if i + len > body.len() {
            break;
        }
        if lid == target_lid {
            return Some(&body[i..i + len]);
        }
        i += len;
    }
    None
}

/// Expand a compressed Toyota `0x21 <lid>` wire payload into full `A8 03` mask-length coordinates
/// by inserting `0x00` wherever `a8_mask[i] == 0x00` (required before `0x3B <lid>` writes and
/// for spec-indexed bitfield decoding).
///
/// Returns the written length (`a8_mask.len()`), or `None` if `out` is too small.
pub fn toyota_expand_for_a8_mask(wire: &[u8], a8_mask: &[u8], out: &mut [u8]) -> Option<usize> {
    if out.len() < a8_mask.len() {
        return None;
    }
    let mut wi = 0usize;
    for (i, &m) in a8_mask.iter().enumerate() {
        if m == 0 {
            out[i] = 0;
        } else {
            out[i] = wire.get(wi).copied().unwrap_or(0);
            wi += 1;
        }
    }
    Some(a8_mask.len())
}

/// Compress a full `A8 03`-expanded payload back to Toyota `0x21 <lid>` wire format by dropping
/// every byte whose `a8_mask[i] == 0x00`.
pub fn toyota_compress_for_a8_mask(
    expanded: &[u8],
    a8_mask: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if expanded.len() < a8_mask.len() {
        return None;
    }
    let mut wi = 0usize;
    for (i, &m) in a8_mask.iter().enumerate() {
        if m != 0 {
            if wi >= out.len() {
                return None;
            }
            out[wi] = expanded[i];
            wi += 1;
        }
    }
    Some(wi)
}

/// Check whether an ECU's live `A8 03` mask enables all bits required by `rd`.
pub const fn toyota_a8_supports_bitfield(a8_mask: &[u8], rd: &KwpBitfieldRead) -> bool {
    let idx = rd.data_offset as usize;
    if idx >= a8_mask.len() {
        return false;
    }
    let shifted = rd.bit_mask.wrapping_shl(rd.bit_shift as u32);
    (a8_mask[idx] & shifted) == shifted
}

/// Factual specification of one comfort customization setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComfortSettingSpec {
    pub vehicle: GarageVehicle,
    pub ecu_name: &'static str,
    pub tx_id: u16,
    pub rx_id: u16,
    /// Optional ISO 15765-2 Extended Addressing target byte (e.g. Toyota `0x750`: `Some(0x40)` Main Body, `Some(0xB5)` Smart Key).
    pub ext_addr: Option<u8>,
    /// Diagnostic session subfunction (`0x10 <session_subfunction>`, e.g. `0xC0` Nissan KWP, `0x00` none needed).
    pub session_subfunction: u8,
    /// Write framing strategy (`SingleByte` vs `ToyotaA8Rmw`).
    pub write_style: ComfortWriteStyle,
    /// Logical group: `"locks"`, `"beeps"`, `"wipers"`, `"lights"`, `"windows"`, `"mirrors"`, `"hvac"`.
    pub category: &'static str,
    /// CLI key slug (e.g. `"selective-unlock"`).
    pub key: &'static str,
    /// Concise human-readable title.
    pub label: &'static str,
    /// KWP2000 `0x3B <write_lid> ...` local identifier.
    pub write_lid: u8,
    /// Optional additional KWP2000 `0x3B <lid> <write_val>` LIDs written with the same byte
    /// (e.g. VSP multi-channel volume `3B 08`, `3B 02`, `3B 03`).
    pub extra_write_lids: &'static [u8],
    /// Optional KWP2000 commit frame sent immediately after writing (e.g. Sonar `3B 01 01`).
    pub commit_pdu: Option<[u8; 3]>,
    /// Optional KWP2000 `0x21` bitfield readback descriptor.
    pub read: Option<KwpBitfieldRead>,
    /// Allowed modes for this setting.
    pub modes: &'static [CustomizeMode],
}

impl ComfortSettingSpec {
    /// Extract the raw readback value from a `0x61 <read_lid>` body (header stripped).
    pub const fn decode_raw(&self, body: &[u8]) -> Option<u8> {
        match self.read {
            Some(rd) => rd.extract(body),
            None => None,
        }
    }

    /// Decode the active mode from a `0x61 <read_lid>` body (header stripped).
    pub fn decode_mode(&self, body: &[u8]) -> Option<&'static CustomizeMode> {
        let raw = self.decode_raw(body)?;
        self.modes.iter().find(|m| m.read_val == Some(raw))
    }

    /// Look up a mode by CLI slug (case-insensitive) or write byte value (`0x01`, `1`).
    pub fn find_mode(&self, query: &str) -> Option<&'static CustomizeMode> {
        if let Some(m) = self
            .modes
            .iter()
            .find(|m| m.slug.eq_ignore_ascii_case(query))
        {
            return Some(m);
        }
        let parsed = if let Some(hex) = query
            .strip_prefix("0x")
            .or_else(|| query.strip_prefix("0X"))
        {
            u8::from_str_radix(hex, 16).ok()
        } else {
            query.parse::<u8>().ok()
        };
        let val = parsed?;
        self.modes.iter().find(|m| m.write_val == val)
    }

    /// Build the exact 3-byte KWP2000 `0x3B <lid> <val>` request PDU for a mode.
    pub const fn build_write_pdu(&self, mode: &CustomizeMode) -> [u8; 3] {
        [0x3B, self.write_lid, mode.write_val]
    }
}

const fn mode(
    slug: &'static str,
    label: &'static str,
    write_val: u8,
    read_val: u8,
) -> CustomizeMode {
    CustomizeMode {
        slug,
        label,
        write_val,
        read_val: Some(read_val),
    }
}

const fn mode_wo(slug: &'static str, label: &'static str, write_val: u8) -> CustomizeMode {
    CustomizeMode {
        slug,
        label,
        write_val,
        read_val: None,
    }
}

const fn bcm_rd(pdu_offset: u8, bit_shift: u8, bit_mask: u8) -> KwpBitfieldRead {
    KwpBitfieldRead {
        read_lid: 0x01,
        data_offset: pdu_offset - 2,
        bit_shift,
        bit_mask,
    }
}

// === Mode tables for Nissan Leaf ZE1 BCM (0x745 -> 0x765, KWP 21 01 / 3B) ===

static MODES_ON0_OFF1: &[CustomizeMode] =
    &[mode("on", "On", 0x00, 0x00), mode("off", "Off", 0x01, 0x01)];

static MODES_ON0_OFF1_WO: &[CustomizeMode] =
    &[mode_wo("on", "On", 0x00), mode_wo("off", "Off", 0x01)];

static MODES_SELECTIVE_UNLOCK: &[CustomizeMode] = &[
    mode("off", "Off (1 press unlocks all doors)", 0x00, 0x00),
    mode(
        "on",
        "On (1st press driver only, 2nd press all)",
        0x01,
        0x01,
    ),
];

static MODES_AUTO_LOCK_MASTER: &[CustomizeMode] = &[
    mode("lock-unlock", "Auto Lock & Unlock", 0x00, 0x03),
    mode("unlock-only", "Auto Unlock Only", 0x02, 0x01),
    mode("lock-only", "Auto Lock Only", 0x04, 0x02),
    mode("off", "Off", 0x06, 0x00),
    mode("off-alt", "Off (Alt 0x07)", 0x07, 0x00),
];

static MODES_AUTO_LOCK_TRIGGER: &[CustomizeMode] = &[
    mode("vh-speed", "Vehicle Speed", 0x00, 0x00),
    mode("p-range", "Shift Out of Park", 0x01, 0x01),
];

static MODES_AUTO_UNLOCK_SELECT: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x01, 0x01),
    mode("mode3", "MODE3", 0x04, 0x04),
    mode("mode4", "MODE4", 0x05, 0x05),
    mode("mode5", "MODE5", 0x06, 0x06),
    mode("mode6", "MODE6", 0x02, 0x02),
];

static MODES_AUTO_RELOCK_TIMER: &[CustomizeMode] = &[
    mode("mode1", "MODE1 (0x00)", 0x00, 0x00),
    mode("mode2", "MODE2 (0x03)", 0x03, 0x03),
    mode("mode3", "MODE3 (0x06)", 0x06, 0x06),
    mode("mode4", "MODE4 (0x0C)", 0x0C, 0x0C),
    mode("mode5", "MODE5 (0x12)", 0x12, 0x12),
    mode("mode6", "MODE6 (0x18)", 0x18, 0x18),
    mode("mode7", "MODE7 (0x1E)", 0x1E, 0x1F),
];

static MODES_REQ_SW_LOCK_BEEP: &[CustomizeMode] = &[
    mode_wo("off", "Off (Silent)", 0x00),
    mode_wo("buzzer", "Buzzer", 0x01),
    mode_wo("horn", "Horn Chirp", 0x02),
];

static MODES_HAZARD_ANSWER: &[CustomizeMode] = &[
    mode_wo("off", "Off", 0x00),
    mode_wo("unlock-only", "Unlock Only", 0x01),
    mode_wo("lock-only", "Lock Only", 0x02),
    mode_wo("lock-unlock", "Lock & Unlock", 0x03),
];

static MODES_4: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x01, 0x01),
    mode("mode3", "MODE3", 0x02, 0x02),
    mode("mode4", "MODE4", 0x03, 0x03),
];

static MODES_3: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x01, 0x01),
    mode("mode3", "MODE3", 0x02, 0x02),
];

static MODES_2: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x01, 0x01),
];

static MODES_6: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x01, 0x01),
    mode("mode3", "MODE3", 0x02, 0x02),
    mode("mode4", "MODE4", 0x03, 0x03),
    mode("mode5", "MODE5", 0x04, 0x04),
    mode("mode6", "MODE6", 0x05, 0x05),
];

static MODES_7: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x01, 0x01),
    mode("mode3", "MODE3", 0x02, 0x02),
    mode("mode4", "MODE4", 0x03, 0x03),
    mode("mode5", "MODE5", 0x04, 0x04),
    mode("mode6", "MODE6", 0x05, 0x05),
    mode("mode7", "MODE7", 0x06, 0x06),
];

static MODES_8: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x01, 0x01),
    mode("mode3", "MODE3", 0x02, 0x02),
    mode("mode4", "MODE4", 0x03, 0x03),
    mode("mode5", "MODE5", 0x04, 0x04),
    mode("mode6", "MODE6", 0x05, 0x05),
    mode("mode7", "MODE7", 0x06, 0x06),
    mode("mode8", "MODE8", 0x07, 0x07),
];

static MODES_RAIN_SENSOR: &[CustomizeMode] = &[
    mode("on", "On (0x03)", 0x03, 0x01),
    mode("off", "Off (0x02)", 0x02, 0x00),
    mode("alt-on", "On (Alt 0x01)", 0x01, 0x01),
    mode("alt-off", "Off (Alt 0x00)", 0x00, 0x00),
];

static MODES_ROOM_LAMP_SECONDS: &[CustomizeMode] = &[
    mode_wo("10s", "10 seconds", 0x0A),
    mode_wo("15s", "15 seconds", 0x0F),
    mode_wo("30s", "30 seconds", 0x1E),
    mode_wo("60s", "60 seconds", 0x3C),
];

static MODES_LOCK_BUZZER_ALT: &[CustomizeMode] = &[
    mode_wo("off", "Off", 0x00),
    mode_wo("buzzer", "Buzzer", 0x01),
];

static MODES_RELOCK_ALT: &[CustomizeMode] = &[
    mode_wo("off", "Off", 0x00),
    mode_wo("mode1", "MODE1", 0x01),
    mode_wo("mode2", "MODE2", 0x02),
    mode_wo("mode3", "MODE3", 0x03),
];

static MODES_HOLD_TIME: &[CustomizeMode] = &[
    mode_wo("off", "Off", 0x00),
    mode_wo("0.5s", "0.5 sec", 0x01),
    mode_wo("1.5s", "1.5 sec", 0x02),
];

static MODES_HEADLIGHT_WASHER: &[CustomizeMode] = &[
    mode_wo("off", "Off", 0x20),
    mode_wo("15", "Every 15 washes", 0x25),
    mode_wo("115", "Every 115 washes", 0x2F),
];

static MODES_HVAC_EVAP_ALT: &[CustomizeMode] = &[
    mode_wo("initial", "Initial Setting", 0x00),
    mode_wo("low", "Low (Colder A/C)", 0x01),
    mode_wo("mid", "Mid", 0x02),
    mode_wo("high", "High (Eco)", 0x03),
];

static MODES_SONAR_DISTANCE_REV: &[CustomizeMode] = &[
    mode_wo("farther", "Farther", 0x03),
    mode_wo("far", "Far", 0x02),
    mode_wo("normal", "Normal", 0x01),
    mode_wo("near", "Near", 0x00),
];

static MODES_ROOM_LAMP_BATT_SAVER: &[CustomizeMode] =
    &[mode("on", "On", 0x01, 0x00), mode("off", "Off", 0x00, 0x01)];

static MODES_AUTO_LIGHT_LOGIC: &[CustomizeMode] = &[
    mode("mode1", "MODE1", 0x00, 0x00),
    mode("mode2", "MODE2", 0x02, 0x04),
    mode("mode3", "MODE3", 0x04, 0x01),
    mode("mode4", "MODE4", 0x01, 0x02),
    mode("mode5", "MODE5", 0x03, 0x06),
    mode("mode6", "MODE6", 0x05, 0x07),
];

static MODES_HEADLIGHT_TIMER: &[CustomizeMode] = &[
    mode("mode1", "MODE1 (Short)", 0x0A, 0x00),
    mode("mode2", "MODE2 (Long)", 0x1E, 0x01),
];

static MODES_PW_DOWN_WO: &[CustomizeMode] = &[
    mode_wo("mode1", "MODE1", 0x00),
    mode_wo("mode2", "MODE2", 0x01),
    mode_wo("mode3", "MODE3", 0x02),
];

static MODES_WELCOME_LIGHT: &[CustomizeMode] =
    &[mode_wo("off", "Off", 0x01), mode_wo("on", "On", 0x03)];

static MODES_AVM_MIRROR: &[CustomizeMode] =
    &[mode_wo("off", "Off", 0x01), mode_wo("on", "On", 0x02)];

static MODES_DRL: &[CustomizeMode] = &[mode_wo("off", "Off", 0x0F), mode_wo("on", "On", 0x07)];

static MODES_OFF0_ON1_WO: &[CustomizeMode] =
    &[mode_wo("off", "Off", 0x00), mode_wo("on", "On", 0x01)];

static MODES_MODES6_WO: &[CustomizeMode] = &[
    mode_wo("mode1", "MODE1", 0x00),
    mode_wo("mode2", "MODE2", 0x01),
    mode_wo("mode3", "MODE3", 0x02),
    mode_wo("mode4", "MODE4", 0x03),
    mode_wo("mode5", "MODE5", 0x04),
    mode_wo("mode6", "MODE6", 0x05),
];

static MODES_MODES4_WO: &[CustomizeMode] = &[
    mode_wo("mode1", "MODE1", 0x00),
    mode_wo("mode2", "MODE2", 0x01),
    mode_wo("mode3", "MODE3", 0x02),
    mode_wo("mode4", "MODE4", 0x03),
];

static MODES_HVAC_EVAP: &[CustomizeMode] = &[
    mode_wo("initial", "Initial Setting", 0x02),
    mode_wo("low", "Low (Colder A/C)", 0x01),
    mode_wo("middle", "Middle", 0x03),
    mode_wo("high", "High (Eco)", 0x00),
];

static MODES_HVAC_AIRFLOW: &[CustomizeMode] = &[
    mode_wo("allow", "Permission", 0x00),
    mode_wo("inhibit", "Prohibition", 0x01),
];

static MODES_SONAR_DISTANCE: &[CustomizeMode] = &[
    mode_wo("farther", "Farther", 0x00),
    mode_wo("far", "Far", 0x01),
    mode_wo("normal", "Normal", 0x02),
    mode_wo("near", "Near", 0x03),
];

static MODES_SONAR_VOLUME: &[CustomizeMode] = &[
    mode_wo("high", "VOL_HI", 0x00),
    mode_wo("low", "VOL_LOW", 0x01),
];

static MODES_AVM_MOD: &[CustomizeMode] =
    &[mode("on", "On", 0x01, 0x01), mode("off", "Off", 0x00, 0x00)];

static MODES_AVM_LANG: &[CustomizeMode] = &[
    mode_wo("en", "English", 0x01),
    mode_wo("es", "Spanish", 0x02),
    mode_wo("fr", "French", 0x03),
    mode_wo("de", "German", 0x05),
    mode_wo("it", "Italian", 0x06),
    mode_wo("ru", "Russian", 0x08),
    mode_wo("ja", "Japanese", 0x09),
    mode_wo("zh1", "Chinese (Simplified)", 0x0A),
    mode_wo("zh2", "Chinese (Traditional)", 0x0B),
];

static MODES_VSP_VOLUME: &[CustomizeMode] = &[
    mode("default", "Default (0 dB)", 0x10, 0x10),
    mode("+1db", "+1 dB", 0x11, 0x11),
    mode("+2db", "+2 dB", 0x12, 0x12),
    mode("+3db", "+3 dB", 0x13, 0x13),
];

static MODES_VSP_ON: &[CustomizeMode] = &[mode_wo("on", "VSP ON", 0x00)];

const fn ze1_bcm(
    category: &'static str,
    key: &'static str,
    label: &'static str,
    write_lid: u8,
    read: Option<KwpBitfieldRead>,
    modes: &'static [CustomizeMode],
) -> ComfortSettingSpec {
    ComfortSettingSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "BCM",
        tx_id: 0x745,
        rx_id: 0x765,
        ext_addr: None,
        session_subfunction: 0xC0,
        write_style: ComfortWriteStyle::SingleByte,
        category,
        key,
        label,
        write_lid,
        extra_write_lids: &[],
        commit_pdu: None,
        read,
        modes,
    }
}

const fn ze1_hvac(
    key: &'static str,
    label: &'static str,
    write_lid: u8,
    modes: &'static [CustomizeMode],
) -> ComfortSettingSpec {
    ComfortSettingSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "HVAC",
        tx_id: 0x744,
        rx_id: 0x764,
        ext_addr: None,
        session_subfunction: 0xC0,
        write_style: ComfortWriteStyle::SingleByte,
        category: "hvac",
        key,
        label,
        write_lid,
        extra_write_lids: &[],
        commit_pdu: None,
        read: None,
        modes,
    }
}

const fn ze1_sonar(
    key: &'static str,
    label: &'static str,
    write_lid: u8,
    modes: &'static [CustomizeMode],
) -> ComfortSettingSpec {
    ComfortSettingSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "SONAR_C",
        tx_id: 0x75D,
        rx_id: 0x77D,
        ext_addr: None,
        session_subfunction: 0xC0,
        write_style: ComfortWriteStyle::SingleByte,
        category: "sonar",
        key,
        label,
        write_lid,
        extra_write_lids: &[],
        commit_pdu: Some([0x3B, 0x01, 0x01]),
        read: None,
        modes,
    }
}

const fn ze1_avm(
    category: &'static str,
    key: &'static str,
    label: &'static str,
    write_lid: u8,
    modes: &'static [CustomizeMode],
) -> ComfortSettingSpec {
    ComfortSettingSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "AVM",
        tx_id: 0x7B7,
        rx_id: 0x7BA,
        ext_addr: None,
        session_subfunction: 0xC0,
        write_style: ComfortWriteStyle::SingleByte,
        category,
        key,
        label,
        write_lid,
        extra_write_lids: &[],
        commit_pdu: None,
        read: None,
        modes,
    }
}

// === Mode tables & helpers for Toyota Prius+ (ZVW40, KWP 0xA8 0x03 / 0x21 / 0x3B) ===

static MODES_OFF0_ON1: &[CustomizeMode] =
    &[mode("off", "Off", 0x00, 0x00), mode("on", "On", 0x01, 0x01)];

static MODES_PRIUS_REVERSE_BEEP: &[CustomizeMode] = &[
    mode("continuous", "Continuous Beep", 0x00, 0x00),
    mode("single", "Single Beep", 0x01, 0x01),
];

static MODES_PRIUS_ODO_TIMER: &[CustomizeMode] = &[
    mode("30s", "30 seconds", 0x00, 0x00),
    mode("1m", "1 minute", 0x01, 0x01),
    mode("10m", "10 minutes", 0x02, 0x02),
    mode("off", "Off", 0x03, 0x03),
];

static MODES_PRIUS_KEY_REMINDER_SPEED: &[CustomizeMode] = &[
    mode("medium", "Medium", 0x00, 0x00),
    mode("slow", "Slow", 0x01, 0x01),
    mode("fast", "Fast", 0x02, 0x02),
];

static MODES_PRIUS_INTERIOR_LIGHT_TIMER: &[CustomizeMode] = &[
    mode("15s", "15 seconds", 0x00, 0x00),
    mode("7.5s", "7.5 seconds", 0x01, 0x01),
    mode("30s", "30 seconds", 0x02, 0x02),
];

static MODES_PRIUS_RELOCK_TIMER: &[CustomizeMode] = &[
    mode("30s", "30 seconds", 0x00, 0x00),
    mode("60s", "60 seconds", 0x01, 0x01),
    mode("120s", "120 seconds", 0x02, 0x02),
];

static MODES_PRIUS_START_ZONE: &[CustomizeMode] = &[
    mode("front", "Front Seats Only", 0x00, 0x00),
    mode("anywhere", "Anywhere Inside Cabin", 0x01, 0x01),
];

static MODES_PRIUS_SMART_RELOCK_DELAY: &[CustomizeMode] = &[
    mode("0.5s", "0.5 seconds", 0x00, 0x00),
    mode("1.5s", "1.5 seconds", 0x01, 0x01),
    mode("2.5s", "2.5 seconds", 0x02, 0x02),
    mode("5s", "5 seconds", 0x03, 0x03),
];

static MODES_PRIUS_TEMP_OFFSET: &[CustomizeMode] = &[
    mode("-3c", "-3 C", 0x01, 0x01),
    mode("-2c", "-2 C", 0x02, 0x02),
    mode("-1c", "-1 C", 0x04, 0x04),
    mode("0c", "0 C (Normal)", 0x08, 0x08),
    mode("+1c", "+1 C", 0x10, 0x10),
    mode("+2c", "+2 C", 0x20, 0x20),
    mode("+3c", "+3 C", 0x40, 0x40),
];

static MODES_PRIUS_FAN_RAMP: &[CustomizeMode] = &[
    mode("slow", "Slow", 0x01, 0x01),
    mode("normal", "Normal", 0x02, 0x02),
    mode("fast", "Fast", 0x04, 0x04),
];

#[allow(clippy::too_many_arguments)]
const fn prius_a8(
    ecu_name: &'static str,
    tx_id: u16,
    rx_id: u16,
    ext_addr: Option<u8>,
    category: &'static str,
    key: &'static str,
    label: &'static str,
    lid: u8,
    spec_byte_offset: u8,
    bit_shift: u8,
    bit_mask: u8,
    modes: &'static [CustomizeMode],
) -> ComfortSettingSpec {
    ComfortSettingSpec {
        vehicle: GarageVehicle::PriusPlus,
        ecu_name,
        tx_id,
        rx_id,
        ext_addr,
        session_subfunction: 0x00,
        write_style: ComfortWriteStyle::ToyotaA8Rmw,
        category,
        key,
        label,
        write_lid: lid,
        extra_write_lids: &[],
        commit_pdu: None,
        read: Some(KwpBitfieldRead {
            read_lid: lid,
            data_offset: spec_byte_offset,
            bit_shift,
            bit_mask,
        }),
        modes,
    }
}

/// Verified comfort customization catalog (Nissan Leaf ZE1 BCM KWP2000 `21 01` / `3B`).
pub static COMFORT_SETTINGS: &[ComfortSettingSpec] = &[
    // === LOCKS ===
    ze1_bcm(
        "locks",
        "selective-unlock",
        "Selective Driver-Door Unlock (Door Lock-Unlock Set)",
        0x02,
        Some(bcm_rd(2, 7, 0x01)),
        MODES_SELECTIVE_UNLOCK,
    ),
    ze1_bcm(
        "locks",
        "auto-lock-mode",
        "Automatic Door Lock / Unlock Master",
        0x6E,
        Some(bcm_rd(43, 1, 0x07)),
        MODES_AUTO_LOCK_MASTER,
    ),
    ze1_bcm(
        "locks",
        "auto-lock-trigger",
        "Automatic Door Lock Trigger (Speed vs Park)",
        0x62,
        Some(bcm_rd(43, 0, 0x01)),
        MODES_AUTO_LOCK_TRIGGER,
    ),
    ze1_bcm(
        "locks",
        "auto-unlock-select",
        "Automatic Door Unlock Mode Select",
        0x63,
        Some(bcm_rd(36, 1, 0x07)),
        MODES_AUTO_UNLOCK_SELECT,
    ),
    ze1_bcm(
        "locks",
        "auto-relock-timer",
        "Auto Re-Lock Timer (When Door Not Opened)",
        0x36,
        Some(bcm_rd(23, 0, 0xFF)),
        MODES_AUTO_RELOCK_TIMER,
    ),
    ze1_bcm(
        "locks",
        "anti-lockout",
        "Anti-Lockout Protection",
        0x4D,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "locks",
        "trunk-open-set",
        "Trunk / Hatch Open Mode",
        0x35,
        Some(bcm_rd(10, 4, 0x03)),
        MODES_3,
    ),
    ze1_bcm(
        "locks",
        "security-alarm",
        "Vehicle Security Alarm",
        0x21,
        Some(bcm_rd(7, 2, 0x01)),
        MODES_ON0_OFF1,
    ),
    // === BEEPS & ANSWER-BACK ===
    ze1_bcm(
        "beeps",
        "ikey-out-beep",
        "I-Key Taken Out of Car Warning Alarm",
        0x31,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "beeps",
        "req-lock-beep",
        "Door-Handle Request Switch Lock Beep",
        0x51,
        None,
        MODES_REQ_SW_LOCK_BEEP,
    ),
    ze1_bcm(
        "beeps",
        "req-unlock-beep",
        "Door-Handle Request Switch Unlock Beep",
        0x53,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "beeps",
        "remote-lock-beep",
        "Remote Key Lock Horn/Buzzer Answer-Back",
        0x07,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "beeps",
        "horn-chirp",
        "Horn Chirp Answer-Back",
        0x2A,
        Some(bcm_rd(8, 4, 0x01)),
        MODES_ON0_OFF1,
    ),
    ze1_bcm(
        "beeps",
        "multi-answer-back",
        "Multiple Answer-Back Mode (Buzzer + Hazard)",
        0x2B,
        Some(bcm_rd(8, 1, 0x07)),
        MODES_6,
    ),
    ze1_bcm(
        "beeps",
        "trunk-buzzer",
        "Hands-Free Trunk/Hatch Answer Buzzer",
        0x1C,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "beeps",
        "siren-mode",
        "Security Siren Mode",
        0x05,
        Some(bcm_rd(26, 2, 0x07)),
        MODES_6,
    ),
    ze1_bcm(
        "beeps",
        "panic-alarm",
        "Panic Alarm Mode",
        0x30,
        Some(bcm_rd(9, 2, 0x03)),
        MODES_3,
    ),
    // === WIPERS & RAIN SENSOR ===
    ze1_bcm(
        "wipers",
        "wiper-speed",
        "Speed-Dependent Intermittent Wiper",
        0x47,
        Some(bcm_rd(15, 6, 0x01)),
        MODES_ON0_OFF1,
    ),
    ze1_bcm(
        "wipers",
        "rain-sensor",
        "Rain-Sensing Wiper Function",
        0x48,
        Some(bcm_rd(22, 4, 0x01)),
        MODES_RAIN_SENSOR,
    ),
    ze1_bcm(
        "wipers",
        "drop-wipe",
        "Drop Wipe (Extra Drip Wipe After Washer)",
        0x14,
        Some(bcm_rd(22, 0, 0x03)),
        MODES_4,
    ),
    ze1_bcm(
        "wipers",
        "rear-wiper-reverse",
        "Rear Wiper Automatic Wipe in Reverse",
        0x4A,
        Some(bcm_rd(18, 7, 0x01)),
        MODES_ON0_OFF1,
    ),
    // === LIGHTS & INTERIOR ===
    ze1_bcm(
        "lights",
        "auto-light-sensitivity",
        "Auto-Headlight Dusk Sensitivity (Custom A/Light)",
        0x37,
        Some(bcm_rd(10, 2, 0x03)),
        MODES_4,
    ),
    ze1_bcm(
        "lights",
        "auto-light-logic",
        "Auto-Headlight Logic (Incl. Wiper-Linked)",
        0x3B,
        Some(bcm_rd(36, 5, 0x07)),
        MODES_AUTO_LIGHT_LOGIC,
    ),
    ze1_bcm(
        "lights",
        "headlight-timer",
        "Headlight Off-Delay / Follow-Me-Home Timer",
        0x43,
        Some(bcm_rd(14, 0, 0xFF)),
        MODES_HEADLIGHT_TIMER,
    ),
    ze1_bcm(
        "lights",
        "illumination-delay",
        "Interior Illumination Delay",
        0x39,
        Some(bcm_rd(11, 5, 0x07)),
        MODES_8,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-timer",
        "Room Lamp Timer Mode",
        0x11,
        Some(bcm_rd(2, 1, 0x03)),
        MODES_4,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-unlock-link",
        "Room Lamp On When Doors Unlocked",
        0x10,
        Some(bcm_rd(2, 3, 0x01)),
        MODES_ON0_OFF1,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-on-time",
        "Room Lamp Fade-On Time",
        0x16,
        Some(bcm_rd(4, 5, 0x07)),
        MODES_7,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-off-time",
        "Room Lamp Fade-Off Time",
        0x17,
        Some(bcm_rd(4, 2, 0x07)),
        MODES_7,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-logic",
        "Room Lamp Timer Logic",
        0x18,
        Some(bcm_rd(4, 1, 0x01)),
        MODES_2,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-battery-saver",
        "Room Lamp Battery Saver",
        0x13,
        Some(bcm_rd(2, 0, 0x01)),
        MODES_ROOM_LAMP_BATT_SAVER,
    ),
    ze1_bcm(
        "lights",
        "battery-saver",
        "Exterior Lamp Battery Saver",
        0x38,
        Some(bcm_rd(10, 1, 0x01)),
        MODES_ON0_OFF1,
    ),
    ze1_bcm(
        "lights",
        "hazard-answer-back",
        "Hazard Lamp Answer-Back Mode",
        0x2E,
        Some(bcm_rd(9, 6, 0x03)),
        MODES_4,
    ),
    ze1_bcm(
        "lights",
        "keyless-hazard",
        "Keyless / Request-Switch Hazard Answer-Back",
        0x50,
        None,
        MODES_HAZARD_ANSWER,
    ),
    ze1_bcm(
        "lights",
        "welcome-light",
        "Welcome Light Operation",
        0x79,
        None,
        MODES_WELCOME_LIGHT,
    ),
    ze1_bcm(
        "lights",
        "fog-lamp-override",
        "Fog Lamp Override",
        0x0F,
        Some(bcm_rd(35, 7, 0x01)),
        MODES_ON0_OFF1,
    ),
    // === WINDOWS, MIRRORS & DEFROST ===
    ze1_bcm(
        "windows",
        "retained-power",
        "Retained Power Window Timer After IG OFF",
        0x27,
        Some(bcm_rd(8, 5, 0x03)),
        MODES_3,
    ),
    ze1_bcm(
        "windows",
        "remote-window-down",
        "Remote Key Power Window Down Mode",
        0x32,
        None,
        MODES_PW_DOWN_WO,
    ),
    // === EXTRA BCM WORK-SUPPORT LIDS (Mined from Nissan V33.70 Service.bin) ===
    ze1_bcm(
        "beeps",
        "answer-horn",
        "Remote Key Lock Answer Horn (Live-Verified BCM 21 01[6].bit7)",
        0x08,
        Some(bcm_rd(6, 7, 0x01)),
        MODES_ON0_OFF1,
    ),
    ze1_bcm(
        "mirrors",
        "auto-fold-mirror",
        "Retractable / Auto-Folding Side Mirrors",
        0x61,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-seconds",
        "Interior Room Lamp Exact Off-Timer (10s/15s/30s/60s)",
        0x15,
        None,
        MODES_ROOM_LAMP_SECONDS,
    ),
    ze1_bcm(
        "lights",
        "hazard-response-alt",
        "Hazard Warning Light Answer-Back (Alt LID 3B 09)",
        0x09,
        None,
        MODES_HAZARD_ANSWER,
    ),
    ze1_bcm(
        "beeps",
        "lock-buzzer-alt",
        "Door Lock Buzzer Answer-Back (Alt LID 3B 0A)",
        0x0A,
        None,
        MODES_LOCK_BUZZER_ALT,
    ),
    ze1_bcm(
        "beeps",
        "unlock-answer-alt",
        "Door Unlock Answer-Back (Alt LID 3B 0B)",
        0x0B,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "locks",
        "relock-timer-alt",
        "I-Key Auto Re-Lock Timer (Alt LID 3B 0C)",
        0x0C,
        None,
        MODES_RELOCK_ALT,
    ),
    ze1_bcm(
        "beeps",
        "panic-hold-time",
        "Panic / Emergency Alarm Press Duration",
        0x0D,
        None,
        MODES_PW_DOWN_WO,
    ),
    ze1_bcm(
        "locks",
        "lock-hold-time",
        "Door / Hatch Switch Press Duration",
        0x0E,
        None,
        MODES_HOLD_TIME,
    ),
    ze1_bcm(
        "locks",
        "ikey-door-lock",
        "Smart Key Door Lock Function Enable",
        0x12,
        None,
        MODES_ON0_OFF1_WO,
    ),
    ze1_bcm(
        "locks",
        "auto-lock-alt",
        "Automatic Door Lock Setting (Alt LID 3B 2F)",
        0x2F,
        None,
        MODES_PW_DOWN_WO,
    ),
    ze1_bcm(
        "lights",
        "headlight-washer",
        "Automatic Headlight Washer Interval",
        0x03,
        None,
        MODES_HEADLIGHT_WASHER,
    ),
    ze1_bcm(
        "beeps",
        "alarm-mode",
        "Alarm Mode Select",
        0x5A,
        None,
        MODES_MODES6_WO,
    ),
    ze1_bcm(
        "lights",
        "drl-setting",
        "Daytime Running Lights (DRL)",
        0x3F,
        None,
        MODES_DRL,
    ),
    ze1_bcm(
        "lights",
        "room-lamp-ig-off",
        "Room Lamp On When Ignition Turned Off",
        0x1B,
        None,
        MODES_ON0_OFF1_WO,
    ),
    // === HVAC (0x744 -> 0x764, KWP2000 3B) ===
    ze1_bcm(
        "hvac",
        "rear-defrost-timer",
        "Rear Window Defogger Auto-Off Timer",
        0x54,
        Some(bcm_rd(17, 4, 0x01)),
        MODES_ON0_OFF1,
    ),
    ze1_hvac(
        "hvac-rec-memory",
        "Remember Recirculation (REC) Across Power Cycles",
        0x02,
        MODES_OFF0_ON1_WO,
    ),
    ze1_hvac(
        "hvac-fre-memory",
        "Remember Fresh Air (FRE) Across Power Cycles",
        0x03,
        MODES_OFF0_ON1_WO,
    ),
    ze1_hvac(
        "hvac-foot-defrost-split",
        "Foot / Defroster Air Discharge Split (Blow Set)",
        0x04,
        MODES_MODES4_WO,
    ),
    ze1_hvac(
        "hvac-def-compressor",
        "Compressor Operation in DEF / Remote Climate Mode",
        0x0A,
        MODES_OFF0_ON1_WO,
    ),
    ze1_hvac(
        "hvac-evap-temp-limit",
        "Target Evaporator Temperature Upper Limit",
        0x12,
        MODES_HVAC_EVAP,
    ),
    ze1_hvac(
        "hvac-evap-temp-alt",
        "Target Evaporator Temperature Upper Limit (Alt LID 3B 4E)",
        0x4E,
        MODES_HVAC_EVAP_ALT,
    ),
    ze1_hvac(
        "hvac-airflow-down",
        "Airflow Reduction Control",
        0x15,
        MODES_HVAC_AIRFLOW,
    ),
    // === SONAR_C (0x75D -> 0x77D, KWP2000 3B + 3B 01 01 commit) ===
    ze1_sonar(
        "sonar-distance",
        "Parking Sensor Detection Distance",
        0x02,
        MODES_SONAR_DISTANCE,
    ),
    ze1_sonar(
        "sonar-front-distance",
        "Front / Corner Parking Sensor Distance",
        0x05,
        MODES_SONAR_DISTANCE,
    ),
    ze1_sonar(
        "sonar-rear-distance",
        "Rear / Center Parking Sensor Distance",
        0x06,
        MODES_SONAR_DISTANCE_REV,
    ),
    ze1_sonar(
        "sonar-volume",
        "Parking Sensor Buzzer Volume",
        0x03,
        MODES_SONAR_VOLUME,
    ),
    ze1_sonar(
        "sonar-trailer-mode",
        "Trailer / Bike-Rack Rear Sensor Mute Mode",
        0x04,
        MODES_OFF0_ON1_WO,
    ),
    // === AVM (0x7B7 -> 0x7BA, 360 Camera & Mirrors, KWP2000 3B) ===
    ComfortSettingSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "AVM",
        tx_id: 0x7B7,
        rx_id: 0x7BA,
        ext_addr: None,
        session_subfunction: 0xC0,
        write_style: ComfortWriteStyle::SingleByte,
        category: "avm",
        key: "avm-mod",
        label: "Moving Object Detection (MOD)",
        write_lid: 0x1A,
        extra_write_lids: &[],
        commit_pdu: None,
        read: Some(KwpBitfieldRead {
            read_lid: 0x1A,
            data_offset: 0,
            bit_shift: 0,
            bit_mask: 0xFF,
        }),
        modes: MODES_AVM_MOD,
    },
    ze1_avm(
        "avm",
        "avm-sonar-popup",
        "360 Camera Pop-Up When Parking Sonar Triggers",
        0x0F,
        MODES_AVM_MIRROR,
    ),
    ze1_avm(
        "avm",
        "avm-predictive-lines",
        "Predictive Course Guideline Display",
        0x08,
        MODES_AVM_MIRROR,
    ),
    ze1_avm(
        "mirrors",
        "avm-fold-mirror-cfg",
        "AVM Auto-Folding Door Mirror Camera Config",
        0x0E,
        MODES_AVM_MIRROR,
    ),
    ze1_avm(
        "avm",
        "avm-warning-lang",
        "360 Camera Warning Message Language",
        0x07,
        MODES_AVM_LANG,
    ),
    // === VSP (0x73F -> 0x761, Pedestrian Sound Volume, KWP2000 21 04 / 3B) ===
    ComfortSettingSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "VSP",
        tx_id: 0x73F,
        rx_id: 0x761,
        ext_addr: None,
        session_subfunction: 0xC0,
        write_style: ComfortWriteStyle::SingleByte,
        category: "sound",
        key: "vsp-volume",
        label: "VSP Pedestrian Sound Volume (Default..+3dB)",
        write_lid: 0x08,
        extra_write_lids: &[0x02, 0x03],
        commit_pdu: None,
        read: Some(KwpBitfieldRead {
            read_lid: 0x04,
            data_offset: 0,
            bit_shift: 0,
            bit_mask: 0xFF,
        }),
        modes: MODES_VSP_VOLUME,
    },
    ComfortSettingSpec {
        vehicle: GarageVehicle::LeafZe1,
        ecu_name: "VSP",
        tx_id: 0x73F,
        rx_id: 0x761,
        ext_addr: None,
        session_subfunction: 0xC0,
        write_style: ComfortWriteStyle::SingleByte,
        category: "sound",
        key: "vsp-on",
        label: "Re-Enable VSP Pedestrian Sound",
        write_lid: 0x0A,
        extra_write_lids: &[],
        commit_pdu: None,
        read: None,
        modes: MODES_VSP_ON,
    },
    // =========================================================================
    // Toyota Prius+ / Prius V (ZVW40, KWP-over-CAN A8 03 / 21 / 3B)
    // Hardware-verified on 2014 EU ZVW40 Li-Ion across METER, AC, MAIN_BODY, SMART_KEY.
    // =========================================================================
    // --- Combination Meter (0x7C0 -> 0x7C8) ---
    prius_a8(
        "METER",
        0x7C0,
        0x7C8,
        None,
        "beeps",
        "driver-seatbelt-beep",
        "Driver Seatbelt Warning Buzzer",
        0xA7,
        0,
        7,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "METER",
        0x7C0,
        0x7C8,
        None,
        "beeps",
        "passenger-seatbelt-beep",
        "Front Passenger Seatbelt Warning Buzzer",
        0xA7,
        0,
        6,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "METER",
        0x7C0,
        0x7C8,
        None,
        "beeps",
        "rear-seatbelt-beep",
        "Rear Passengers Seatbelt Warning Buzzer",
        0xA7,
        0,
        5,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "METER",
        0x7C0,
        0x7C8,
        None,
        "beeps",
        "reverse-beep",
        "Reverse Gear Beep (Single vs Continuous)",
        0xAC,
        0,
        6,
        0x03,
        MODES_PRIUS_REVERSE_BEEP,
    ),
    prius_a8(
        "METER",
        0x7C0,
        0x7C8,
        None,
        "display",
        "odo-off-timer",
        "Odometer Display Duration After Ignition Off",
        0xAE,
        0,
        6,
        0x03,
        MODES_PRIUS_ODO_TIMER,
    ),
    prius_a8(
        "METER",
        0x7C0,
        0x7C8,
        None,
        "beeps",
        "headlight-reminder-beep",
        "Headlights Left On Warning Buzzer",
        0xA1,
        0,
        3,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "METER",
        0x7C0,
        0x7C8,
        None,
        "beeps",
        "key-reminder-speed",
        "Key-In-Ignition Warning Chime Speed",
        0xA1,
        0,
        4,
        0x03,
        MODES_PRIUS_KEY_REMINDER_SPEED,
    ),
    // --- Main Body (0x750:40 -> 0x758:40, Extended ISO-TP) ---
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "lights",
        "interior-light-timer",
        "Interior Dome Light Fade-Out Timer",
        0x12,
        0,
        6,
        0x03,
        MODES_PRIUS_INTERIOR_LIGHT_TIMER,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "lights",
        "interior-light-ig-off",
        "Interior Lights On After Ignition Off",
        0x12,
        0,
        5,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "lights",
        "interior-light-unlock",
        "Interior Lights On When Doors Unlocked",
        0x12,
        0,
        4,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "lights",
        "interior-light-approach",
        "Interior Lights On Smart Key Approach",
        0x12,
        0,
        3,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "lights",
        "console-light-dim-dr",
        "Dim Door Handle & Console Lights in D/R",
        0x12,
        1,
        6,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "lights",
        "footwell-light",
        "Interior Footwell Illumination",
        0x12,
        1,
        5,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "locks",
        "wireless-door-lock",
        "Wireless Remote Key Door Locking",
        0x14,
        0,
        7,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "lights",
        "lock-hazard-blink",
        "Hazard Turn-Signal Blink On Lock/Unlock",
        0x14,
        0,
        3,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "beeps",
        "open-door-lock-beep",
        "Warning Beep When Locking With Open Door",
        0x14,
        0,
        1,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "MAIN_BODY",
        0x750,
        0x758,
        Some(0x40),
        "locks",
        "auto-relock-timer",
        "Auto Re-Lock Timer If No Door Opened",
        0x14,
        1,
        0,
        0x03,
        MODES_PRIUS_RELOCK_TIMER,
    ),
    // --- Smart Key (0x750:B5 -> 0x758:B5, Extended ISO-TP) ---
    prius_a8(
        "SMART_KEY",
        0x750,
        0x758,
        Some(0xB5),
        "locks",
        "smart-start-zone",
        "Smart Key Cabin Zone To Allow READY/Start",
        0x11,
        0,
        4,
        0x01,
        MODES_PRIUS_START_ZONE,
    ),
    prius_a8(
        "SMART_KEY",
        0x750,
        0x758,
        Some(0xB5),
        "locks",
        "smart-relock-delay",
        "Smart Key Door Handle Lock-to-Unlock Lockout",
        0x11,
        0,
        2,
        0x03,
        MODES_PRIUS_SMART_RELOCK_DELAY,
    ),
    prius_a8(
        "SMART_KEY",
        0x750,
        0x758,
        Some(0xB5),
        "locks",
        "smart-rear-glass",
        "Keyless Rear Glass / Hatch Release",
        0x11,
        1,
        4,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "SMART_KEY",
        0x750,
        0x758,
        Some(0xB5),
        "beeps",
        "key-low-battery-warn",
        "Smart Key Fob Low Battery Warning",
        0x12,
        1,
        7,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "SMART_KEY",
        0x750,
        0x758,
        Some(0xB5),
        "beeps",
        "key-left-in-car-beep",
        "Warning Beep When Key Left Inside Car",
        0x12,
        1,
        5,
        0x01,
        MODES_OFF0_ON1,
    ),
    prius_a8(
        "SMART_KEY",
        0x750,
        0x758,
        Some(0xB5),
        "beeps",
        "key-out-ig-on-beep",
        "Warning Beep When Key Taken Out While IG-ON",
        0x12,
        1,
        4,
        0x01,
        MODES_OFF0_ON1,
    ),
    // --- Climate Control / A/C (0x7C4 -> 0x7CC) ---
    prius_a8(
        "AC",
        0x7C4,
        0x7CC,
        None,
        "hvac",
        "ac-auto-recirc",
        "Auto Air Recirculation When A/C Turns On",
        0x81,
        0,
        7,
        0x01,
        MODES_ON0_OFF1,
    ),
    prius_a8(
        "AC",
        0x7C4,
        0x7CC,
        None,
        "hvac",
        "defrost-fan-boost",
        "Auto-Increase Blower Speed On Front Defroster",
        0x81,
        2,
        2,
        0x01,
        MODES_ON0_OFF1,
    ),
    prius_a8(
        "AC",
        0x7C4,
        0x7CC,
        None,
        "hvac",
        "ac-auto-footwell",
        "Open Footwell Airflow In AUTO Mode",
        0x81,
        2,
        0,
        0x01,
        MODES_ON0_OFF1,
    ),
    prius_a8(
        "AC",
        0x7C4,
        0x7CC,
        None,
        "hvac",
        "ac-eco-mode",
        "Climate Control ECO Mode",
        0x81,
        3,
        3,
        0x01,
        MODES_ON0_OFF1,
    ),
    prius_a8(
        "AC",
        0x7C4,
        0x7CC,
        None,
        "hvac",
        "cabin-temp-offset",
        "Cabin Temperature Dial Calibration (-3C..+3C)",
        0x82,
        0,
        1,
        0x7F,
        MODES_PRIUS_TEMP_OFFSET,
    ),
    prius_a8(
        "AC",
        0x7C4,
        0x7CC,
        None,
        "hvac",
        "ac-fan-ramp",
        "Blower Fan Ramp-Up Speed To Target",
        0x82,
        1,
        5,
        0x07,
        MODES_PRIUS_FAN_RAMP,
    ),
];

/// Iterate all verified comfort customization settings for a garage vehicle.
pub fn comfort_settings_for(
    vehicle: GarageVehicle,
) -> impl Iterator<Item = &'static ComfortSettingSpec> {
    COMFORT_SETTINGS
        .iter()
        .filter(move |s| s.vehicle == vehicle)
}

/// Look up a single comfort customization setting by vehicle and CLI key.
pub fn lookup_comfort_setting(
    vehicle: GarageVehicle,
    key: &str,
) -> Option<&'static ComfortSettingSpec> {
    comfort_settings_for(vehicle).find(|s| s.key.eq_ignore_ascii_case(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_ze1_comfort_catalog_decodes_and_roundtrips() {
        let mut body = [0u8; 96];
        // Synthetic 2019 ZE1-like defaults: selective unlock ON (byte 0 bit 7), auto-lock OFF, P-range
        body[0] = 0x80; // pdu[2]
        body[8] = 0x14; // pdu[10]: auto-light MODE2, battery saver On
        body[13] = 0xBF; // pdu[15]: wiper speed On (bit 6 = 0)
        body[41] = 0x81; // pdu[43]: auto-lock-mode Off (bits 3..1 = 0), trigger P Range (bit 0 = 1)

        let sel = lookup_comfort_setting(GarageVehicle::LeafZe1, "selective-unlock").unwrap();
        assert_eq!(sel.decode_mode(&body).unwrap().slug, "on");
        let off = sel.find_mode("off").unwrap();
        assert_eq!(sel.build_write_pdu(off), [0x3B, 0x02, 0x00]);
        assert!(sel.read.unwrap().apply(&mut body, off.read_val.unwrap()));
        assert_eq!(sel.decode_mode(&body).unwrap().slug, "off");

        let al = lookup_comfort_setting(GarageVehicle::LeafZe1, "auto-lock-mode").unwrap();
        assert_eq!(al.decode_mode(&body).unwrap().slug, "off");
        let both = al.find_mode("lock-unlock").unwrap();
        assert_eq!(al.build_write_pdu(both), [0x3B, 0x6E, 0x00]);
        assert!(al.read.unwrap().apply(&mut body, both.read_val.unwrap()));
        assert_eq!(al.decode_mode(&body).unwrap().slug, "lock-unlock");

        let light =
            lookup_comfort_setting(GarageVehicle::LeafZe1, "auto-light-sensitivity").unwrap();
        assert_eq!(light.decode_mode(&body).unwrap().slug, "mode2");
    }

    #[test]
    fn no_duplicate_keys_per_vehicle() {
        for (i, a) in COMFORT_SETTINGS.iter().enumerate() {
            for b in &COMFORT_SETTINGS[i + 1..] {
                if a.vehicle == b.vehicle {
                    assert_ne!(a.key, b.key, "duplicate customize key {}", a.key);
                }
            }
        }
    }

    #[test]
    fn toyota_a8_mask_expand_compress_and_prius_plus_roundtrip() {
        // Real 2014 ZVW40 AC 0x7C4 A8 03 mask for LID 0x81: 80 00 05 0C (byte 1 is 0x00!)
        let ac_a803 = [
            0xE8, 0x03, 0x81, 0x04, 0x80, 0x00, 0x05, 0x0C, 0x82, 0x04, 0xFE, 0xF8, 0x00, 0x00,
        ];
        let mask81 = find_toyota_a8_mask(&ac_a803, 0x81).unwrap();
        assert_eq!(mask81, &[0x80, 0x00, 0x05, 0x0C]);

        // Live wire 21 81 = 00 04 08 (3 bytes) expands to 00 00 04 08 (4 bytes)
        let mut expanded = [0u8; 8];
        let n = toyota_expand_for_a8_mask(&[0x00, 0x04, 0x08], mask81, &mut expanded).unwrap();
        assert_eq!(n, 4);
        assert_eq!(&expanded[..4], &[0x00, 0x00, 0x04, 0x08]);

        let recirc = lookup_comfort_setting(GarageVehicle::PriusPlus, "ac-auto-recirc").unwrap();
        let boost = lookup_comfort_setting(GarageVehicle::PriusPlus, "defrost-fan-boost").unwrap();
        let eco = lookup_comfort_setting(GarageVehicle::PriusPlus, "ac-eco-mode").unwrap();
        assert!(toyota_a8_supports_bitfield(mask81, &recirc.read.unwrap()));
        assert!(toyota_a8_supports_bitfield(mask81, &boost.read.unwrap()));
        assert!(toyota_a8_supports_bitfield(mask81, &eco.read.unwrap()));
        assert_eq!(recirc.decode_mode(&expanded[..4]).unwrap().slug, "on");
        assert_eq!(boost.decode_mode(&expanded[..4]).unwrap().slug, "off");
        assert_eq!(eco.decode_mode(&expanded[..4]).unwrap().slug, "off");

        // Turn auto-recirc OFF -> expanded becomes 80 00 04 08 -> compresses back to 80 04 08
        let off = recirc.find_mode("off").unwrap();
        assert!(
            recirc
                .read
                .unwrap()
                .apply(&mut expanded[..4], off.write_val)
        );
        assert_eq!(&expanded[..4], &[0x80, 0x00, 0x04, 0x08]);
        let mut wire = [0u8; 8];
        let wn = toyota_compress_for_a8_mask(&expanded[..4], mask81, &mut wire).unwrap();
        assert_eq!(&wire[..wn], &[0x80, 0x04, 0x08]);

        // Verify Main Body 750:40 21 12 (mask F8 60 00 00, wire 78 60 -> 15s -> 38 60 00 00)
        let mb_mask12 = [0xF8, 0x60, 0x00, 0x00];
        let n12 = toyota_expand_for_a8_mask(&[0x78, 0x60], &mb_mask12, &mut expanded).unwrap();
        assert_eq!(&expanded[..n12], &[0x78, 0x60, 0x00, 0x00]);
        let timer =
            lookup_comfort_setting(GarageVehicle::PriusPlus, "interior-light-timer").unwrap();
        assert_eq!(timer.decode_mode(&expanded[..n12]).unwrap().slug, "7.5s");
        let s15 = timer.find_mode("15s").unwrap();
        assert!(
            timer
                .read
                .unwrap()
                .apply(&mut expanded[..n12], s15.write_val)
        );
        assert_eq!(&expanded[..n12], &[0x38, 0x60, 0x00, 0x00]);

        // Verify Meter 7C0 21 A7 (60 -> passenger off -> 20)
        let mut a7 = [0x60u8];
        let drv = lookup_comfort_setting(GarageVehicle::PriusPlus, "driver-seatbelt-beep").unwrap();
        let pas =
            lookup_comfort_setting(GarageVehicle::PriusPlus, "passenger-seatbelt-beep").unwrap();
        let rear = lookup_comfort_setting(GarageVehicle::PriusPlus, "rear-seatbelt-beep").unwrap();
        assert_eq!(drv.decode_mode(&a7).unwrap().slug, "off");
        assert_eq!(pas.decode_mode(&a7).unwrap().slug, "on");
        assert_eq!(rear.decode_mode(&a7).unwrap().slug, "on");
        assert!(
            pas.read
                .unwrap()
                .apply(&mut a7, pas.find_mode("off").unwrap().write_val)
        );
        assert_eq!(a7, [0x20]);
    }
}
