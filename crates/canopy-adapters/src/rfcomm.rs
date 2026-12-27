//! Pure `#![no_std]` GSM 07.10 / Bluetooth RFCOMM multiplexer over L2CAP `PSM 0x0003`.
//!
//! Enables Classic BR/EDR Bluetooth ELM327 / OBD-II adapters to run directly over an L2CAP
//! `PSM 0x0003` datagram transport without requiring the kernel `CONFIG_BT_RFCOMM` module
//! (`BTPROTO_RFCOMM`), with full Parameter Negotiation (`PN`), credit-based flow control,
//! Modem Status Command (`MSC`), and FCS CRC-8 verification.

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};

// RFCOMM frame control bytes (P/F bit = 0x10).
pub const CTRL_SABM: u8 = 0x2F;
pub const CTRL_SABM_PF: u8 = 0x3F;
pub const CTRL_UA: u8 = 0x63;
pub const CTRL_UA_PF: u8 = 0x73;
pub const CTRL_DM: u8 = 0x0F;
pub const CTRL_DM_PF: u8 = 0x1F;
pub const CTRL_DISC: u8 = 0x43;
pub const CTRL_DISC_PF: u8 = 0x53;
pub const CTRL_UIH: u8 = 0xEF;
pub const CTRL_UIH_PF: u8 = 0xFF;

// Multiplexer Control Channel (DLCI 0) command / response type bytes.
pub const MCC_PN_CMD: u8 = 0x83;
pub const MCC_PN_RSP: u8 = 0x81;
pub const MCC_MSC_CMD: u8 = 0xE3;
pub const MCC_MSC_RSP: u8 = 0xE1;
pub const MCC_RPN_CMD: u8 = 0x93;
pub const MCC_RPN_RSP: u8 = 0x91;
pub const MCC_RLS_CMD: u8 = 0x53;
pub const MCC_RLS_RSP: u8 = 0x51;
pub const MCC_TEST_CMD: u8 = 0x23;
pub const MCC_TEST_RSP: u8 = 0x21;
pub const MCC_NSC_RSP: u8 = 0x11;

/// Default RFCOMM frame MTU when PN is not negotiated.
pub const DEFAULT_RFCOMM_MTU: u16 = 127;
/// Maximum RFCOMM frame MTU negotiated by this multiplexer.
pub const MAX_RFCOMM_MTU: u16 = 990;
/// Default initial credit grant per newly opened DLCI.
pub const DEFAULT_INITIAL_CREDITS: u8 = 7;
/// Replenish peer RX credits once this many UIH data frames have been consumed.
const CREDIT_REPLENISH_THRESHOLD: u32 = 4;
/// Maximum queued outbound frames per DLCI when waiting on peer credits.
const MAX_TX_QUEUE_PER_DLCI: usize = 64;

/// Convert a Responder server channel (`1..=30`) into its standard DLCI (`channel << 1`).
pub const fn server_channel_to_dlci(channel: u8) -> u8 {
    channel << 1
}

/// Extract the 5-bit RFCOMM channel number from a DLCI (`dlci >> 1`).
pub const fn dlci_to_channel(dlci: u8) -> u8 {
    dlci >> 1
}

/// GSM 07.10 / Bluetooth RFCOMM reversed CRC-8 FCS (`x^8 + x^2 + x + 1`, `0xE0`).
pub fn rfcomm_fcs(data: &[u8]) -> u8 {
    let mut crc = 0xFFu8;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xE0;
            } else {
                crc >>= 1;
            }
        }
    }
    0xFF - crc
}

/// Role of this multiplexer endpoint on the L2CAP `PSM 0x0003` connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxRole {
    /// Initiated L2CAP `PSM 0x0003` connection (e.g. OBD-II client).
    Initiator,
    /// Accepted L2CAP `PSM 0x0003` connection (e.g. OBD-II adapter server).
    Responder,
}

impl MuxRole {
    /// Address C/R bit for outgoing frames per RFCOMM v1.2 section 5.2.1.2.
    const fn addr_cr(self, is_command: bool) -> u8 {
        match (self, is_command) {
            (Self::Initiator, true) | (Self::Responder, false) => 0x02,
            (Self::Initiator, false) | (Self::Responder, true) => 0x00,
        }
    }
}

/// Decoded single RFCOMM frame over L2CAP `PSM 0x0003`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfcommFrame<'a> {
    pub dlci: u8,
    pub cr: bool,
    pub ctrl: u8,
    pub credits: Option<u8>,
    pub payload: &'a [u8],
}

/// Encode a zero-length RFCOMM control frame (`SABM`, `UA`, `DM`, `DISC`).
pub fn encode_ctrl(role: MuxRole, dlci: u8, ctrl: u8, is_command: bool) -> [u8; 4] {
    let addr = (dlci << 2) | role.addr_cr(is_command) | 0x01;
    let hdr = [addr, ctrl, 0x01]; // len=0, EA=1
    let fcs = rfcomm_fcs(&hdr);
    [hdr[0], hdr[1], hdr[2], fcs]
}

/// Encode an RFCOMM UIH frame with optional credit byte and 1- or 2-byte length.
pub fn encode_uih(role: MuxRole, dlci: u8, credits: Option<u8>, payload: &[u8]) -> Vec<u8> {
    let addr = (dlci << 2) | role.addr_cr(true) | 0x01;
    let ctrl = if credits.is_some() {
        CTRL_UIH_PF
    } else {
        CTRL_UIH
    };
    let len = payload.len().min(32_767);
    let mut out = Vec::with_capacity(len + 6);
    out.push(addr);
    out.push(ctrl);
    if len <= 127 {
        out.push(((len as u8) << 1) | 0x01);
    } else {
        out.push(((len as u8) << 1) & 0xFE);
        out.push((len >> 7) as u8);
    }
    if let Some(c) = credits {
        out.push(c);
    }
    out.extend_from_slice(&payload[..len]);
    // UIH FCS covers only address + control bytes (GSM 07.10 section 5.3.1).
    out.push(rfcomm_fcs(&[addr, ctrl]));
    out
}

/// Decode and FCS-verify one RFCOMM frame from an L2CAP `PSM 0x0003` packet.
pub fn decode_frame(pkt: &[u8], credit_flow: bool) -> Option<RfcommFrame<'_>> {
    if pkt.len() < 4 {
        return None;
    }
    let addr = pkt[0];
    let dlci = addr >> 2;
    let cr = (addr & 0x02) != 0;
    let ctrl = pkt[1];
    let (len, mut idx, hdr_len) = if (pkt[2] & 0x01) != 0 {
        ((pkt[2] >> 1) as usize, 3usize, 3usize)
    } else {
        if pkt.len() < 5 {
            return None;
        }
        (
            ((pkt[3] as usize) << 7) | ((pkt[2] >> 1) as usize),
            4usize,
            4usize,
        )
    };
    let is_uih = (ctrl & 0xEF) == CTRL_UIH;
    let credits = if is_uih && credit_flow && dlci != 0 && (ctrl & 0x10) != 0 {
        if idx >= pkt.len() - 1 {
            return None;
        }
        let c = pkt[idx];
        idx += 1;
        Some(c)
    } else {
        None
    };
    if idx + len + 1 > pkt.len() {
        return None;
    }
    let fcs = pkt[idx + len];
    let expected_fcs = if is_uih {
        rfcomm_fcs(&pkt[..2])
    } else {
        rfcomm_fcs(&pkt[..hdr_len])
    };
    if fcs != expected_fcs {
        return None;
    }
    Some(RfcommFrame {
        dlci,
        cr,
        ctrl,
        credits,
        payload: &pkt[idx..idx + len],
    })
}

/// Events emitted by [`L2capRfcommMultiplexer`] when processing L2CAP packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RfcommMuxEvent {
    MuxOpened,
    MuxClosed,
    ChannelOpened {
        dlci: u8,
        channel: u8,
        mtu: u16,
        credit_flow: bool,
    },
    ChannelRejected {
        dlci: u8,
        channel: u8,
    },
    ChannelClosed {
        dlci: u8,
        channel: u8,
    },
    Data {
        dlci: u8,
        channel: u8,
        payload: Vec<u8>,
    },
}

/// Observable per-DLCI flow-control statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DlciStats {
    pub dlci: u8,
    pub channel: u8,
    pub open: bool,
    pub mtu: u16,
    pub credit_flow: bool,
    pub tx_credits: u32,
    pub queued_tx_frames: usize,
    pub rx_frames: u64,
    pub tx_frames: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DlciPhase {
    Opening,
    Open,
    Closing,
}

#[derive(Clone, Debug)]
struct DlciState {
    dlci: u8,
    channel: u8,
    phase: DlciPhase,
    pending_client_sabm: bool,
    mtu: u16,
    credit_flow: bool,
    tx_credits: u32,
    rx_credits_remaining: u32,
    rx_since_grant: u32,
    tx_queue: VecDeque<Vec<u8>>,
    rx_frames: u64,
    tx_frames: u64,
}

impl DlciState {
    fn new(dlci: u8) -> Self {
        Self {
            dlci,
            channel: dlci_to_channel(dlci),
            phase: DlciPhase::Opening,
            pending_client_sabm: false,
            mtu: DEFAULT_RFCOMM_MTU,
            credit_flow: false,
            tx_credits: 0,
            rx_credits_remaining: 0,
            rx_since_grant: 0,
            tx_queue: VecDeque::new(),
            rx_frames: 0,
            tx_frames: 0,
        }
    }

    const fn is_open(&self) -> bool {
        matches!(self.phase, DlciPhase::Open)
    }
}

/// Multi-channel GSM 07.10 RFCOMM multiplexer sharing one L2CAP `PSM 0x0003` connection.
#[derive(Debug)]
pub struct L2capRfcommMultiplexer {
    role: MuxRole,
    mux_open: bool,
    allowed_channels: BTreeSet<u8>,
    dlcis: BTreeMap<u8, DlciState>,
    outgoing: VecDeque<Vec<u8>>,
}

impl L2capRfcommMultiplexer {
    /// Create a Responder (server) multiplexer accepting the given RFCOMM server channels.
    pub fn new_server(allowed_channels: &[u8]) -> Self {
        let mut set = BTreeSet::new();
        for &ch in allowed_channels {
            if (1..=30).contains(&ch) {
                set.insert(ch);
            }
        }
        Self {
            role: MuxRole::Responder,
            mux_open: false,
            allowed_channels: set,
            dlcis: BTreeMap::new(),
            outgoing: VecDeque::new(),
        }
    }

    /// Create a Responder (server) multiplexer accepting any valid RFCOMM channel (`1..=30`).
    pub fn new_server_any() -> Self {
        let mut set = BTreeSet::new();
        for ch in 1..=30u8 {
            set.insert(ch);
        }
        Self {
            role: MuxRole::Responder,
            mux_open: false,
            allowed_channels: set,
            dlcis: BTreeMap::new(),
            outgoing: VecDeque::new(),
        }
    }

    /// Create an Initiator (client) multiplexer for opening DLCIs over one L2CAP link.
    pub fn new_client() -> Self {
        Self {
            role: MuxRole::Initiator,
            mux_open: false,
            allowed_channels: BTreeSet::new(),
            dlcis: BTreeMap::new(),
            outgoing: VecDeque::new(),
        }
    }

    pub fn role(&self) -> MuxRole {
        self.role
    }

    pub fn is_mux_open(&self) -> bool {
        self.mux_open
    }

    pub fn allow_channel(&mut self, channel: u8) {
        if (1..=30).contains(&channel) {
            self.allowed_channels.insert(channel);
        }
    }

    pub fn disallow_channel(&mut self, channel: u8) {
        self.allowed_channels.remove(&channel);
    }

    pub fn open_dlcis(&self) -> Vec<u8> {
        self.dlcis
            .values()
            .filter(|s| s.is_open())
            .map(|s| s.dlci)
            .collect()
    }

    pub fn any_credit_flow(&self) -> bool {
        self.dlcis.values().any(|s| s.credit_flow)
    }

    pub fn dlci_stats(&self, dlci: u8) -> Option<DlciStats> {
        let s = self.dlcis.get(&dlci)?;
        Some(DlciStats {
            dlci: s.dlci,
            channel: s.channel,
            open: s.is_open(),
            mtu: s.mtu,
            credit_flow: s.credit_flow,
            tx_credits: s.tx_credits,
            queued_tx_frames: s.tx_queue.len(),
            rx_frames: s.rx_frames,
            tx_frames: s.tx_frames,
        })
    }

    pub fn has_outgoing(&self) -> bool {
        !self.outgoing.is_empty()
    }

    pub fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        self.outgoing.drain(..).collect()
    }

    /// Initiator: send `SABM` for `dlci` immediately when `PN` timed out or was ignored
    /// by a legacy adapter. No-op if `SABM` was already sent.
    pub fn send_channel_sabm(&mut self, dlci: u8) {
        if let Some(state) = self.dlcis.get_mut(&dlci)
            && state.pending_client_sabm
        {
            state.pending_client_sabm = false;
            self.outgoing
                .push_back(encode_ctrl(self.role, dlci, CTRL_SABM_PF, true).to_vec());
        }
    }

    /// Initiator: open the DLCI 0 multiplexer control channel (`SABM 0`).
    pub fn open_mux(&mut self) {
        self.outgoing
            .push_back(encode_ctrl(self.role, 0, CTRL_SABM_PF, true).to_vec());
    }

    /// Initiator: start Parameter Negotiation (`PN`) + `SABM` for `channel` (`dlci = channel << 1`)
    /// with credit-based flow control.
    pub fn open_channel(&mut self, channel: u8, mtu: u16, initial_credits: u8) -> u8 {
        let dlci = server_channel_to_dlci(channel);
        let eff_mtu = mtu.clamp(23, MAX_RFCOMM_MTU);
        let state = self
            .dlcis
            .entry(dlci)
            .or_insert_with(|| DlciState::new(dlci));
        state.phase = DlciPhase::Opening;
        state.mtu = eff_mtu;
        state.rx_credits_remaining = u32::from(initial_credits);
        state.rx_since_grant = 0;
        state.pending_client_sabm = true;

        let [mtu_lo, mtu_hi] = eff_mtu.to_le_bytes();
        let pn = [
            MCC_PN_CMD,
            0x11, // len = 8, EA = 1
            dlci,
            0xF0, // request credit-based flow control
            0x00, // priority
            0x00, // T1
            mtu_lo,
            mtu_hi,
            0x00, // N2
            initial_credits,
        ];
        self.outgoing.push_back(encode_uih(self.role, 0, None, &pn));
        dlci
    }

    /// Send application data on an open `dlci`, chunking to negotiated MTU and honoring
    /// per-DLCI credit-based flow control.
    pub fn send_data(&mut self, dlci: u8, data: &[u8]) -> Result<(), &'static str> {
        let state = self.dlcis.get_mut(&dlci).ok_or("rfcomm-dlci-unknown")?;
        if !state.is_open() {
            return Err("rfcomm-dlci-not-open");
        }
        let chunk_len = usize::from(state.mtu.clamp(23, MAX_RFCOMM_MTU));
        let needed_frames = data.len().div_ceil(chunk_len);
        if state.tx_queue.len().saturating_add(needed_frames) > MAX_TX_QUEUE_PER_DLCI {
            return Err("rfcomm-dlci-tx-queue-full");
        }
        for chunk in data.chunks(chunk_len) {
            state.tx_queue.push_back(chunk.to_vec());
        }
        self.flush_dlci_tx(dlci);
        Ok(())
    }

    /// Close a single `dlci` (`DISC`) without affecting other open DLCIs.
    pub fn close_channel(&mut self, dlci: u8) {
        if let Some(s) = self.dlcis.get_mut(&dlci) {
            s.phase = DlciPhase::Closing;
            s.pending_client_sabm = false;
            s.tx_queue.clear();
        }
        self.outgoing
            .push_back(encode_ctrl(self.role, dlci, CTRL_DISC_PF, true).to_vec());
    }

    /// Feed one incoming L2CAP `PSM 0x0003` packet into the multiplexer and return events.
    pub fn feed_l2cap_packet(&mut self, pkt: &[u8]) -> Vec<RfcommMuxEvent> {
        let mut events = Vec::new();
        if pkt.len() < 4 {
            return events;
        }
        let dlci_hint = pkt[0] >> 2;
        let credit_flow = self.dlcis.get(&dlci_hint).is_some_and(|s| s.credit_flow);
        let Some(frame) = decode_frame(pkt, credit_flow) else {
            return events;
        };
        let dlci = frame.dlci;
        let ctrl_base = frame.ctrl & 0xEF;

        match ctrl_base {
            CTRL_SABM => {
                if dlci == 0 {
                    self.mux_open = true;
                    self.outgoing
                        .push_back(encode_ctrl(self.role, 0, CTRL_UA_PF, false).to_vec());
                    events.push(RfcommMuxEvent::MuxOpened);
                } else {
                    let ch = dlci_to_channel(dlci);
                    if self.role == MuxRole::Responder && !self.allowed_channels.contains(&ch) {
                        self.outgoing
                            .push_back(encode_ctrl(self.role, dlci, CTRL_DM_PF, false).to_vec());
                        events.push(RfcommMuxEvent::ChannelRejected { dlci, channel: ch });
                    } else {
                        let (mtu, cf) = {
                            let state = self
                                .dlcis
                                .entry(dlci)
                                .or_insert_with(|| DlciState::new(dlci));
                            state.phase = DlciPhase::Open;
                            (state.mtu, state.credit_flow)
                        };
                        self.outgoing
                            .push_back(encode_ctrl(self.role, dlci, CTRL_UA_PF, false).to_vec());
                        let msc = [MCC_MSC_CMD, 0x05, (dlci << 2) | 0x03, 0x8D];
                        self.outgoing
                            .push_back(encode_uih(self.role, 0, None, &msc));
                        events.push(RfcommMuxEvent::ChannelOpened {
                            dlci,
                            channel: ch,
                            mtu,
                            credit_flow: cf,
                        });
                    }
                }
            }
            CTRL_UA => {
                if dlci == 0 {
                    if !self.mux_open {
                        self.mux_open = true;
                        events.push(RfcommMuxEvent::MuxOpened);
                    }
                } else if let Some(phase) = self.dlcis.get(&dlci).map(|s| s.phase) {
                    match phase {
                        DlciPhase::Opening => {
                            if let Some(state) = self.dlcis.get_mut(&dlci) {
                                state.phase = DlciPhase::Open;
                                state.pending_client_sabm = false;
                                let ch = state.channel;
                                let mtu = state.mtu;
                                let cf = state.credit_flow;
                                let msc = [MCC_MSC_CMD, 0x05, (dlci << 2) | 0x03, 0x8D];
                                self.outgoing
                                    .push_back(encode_uih(self.role, 0, None, &msc));
                                events.push(RfcommMuxEvent::ChannelOpened {
                                    dlci,
                                    channel: ch,
                                    mtu,
                                    credit_flow: cf,
                                });
                            }
                        }
                        DlciPhase::Closing => {
                            let ch = self
                                .dlcis
                                .remove(&dlci)
                                .map(|s| s.channel)
                                .unwrap_or_else(|| dlci_to_channel(dlci));
                            events.push(RfcommMuxEvent::ChannelClosed { dlci, channel: ch });
                        }
                        DlciPhase::Open => {}
                    }
                }
            }
            CTRL_DM => {
                if dlci == 0 {
                    self.mux_open = false;
                    self.dlcis.clear();
                    events.push(RfcommMuxEvent::MuxClosed);
                } else {
                    let ch = dlci_to_channel(dlci);
                    self.dlcis.remove(&dlci);
                    events.push(RfcommMuxEvent::ChannelRejected { dlci, channel: ch });
                }
            }
            CTRL_DISC => {
                self.outgoing
                    .push_back(encode_ctrl(self.role, dlci, CTRL_UA_PF, false).to_vec());
                if dlci == 0 {
                    self.mux_open = false;
                    let closed: Vec<(u8, u8)> = self
                        .dlcis
                        .values()
                        .filter(|s| s.is_open())
                        .map(|s| (s.dlci, s.channel))
                        .collect();
                    self.dlcis.clear();
                    for (d, c) in closed {
                        events.push(RfcommMuxEvent::ChannelClosed {
                            dlci: d,
                            channel: c,
                        });
                    }
                    events.push(RfcommMuxEvent::MuxClosed);
                } else {
                    let ch = dlci_to_channel(dlci);
                    self.dlcis.remove(&dlci);
                    events.push(RfcommMuxEvent::ChannelClosed { dlci, channel: ch });
                }
            }
            CTRL_UIH => {
                if dlci == 0 {
                    self.handle_mcc(frame.payload);
                } else {
                    let payload = frame.payload.to_vec();
                    let credits = frame.credits;
                    let mut should_grant_credits: Option<u8> = None;
                    let mut emit_data: Option<u8> = None;

                    if let Some(state) = self.dlcis.get_mut(&dlci) {
                        if let Some(c) = credits {
                            state.tx_credits = state.tx_credits.saturating_add(u32::from(c));
                        }
                        if !payload.is_empty() && state.is_open() {
                            state.rx_frames = state.rx_frames.saturating_add(1);
                            emit_data = Some(state.channel);
                            if state.credit_flow {
                                state.rx_since_grant = state.rx_since_grant.saturating_add(1);
                                state.rx_credits_remaining =
                                    state.rx_credits_remaining.saturating_sub(1);
                                if state.rx_since_grant >= CREDIT_REPLENISH_THRESHOLD
                                    || state.rx_credits_remaining == 0
                                {
                                    let grant = state.rx_since_grant.min(16) as u8;
                                    state.rx_since_grant =
                                        state.rx_since_grant.saturating_sub(u32::from(grant));
                                    state.rx_credits_remaining =
                                        state.rx_credits_remaining.saturating_add(u32::from(grant));
                                    should_grant_credits = Some(grant);
                                }
                            }
                        }
                    }

                    if let Some(ch) = emit_data {
                        events.push(RfcommMuxEvent::Data {
                            dlci,
                            channel: ch,
                            payload,
                        });
                    }

                    let sent_any = self.flush_dlci_tx_with_grant(dlci, should_grant_credits);
                    if !sent_any && let Some(grant) = should_grant_credits {
                        self.outgoing
                            .push_back(encode_uih(self.role, dlci, Some(grant), &[]));
                    }
                }
            }
            _ => {}
        }

        events
    }

    fn flush_dlci_tx(&mut self, dlci: u8) -> bool {
        self.flush_dlci_tx_with_grant(dlci, None)
    }

    fn flush_dlci_tx_with_grant(&mut self, dlci: u8, mut pending_grant: Option<u8>) -> bool {
        let mut sent_any = false;
        let role = self.role;
        let Some(state) = self.dlcis.get_mut(&dlci) else {
            return false;
        };
        if !state.is_open() {
            return false;
        }
        while let Some(front) = state.tx_queue.front() {
            if state.credit_flow && state.tx_credits == 0 {
                break;
            }
            let chunk = front.clone();
            state.tx_queue.pop_front();
            let grant = pending_grant.take().or_else(|| {
                if state.credit_flow && state.rx_since_grant > 0 {
                    let g = state.rx_since_grant.min(16) as u8;
                    state.rx_since_grant = state.rx_since_grant.saturating_sub(u32::from(g));
                    state.rx_credits_remaining =
                        state.rx_credits_remaining.saturating_add(u32::from(g));
                    Some(g)
                } else {
                    None
                }
            });
            self.outgoing
                .push_back(encode_uih(role, dlci, grant, &chunk));
            if state.credit_flow && state.tx_credits > 0 {
                state.tx_credits -= 1;
            }
            state.tx_frames = state.tx_frames.saturating_add(1);
            sent_any = true;
        }
        sent_any
    }

    fn handle_mcc(&mut self, msg: &[u8]) {
        if msg.len() < 2 {
            return;
        }
        let mtype = msg[0];
        let (mlen, hdr_len) = if (msg[1] & 0x01) != 0 {
            ((msg[1] >> 1) as usize, 2usize)
        } else {
            if msg.len() < 3 {
                return;
            }
            (((msg[2] as usize) << 7) | ((msg[1] >> 1) as usize), 3usize)
        };
        if msg.len() < hdr_len + mlen {
            return;
        }
        let body = &msg[hdr_len..hdr_len + mlen];

        match mtype {
            MCC_PN_CMD if body.len() >= 8 => {
                let dlci = body[0] & 0x3F;
                let conv = body[1] & 0xF0;
                let priority = body[2] & 0x3F;
                let peer_mtu = u16::from_le_bytes([body[4], body[5]]);
                let peer_credits = body[7];
                let eff_mtu = peer_mtu.clamp(23, MAX_RFCOMM_MTU);
                let use_credits = conv == 0xF0;

                let state = self
                    .dlcis
                    .entry(dlci)
                    .or_insert_with(|| DlciState::new(dlci));
                state.mtu = eff_mtu;
                state.credit_flow = use_credits;
                if use_credits {
                    state.tx_credits = u32::from(peer_credits);
                    state.rx_credits_remaining = u32::from(DEFAULT_INITIAL_CREDITS);
                    state.rx_since_grant = 0;
                }

                let [mtu_lo, mtu_hi] = eff_mtu.to_le_bytes();
                let rsp = [
                    MCC_PN_RSP,
                    0x11, // len = 8, EA = 1
                    dlci,
                    if use_credits { 0xE0 } else { 0x00 },
                    priority,
                    0x00, // T1
                    mtu_lo,
                    mtu_hi,
                    0x00, // N2
                    if use_credits {
                        DEFAULT_INITIAL_CREDITS
                    } else {
                        0x00
                    },
                ];
                self.outgoing
                    .push_back(encode_uih(self.role, 0, None, &rsp));
            }
            MCC_PN_RSP if body.len() >= 8 => {
                let dlci = body[0] & 0x3F;
                let conv = body[1] & 0xF0;
                let peer_mtu = u16::from_le_bytes([body[4], body[5]]);
                let peer_credits = body[7];
                let send_sabm = if let Some(state) = self.dlcis.get_mut(&dlci) {
                    state.mtu = peer_mtu.clamp(23, MAX_RFCOMM_MTU);
                    if conv == 0xE0 {
                        state.credit_flow = true;
                        state.tx_credits = u32::from(peer_credits);
                    }
                    let pending = state.pending_client_sabm;
                    state.pending_client_sabm = false;
                    pending
                } else {
                    false
                };
                if send_sabm {
                    self.outgoing
                        .push_back(encode_ctrl(self.role, dlci, CTRL_SABM_PF, true).to_vec());
                }
            }
            MCC_MSC_CMD => {
                let mut rsp = Vec::with_capacity(2 + body.len());
                rsp.push(MCC_MSC_RSP);
                rsp.push(((body.len() as u8) << 1) | 0x01);
                rsp.extend_from_slice(body);
                self.outgoing
                    .push_back(encode_uih(self.role, 0, None, &rsp));
            }
            MCC_RPN_CMD => {
                let mut rsp = Vec::with_capacity(2 + body.len());
                rsp.push(MCC_RPN_RSP);
                rsp.push(((body.len() as u8) << 1) | 0x01);
                rsp.extend_from_slice(body);
                self.outgoing
                    .push_back(encode_uih(self.role, 0, None, &rsp));
            }
            MCC_RLS_CMD => {
                let mut rsp = Vec::with_capacity(2 + body.len());
                rsp.push(MCC_RLS_RSP);
                rsp.push(((body.len() as u8) << 1) | 0x01);
                rsp.extend_from_slice(body);
                self.outgoing
                    .push_back(encode_uih(self.role, 0, None, &rsp));
            }
            MCC_TEST_CMD => {
                let mut rsp = Vec::with_capacity(2 + body.len());
                rsp.push(MCC_TEST_RSP);
                rsp.push(((body.len() as u8) << 1) | 0x01);
                rsp.extend_from_slice(body);
                self.outgoing
                    .push_back(encode_uih(self.role, 0, None, &rsp));
            }
            MCC_MSC_RSP | MCC_RPN_RSP | MCC_RLS_RSP | MCC_TEST_RSP | MCC_NSC_RSP => {}
            other => {
                let rsp = [MCC_NSC_RSP, 0x03, other];
                self.outgoing
                    .push_back(encode_uih(self.role, 0, None, &rsp));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pump_pair(
        client: &mut L2capRfcommMultiplexer,
        server: &mut L2capRfcommMultiplexer,
    ) -> (Vec<RfcommMuxEvent>, Vec<RfcommMuxEvent>) {
        let mut c_events = Vec::new();
        let mut s_events = Vec::new();
        for _ in 0..16 {
            let mut moved = false;
            for pkt in client.take_outgoing() {
                moved = true;
                s_events.extend(server.feed_l2cap_packet(&pkt));
            }
            for pkt in server.take_outgoing() {
                moved = true;
                c_events.extend(client.feed_l2cap_packet(&pkt));
            }
            if !moved {
                break;
            }
        }
        (c_events, s_events)
    }

    #[test]
    fn rfcomm_fcs_and_credit_uih_framing_match_gsm0710_spec() {
        assert_eq!(
            encode_ctrl(MuxRole::Initiator, 0, CTRL_SABM_PF, true),
            [0x03, 0x3F, 0x01, 0x1C]
        );
        assert_eq!(
            encode_ctrl(MuxRole::Responder, 0, CTRL_UA_PF, false),
            [0x03, 0x73, 0x01, 0xD7]
        );
        assert_eq!(rfcomm_fcs(&[0x03, 0xEF]), 0x70);

        let frame = encode_uih(MuxRole::Initiator, 2, Some(4), b"ATZ\r");
        let parsed = decode_frame(&frame, true).expect("parse uih");
        assert_eq!(parsed.dlci, 2);
        assert_eq!(parsed.ctrl, CTRL_UIH_PF);
        assert_eq!(parsed.credits, Some(4));
        assert_eq!(parsed.payload, b"ATZ\r");

        // Corrupted FCS must be rejected
        let mut bad = frame;
        *bad.last_mut().unwrap() ^= 0xFF;
        assert!(decode_frame(&bad, true).is_none());
    }

    #[test]
    fn rfcomm_multiplexer_handshakes_transfers_and_replenishes_credits() {
        let mut client = L2capRfcommMultiplexer::new_client();
        let mut server = L2capRfcommMultiplexer::new_server(&[1]);

        client.open_mux();
        let _ = pump_pair(&mut client, &mut server);
        assert!(client.is_mux_open());
        assert!(server.is_mux_open());

        let dlci = client.open_channel(1, DEFAULT_RFCOMM_MTU, DEFAULT_INITIAL_CREDITS);
        assert_eq!(dlci, 2);
        let (ce, se) = pump_pair(&mut client, &mut server);
        assert!(
            ce.iter()
                .any(|e| matches!(e, RfcommMuxEvent::ChannelOpened { dlci: 2, .. }))
        );
        assert!(
            se.iter()
                .any(|e| matches!(e, RfcommMuxEvent::ChannelOpened { dlci: 2, .. }))
        );
        assert!(client.dlci_stats(2).unwrap().credit_flow);

        // Send 10 frames (more than initial 7 credits) -> verifies automatic credit replenishment
        let mut received = 0usize;
        for i in 0..10u8 {
            client.send_data(2, &[b'A' + i, b'\r']).unwrap();
            let (_, s_ev) = pump_pair(&mut client, &mut server);
            for ev in s_ev {
                if let RfcommMuxEvent::Data { dlci: 2, .. } = ev {
                    received += 1;
                }
            }
        }
        assert_eq!(received, 10);

        // Rejected disallowed channel returns ChannelRejected
        let bad_dlci = client.open_channel(9, DEFAULT_RFCOMM_MTU, DEFAULT_INITIAL_CREDITS);
        let (ce2, _) = pump_pair(&mut client, &mut server);
        assert!(ce2.iter().any(
            |e| matches!(e, RfcommMuxEvent::ChannelRejected { dlci, .. } if *dlci == bad_dlci)
        ));

        // Closing an open channel via DISC -> UA must emit ChannelClosed (NOT ChannelOpened)
        // and reject subsequent send_data calls.
        client.close_channel(2);
        let (ce_close, se_close) = pump_pair(&mut client, &mut server);
        assert!(ce_close.iter().any(|e| matches!(
            e,
            RfcommMuxEvent::ChannelClosed {
                dlci: 2,
                channel: 1
            }
        )));
        assert!(
            !ce_close
                .iter()
                .any(|e| matches!(e, RfcommMuxEvent::ChannelOpened { dlci: 2, .. }))
        );
        assert!(se_close.iter().any(|e| matches!(
            e,
            RfcommMuxEvent::ChannelClosed {
                dlci: 2,
                channel: 1
            }
        )));
        assert!(client.open_dlcis().is_empty());
        assert!(client.send_data(2, b"after-close").is_err());
    }

    #[test]
    fn rfcomm_send_data_is_atomic_when_tx_queue_has_insufficient_capacity() {
        let mut client = L2capRfcommMultiplexer::new_client();
        let mut server = L2capRfcommMultiplexer::new_server(&[1]);

        client.open_mux();
        let _ = pump_pair(&mut client, &mut server);
        let dlci = client.open_channel(1, 23, DEFAULT_INITIAL_CREDITS);
        let _ = pump_pair(&mut client, &mut server);

        // Exhaust all initial TX credits without pumping peer credit grants.
        let credits = client.dlci_stats(dlci).unwrap().tx_credits;
        for _ in 0..credits {
            client.send_data(dlci, b"C").unwrap();
        }
        let _ = client.take_outgoing();
        assert_eq!(client.dlci_stats(dlci).unwrap().tx_credits, 0);

        // Fill 63 of 64 queue slots (1 slot remaining).
        for _ in 0..63 {
            client.send_data(dlci, b"Q").unwrap();
        }
        assert_eq!(client.dlci_stats(dlci).unwrap().queued_tx_frames, 63);

        // A 32-byte payload requires 2 frames at MTU 23 -> MUST fail atomically without queueing prefix!
        let oversized = [b'Z'; 32];
        assert_eq!(
            client.send_data(dlci, &oversized),
            Err("rfcomm-dlci-tx-queue-full")
        );
        assert_eq!(client.dlci_stats(dlci).unwrap().queued_tx_frames, 63);

        // A 1-frame payload (23 bytes) still fits in the 1 remaining slot.
        client.send_data(dlci, &[b'Y'; 23]).unwrap();
        assert_eq!(client.dlci_stats(dlci).unwrap().queued_tx_frames, 64);
    }

    #[test]
    fn rfcomm_replenishes_credits_even_with_small_initial_grant() {
        let mut client = L2capRfcommMultiplexer::new_client();
        let mut server = L2capRfcommMultiplexer::new_server(&[1]);

        client.open_mux();
        let _ = pump_pair(&mut client, &mut server);

        // Grant only 1 initial credit at MTU 23 (below the 4-frame batch threshold).
        let dlci = client.open_channel(1, 23, 1);
        let _ = pump_pair(&mut client, &mut server);
        assert_eq!(server.dlci_stats(dlci).unwrap().tx_credits, 1);

        // Server sends 46 bytes (2 frames); client has no outbound data to piggyback credits on.
        // Client must replenish as soon as its remaining credit window hits 0 so both frames arrive.
        let payload = [0x5Au8; 46];
        server.send_data(dlci, &payload).unwrap();
        let (c_events, _) = pump_pair(&mut client, &mut server);
        let received: Vec<u8> = c_events
            .into_iter()
            .filter_map(|e| match e {
                RfcommMuxEvent::Data {
                    dlci: d, payload, ..
                } if d == dlci => Some(payload),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(received, payload);
        assert_eq!(server.dlci_stats(dlci).unwrap().queued_tx_frames, 0);
    }
}
