//! Loss-gated, budget-capped, self-quieting cross-path / cross-lane hedging.
//!
//! When the active path is healthy (`loss < 3%`), hedging is completely inactive:
//! zero extra packets, zero extra headers, zero bandwidth overhead.
//!
//! When sustained packet loss is detected (`>= 3%` for 1s), critical latency-
//! sensitive packets (TCP SYN/SYN-ACK/RST, small interactive UDP <= 512B,
//! ICMP <= 128B, explicit realtime packets <= 1000B, and Split-TCP control
//! frames MP_OPEN/MP_OPEN_OK/MP_FIN/MP_RESET) may transmit one hedged copy
//! across a **different carrier or different ECMP tuple** (e.g. QUIC <-> GRE,
//! GRE lane A <-> lane B, or QUIC primary <-> secondary port).
//!
//! Receiver deduplication uses an O(1) 512-packet sliding window bitmap and
//! reports `(saves, total)` back inside existing padded `PROBE` frames so an
//! efficacy circuit breaker pauses hedging automatically if losses are 100%
//! correlated. As soon as loss clears (`< 1.5%` for 4s), hedging returns to
//! zero-overhead idle mode automatically.

use perekat_path_policy::TrafficClass;
use serde::Serialize;
use std::time::{Duration, Instant};

/// Capability advertised in padded `PROBE` frames when the receiver supports
/// `HEDGE_PRIMARY` / `HEDGE_COPY` exact deduplication.
pub const HEDGE_CAP: &[u8; 4] = b"HD01";
/// Non-overlapping offset in padded `PROBE` frames (right after `GRE_LANE_CAP`).
pub const HEDGE_CAP_POS: usize = 71;
/// 4-byte wrapping receiver efficacy report `[saves_u16_be, total_u16_be]`.
pub const HEDGE_REPORT_POS: usize = 75;
pub const HEDGE_REPORT_LEN: usize = 4;

/// Inner control tags wrapping a hedged IPv4 datagram (`[tag(1), seq_u32_be(4), ip...]`).
pub const HEDGE_PRIMARY: u8 = 26;
pub const HEDGE_COPY: u8 = 27;
pub const HEDGE_HEADER_LEN: usize = 5;

/// Activation threshold (3.0% loss) and self-quieting clear threshold (1.5%).
const ACTIVATE_LOSS_PM: u16 = 30;
const CLEAR_LOSS_PM: u16 = 15;
const ACTIVATE_HOLD: Duration = Duration::from_secs(1);
const CLEAR_HOLD: Duration = Duration::from_secs(4);

/// Wire overhead cap: 8% of primary outer bytes (32 KiB burst) plus a small
/// 16 KiB/s (4 KiB burst) floor so low-rate interactive control (DNS/SYN) is
/// still protected when bulk bandwidth is idle.
const PROPORTIONAL_NUM: u64 = 8;
const PROPORTIONAL_DEN: u64 = 100;
const MAX_BUDGET_BYTES: u64 = 32 * 1024;
const FLOOR_BYTES_PER_SEC: u64 = 16 * 1024;
const FLOOR_BURST_BYTES: u64 = 4 * 1024;

/// Circuit breaker: if >= 40 hedged packets produced 0 receiver saves, pause 15s.
const BREAKER_WINDOW_PACKETS: u32 = 40;
const BREAKER_COOLDOWN: Duration = Duration::from_secs(15);

/// Maximum inner UDP packet size eligible for automatic L3 hedging.
pub const MAX_UDP_HEDGE_LEN: usize = 512;
/// Maximum explicit realtime packet size eligible for hedging.
pub const MAX_REALTIME_HEDGE_LEN: usize = 1000;
/// Maximum ICMP packet size eligible for hedging.
pub const MAX_ICMP_HEDGE_LEN: usize = 128;

/// Classify whether an IPv4 packet is latency-critical and eligible for
/// loss-gated hedging. Bulk TCP payloads and large UDP streams are never hedged.
pub fn is_critical_ipv4(ip: &[u8], class: TrafficClass) -> bool {
    if ip.len() < 20 || ip[0] != 0x45 {
        return false;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len != ip.len() {
        return false;
    }
    // Never hedge IP fragments.
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
        return false;
    }
    if class == TrafficClass::Realtime && ip.len() <= MAX_REALTIME_HEDGE_LEN {
        return true;
    }
    match ip[9] {
        // TCP SYN / SYN-ACK / RST
        6 if ip.len() >= 40 => {
            let flags = ip[33];
            (flags & 0x06) != 0 && ip.len() <= MAX_UDP_HEDGE_LEN
        }
        // Small interactive UDP (DNS, QUIC handshakes, VoIP, gaming)
        17 => ip.len() <= MAX_UDP_HEDGE_LEN,
        // Small ICMP (echo / PMTUD)
        1 => ip.len() <= MAX_ICMP_HEDGE_LEN,
        _ => false,
    }
}

/// Split-TCP control frames that are small and natively idempotent.
pub fn is_critical_split_control(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied(),
        Some(
            crate::stream_wire::MP_OPEN
                | crate::stream_wire::MP_OPEN_OK
                | crate::stream_wire::MP_FIN
                | crate::stream_wire::MP_RESET
        )
    )
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HedgeStats {
    pub active: bool,
    pub circuit_breaker_paused: bool,
    pub copies_sent: u64,
    pub copy_bytes_sent: u64,
    pub split_ctrl_copies_sent: u64,
    pub budget_denied: u64,
    pub breaker_trips: u64,
    pub primary_wins: u64,
    pub hedge_saves: u64,
    pub duplicates_dropped: u64,
}

/// O(1) 512-packet sliding-window deduplicator for received hedged packets.
#[derive(Default)]
pub struct HedgeDedup {
    initialized: bool,
    max_seq: u32,
    window: [u64; 8],
    pub primary_wins: u64,
    pub hedge_saves: u64,
    pub duplicates_dropped: u64,
}

impl HedgeDedup {
    pub fn reset(&mut self) {
        self.initialized = false;
        self.max_seq = 0;
        self.window = [0; 8];
    }

    /// Record a received hedged packet. Returns `true` if this is the first
    /// arrival (deliver to TUN), or `false` if duplicate/too-old (drop).
    pub fn accept(&mut self, tag: u8, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.window = [0; 8];
            self.window[0] = 1;
            self.record_win(tag);
            return true;
        }
        let diff = seq.wrapping_sub(self.max_seq) as i32;
        if diff > 0 {
            let shift = diff as u32;
            self.shift_window(shift);
            self.max_seq = seq;
            self.window[0] |= 1;
            self.record_win(tag);
            return true;
        }
        let age = diff.unsigned_abs();
        if age >= 512 {
            self.duplicates_dropped += 1;
            return false;
        }
        let word = (age / 64) as usize;
        let bit = age % 64;
        let mask = 1u64 << bit;
        if self.window[word] & mask != 0 {
            self.duplicates_dropped += 1;
            return false;
        }
        self.window[word] |= mask;
        self.record_win(tag);
        true
    }

    fn record_win(&mut self, tag: u8) {
        if tag == HEDGE_COPY {
            self.hedge_saves += 1;
        } else {
            self.primary_wins += 1;
        }
    }

    fn shift_window(&mut self, shift: u32) {
        if shift >= 512 {
            self.window = [0; 8];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut next = [0u64; 8];
        for i in word_shift..8 {
            let src = i - word_shift;
            let mut val = self.window[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                val |= self.window[src - 1] >> (64 - bit_shift);
            }
            next[i] = val;
        }
        self.window = next;
    }

    /// Encode wrapping `(hedge_saves, total_accepted)` for the padded `PROBE` report.
    pub fn encode_report(&self) -> [u8; HEDGE_REPORT_LEN] {
        let saves = (self.hedge_saves & 0xffff) as u16;
        let total = ((self.primary_wins.wrapping_add(self.hedge_saves)) & 0xffff) as u16;
        let mut out = [0u8; HEDGE_REPORT_LEN];
        out[..2].copy_from_slice(&saves.to_be_bytes());
        out[2..4].copy_from_slice(&total.to_be_bytes());
        out
    }
}

/// Sender-side gate, wire budget, and efficacy circuit breaker.
pub struct HedgeController {
    active: bool,
    degrade_since: Option<Instant>,
    clean_since: Option<Instant>,
    budget_bytes: u64,
    last_refill: Option<Instant>,
    seq: u32,
    breaker_until: Option<Instant>,
    last_peer_report: Option<(u16, u16)>,
    window_saves: u32,
    window_total: u32,
    pub dedup: HedgeDedup,
    copies_sent: u64,
    copy_bytes_sent: u64,
    split_ctrl_copies_sent: u64,
    budget_denied: u64,
    breaker_trips: u64,
}

impl Default for HedgeController {
    fn default() -> Self {
        Self {
            active: false,
            degrade_since: None,
            clean_since: None,
            budget_bytes: FLOOR_BURST_BYTES,
            last_refill: None,
            seq: 0,
            breaker_until: None,
            last_peer_report: None,
            window_saves: 0,
            window_total: 0,
            dedup: HedgeDedup::default(),
            copies_sent: 0,
            copy_bytes_sent: 0,
            split_ctrl_copies_sent: 0,
            budget_denied: 0,
            breaker_trips: 0,
        }
    }
}

impl HedgeController {
    /// Reset per-session dedup and sequence numbers on a fresh Noise session.
    pub fn reset_session(&mut self) {
        self.seq = 0;
        self.dedup.reset();
        self.last_peer_report = None;
        self.window_saves = 0;
        self.window_total = 0;
    }

    pub fn is_active(&self, now: Instant) -> bool {
        self.active && self.breaker_until.is_none_or(|at| now >= at)
    }

    /// Update activation state from the active path's observed loss (per-mille).
    pub fn observe_loss(&mut self, loss_per_mille: u16, now: Instant) {
        if !self.active {
            self.clean_since = None;
            if loss_per_mille >= ACTIVATE_LOSS_PM {
                let since = *self.degrade_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= ACTIVATE_HOLD {
                    self.active = true;
                    self.degrade_since = None;
                    self.budget_bytes = self.budget_bytes.max(FLOOR_BURST_BYTES);
                    self.last_refill = Some(now);
                }
            } else {
                self.degrade_since = None;
            }
        } else if loss_per_mille < CLEAR_LOSS_PM {
            let since = *self.clean_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= CLEAR_HOLD {
                self.active = false;
                self.clean_since = None;
                self.degrade_since = None;
            }
        } else {
            self.clean_since = None;
        }
    }

    /// Credit proportional wire budget (8% of real transmitted outer bytes).
    pub fn record_primary_bytes(&mut self, outer_bytes: usize) {
        let credit = (outer_bytes as u64 * PROPORTIONAL_NUM) / PROPORTIONAL_DEN;
        self.budget_bytes = self.budget_bytes.saturating_add(credit).min(MAX_BUDGET_BYTES);
    }

    /// Ingest the peer's wrapping `(saves, total)` report from a padded `PROBE`.
    pub fn observe_peer_report(&mut self, raw: &[u8], now: Instant) {
        if raw.len() < HEDGE_REPORT_LEN {
            return;
        }
        let saves = u16::from_be_bytes([raw[0], raw[1]]);
        let total = u16::from_be_bytes([raw[2], raw[3]]);
        let Some((prev_saves, prev_total)) = self.last_peer_report.replace((saves, total)) else {
            return;
        };
        let d_saves = saves.wrapping_sub(prev_saves);
        let d_total = total.wrapping_sub(prev_total);
        if d_total == 0 || d_saves > d_total {
            return;
        }
        self.window_saves = self.window_saves.saturating_add(u32::from(d_saves));
        self.window_total = self.window_total.saturating_add(u32::from(d_total));
        if self.window_total >= BREAKER_WINDOW_PACKETS {
            if self.window_saves == 0 {
                self.breaker_until = Some(now + BREAKER_COOLDOWN);
                self.breaker_trips += 1;
            }
            self.window_saves = 0;
            self.window_total = 0;
        }
    }

    fn refill_floor(&mut self, now: Instant) {
        if let Some(prev) = self.last_refill {
            let elapsed_ms = now.saturating_duration_since(prev).as_millis() as u64;
            if elapsed_ms > 0 {
                let add = (elapsed_ms.saturating_mul(FLOOR_BYTES_PER_SEC)) / 1000;
                if add > 0 {
                    // Floor only refills up to FLOOR_BURST_BYTES so it cannot
                    // grow unbounded during idle periods.
                    if self.budget_bytes < FLOOR_BURST_BYTES {
                        self.budget_bytes =
                            self.budget_bytes.saturating_add(add).min(FLOOR_BURST_BYTES);
                    }
                    self.last_refill = Some(now);
                }
            }
        } else {
            self.last_refill = Some(now);
        }
    }

    /// Admit one hedged copy of `copy_outer_bytes`. Returns a fresh non-zero
    /// sequence number if admitted, or `None` if inactive / paused / over budget.
    pub fn admit(&mut self, copy_outer_bytes: usize, is_split_ctrl: bool, now: Instant) -> Option<u32> {
        if !self.is_active(now) {
            return None;
        }
        self.refill_floor(now);
        let cost = copy_outer_bytes as u64;
        if self.budget_bytes < cost {
            self.budget_denied += 1;
            return None;
        }
        self.budget_bytes -= cost;
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        self.copies_sent += 1;
        self.copy_bytes_sent = self.copy_bytes_sent.saturating_add(cost);
        if is_split_ctrl {
            self.split_ctrl_copies_sent += 1;
        }
        Some(self.seq)
    }

    pub fn stats(&self, now: Instant) -> HedgeStats {
        HedgeStats {
            active: self.active,
            circuit_breaker_paused: self.breaker_until.is_some_and(|at| now < at),
            copies_sent: self.copies_sent,
            copy_bytes_sent: self.copy_bytes_sent,
            split_ctrl_copies_sent: self.split_ctrl_copies_sent,
            budget_denied: self.budget_denied,
            breaker_trips: self.breaker_trips,
            primary_wins: self.dedup.primary_wins,
            hedge_saves: self.dedup.hedge_saves,
            duplicates_dropped: self.dedup.duplicates_dropped,
        }
    }
}

/// Encode `[tag, seq_be(4), payload]` into `dst`. Returns total length if it fits.
pub fn encode_wrapped(tag: u8, seq: u32, payload: &[u8], dst: &mut [u8]) -> Option<usize> {
    let total = HEDGE_HEADER_LEN.checked_add(payload.len())?;
    if total > dst.len() {
        return None;
    }
    dst[0] = tag;
    dst[1..5].copy_from_slice(&seq.to_be_bytes());
    dst[5..total].copy_from_slice(payload);
    Some(total)
}

/// Decode a hedged wrapper returning `(tag, seq, inner_payload_offset)`.
pub fn parse_wrapped_header(frame: &[u8]) -> Option<(u8, u32)> {
    if frame.len() <= HEDGE_HEADER_LEN {
        return None;
    }
    let tag = frame[0];
    if tag != HEDGE_PRIMARY && tag != HEDGE_COPY {
        return None;
    }
    let seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
    Some((tag, seq))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4(proto: u8, len: usize, tcp_flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[6] = 0x40;
        p[9] = proto;
        if proto == 6 && len >= 40 {
            p[33] = tcp_flags;
        }
        p
    }

    #[test]
    fn critical_packet_scope_excludes_bulk_streams() {
        // TCP SYN and SYN-ACK eligible; ordinary TCP ACK/data excluded.
        assert!(is_critical_ipv4(&make_ipv4(6, 60, 0x02), TrafficClass::Bulk));
        assert!(is_critical_ipv4(&make_ipv4(6, 60, 0x12), TrafficClass::Bulk));
        assert!(!is_critical_ipv4(&make_ipv4(6, 60, 0x10), TrafficClass::Bulk));
        assert!(!is_critical_ipv4(&make_ipv4(6, 1400, 0x18), TrafficClass::Bulk));
        // Small UDP (DNS/VoIP) eligible; large UDP bulk excluded.
        assert!(is_critical_ipv4(&make_ipv4(17, 72, 0), TrafficClass::Bulk));
        assert!(is_critical_ipv4(&make_ipv4(17, 512, 0), TrafficClass::Bulk));
        assert!(!is_critical_ipv4(&make_ipv4(17, 1200, 0), TrafficClass::Bulk));
        // Explicit realtime up to 1000B eligible.
        assert!(is_critical_ipv4(&make_ipv4(17, 900, 0), TrafficClass::Realtime));
        assert!(!is_critical_ipv4(&make_ipv4(17, 1200, 0), TrafficClass::Realtime));
        // Small ICMP eligible.
        assert!(is_critical_ipv4(&make_ipv4(1, 84, 0), TrafficClass::Bulk));
        assert!(!is_critical_ipv4(&make_ipv4(1, 500, 0), TrafficClass::Bulk));
    }

    #[test]
    fn dedup_window_tracks_wins_saves_and_drops_duplicates_out_of_order() {
        let mut dedup = HedgeDedup::default();
        // Primary wins seq 1, copy dropped.
        assert!(dedup.accept(HEDGE_PRIMARY, 1));
        assert!(!dedup.accept(HEDGE_COPY, 1));
        // Copy beats primary on seq 2 (actual hedge save!).
        assert!(dedup.accept(HEDGE_COPY, 2));
        assert!(!dedup.accept(HEDGE_PRIMARY, 2));
        // Jump ahead by 100, then late seq 50 still accepted once.
        assert!(dedup.accept(HEDGE_PRIMARY, 102));
        assert!(dedup.accept(HEDGE_COPY, 50));
        assert!(!dedup.accept(HEDGE_PRIMARY, 50));
        // Jump ahead > 512: old seq 102 rejected.
        assert!(dedup.accept(HEDGE_PRIMARY, 700));
        assert!(!dedup.accept(HEDGE_COPY, 102));

        assert_eq!(dedup.primary_wins, 3);
        assert_eq!(dedup.hedge_saves, 2);
        assert_eq!(dedup.duplicates_dropped, 4);
    }

    #[test]
    fn controller_self_quiets_enforces_budget_and_trips_circuit_breaker() {
        let mut ctrl = HedgeController::default();
        let mut now = Instant::now();

        // Inactive on healthy path.
        ctrl.observe_loss(0, now);
        assert!(!ctrl.is_active(now));
        assert!(ctrl.admit(100, false, now).is_none());

        // Sustained 15% loss activates after 1s.
        ctrl.observe_loss(150, now);
        assert!(!ctrl.is_active(now));
        now += ACTIVATE_HOLD;
        ctrl.observe_loss(150, now);
        assert!(ctrl.is_active(now));

        // Budget admits up to burst then denies until funded or refilled.
        let mut admitted = 0;
        for _ in 0..100 {
            if ctrl.admit(512, false, now).is_some() {
                admitted += 1;
            }
        }
        assert!(admitted > 0 && admitted < 100);
        assert!(ctrl.stats(now).budget_denied > 0);

        // Funding proportional primary traffic restores budget.
        ctrl.record_primary_bytes(10_000);
        assert!(ctrl.admit(512, false, now).is_some());

        // Efficacy circuit breaker: 40 hedged packets with 0 saves trips 15s pause.
        let baseline = [0, 0, 0, 0];
        ctrl.observe_peer_report(&baseline, now);
        let no_saves = [0, 0, 0, 40];
        ctrl.observe_peer_report(&no_saves, now);
        assert!(!ctrl.is_active(now));
        assert!(ctrl.stats(now).circuit_breaker_paused);
        assert_eq!(ctrl.stats(now).breaker_trips, 1);

        // After cooldown, resumes if still lossy.
        now += BREAKER_COOLDOWN;
        assert!(ctrl.is_active(now));

        // Self-quiets back to inactive after 4s of clean loss (< 1.5%).
        ctrl.observe_loss(5, now);
        assert!(ctrl.is_active(now));
        now += CLEAR_HOLD;
        ctrl.observe_loss(5, now);
        assert!(!ctrl.is_active(now));
        assert!(!ctrl.stats(now).active);
    }
}
