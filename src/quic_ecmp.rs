//! Self-quieting QUIC ECMP rotation logic and `PKQ1` control-stream framing.
//!
//! Because TSPU/DPI blackholes UDP/443 5-tuples that did not undergo a full
//! QUIC Initial + whitelisted SNI handshake, ECMP avoidance on QUIC uses
//! **make-before-break fresh connections** on new ephemeral local ports rather
//! than RFC 9000 connection migration (`Endpoint::rebind()`).
//!
//! When the active QUIC connection is healthy (`loss < 4%` in both directions),
//! this module triggers zero handshakes, zero probes, and keeps a single
//! connection. When sustained directional loss is detected (from either local
//! Quinn TX stats or remote peer `PKQ1` telemetry), the client evaluates fresh
//! ephemeral-port challengers without interrupting live traffic, promotes a
//! cleaner slot atomically without bumping the link generation, and optionally
//! maintains one warm secondary slot for cross-port hedging during global loss
//! until loss clears.

use std::time::{Duration, Instant};

/// Magic prefix for fixed 16-byte `PKQ1` bidirectional control-stream frames.
pub const CTRL_MAGIC: [u8; 4] = [b'P', b'K', b'Q', 1];
pub const CTRL_FRAME_LEN: usize = 16;

/// Internal QUIC DATAGRAM probe prefix (disjoint from IPv4 `0x45`, Noise `0xff`,
/// Split-TCP `0x80..`, and Perekat control bytes `1..=27`).
pub const PROBE_DGRAM_MAGIC: [u8; 4] = [0x00, b'P', b'K', b'P'];
pub const PROBE_DGRAM_LEN: usize = 512;
pub const PROBE_BURST_COUNT: u16 = 25;
pub const PROBE_BURST_SPACING: Duration = Duration::from_millis(25);
pub const PROBE_COLLECT_GRACE: Duration = Duration::from_millis(180);

/// High bit of `RingFrame.generation` selecting the warm secondary QUIC slot
/// when cross-port hedging is active.
pub const SECONDARY_SLOT_BIT: u64 = 1u64 << 63;

/// Directional loss (per-mille, 40 = 4.0%) that triggers a challenger evaluation.
pub const TRIGGER_LOSS_PM: u16 = 40;
/// Loss threshold (per-mille, 15 = 1.5%) below which the link is considered clean.
pub const CLEAN_LOSS_PM: u16 = 15;
/// Sustained loss duration before launching the first challenger.
pub const TRIGGER_HOLD: Duration = Duration::from_secs(2);
/// Dwell time after a successful promotion before considering another rotation.
pub const PROMOTE_DWELL: Duration = Duration::from_secs(8);
/// Spacing between consecutive challenger retries while searching for a clean branch.
pub const RETRY_SPACING: Duration = Duration::from_millis(1500);
/// Maximum fast consecutive attempts before assuming global congestion & backing off.
pub const FAST_ATTEMPTS: u8 = 4;
pub const INITIAL_BACKOFF: Duration = Duration::from_secs(15);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Continuous clean duration required before self-quieting the secondary slot.
pub const SECONDARY_QUIET_HOLD: Duration = Duration::from_secs(20);
/// Minimum packets sent in a 1s window before computing a TX loss sample.
const MIN_WINDOW_PACKETS: u64 = 10;
const LOSS_WINDOW_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CtrlKind {
    Hello = 1,
    Telemetry = 2,
    ProbeReq = 3,
    ProbeDone = 4,
    Promote = 5,
    PromoteAck = 6,
    Standby = 7,
}

impl CtrlKind {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Hello),
            2 => Some(Self::Telemetry),
            3 => Some(Self::ProbeReq),
            4 => Some(Self::ProbeDone),
            5 => Some(Self::Promote),
            6 => Some(Self::PromoteAck),
            7 => Some(Self::Standby),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtrlFrame {
    pub kind: CtrlKind,
    pub a: u16,
    pub b: u16,
    pub c: u32,
    pub d: u16,
}

impl CtrlFrame {
    pub fn hello(tx_loss_pm: u16, rtt_us: u32) -> Self {
        Self {
            kind: CtrlKind::Hello,
            a: tx_loss_pm,
            b: 0,
            c: rtt_us,
            d: 0,
        }
    }

    pub fn telemetry(tx_loss_pm: u16, rtt_us: u32, sent_delta: u16) -> Self {
        Self {
            kind: CtrlKind::Telemetry,
            a: tx_loss_pm,
            b: sent_delta,
            c: rtt_us,
            d: 0,
        }
    }

    pub fn probe_req(count: u16) -> Self {
        Self {
            kind: CtrlKind::ProbeReq,
            a: count,
            b: 0,
            c: 0,
            d: 0,
        }
    }

    pub fn probe_done(sent: u16, server_lost: u16, rtt_us: u32) -> Self {
        Self {
            kind: CtrlKind::ProbeDone,
            a: sent,
            b: server_lost,
            c: rtt_us,
            d: 0,
        }
    }

    pub fn promote() -> Self {
        Self {
            kind: CtrlKind::Promote,
            a: 0,
            b: 0,
            c: 0,
            d: 0,
        }
    }

    pub fn promote_ack() -> Self {
        Self {
            kind: CtrlKind::PromoteAck,
            a: 0,
            b: 0,
            c: 0,
            d: 0,
        }
    }

    pub fn standby() -> Self {
        Self {
            kind: CtrlKind::Standby,
            a: 0,
            b: 0,
            c: 0,
            d: 0,
        }
    }

    pub fn encode(&self) -> [u8; CTRL_FRAME_LEN] {
        let mut out = [0u8; CTRL_FRAME_LEN];
        out[..4].copy_from_slice(&CTRL_MAGIC);
        out[4] = self.kind as u8;
        out[5..7].copy_from_slice(&self.a.to_be_bytes());
        out[7..9].copy_from_slice(&self.b.to_be_bytes());
        out[9..13].copy_from_slice(&self.c.to_be_bytes());
        out[13..15].copy_from_slice(&self.d.to_be_bytes());
        out[15] = 0;
        out
    }

    pub fn decode(raw: &[u8; CTRL_FRAME_LEN]) -> Option<Self> {
        if raw[..4] != CTRL_MAGIC {
            return None;
        }
        let kind = CtrlKind::from_byte(raw[4])?;
        Some(Self {
            kind,
            a: u16::from_be_bytes([raw[5], raw[6]]),
            b: u16::from_be_bytes([raw[7], raw[8]]),
            c: u32::from_be_bytes([raw[9], raw[10], raw[11], raw[12]]),
            d: u16::from_be_bytes([raw[13], raw[14]]),
        })
    }
}

/// Build an internal QUIC challenger probe datagram (`512` bytes, padded).
pub fn build_probe_datagram(seq: u16, total: u16, max_dgram: usize) -> Vec<u8> {
    let len = PROBE_DGRAM_LEN.min(max_dgram).max(8);
    let mut buf = vec![0u8; len];
    buf[..4].copy_from_slice(&PROBE_DGRAM_MAGIC);
    buf[4..6].copy_from_slice(&seq.to_be_bytes());
    buf[6..8].copy_from_slice(&total.to_be_bytes());
    buf
}

/// Identify an internal QUIC challenger probe datagram and return `(seq, total)`.
pub fn parse_probe_datagram(data: &[u8]) -> Option<(u16, u16)> {
    if data.len() < 8 || data[..4] != PROBE_DGRAM_MAGIC {
        return None;
    }
    Some((
        u16::from_be_bytes([data[4], data[5]]),
        u16::from_be_bytes([data[6], data[7]]),
    ))
}

/// Rolling 1-second EWMA loss tracker over monotonic Quinn TX packet counters.
#[derive(Clone, Debug)]
pub struct LossWindow {
    last_at: Instant,
    last_sent: u64,
    last_lost: u64,
    ewma_loss_pm: u16,
    last_delta_sent: u16,
}

impl LossWindow {
    pub fn new(now: Instant, sent: u64, lost: u64) -> Self {
        Self {
            last_at: now,
            last_sent: sent,
            last_lost: lost,
            ewma_loss_pm: 0,
            last_delta_sent: 0,
        }
    }

    pub fn loss_pm(&self) -> u16 {
        self.ewma_loss_pm
    }

    pub fn last_delta_sent(&self) -> u16 {
        self.last_delta_sent
    }

    /// Update rolling loss when at least 1s has elapsed. Returns `true` when
    /// a fresh window sample was computed.
    pub fn update(&mut self, now: Instant, sent: u64, lost: u64) -> bool {
        if now.saturating_duration_since(self.last_at) < LOSS_WINDOW_INTERVAL {
            return false;
        }
        let d_sent = sent.saturating_sub(self.last_sent);
        let d_lost = lost.saturating_sub(self.last_lost);
        self.last_at = now;
        self.last_sent = sent;
        self.last_lost = lost;
        self.last_delta_sent = d_sent.min(u64::from(u16::MAX)) as u16;
        if d_sent < MIN_WINDOW_PACKETS {
            // Idle link: gently decay stale loss so we do not stay stuck elevated.
            self.ewma_loss_pm = self.ewma_loss_pm * 3 / 4;
            if self.ewma_loss_pm < 5 {
                self.ewma_loss_pm = 0;
            }
            return true;
        }
        let sample = ((d_lost.saturating_mul(1000)) / d_sent).min(1000) as u16;
        if sample == 0 {
            self.ewma_loss_pm /= 2;
            if self.ewma_loss_pm < 5 {
                self.ewma_loss_pm = 0;
            }
        } else if self.ewma_loss_pm == 0 {
            self.ewma_loss_pm = sample;
        } else {
            self.ewma_loss_pm = ((u32::from(self.ewma_loss_pm) * 2 + u32::from(sample)) / 3) as u16;
        }
        true
    }
}

/// Decision returned by `RotationPolicy::evaluate_challenger`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengerDecision {
    /// Promote challenger to primary (and drop secondary if clean).
    Promote { drop_secondary: bool },
    /// Keep challenger as warm secondary slot for cross-port hedging under global loss.
    KeepAsSecondary,
    /// Close challenger; active slot stays untouched.
    Discard,
}

/// Self-quieting client-side ECMP rotation controller for `QuicLink`.
pub struct RotationPolicy {
    degrade_since: Option<Instant>,
    clean_since: Option<Instant>,
    cooldown_until: Option<Instant>,
    consecutive_rejects: u8,
    backoff: Duration,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            degrade_since: None,
            clean_since: None,
            cooldown_until: None,
            consecutive_rejects: 0,
            backoff: INITIAL_BACKOFF,
        }
    }
}

impl RotationPolicy {
    /// Observe current effective directional loss (`max(local_tx, peer_tx)`).
    /// Returns `(should_start_challenger, should_retire_secondary)`.
    pub fn observe(
        &mut self,
        effective_loss_pm: u16,
        has_secondary: bool,
        now: Instant,
    ) -> (bool, bool) {
        let mut retire_secondary = false;
        if effective_loss_pm < CLEAN_LOSS_PM {
            self.degrade_since = None;
            let since = *self.clean_since.get_or_insert(now);
            if has_secondary && now.saturating_duration_since(since) >= SECONDARY_QUIET_HOLD {
                retire_secondary = true;
            }
            if self.cooldown_until.is_none_or(|at| now >= at) {
                self.consecutive_rejects = 0;
                self.backoff = INITIAL_BACKOFF;
            }
            return (false, retire_secondary);
        }

        self.clean_since = None;
        if effective_loss_pm < TRIGGER_LOSS_PM {
            self.degrade_since = None;
            return (false, false);
        }

        let since = *self.degrade_since.get_or_insert(now);
        let ready = now.saturating_duration_since(since) >= TRIGGER_HOLD
            && self.cooldown_until.is_none_or(|at| now >= at);
        (ready, false)
    }

    /// Called when a challenger handshake itself fails or times out.
    pub fn on_challenger_failed(&mut self, now: Instant) {
        self.consecutive_rejects = self.consecutive_rejects.saturating_add(1);
        let wait = if self.consecutive_rejects < FAST_ATTEMPTS {
            RETRY_SPACING
        } else {
            let b = self.backoff;
            self.backoff = (self.backoff.saturating_mul(2)).min(MAX_BACKOFF);
            b
        };
        self.cooldown_until = Some(now + wait);
    }

    /// Decide whether a probed challenger should replace Primary, become warm
    /// Secondary (for cross-port hedging under global loss), or be discarded.
    pub fn evaluate_challenger(
        &mut self,
        active_loss_pm: u16,
        active_rtt_us: u64,
        chal_loss_pm: u16,
        chal_rtt_us: u64,
        has_secondary: bool,
        now: Instant,
    ) -> ChallengerDecision {
        let better = chal_loss_pm.saturating_add(20) <= active_loss_pm
            || (chal_loss_pm <= 10 && active_loss_pm >= 35)
            || (chal_loss_pm <= active_loss_pm
                && chal_rtt_us.saturating_add(15_000) <= active_rtt_us);
        if better {
            self.consecutive_rejects = 0;
            self.backoff = INITIAL_BACKOFF;
            self.degrade_since = None;
            self.cooldown_until = Some(now + PROMOTE_DWELL);
            return ChallengerDecision::Promote {
                drop_secondary: chal_loss_pm < CLEAN_LOSS_PM,
            };
        }

        self.consecutive_rejects = self.consecutive_rejects.saturating_add(1);
        if self.consecutive_rejects < FAST_ATTEMPTS {
            self.cooldown_until = Some(now + RETRY_SPACING);
            return ChallengerDecision::Discard;
        }

        // All fast attempts hit loss (global congestion rather than a single bad ECMP branch).
        // Back off further rotations and keep one warm secondary port for cross-port hedging.
        let wait = self.backoff;
        self.backoff = (self.backoff.saturating_mul(2)).min(MAX_BACKOFF);
        self.cooldown_until = Some(now + wait);
        if !has_secondary && chal_loss_pm < 500 {
            ChallengerDecision::KeepAsSecondary
        } else {
            ChallengerDecision::Discard
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_frame_roundtrip_and_probe_datagram_disjoint() {
        for frame in [
            CtrlFrame::hello(180, 62_000),
            CtrlFrame::telemetry(45, 31_000, 320),
            CtrlFrame::probe_req(20),
            CtrlFrame::probe_done(20, 4, 28_500),
            CtrlFrame::promote(),
            CtrlFrame::promote_ack(),
            CtrlFrame::standby(),
        ] {
            let encoded = frame.encode();
            assert_eq!(CtrlFrame::decode(&encoded), Some(frame));
        }
        let mut bad = CtrlFrame::promote().encode();
        bad[0] ^= 1;
        assert!(CtrlFrame::decode(&bad).is_none());

        let dgram = build_probe_datagram(7, 20, 1200);
        assert_eq!(dgram.len(), PROBE_DGRAM_LEN);
        assert_eq!(parse_probe_datagram(&dgram), Some((7, 20)));
        // Ordinary IPv4 / Noise / Split-TCP packets must never match.
        assert!(parse_probe_datagram(&[0x45, 0, 0, 40, 0, 0, 0, 0]).is_none());
        assert!(parse_probe_datagram(&[0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0]).is_none());
        assert!(parse_probe_datagram(&[0x80, 0, 0, 1, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn loss_window_tracks_loss_and_decays_when_clean() {
        let mut now = Instant::now();
        let mut w = LossWindow::new(now, 0, 0);
        now += Duration::from_secs(1);
        assert!(w.update(now, 100, 20)); // 20% loss
        assert_eq!(w.loss_pm(), 200);

        // Clean traffic decays rapidly back to 0.
        for i in 1..=8 {
            now += Duration::from_secs(1);
            w.update(now, 100 + i * 100, 20);
        }
        assert_eq!(w.loss_pm(), 0);
    }

    #[test]
    fn rotation_policy_promotes_clean_branch_and_self_quiets_secondary() {
        let mut policy = RotationPolicy::default();
        let mut now = Instant::now();

        // Healthy network: never triggers rotation.
        for _ in 0..10 {
            assert_eq!(policy.observe(5, false, now), (false, false));
            now += Duration::from_secs(1);
        }

        // Sustained 18% loss triggers challenger after TRIGGER_HOLD.
        assert_eq!(policy.observe(180, false, now), (false, false));
        now += TRIGGER_HOLD;
        assert_eq!(policy.observe(180, false, now), (true, false));

        // First challenger hits bad branch too (19% loss) -> discarded, fast retry.
        assert_eq!(
            policy.evaluate_challenger(180, 62_000, 190, 60_000, false, now),
            ChallengerDecision::Discard
        );
        // Cooldown prevents immediate retry.
        assert_eq!(policy.observe(180, false, now), (false, false));
        now += RETRY_SPACING;
        assert_eq!(policy.observe(180, false, now), (true, false));

        // Second challenger hits clean branch (0% loss, 24ms) -> promoted!
        assert_eq!(
            policy.evaluate_challenger(180, 62_000, 0, 24_000, false, now),
            ChallengerDecision::Promote {
                drop_secondary: true
            }
        );

        // Simulate global loss: 4 challengers all suffer 20% loss -> 4th kept as warm secondary.
        now += PROMOTE_DWELL;
        assert_eq!(policy.observe(200, false, now), (false, false));
        now += TRIGGER_HOLD;
        assert_eq!(policy.observe(200, false, now), (true, false));
        for attempt in 1..=FAST_ATTEMPTS {
            let dec = policy.evaluate_challenger(200, 55_000, 195, 55_000, false, now);
            if attempt < FAST_ATTEMPTS {
                assert_eq!(dec, ChallengerDecision::Discard);
                now += RETRY_SPACING;
            } else {
                assert_eq!(dec, ChallengerDecision::KeepAsSecondary);
            }
        }

        // Once network recovers (< 1.5% loss for SECONDARY_QUIET_HOLD), secondary retires.
        assert_eq!(policy.observe(0, true, now), (false, false));
        now += SECONDARY_QUIET_HOLD;
        assert_eq!(policy.observe(0, true, now), (false, true));
    }
}
