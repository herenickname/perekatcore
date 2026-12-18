//! Demand-driven, self-quieting GRE ECMP lane steering controller.
//!
//! When the upstream GRE path is healthy (`loss < 3%`), Perekat stays in
//! `Normal` mode (`active_lane = None`, `EtherType 0x88b5`, 0 extra bytes,
//! 0 extra probes). When sustained directional packet loss is observed and the
//! peer advertises `GRE_LANE_CAP` (`GL01`), the controller runs a brief,
//! bounded interleaved probe sweep across `current` + 4 candidate synthetic
//! inner-IPv4 lanes (`0x0800`, +20B) to hash onto a clean upstream ECMP branch.
//! While steered, it periodically checks the baseline `0x88b5` lane and
//! automatically reverts to zero-overhead `Normal` mode once the upstream ECMP
//! outage resolves.

use serde::Serialize;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Capability advertised in padded `PROBE` frames when the receiver understands
/// GRE `0x0800` + 20-byte synthetic inner IPv4 frames.
pub const GRE_LANE_CAP: &[u8; 4] = b"GL01";
/// Non-overlapping offset in the padded `PROBE` payload (free range `67..80`).
pub const GRE_LANE_CAP_POS: usize = 67;

/// Inner control frame tag for a GRE ECMP lane probe.
pub const LANE_PROBE: u8 = 24;
/// Inner control frame tag for a GRE ECMP lane probe acknowledgement.
pub const LANE_PROBE_ACK: u8 = 25;
/// Exact length of `LANE_PROBE` / `LANE_PROBE_ACK` payloads:
/// `[tag(1), steered_flag(1), lane_id(1), seq(1), token(8)]`.
pub const LANE_PROBE_LEN: usize = 12;

/// Minimum directional loss (per-mille, 30 = 3.0%) that triggers a lane sweep.
const TRIGGER_LOSS_PM: u16 = 30;
/// Sustained loss duration before initiating a lane sweep.
const TRIGGER_HOLD: Duration = Duration::from_secs(1);
/// Minimum dwell time on a newly selected steered lane before re-probing.
const MIN_DWELL: Duration = Duration::from_secs(5);
/// Number of fresh candidate lanes evaluated alongside the current lane.
const CANDIDATES_PER_ROUND: usize = 4;
/// Probes sent per lane in each evaluation round (5 × 5 = 25 tiny packets).
const PROBES_PER_LANE: u8 = 5;
/// Spacing between consecutive interleaved lane probes.
const PROBE_SPACING: Duration = Duration::from_millis(40);
/// Wait after the final probe in a round before scoring responses.
const COLLECT_WAIT: Duration = Duration::from_millis(400);
/// Interval between quiet baseline (`0x88b5`) recovery checks while steered.
const BASELINE_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Consecutive clean baseline checks required before reverting to `Normal`.
const CLEAN_BASELINE_STREAKS_REQUIRED: u8 = 2;
/// Initial and maximum backoff when all tested lanes are equally degraded.
const INITIAL_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Loss improvement (per-mille, 20 = 2%) required to switch lanes.
const LOSS_IMPROVEMENT_PM: u16 = 20;
/// RTT improvement (us, 15 ms) required to switch when both lanes are low-loss.
const RTT_IMPROVEMENT_US: u64 = 15_000;
/// Max extra RTT (us, 10 ms) tolerated when reverting to zero-overhead baseline.
const BASELINE_RTT_SLACK_US: u64 = 10_000;
/// How many recently-poor lanes to remember and avoid retrying immediately.
const BAD_LANE_HISTORY: usize = 16;
const BAD_LANE_TTL: Duration = Duration::from_secs(60);

/// Outbound probe emitted by `GreLaneController::poll_probe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneProbeSend {
    pub lane: Option<u8>,
    pub payload: [u8; LANE_PROBE_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneTransition {
    pub old_lane: Option<u8>,
    pub new_lane: Option<u8>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct GreLaneStats {
    pub peer_supported: bool,
    pub mode: &'static str,
    pub active_lane: Option<u8>,
    pub backup_lane: Option<u8>,
    pub switches: u64,
    pub reverts_to_normal: u64,
    pub probe_rounds: u64,
    pub probes_sent: u64,
    pub probes_acked: u64,
}

#[derive(Clone, Copy, Debug)]
struct CandidateResult {
    lane: Option<u8>,
    sent: u8,
    acked: u8,
    rtt_sum_us: u64,
}

impl CandidateResult {
    fn new(lane: Option<u8>) -> Self {
        Self {
            lane,
            sent: 0,
            acked: 0,
            rtt_sum_us: 0,
        }
    }

    fn loss_pm(&self) -> u16 {
        if self.sent == 0 {
            return 1000;
        }
        let lost = u32::from(self.sent.saturating_sub(self.acked));
        ((lost * 1000) / u32::from(self.sent)).min(1000) as u16
    }

    fn avg_rtt_us(&self) -> u64 {
        if self.acked == 0 {
            u64::MAX / 4
        } else {
            self.rtt_sum_us / u64::from(self.acked)
        }
    }

    fn score(&self) -> u64 {
        u64::from(self.loss_pm())
            .saturating_mul(250)
            .saturating_add(self.avg_rtt_us())
    }
}

#[derive(Clone, Copy, Debug)]
struct InflightProbe {
    token: [u8; 8],
    candidate_idx: usize,
    sent_at: Instant,
}

struct ProbeRound {
    baseline_only: bool,
    candidates: Vec<CandidateResult>,
    inflight: Vec<InflightProbe>,
    total_to_send: usize,
    sent_count: usize,
    next_send: Instant,
    finish_at: Option<Instant>,
}

enum State {
    Normal {
        degrade_since: Option<Instant>,
    },
    Steered {
        since: Instant,
        next_baseline_check: Instant,
        clean_baseline_streaks: u8,
        degrade_since: Option<Instant>,
    },
    Probing {
        round: ProbeRound,
        prior_since: Option<Instant>,
        clean_baseline_streaks: u8,
    },
}

pub struct GreLaneController {
    peer_supported: bool,
    active_lane: Option<u8>,
    backup_lane: Option<u8>,
    state: State,
    next_candidate_id: u8,
    token_seq: u64,
    next_probe_allowed: Option<Instant>,
    backoff: Duration,
    bad_lanes: VecDeque<(u8, Instant)>,
    switches: u64,
    reverts_to_normal: u64,
    probe_rounds: u64,
    probes_sent: u64,
    probes_acked: u64,
}

impl Default for GreLaneController {
    fn default() -> Self {
        Self::new(1)
    }
}

impl GreLaneController {
    pub fn new(initial_seed: u8) -> Self {
        Self {
            peer_supported: false,
            active_lane: None,
            backup_lane: None,
            state: State::Normal {
                degrade_since: None,
            },
            next_candidate_id: initial_seed.max(1),
            token_seq: 1,
            next_probe_allowed: None,
            backoff: INITIAL_BACKOFF,
            bad_lanes: VecDeque::with_capacity(BAD_LANE_HISTORY),
            switches: 0,
            reverts_to_normal: 0,
            probe_rounds: 0,
            probes_sent: 0,
            probes_acked: 0,
        }
    }

    pub fn active_lane(&self) -> Option<u8> {
        self.active_lane
    }

    pub fn backup_lane(&self) -> Option<u8> {
        self.backup_lane
    }

    /// True when a probe packet is currently due to be transmitted.
    pub fn probe_due(&self, now: Instant) -> bool {
        matches!(
            &self.state,
            State::Probing { round, .. }
                if round.sent_count < round.total_to_send && now >= round.next_send
        )
    }

    pub fn set_peer_supported(&mut self, supported: bool) -> Option<LaneTransition> {
        self.peer_supported = supported;
        if !supported {
            return self.reset_to_normal();
        }
        None
    }

    /// Reset steering state cleanly (e.g. on peer rebind or full session reset).
    pub fn reset_to_normal(&mut self) -> Option<LaneTransition> {
        let old = self.active_lane.take();
        self.backup_lane = None;
        self.state = State::Normal {
            degrade_since: None,
        };
        self.next_probe_allowed = None;
        self.backoff = INITIAL_BACKOFF;
        self.bad_lanes.clear();
        old.map(|o| LaneTransition {
            old_lane: Some(o),
            new_lane: None,
        })
    }

    /// Clear peer capability as well (used on hard reset / reconnect).
    pub fn clear_all(&mut self) -> Option<LaneTransition> {
        self.peer_supported = false;
        self.reset_to_normal()
    }

    pub fn stats(&self) -> GreLaneStats {
        let mode = match &self.state {
            State::Normal { .. } => "normal",
            State::Steered { .. } => "steered",
            State::Probing { round, .. } => {
                if round.baseline_only {
                    "baseline_check"
                } else {
                    "probing"
                }
            }
        };
        GreLaneStats {
            peer_supported: self.peer_supported,
            mode,
            active_lane: self.active_lane,
            backup_lane: self.backup_lane,
            switches: self.switches,
            reverts_to_normal: self.reverts_to_normal,
            probe_rounds: self.probe_rounds,
            probes_sent: self.probes_sent,
            probes_acked: self.probes_acked,
        }
    }

    /// Next wake deadline if a probe round or evaluation is in progress.
    pub fn next_deadline(&self) -> Option<Instant> {
        match &self.state {
            State::Probing { round, .. } => {
                if round.sent_count < round.total_to_send {
                    Some(round.next_send)
                } else {
                    round.finish_at
                }
            }
            State::Steered {
                next_baseline_check,
                ..
            } => Some(*next_baseline_check),
            State::Normal { .. } => None,
        }
    }

    fn prune_bad_lanes(&mut self, now: Instant) {
        while self
            .bad_lanes
            .front()
            .is_some_and(|(_, at)| now.saturating_duration_since(*at) >= BAD_LANE_TTL)
        {
            self.bad_lanes.pop_front();
        }
    }

    fn mark_bad_lane(&mut self, lane: u8, now: Instant) {
        self.prune_bad_lanes(now);
        if self.bad_lanes.iter().any(|(id, _)| *id == lane) {
            return;
        }
        if self.bad_lanes.len() >= BAD_LANE_HISTORY {
            self.bad_lanes.pop_front();
        }
        self.bad_lanes.push_back((lane, now));
    }

    fn pick_fresh_candidates(&mut self, exclude: Option<u8>, now: Instant) -> Vec<Option<u8>> {
        self.prune_bad_lanes(now);
        let mut chosen = Vec::with_capacity(CANDIDATES_PER_ROUND);
        let mut attempts = 0usize;
        while chosen.len() < CANDIDATES_PER_ROUND && attempts < 254 {
            attempts += 1;
            let id = self.next_candidate_id;
            self.next_candidate_id = if id >= 254 { 1 } else { id + 1 };
            if exclude == Some(id) || chosen.contains(&Some(id)) {
                continue;
            }
            if attempts < 200 && self.bad_lanes.iter().any(|(bad, _)| *bad == id) {
                continue;
            }
            chosen.push(Some(id));
        }
        chosen
    }

    fn start_probe_round(&mut self, baseline_only: bool, now: Instant) {
        let mut candidates = Vec::with_capacity(CANDIDATES_PER_ROUND + 1);
        if baseline_only {
            // Compare active steered lane against baseline 0x88b5 (None).
            candidates.push(CandidateResult::new(self.active_lane));
            candidates.push(CandidateResult::new(None));
        } else {
            candidates.push(CandidateResult::new(self.active_lane));
            for lane in self.pick_fresh_candidates(self.active_lane, now) {
                candidates.push(CandidateResult::new(lane));
            }
        }
        let total_to_send = candidates.len() * usize::from(PROBES_PER_LANE);
        let (prior_since, clean_baseline_streaks) = match self.state {
            State::Steered {
                since,
                clean_baseline_streaks,
                ..
            } => (Some(since), clean_baseline_streaks),
            _ => (None, 0),
        };
        self.probe_rounds += 1;
        self.state = State::Probing {
            round: ProbeRound {
                baseline_only,
                candidates,
                inflight: Vec::with_capacity(total_to_send),
                total_to_send,
                sent_count: 0,
                next_send: now,
                finish_at: None,
            },
            prior_since,
            clean_baseline_streaks,
        };
    }

    /// Feed current observed directional path loss (in per-mille, 0..=1000).
    /// Returns a transition if a completed probe round switched `active_lane`.
    pub fn tick(&mut self, loss_per_mille: u16, now: Instant) -> Option<LaneTransition> {
        if !self.peer_supported {
            return None;
        }
        let degraded = loss_per_mille >= TRIGGER_LOSS_PM;
        match &mut self.state {
            State::Normal { degrade_since } => {
                if degraded {
                    let since = *degrade_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= TRIGGER_HOLD
                        && self.next_probe_allowed.is_none_or(|at| now >= at)
                    {
                        self.start_probe_round(false, now);
                    }
                } else {
                    *degrade_since = None;
                    if self.next_probe_allowed.is_some_and(|at| now >= at) {
                        self.backoff = INITIAL_BACKOFF;
                    }
                }
                None
            }
            State::Steered {
                since,
                next_baseline_check,
                degrade_since,
                ..
            } => {
                let dwelled = now.saturating_duration_since(*since) >= MIN_DWELL;
                if degraded && dwelled {
                    let ds = *degrade_since.get_or_insert(now);
                    if now.saturating_duration_since(ds) >= TRIGGER_HOLD
                        && self.next_probe_allowed.is_none_or(|at| now >= at)
                    {
                        self.start_probe_round(false, now);
                        return None;
                    }
                } else if !degraded {
                    *degrade_since = None;
                }
                if now >= *next_baseline_check {
                    self.start_probe_round(true, now);
                }
                None
            }
            State::Probing { round, .. } => {
                if round.finish_at.is_some_and(|at| now >= at) {
                    return self.finish_round(now);
                }
                None
            }
        }
    }

    /// Pop the next scheduled lane probe to transmit, if any is due at `now`.
    pub fn poll_probe(&mut self, now: Instant, random_salt: u64) -> Option<LaneProbeSend> {
        let State::Probing { round, .. } = &mut self.state else {
            return None;
        };
        if round.sent_count >= round.total_to_send || now < round.next_send {
            return None;
        }
        let candidate_idx = round.sent_count % round.candidates.len();
        let seq = (round.sent_count / round.candidates.len()) as u8;
        let lane = round.candidates[candidate_idx].lane;
        round.candidates[candidate_idx].sent += 1;
        round.sent_count += 1;
        round.next_send = now + PROBE_SPACING;
        if round.sent_count >= round.total_to_send {
            round.finish_at = Some(now + COLLECT_WAIT);
        }

        self.token_seq = self.token_seq.wrapping_add(1);
        let token = (self.token_seq ^ random_salt.rotate_left(17)).to_be_bytes();
        round.inflight.push(InflightProbe {
            token,
            candidate_idx,
            sent_at: now,
        });
        self.probes_sent += 1;

        let mut payload = [0u8; LANE_PROBE_LEN];
        payload[0] = LANE_PROBE;
        payload[1] = u8::from(lane.is_some());
        payload[2] = lane.unwrap_or(0);
        payload[3] = seq;
        payload[4..12].copy_from_slice(&token);
        Some(LaneProbeSend { lane, payload })
    }

    /// Record an authenticated `LANE_PROBE_ACK` received from the peer.
    pub fn on_probe_ack(&mut self, payload: &[u8], now: Instant) -> bool {
        if payload.len() != LANE_PROBE_LEN || payload[0] != LANE_PROBE_ACK {
            return false;
        }
        let State::Probing { round, .. } = &mut self.state else {
            return false;
        };
        let token: [u8; 8] = payload[4..12].try_into().expect("fixed token length");
        let Some(pos) = round.inflight.iter().position(|p| p.token == token) else {
            return false;
        };
        let probe = round.inflight.swap_remove(pos);
        let rtt_us = now
            .saturating_duration_since(probe.sent_at)
            .as_micros()
            .min(u128::from(u64::MAX / 8)) as u64;
        let cand = &mut round.candidates[probe.candidate_idx];
        cand.acked = cand.acked.saturating_add(1);
        cand.rtt_sum_us = cand.rtt_sum_us.saturating_add(rtt_us);
        self.probes_acked += 1;
        true
    }

    fn finish_round(&mut self, now: Instant) -> Option<LaneTransition> {
        let prev_state = std::mem::replace(
            &mut self.state,
            State::Normal {
                degrade_since: None,
            },
        );
        let State::Probing {
            round,
            prior_since,
            clean_baseline_streaks,
        } = prev_state
        else {
            return None;
        };

        if round.baseline_only {
            let active_res = round.candidates[0];
            let base_res = round.candidates[1];
            let baseline_clean = base_res.acked == base_res.sent
                && base_res.sent > 0
                && (active_res.loss_pm() >= TRIGGER_LOSS_PM
                    || base_res.avg_rtt_us() <= active_res.avg_rtt_us().saturating_add(BASELINE_RTT_SLACK_US));

            if baseline_clean {
                let streaks = clean_baseline_streaks.saturating_add(1);
                if streaks >= CLEAN_BASELINE_STREAKS_REQUIRED {
                    let old = self.active_lane.take();
                    self.backup_lane = None;
                    self.reverts_to_normal += 1;
                    self.backoff = INITIAL_BACKOFF;
                    self.next_probe_allowed = Some(now + MIN_DWELL);
                    self.state = State::Normal {
                        degrade_since: None,
                    };
                    return Some(LaneTransition {
                        old_lane: old,
                        new_lane: None,
                    });
                }
                self.state = State::Steered {
                    since: prior_since.unwrap_or(now),
                    next_baseline_check: now + BASELINE_CHECK_INTERVAL,
                    clean_baseline_streaks: streaks,
                    degrade_since: None,
                };
                return None;
            }
            self.state = State::Steered {
                since: prior_since.unwrap_or(now),
                next_baseline_check: now + BASELINE_CHECK_INTERVAL,
                clean_baseline_streaks: 0,
                degrade_since: None,
            };
            return None;
        }

        // Full lane search round: candidate[0] is current lane, candidates[1..] are new.
        let current = round.candidates[0];
        let mut ranked: Vec<CandidateResult> = round.candidates[1..].to_vec();
        for c in &ranked {
            if let Some(id) = c.lane {
                if c.loss_pm() >= TRIGGER_LOSS_PM {
                    self.mark_bad_lane(id, now);
                }
            }
        }
        ranked.sort_by_key(|c| (c.loss_pm(), c.score()));

        let best = ranked.first().copied();
        let meaningfully_better = best.is_some_and(|b| {
            b.acked > 0
                && (b.loss_pm().saturating_add(LOSS_IMPROVEMENT_PM) <= current.loss_pm()
                    || (b.loss_pm() <= 10 && current.loss_pm() >= TRIGGER_LOSS_PM)
                    || (b.loss_pm() <= current.loss_pm()
                        && b.avg_rtt_us().saturating_add(RTT_IMPROVEMENT_US)
                            <= current.avg_rtt_us()))
        });

        // Update backup lane for cross-lane hedging if a clean runner-up exists.
        if meaningfully_better {
            let winner = best.unwrap();
            let old = self.active_lane;
            self.active_lane = winner.lane;
            self.backup_lane = ranked
                .iter()
                .skip(1)
                .find(|c| c.acked > 0 && c.lane != winner.lane)
                .and_then(|c| c.lane);
            if let Some(old_id) = old {
                if current.loss_pm() >= TRIGGER_LOSS_PM {
                    self.mark_bad_lane(old_id, now);
                }
            }
            self.switches += 1;
            self.backoff = INITIAL_BACKOFF;
            self.next_probe_allowed = Some(now + MIN_DWELL);
            self.state = State::Steered {
                since: now,
                next_baseline_check: now + BASELINE_CHECK_INTERVAL,
                clean_baseline_streaks: 0,
                degrade_since: None,
            };
            return Some(LaneTransition {
                old_lane: old,
                new_lane: winner.lane,
            });
        }

        // No candidate meaningfully beat current lane (likely global congestion, not ECMP).
        // Keep current lane (zero MTU penalty if Normal) and back off exponentially.
        self.backup_lane = ranked
            .iter()
            .find(|c| c.acked > 0 && c.lane != self.active_lane)
            .and_then(|c| c.lane);
        self.next_probe_allowed = Some(now + self.backoff);
        self.backoff = (self.backoff.saturating_mul(2)).min(MAX_BACKOFF);
        self.state = match self.active_lane {
            Some(_) => State::Steered {
                since: prior_since.unwrap_or(now),
                next_baseline_check: now + BASELINE_CHECK_INTERVAL,
                clean_baseline_streaks: 0,
                degrade_since: None,
            },
            None => State::Normal {
                degrade_since: None,
            },
        };
        None
    }
}

/// Build the `LANE_PROBE_ACK` reply payload corresponding to a received `LANE_PROBE`.
pub fn make_probe_ack(probe: &[u8]) -> Option<[u8; LANE_PROBE_LEN]> {
    if probe.len() != LANE_PROBE_LEN || probe[0] != LANE_PROBE {
        return None;
    }
    let mut ack = [0u8; LANE_PROBE_LEN];
    ack.copy_from_slice(probe);
    ack[0] = LANE_PROBE_ACK;
    Some(ack)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_path_stays_silent_with_zero_probes() {
        let mut ctrl = GreLaneController::new(1);
        ctrl.set_peer_supported(true);
        let mut now = Instant::now();
        for _ in 0..50 {
            assert!(ctrl.tick(0, now).is_none());
            assert!(ctrl.poll_probe(now, 42).is_none());
            assert_eq!(ctrl.active_lane(), None);
            now += Duration::from_millis(100);
        }
        assert_eq!(ctrl.stats().probes_sent, 0);
        assert_eq!(ctrl.stats().mode, "normal");
    }

    #[test]
    fn steers_onto_clean_lane_and_reverts_when_baseline_recovers() {
        let mut ctrl = GreLaneController::new(1);
        ctrl.set_peer_supported(true);
        let mut now = Instant::now();

        // Sustained 18% loss triggers probing after TRIGGER_HOLD.
        assert!(ctrl.tick(180, now).is_none());
        now += TRIGGER_HOLD;
        assert!(ctrl.tick(180, now).is_none());
        assert_eq!(ctrl.stats().mode, "probing");

        // Drive the full probe round: baseline (None) loses 40% @ 60ms,
        // lane 2 is clean (0% @ 22ms), lane 3 is clean (0% @ 30ms), lanes 1/4 lose 20%.
        let mut sent = Vec::new();
        for _ in 0..40 {
            if let Some(p) = ctrl.poll_probe(now, 0x99) {
                sent.push((now, p));
            }
            now += PROBE_SPACING;
        }
        assert_eq!(sent.len(), 25);

        for (i, (sent_at, p)) in sent.into_iter().enumerate() {
            let (deliver, rtt_ms) = match p.lane {
                None => (i % 5 != 0 && i % 5 != 2, 60),
                Some(2) => (true, 22),
                Some(3) => (true, 30),
                Some(_) => (i % 5 != 0, 58),
            };
            if deliver {
                let ack = make_probe_ack(&p.payload).unwrap();
                assert!(ctrl.on_probe_ack(&ack, sent_at + Duration::from_millis(rtt_ms)));
            }
        }

        now += COLLECT_WAIT;
        let transition = ctrl.tick(180, now).expect("should switch to clean lane 2");
        assert_eq!(transition.old_lane, None);
        assert_eq!(transition.new_lane, Some(2));
        assert_eq!(ctrl.active_lane(), Some(2));
        assert_eq!(ctrl.backup_lane(), Some(3));
        assert_eq!(ctrl.stats().mode, "steered");
        assert_eq!(ctrl.stats().switches, 1);

        // Now upstream ECMP recovers: two baseline checks 30s apart succeed with 0% loss.
        for check in 0..2 {
            now += BASELINE_CHECK_INTERVAL;
            assert!(ctrl.tick(0, now).is_none());
            assert_eq!(ctrl.stats().mode, "baseline_check");
            let mut bsent = Vec::new();
            for _ in 0..12 {
                if let Some(p) = ctrl.poll_probe(now, 0xaa + check as u64) {
                    bsent.push((now, p));
                }
                now += PROBE_SPACING;
            }
            assert_eq!(bsent.len(), 10);
            for (sent_at, p) in bsent {
                let ack = make_probe_ack(&p.payload).unwrap();
                assert!(ctrl.on_probe_ack(&ack, sent_at + Duration::from_millis(24)));
            }
            now += COLLECT_WAIT;
            let rev = ctrl.tick(0, now);
            if check == 0 {
                assert!(rev.is_none());
                assert_eq!(ctrl.active_lane(), Some(2));
            } else {
                let rev = rev.expect("should revert to normal 0x88b5 after 2 clean checks");
                assert_eq!(rev.old_lane, Some(2));
                assert_eq!(rev.new_lane, None);
                assert_eq!(ctrl.active_lane(), None);
                assert_eq!(ctrl.stats().mode, "normal");
                assert_eq!(ctrl.stats().reverts_to_normal, 1);
            }
        }
    }

    #[test]
    fn global_congestion_stays_normal_and_backs_off() {
        let mut ctrl = GreLaneController::new(1);
        ctrl.set_peer_supported(true);
        let mut now = Instant::now();

        ctrl.tick(200, now);
        now += TRIGGER_HOLD;
        ctrl.tick(200, now);
        assert_eq!(ctrl.stats().mode, "probing");

        // All lanes suffer identical 20% loss @ 50ms -> should NOT switch away from None.
        let mut sent = Vec::new();
        for _ in 0..30 {
            if let Some(p) = ctrl.poll_probe(now, 7) {
                sent.push((now, p));
            }
            now += PROBE_SPACING;
        }
        for (sent_at, p) in sent {
            if p.payload[3] != 0 {
                let ack = make_probe_ack(&p.payload).unwrap();
                ctrl.on_probe_ack(&ack, sent_at + Duration::from_millis(50));
            }
        }
        now += COLLECT_WAIT;
        assert!(ctrl.tick(200, now).is_none());
        assert_eq!(ctrl.active_lane(), None);
        assert_eq!(ctrl.stats().mode, "normal");
        assert_eq!(ctrl.stats().switches, 0);

        // Immediately afterwards, backoff prevents another probe round.
        now += TRIGGER_HOLD;
        ctrl.tick(200, now);
        assert_eq!(ctrl.stats().mode, "normal");
    }

    #[test]
    fn peer_without_capability_never_steers() {
        let mut ctrl = GreLaneController::new(1);
        let mut now = Instant::now();
        ctrl.tick(300, now);
        now += Duration::from_secs(5);
        assert!(ctrl.tick(300, now).is_none());
        assert_eq!(ctrl.active_lane(), None);
        assert_eq!(ctrl.stats().probes_sent, 0);
    }
}
