//! Userspace BBR-lite congestion controller with shared-bottleneck delay brake
//! and continuous token-bucket pacing per Perekat transport path.
use std::time::{Duration, Instant};

const MIN_CWND: usize = 512 * 1024;
const MAX_CWND: usize = 16 * 1024 * 1024;
/// Initial rate estimate before the first delivery sample arrives (480 Mbps = 60 MB/s).
const INITIAL_RATE_BPS: f64 = 60_000_000.0;
const MIN_RATE_BPS: f64 = 512_000.0;
const MAX_RATE_BPS: f64 = 250_000_000.0;
const RT_PROP_WINDOW: Duration = Duration::from_secs(10);
const DELAY_BRAKE_THRESHOLD: Duration = Duration::from_millis(15);
const PROBE_BW_CYCLE: [f64; 6] = [1.25, 0.85, 1.0, 1.0, 1.0, 1.0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcPhase {
    Startup,
    Drain,
    ProbeBw(usize),
}

pub struct PathCc {
    phase: CcPhase,
    seeded: bool,
    btl_bw_slots: [f64; 8],
    bw_slot: usize,
    round_count: u64,
    startup_high_bw: f64,
    startup_flat_rounds: u8,
    epoch_start: Option<Instant>,
    epoch_delivered: u64,
    epoch_losses: u32,
    epoch_acks: u32,
    consecutive_losses: u32,
    last_ack_at: Option<Instant>,
    last_loss_decay_at: Option<Instant>,
    loss_ratio: f64,
    loss_sample_at: Option<Instant>,
    rt_prop: Option<(Duration, Instant)>,
    srtt: Option<Duration>,
    latest_rtt: Option<Duration>,
    delay_brake: bool,
    inflight_bytes: usize,
    tokens: f64,
    last_refill: Option<Instant>,
}

impl Default for PathCc {
    fn default() -> Self {
        Self::new()
    }
}

impl PathCc {
    pub fn new() -> Self {
        Self {
            phase: CcPhase::Startup,
            seeded: true,
            btl_bw_slots: [INITIAL_RATE_BPS; 8],
            bw_slot: 0,
            round_count: 0,
            startup_high_bw: INITIAL_RATE_BPS,
            startup_flat_rounds: 0,
            epoch_start: None,
            epoch_delivered: 0,
            epoch_losses: 0,
            epoch_acks: 0,
            consecutive_losses: 0,
            last_ack_at: None,
            last_loss_decay_at: None,
            loss_ratio: 0.0,
            loss_sample_at: None,
            rt_prop: None,
            srtt: None,
            latest_rtt: None,
            delay_brake: false,
            inflight_bytes: 0,
            tokens: 131_072.0,
            last_refill: None,
        }
    }

    pub fn btl_bw_bytes_per_sec(&self) -> f64 {
        self.btl_bw_slots
            .iter()
            .copied()
            .fold(MIN_RATE_BPS, f64::max)
            .clamp(MIN_RATE_BPS, MAX_RATE_BPS)
    }

    pub fn srtt(&self) -> Duration {
        self.srtt
            .or(self.rt_prop.map(|(r, _)| r))
            .unwrap_or(Duration::from_millis(25))
    }

    pub fn inflight_bytes(&self) -> usize {
        self.inflight_bytes
    }

    pub fn delivery_cost_us(&self, latency_us: u64, queued_bytes: u64, now: Instant) -> u64 {
        // A path carrying one bandwidth-delay product is busy, not necessarily queued.
        // Only charge excess flight or the observed carrier backlog, without double counting.
        let rate = self.pacing_rate_bytes_per_sec();
        let flight_budget = self.btl_bw_bytes_per_sec() * self.srtt().as_secs_f64();
        let excess = (self.inflight_bytes as f64 - flight_budget).max(0.0);
        let service_us = (queued_bytes as f64).max(excess) * 1_000_000.0 / rate;
        let loss = self.recent_loss_ratio(now);
        // One lost chunk can hold up the whole ordered stream until recovery.
        // Charge an additional RTT in proportion to recent Split-TCP loss.
        (latency_us as f64 + service_us + loss * self.srtt().as_secs_f64() * 1_000_000.0) as u64
    }

    fn recent_loss_ratio(&self, now: Instant) -> f64 {
        if self.loss_sample_at.is_some_and(|at| now.saturating_duration_since(at) < RT_PROP_WINDOW) {
            self.loss_ratio
        } else {
            0.0
        }
    }

    #[cfg(test)]
    pub fn is_delay_braked(&self) -> bool {
        self.delay_brake
    }

    fn gains(&self) -> (f64, f64) {
        if self.delay_brake {
            return (0.75, 1.15);
        }
        match self.phase {
            CcPhase::Startup => (2.0, 2.0),
            CcPhase::Drain => (0.75, 1.25),
            CcPhase::ProbeBw(idx) => (PROBE_BW_CYCLE[idx % PROBE_BW_CYCLE.len()], 1.5),
        }
    }

    pub fn pacing_rate_bytes_per_sec(&self) -> f64 {
        let (p_gain, _) = self.gains();
        (self.btl_bw_bytes_per_sec() * p_gain).clamp(MIN_RATE_BPS, MAX_RATE_BPS * 1.5)
    }

    pub fn cwnd_bytes(&self) -> usize {
        let (_, c_gain) = self.gains();
        let rtt = self
            .rt_prop
            .map(|(r, _)| r)
            .or(self.srtt)
            .unwrap_or(Duration::from_millis(25))
            .max(Duration::from_millis(2));
        let bdp = self.btl_bw_bytes_per_sec() * rtt.as_secs_f64();
        ((bdp * c_gain) as usize).clamp(MIN_CWND, MAX_CWND)
    }

    pub fn max_burst_bytes(&self) -> f64 {
        (self.pacing_rate_bytes_per_sec() * 0.008).clamp(65_536.0, 1_048_576.0)
    }

    fn refill(&mut self, now: Instant) {
        let rate = self.pacing_rate_bytes_per_sec();
        let max_burst = self.max_burst_bytes();
        if let Some(prev) = self.last_refill {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            if dt > 0.0 {
                self.tokens = (self.tokens + dt * rate).min(max_burst);
            }
        } else {
            self.tokens = max_burst;
        }
        self.last_refill = Some(now);
    }

    pub fn can_send(&mut self, bytes: usize, now: Instant) -> bool {
        if self.inflight_bytes + bytes > self.cwnd_bytes() {
            return false;
        }
        self.refill(now);
        self.tokens >= bytes as f64
    }

    pub fn can_send_retx(&mut self, _bytes: usize, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= -(self.max_burst_bytes() * 0.25)
    }

    pub fn next_send_delay(&mut self, bytes: usize, now: Instant) -> Duration {
        if self.inflight_bytes + bytes > self.cwnd_bytes() {
            return Duration::from_millis(2);
        }
        self.refill(now);
        let need = bytes as f64;
        if self.tokens >= need {
            Duration::ZERO
        } else {
            let deficit = need - self.tokens;
            let secs = (deficit / self.pacing_rate_bytes_per_sec()).clamp(0.0001, 0.020);
            Duration::from_secs_f64(secs)
        }
    }

    pub fn on_send(&mut self, bytes: usize, now: Instant) {
        if self.inflight_bytes == 0 {
            self.epoch_start = Some(now);
            self.epoch_delivered = 0;
            self.last_refill = Some(now);
            self.tokens = self.tokens.max(self.max_burst_bytes() * 0.5);
        } else {
            self.refill(now);
        }
        self.inflight_bytes = self.inflight_bytes.saturating_add(bytes);
        self.tokens = (self.tokens - bytes as f64).max(-self.max_burst_bytes());
    }

    pub fn release_inflight(&mut self, bytes: usize) {
        self.inflight_bytes = self.inflight_bytes.saturating_sub(bytes);
    }

    pub fn on_ack(&mut self, retired_bytes: usize, delivered_bytes: u64, rtt: Option<Duration>, now: Instant) {
        self.inflight_bytes = self.inflight_bytes.saturating_sub(retired_bytes);
        self.epoch_acks = self.epoch_acks.saturating_add(1);
        self.consecutive_losses = 0;
        self.last_ack_at = Some(now);
        self.last_loss_decay_at = None;
        self.epoch_delivered = self.epoch_delivered.saturating_add(delivered_bytes);

        if let Some(sample) = rtt {
            self.latest_rtt = Some(sample);
            self.srtt = Some(match self.srtt {
                Some(prev) => Duration::from_nanos(
                    (prev.as_nanos() as u64 * 7 + sample.as_nanos() as u64) / 8,
                ),
                None => sample,
            });
            let expired = self
                .rt_prop
                .is_none_or(|(min_r, at)| now.saturating_duration_since(at) >= RT_PROP_WINDOW || sample <= min_r);
            if expired {
                self.rt_prop = Some((sample, now));
            }
            if let Some((min_r, _)) = self.rt_prop {
                self.delay_brake = sample > min_r + DELAY_BRAKE_THRESHOLD;
            }
        }

        let start = *self.epoch_start.get_or_insert(now);
        let elapsed = now.saturating_duration_since(start);
        let round_min = self.srtt().max(Duration::from_millis(10));
        if elapsed >= round_min && self.epoch_delivered > 0 {
            let bw_sample = (self.epoch_delivered as f64 / elapsed.as_secs_f64())
                .clamp(MIN_RATE_BPS, MAX_RATE_BPS);
            let substantial = self.epoch_delivered >= 32 * 1024;
            let active_window = substantial && elapsed <= round_min.saturating_mul(3);
            let loaded = self.inflight_bytes >= self.cwnd_bytes() / 2 || self.delay_brake;
            if self.seeded
                && active_window
                && (loaded || self.epoch_losses > 0 || bw_sample >= INITIAL_RATE_BPS)
            {
                self.seeded = false;
                self.btl_bw_slots = [MIN_RATE_BPS; 8];
                self.bw_slot = 0;
                self.btl_bw_slots[0] = bw_sample;
                self.startup_high_bw = bw_sample;
            } else if !self.seeded && active_window {
                let saturating = loaded || bw_sample > self.btl_bw_bytes_per_sec() * 0.85;
                if saturating || bw_sample > self.btl_bw_bytes_per_sec() {
                    self.bw_slot = (self.bw_slot + 1) % self.btl_bw_slots.len();
                    self.btl_bw_slots[self.bw_slot] = bw_sample;
                }
            }

            let total_ev = self.epoch_acks + self.epoch_losses;
            if total_ev >= 10 {
                let inst_loss = f64::from(self.epoch_losses) / f64::from(total_ev);
                self.loss_ratio = self.loss_ratio * 0.5 + inst_loss * 0.5;
                self.loss_sample_at = Some(now);
                if self.loss_ratio >= 0.20 {
                    // Only collapse rate on severe sustained congestion (>=20%), once per RTT epoch.
                    for slot in &mut self.btl_bw_slots {
                        *slot = (*slot * 0.85).max(MIN_RATE_BPS);
                    }
                }
                self.epoch_losses = 0;
                self.epoch_acks = 0;
            }

            if active_window {
                self.round_count += 1;
                let best_bw = self.btl_bw_bytes_per_sec();
                match self.phase {
                    CcPhase::Startup => {
                        if best_bw >= self.startup_high_bw * 1.25 {
                            self.startup_high_bw = best_bw;
                            self.startup_flat_rounds = 0;
                        } else if self.round_count >= 2 && loaded {
                            self.startup_flat_rounds += 1;
                            if self.startup_flat_rounds >= 3 {
                                self.phase = CcPhase::Drain;
                            }
                        }
                    }
                    CcPhase::Drain => {
                        if !self.delay_brake {
                            self.phase = CcPhase::ProbeBw(0);
                        }
                    }
                    CcPhase::ProbeBw(idx) => {
                        self.phase = CcPhase::ProbeBw((idx + 1) % PROBE_BW_CYCLE.len());
                    }
                }
            }

            self.epoch_start = Some(now);
            self.epoch_delivered = 0;
        }
    }

    pub fn on_loss(&mut self, lost_bytes: usize, now: Instant) {
        self.inflight_bytes = self.inflight_bytes.saturating_sub(lost_bytes);
        self.epoch_losses = self.epoch_losses.saturating_add(1);
        self.consecutive_losses = self.consecutive_losses.saturating_add(1);
        // When losses persist across multiple RTT rounds with zero ACKs
        // (e.g. a blackholed carrier or silent peer), decay the bandwidth
        // estimate so pacing cannot stay pinned at the prior peak rate.
        let round_min = self.srtt().max(Duration::from_millis(25));
        let quiet_since = self
            .last_loss_decay_at
            .or(self.last_ack_at)
            .or(self.epoch_start)
            .unwrap_or(now);
        let min_wait = if self.last_loss_decay_at.is_some() {
            round_min
        } else {
            round_min.saturating_mul(2)
        };
        if self.consecutive_losses >= 8
            && now.saturating_duration_since(quiet_since) >= min_wait
        {
            self.seeded = false;
            self.loss_ratio = self.loss_ratio * 0.5 + 0.5;
            self.loss_sample_at = Some(now);
            for slot in &mut self.btl_bw_slots {
                *slot = (*slot * 0.5).max(MIN_RATE_BPS);
            }
            self.phase = CcPhase::Drain;
            self.last_loss_decay_at = Some(now);
            self.epoch_start = Some(now);
            self.epoch_delivered = 0;
            self.epoch_losses = 0;
            self.epoch_acks = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_cost_reflects_queue_pressure_and_recent_data_loss() {
        let mut cc = PathCc::new();
        let start = Instant::now();
        let rtt = Duration::from_millis(40);
        let now = start + rtt;
        for _ in 0..20 {
            cc.on_send(1200, start);
        }
        for _ in 0..10 {
            cc.on_loss(1200, now);
        }
        for _ in 0..10 {
            cc.on_ack(1200, 1200, Some(rtt), now);
        }
        let cost = cc.delivery_cost_us(40_000, 0, now);
        assert!(cost > 40_000);
        assert!(cc.delivery_cost_us(40_000, 500_000, now) > cost);
        assert_eq!(cc.delivery_cost_us(40_000, 0, now + RT_PROP_WINDOW), 40_000);
    }

    #[test]
    fn isolated_one_percent_loss_does_not_collapse_cwnd_or_rate() {
        let mut cc = PathCc::new();
        let start = Instant::now();
        let rtt = Duration::from_millis(40);
        // Simulate 10 rounds at ~80 MB/s (640 Mbps) with 1% random loss (1 loss per 100 ACKs).
        for r in 0..10u64 {
            let now = start + Duration::from_millis(r * 45 + 40);
            for k in 0..100u64 {
                cc.on_send(1440, now);
                if k == 50 {
                    cc.on_loss(1440, now);
                } else {
                    cc.on_ack(1440, 36_000, Some(rtt), now);
                }
            }
        }
        let after_rate = cc.btl_bw_bytes_per_sec();
        let after_cwnd = cc.cwnd_bytes();
        assert!(after_rate >= 50_000_000.0, "rate collapsed to {after_rate}");
        assert!(after_cwnd >= 2_500_000, "cwnd collapsed to {after_cwnd}");
    }

    #[test]
    fn delay_inflation_triggers_queue_drain_brake() {
        let mut cc = PathCc::new();
        let t = Instant::now();
        cc.on_ack(1440, 300_000, Some(Duration::from_millis(24)), t);
        assert!(!cc.is_delay_braked());
        cc.on_ack(1440, 300_000, Some(Duration::from_millis(40)), t + Duration::from_millis(30));
        assert!(cc.is_delay_braked());
        let braked_rate = cc.pacing_rate_bytes_per_sec();
        assert!(braked_rate < cc.btl_bw_bytes_per_sec());
        cc.on_ack(1440, 300_000, Some(Duration::from_millis(26)), t + Duration::from_millis(60));
        assert!(!cc.is_delay_braked());
    }

    #[test]
    fn pacer_bounds_burst_size() {
        let mut cc = PathCc::new();
        let t0 = Instant::now();
        // Idle for 10 seconds cannot accumulate a 10-second burst credit.
        cc.on_send(1440, t0);
        let t_idle = t0 + Duration::from_secs(10);
        let max_b = cc.max_burst_bytes() as usize;
        let mut sent = 0usize;
        while cc.can_send(1440, t_idle) {
            cc.on_send(1440, t_idle);
            sent += 1440;
            assert!(sent <= max_b + 1440, "burst {sent} exceeded max {max_b}");
        }
        assert!(sent > 0 && sent <= max_b);
        assert!(cc.next_send_delay(1440, t_idle) > Duration::ZERO);
    }

    #[test]
    fn idle_gap_does_not_collapse_btl_bw_and_retx_bypasses_cwnd() {
        let mut cc = PathCc::new();
        let t0 = Instant::now();
        cc.on_send(216, t0);
        cc.on_ack(216, 216, Some(Duration::from_millis(24)), t0 + Duration::from_millis(24));
        let t_active = t0 + Duration::from_millis(250);
        cc.on_send(40_000, t_active);
        cc.on_ack(40_000, 40_000, Some(Duration::from_millis(24)), t_active + Duration::from_millis(24));
        assert!(
            cc.btl_bw_bytes_per_sec() >= 50_000_000.0,
            "idle gap collapsed btl_bw to {}",
            cc.btl_bw_bytes_per_sec()
        );
        let full = cc.cwnd_bytes();
        cc.on_send(full, t_active + Duration::from_millis(30));
        assert!(!cc.can_send(1440, t_active + Duration::from_millis(30)));
        assert!(cc.can_send_retx(1440, t_active + Duration::from_millis(50)));
    }

    #[test]
    fn sub_bdp_first_round_still_replaces_initial_seed_when_link_becomes_loaded() {
        let mut cc = PathCc::new();
        let t0 = Instant::now();
        // Round 0: TCP slow-start delivers 64 KiB (>= 32 KiB active_window) with 0 inflight (!loaded).
        cc.on_send(65_536, t0);
        cc.on_ack(65_536, 65_536, Some(Duration::from_millis(30)), t0 + Duration::from_millis(30));
        assert!(cc.btl_bw_bytes_per_sec() >= 50_000_000.0);

        // Round 1: 50 Mbps (6.25 MB/s) link hits delay brake (+20 ms queue) on a 250 KiB epoch.
        let t1 = t0 + Duration::from_millis(70);
        cc.on_send(250_000, t0 + Duration::from_millis(30));
        cc.on_ack(250_000, 250_000, Some(Duration::from_millis(50)), t1);
        let measured = cc.btl_bw_bytes_per_sec();
        assert!(
            measured < 10_000_000.0 && measured > 5_000_000.0,
            "initial 60 MB/s seed leaked into loaded link estimate: {measured}"
        );
    }

    #[test]
    fn sustained_losses_without_acks_decay_btl_bw_and_pacing_rate() {
        let mut cc = PathCc::new();
        let t0 = Instant::now();
        cc.on_ack(1440, 200_000, Some(Duration::from_millis(30)), t0);
        let peak = cc.btl_bw_bytes_per_sec();
        assert!(peak >= 50_000_000.0);

        // Simulate 10 rounds of pure timeouts with zero ACKs.
        for round in 1..=10u64 {
            let now = t0 + Duration::from_millis(round * 60);
            for _ in 0..8 {
                cc.on_send(1440, now);
                cc.on_loss(1440, now);
            }
        }
        assert!(
            cc.btl_bw_bytes_per_sec() <= MIN_RATE_BPS * 2.0,
            "btl_bw stayed pinned at {} despite sustained ACK-less loss",
            cc.btl_bw_bytes_per_sec()
        );
        assert!(cc.pacing_rate_bytes_per_sec() < peak * 0.05);
    }
}
