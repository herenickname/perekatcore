//! Short bidirectional reachability receipts, independent of PMTU probes.
//! An individual miss changes neither data eligibility nor a route's MTU.
use super::{age, PolicyError, ProbeToken};
use std::time::{Duration, Instant};

const MIN_TTL: Duration = Duration::from_millis(250);
const MIN_GOOD_RTT: Duration = Duration::from_millis(35);
const MAX_GOOD_RTT: Duration = Duration::from_millis(250);
const MIN_DEADLINE: Duration = Duration::from_millis(25);
const MAX_DEADLINE: Duration = Duration::from_millis(220);
const BOOTSTRAP_DEADLINE: Duration = Duration::from_millis(250);
const MIN_RTT_WINDOW: Duration = Duration::from_secs(30);
const BASELINE_AGE: Duration = Duration::from_millis(500);
const STANDBY_AGE: Duration = Duration::from_millis(100);
const SPACING: Duration = Duration::from_millis(15);
const RETURN_HOLD: Duration = Duration::from_millis(750);
const MAX_RETURN_HOLD: Duration = Duration::from_secs(3);
pub(super) const SWITCH_SPACING: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug)]
struct Flight {
    token: ProbeToken,
    sent: Instant,
    deadline: Duration,
    ttl: Duration,
    late_ack_seen: bool,
}
#[derive(Clone, Copy, Debug)]
struct Good {
    sent: Instant,
    rtt: Duration,
}

#[derive(Debug, Default)]
pub(super) struct FastHealth {
    flights: [Option<Flight>; 16],
    // Newest send first. Old, reordered acknowledgements cannot make a lane
    // appear to have recovered after the send which actually went missing.
    good: [Option<Good>; 3],
    min_rtt: Option<(Duration, Instant)>,
    last_responsive: Option<Instant>,
    last_sent: Option<Instant>,
    pub(super) sidelined: Option<Instant>,
}

impl FastHealth {
    fn current_min_rtt(&self, now: Instant) -> Option<Duration> {
        self.min_rtt
            .filter(|(_, at)| age(now, *at).is_some_and(|a| a < MIN_RTT_WINDOW))
            .map(|(rtt, _)| rtt)
    }
    fn good_rtt(&self, now: Instant) -> Duration {
        self.current_min_rtt(now).map_or(MAX_GOOD_RTT, |m| {
            (m.saturating_mul(2) + Duration::from_millis(15)).clamp(MIN_GOOD_RTT, MAX_GOOD_RTT)
        })
    }
    fn baseline_age(&self, now: Instant) -> Duration {
        (self.good_rtt(now).saturating_mul(8)).max(BASELINE_AGE)
    }
    fn standby_age(&self, now: Instant) -> Duration {
        (self.good_rtt(now) + Duration::from_millis(65)).max(STANDBY_AGE)
    }
    fn deadline_for(&self, now: Instant) -> Duration {
        let Some(min_rtt) = self.current_min_rtt(now) else {
            return BOOTSTRAP_DEADLINE;
        };
        let b_age = self.baseline_age(now);
        let baseline = self
            .good
            .iter()
            .flatten()
            .filter(|g| age(now, g.sent).is_some_and(|a| a < b_age))
            .map(|g| g.rtt)
            .max()
            .unwrap_or(min_rtt);
        (baseline.saturating_mul(2) + Duration::from_millis(15)).clamp(MIN_DEADLINE, MAX_DEADLINE)
    }
    fn flight_ttl(deadline: Duration) -> Duration {
        (deadline.saturating_mul(3)).max(MIN_TTL)
    }
    pub(super) fn is_sidelined(&self, now: Instant) -> bool {
        self.sidelined
            .is_some_and(|t| age(now, t).is_none_or(|v| v < MAX_RETURN_HOLD))
    }
    pub(super) fn contains(&self, token: ProbeToken, now: Instant) -> bool {
        self.flights
            .iter()
            .flatten()
            .any(|p| p.token == token && age(now, p.sent).is_some_and(|d| d < p.ttl))
    }
    pub(super) fn has_flight(&self, token: ProbeToken) -> bool {
        self.flights
            .iter()
            .flatten()
            .any(|p| p.token == token && !p.late_ack_seen)
    }
    pub(super) fn record(&mut self, token: ProbeToken, now: Instant) -> Result<(), PolicyError> {
        if self.last_sent.is_some_and(|t| now < t) {
            return Err(PolicyError::ClockOrder);
        }
        let deadline = self.deadline_for(now);
        let ttl = Self::flight_ttl(deadline);
        let slot = self
            .flights
            .iter_mut()
            .find(|v| v.is_none_or(|p| age(now, p.sent).is_some_and(|d| d >= p.ttl)))
            .ok_or(PolicyError::TooManyProbes)?;
        *slot = Some(Flight {
            token,
            sent: now,
            deadline,
            ttl,
            late_ack_seen: false,
        });
        self.last_sent = Some(now);
        Ok(())
    }
    pub(super) fn ack(&mut self, token: ProbeToken, now: Instant) -> Result<(), PolicyError> {
        self.ack_inner(token, now, false)
    }
    /// Cross-path health relay confirms forward A->B delivery via a healthy alternate return path.
    /// Does not let cross-path return delay pollute min_rtt or fail on tight direct deadlines.
    pub(super) fn ack_cross(&mut self, token: ProbeToken, now: Instant) -> Result<(), PolicyError> {
        self.ack_inner(token, now, true)
    }
    fn ack_inner(
        &mut self,
        token: ProbeToken,
        now: Instant,
        cross_path: bool,
    ) -> Result<(), PolicyError> {
        let slot = self
            .flights
            .iter_mut()
            .find(|v| v.is_some_and(|p| p.token == token && !p.late_ack_seen))
            .ok_or(PolicyError::UnknownToken)?;
        let p = slot.expect("matched token");
        let rtt = age(now, p.sent).ok_or(PolicyError::ClockOrder)?;
        if rtt >= p.ttl {
            *slot = None;
            return Err(PolicyError::Expired);
        }
        if !cross_path && rtt > p.deadline {
            // A real, late response corroborates loss of prompt service. It
            // cannot extend the evidence lease or count twice.
            slot.as_mut().expect("matched token").late_ack_seen = true;
            return Ok(());
        }
        *slot = None;
        if self.last_responsive.is_some_and(|t| p.sent <= t) {
            return Ok(());
        }
        self.last_responsive = Some(p.sent);
        let good_cutoff = self.good_rtt(now);
        let sample_rtt = if cross_path {
            self.current_min_rtt(now).unwrap_or(rtt).min(good_cutoff)
        } else {
            if self
                .min_rtt
                .is_none_or(|(m, at)| age(now, at).is_none_or(|a| a >= MIN_RTT_WINDOW) || rtt < m)
            {
                self.min_rtt = Some((rtt, now));
            }
            rtt
        };
        if cross_path || sample_rtt <= self.good_rtt(now) {
            self.good.rotate_right(1);
            self.good[0] = Some(Good {
                sent: p.sent,
                rtt: sample_rtt,
            });
            if let Some(since) = self.sidelined {
                let standby_age = self.standby_age(now);
                if age(now, since).is_some_and(|a| a >= RETURN_HOLD)
                    && self.good.iter().all(|v| {
                        v.is_some_and(|g| {
                            g.sent > since && age(now, g.sent).is_some_and(|a| a <= standby_age)
                        })
                    })
                    && self.good[0].zip(self.good[2]).is_some_and(|(a, b)| {
                        age(a.sent, b.sent).is_some_and(|gap| gap >= 2 * SPACING)
                    })
                {
                    self.sidelined = None;
                }
            }
        }
        Ok(())
    }
    fn overdue(&self, p: Flight, now: Instant) -> bool {
        self.last_responsive.is_some_and(|t| p.sent > t)
            && age(now, p.sent).is_some_and(|d| d > p.deadline && d < p.ttl)
    }
    /// Earliest missing send and age of the newer of two separated misses.
    pub(super) fn active_failure(&self, now: Instant) -> Option<(Instant, Duration)> {
        let baseline_age = self.baseline_age(now);
        if !self
            .good
            .iter()
            .all(|v| v.is_some_and(|g| age(now, g.sent).is_some_and(|d| d <= baseline_age)))
        {
            return None;
        }
        if self.good[0]
            .zip(self.good[2])
            .is_none_or(|(new, old)| age(new.sent, old.sent).is_none_or(|d| d < 2 * SPACING))
        {
            return None;
        }
        let mut oldest = None;
        let mut newest = None;
        for p in self
            .flights
            .iter()
            .flatten()
            .filter(|f| self.overdue(**f, now))
        {
            oldest = Some(oldest.map_or(p.sent, |v: Instant| v.min(p.sent)));
            newest = Some(newest.map_or(p.sent, |v: Instant| v.max(p.sent)));
        }
        let earliest = oldest?;
        let latest = newest?;
        if age(latest, earliest)? < SPACING {
            return None;
        }
        Some((earliest, age(now, latest)?))
    }
    /// Two separately sent, recently answered packets on the other binding,
    /// both after the first missed send. No newer overdue test on this lane.
    pub(super) fn standby_cost(
        &self,
        first_missing: Instant,
        elapsed: Duration,
        now: Instant,
    ) -> Option<Duration> {
        if self.is_sidelined(now) {
            return None;
        }
        let a = self.good[0]?;
        let b = self.good[1]?;
        let cost = a.rtt.max(b.rtt);
        if b.sent < first_missing
            || age(now, b.sent)? > self.standby_age(now)
            || age(a.sent, b.sent)? < SPACING
            || cost + Duration::from_millis(3) >= elapsed
            || self.flights.iter().flatten().any(|f| self.overdue(*f, now))
        {
            return None;
        }
        Some(cost)
    }
}
