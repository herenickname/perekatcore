//! Additional eligibility for sending independent TCP flows on a second path.
//! The ordinary selector still decides single-path service when all proofs expire.
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Admission {
    #[default]
    Starting,
    Qualified,
    Recovering,
}

#[derive(Debug, Default)]
pub(super) struct Health {
    last: Option<(Instant, Instant)>,
    baseline: Option<(Duration, Instant)>,
    good: u8,
    slow: u8,
    admission: Admission,
    // The old upper PLPMTU proof can outlive a loss of TCP admission. Track
    // the largest actual DF write proved since that loss on this binding.
    size_fence: Option<Instant>,
    size_proof: Option<(u16, Instant)>,
}

impl Health {
    pub(super) fn withdraw_size(&mut self, at: Instant) {
        self.size_proof = None;
        self.size_fence = Some(self.size_fence.map_or(at, |prior| prior.max(at)));
    }
    pub(super) fn record(&mut self, sent: Instant, arrived: Instant, size: u16, ttl: Duration) {
        self.record_inner(sent, arrived, size, ttl, false);
    }
    pub(super) fn record_cross(
        &mut self,
        sent: Instant,
        arrived: Instant,
        size: u16,
        ttl: Duration,
    ) {
        self.record_inner(sent, arrived, size, ttl, true);
    }
    fn record_inner(
        &mut self,
        sent: Instant,
        arrived: Instant,
        size: u16,
        ttl: Duration,
        cross_path: bool,
    ) {
        if self.last.is_some_and(|(s, _)| sent <= s) {
            return;
        }
        let rtt = arrived.saturating_duration_since(sent);
        let fresh = self
            .baseline
            .filter(|(_, at)| arrived.saturating_duration_since(*at) < Duration::from_secs(30));
        let baseline = if cross_path {
            fresh.map_or(rtt, |(v, _)| v)
        } else {
            let b = fresh.map_or(rtt, |(v, _)| v.min(rtt));
            let since = fresh.map_or(arrived, |(_, t)| t);
            self.baseline = Some((b, since));
            b
        };
        let lag = (3 * baseline).max(baseline + Duration::from_millis(60));
        if let Some(expired) = self
            .last
            .and_then(|(_, a)| a.checked_add(self.lease()))
            .filter(|expiry| arrived > *expiry)
        {
            self.good = 0;
            self.slow = 0;
            self.admission = Admission::Recovering;
            self.withdraw_size(expired);
        }
        self.last = Some((sent, arrived));
        if !cross_path && rtt > lag {
            self.slow = self.slow.saturating_add(1);
            self.good = 0;
            if self.slow >= 2 {
                self.admission = Admission::Recovering;
                self.withdraw_size(arrived);
            }
        } else {
            self.good = self.good.saturating_add(1);
            self.slow = 0;
            if self.good >= 2 {
                self.admission = Admission::Qualified;
            }
        }
        if self.size_fence.is_none_or(|at| sent >= at)
            && self
                .size_proof
                .is_none_or(|(old, at)| size >= old || arrived.saturating_duration_since(at) >= ttl)
        {
            self.size_proof = Some((size, arrived));
        }
    }
    fn lease(&self) -> Duration {
        // Full authenticated probes are sent every 100 ms on each live socket.
        self.baseline
            .map_or(Duration::from_millis(350), |(rtt, _)| {
                (3 * rtt + Duration::from_millis(250))
                    .clamp(Duration::from_millis(350), Duration::from_secs(2))
            })
    }
    pub(super) fn size_limit(
        &self,
        now: Instant,
        ttl: Duration,
        floor: u16,
    ) -> Option<(u16, Duration)> {
        let (size, at) = self.size_proof?;
        let age = now.checked_duration_since(at)?;
        if age < ttl {
            Some((size, age))
        } else {
            // Each full-sized probe proves at least the floor.
            let (_, last) = self.last?;
            let age = now.checked_duration_since(last)?;
            (age < ttl).then_some((floor, age))
        }
    }
    pub(super) fn eligible(&self, now: Instant) -> bool {
        self.recent_receipt(now) && self.admission == Admission::Qualified
    }
    pub(super) fn recent_receipt(&self, now: Instant) -> bool {
        self.last.is_some_and(|(_, at)| {
            now.checked_duration_since(at)
                .is_some_and(|elapsed| elapsed <= self.lease())
        })
    }
    /// A fresh binding can forward on its first size proof. When a known
    /// binding loses its lease or returns two slow receipts, it must requalify.
    pub(super) fn nondegraded(&self, now: Instant) -> bool {
        self.admission != Admission::Recovering && self.recent_receipt(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_authenticated_receipts_admit_then_withdraw_and_requalify() {
        let mut h = Health::default();
        let ttl = Duration::from_secs(3);
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        h.record(at(0), at(10), 1500, ttl);
        assert!(!h.eligible(at(10)));
        h.record(at(100), at(110), 1500, ttl);
        assert!(h.eligible(at(110)));
        assert!(!h.eligible(at(470)));
        h.record(at(500), at(510), 1500, ttl);
        assert!(!h.eligible(at(510)));
        h.record(at(600), at(610), 1500, ttl);
        assert!(h.eligible(at(610)));
        h.record(at(700), at(810), 1500, ttl);
        h.record(at(800), at(910), 1500, ttl);
        assert!(!h.eligible(at(910)));
        h.record(at(750), at(930), 1500, ttl);
        assert!(!h.eligible(at(930)));
        h.record(at(1000), at(1010), 1500, ttl);
        h.record(at(1100), at(1110), 1500, ttl);
        assert!(h.eligible(at(1110)));
    }
}
