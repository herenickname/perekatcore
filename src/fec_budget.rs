//! Count useful reconstructions at the peer before allowing full-rate parity.
use crate::fec::Scope;
use std::time::{Duration, Instant};

const SAMPLE_STEP: Duration = Duration::from_micros(6250);
const SAMPLE_BURST: u32 = 4;
const EVIDENCE: Duration = Duration::from_millis(350);
const FULL_LEASE: Duration = Duration::from_millis(250);
pub const MARKED_IP: u8 = 13;
pub const CAPABILITY: &[u8; 4] = b"FX02";
pub const CAP: &[u8; 4] = b"FC01";
pub const REPORT_LEN: usize = 20;

#[derive(Default)]
pub struct Budget {
    scope: Option<Scope>,
    confirmed: bool,
    last_probe: u32,
    pub seen: u64,
    pub recovered: u64,
    previous: Option<(Instant, u64, u64)>,
    recent: [Option<(Instant, u64, u64)>; 3],
    full_until: Option<Instant>,
    next: Option<Instant>,
}

impl Budget {
    pub fn bind(&mut self, scope: Scope) {
        if self.scope != Some(scope) {
            *self = Self {
                scope: Some(scope),
                ..Self::default()
            };
        }
    }
    pub fn write(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(CAP);
        out[4..12].copy_from_slice(&self.seen.to_be_bytes());
        out[12..20].copy_from_slice(&self.recovered.to_be_bytes());
    }
    /// An authenticated, fresh probe must include both the current format and
    /// a complete feedback report. Ignore its outer DF padding.
    pub fn confirm(&mut self, pn: u32, now: Instant, extension: &[u8]) -> bool {
        if pn <= self.last_probe {
            return self.confirmed;
        }
        self.last_probe = pn;
        let fields = extension
            .strip_prefix(CAPABILITY.as_slice())
            .and_then(|tail| tail.strip_prefix(CAP.as_slice()))
            .and_then(|body| body.get(..16))
            .map(|body| {
                (
                    u64::from_be_bytes(body[..8].try_into().expect("seen counter")),
                    u64::from_be_bytes(body[8..].try_into().expect("recovered counter")),
                )
            });
        if let Some((seen, repaired)) = fields.filter(|(seen, repaired)| repaired <= seen) {
            self.confirmed = true;
            self.update(now, seen, repaired);
        } else {
            self.confirmed = false;
            self.full_until = None;
            self.previous = None;
            self.recent = [None; 3];
        }
        self.confirmed
    }
    /// A delayed probe can inherit the negotiated mode for compatibility. Only
    /// the exact fresh, validated report is evidence of this probe's RX size.
    pub fn confirmed_report(&self, pn: u32) -> bool {
        self.confirmed && self.last_probe == pn
    }
    fn update(&mut self, now: Instant, seen: u64, repaired: u64) {
        let last = self.previous.replace((now, seen, repaired));
        let Some((at, n, r)) = last else {
            return;
        };
        if now.saturating_duration_since(at) > EVIDENCE || n > seen || r > repaired {
            self.recent = [None; 3];
            self.full_until = None;
            return;
        }
        let nr = seen - n;
        let rr = repaired - r;
        // Recoveries can arrive in a later reporting interval than parity.
        if nr >= 32 && u128::from(rr) * 64 < u128::from(nr) {
            self.full_until = None;
            self.recent = [None; 3];
            return;
        }
        self.recent.rotate_right(1);
        self.recent[0] = Some((now, nr, rr));
        let (ns, rs) = self
            .recent
            .iter()
            .flatten()
            .filter(|(at, _, _)| now.saturating_duration_since(*at) <= EVIDENCE)
            .fold((0u128, 0u128), |(a, b), (_, n, r)| {
                (a + u128::from(*n), b + u128::from(*r))
            });
        if rr > 0 && rs >= 2 && ns > 0 && rs * 32 >= ns {
            self.full_until = Some(now + FULL_LEASE);
        }
    }
    pub fn full(&self, now: Instant) -> bool {
        self.full_until.is_some_and(|at| now < at)
    }
    pub fn available(&self, now: Instant) -> bool {
        self.full(now)
            || self
                .next
                .is_none_or(|at| at <= now + SAMPLE_STEP * (SAMPLE_BURST - 1))
    }
    pub fn issued(&mut self, now: Instant) {
        if !self.full(now) {
            self.next = Some(self.next.unwrap_or(now).max(now) + SAMPLE_STEP);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_probe_caps_bursts_and_positive_feedback_has_a_finite_lease() {
        let mut b = Budget::default();
        let t = Instant::now();
        let report = |n: u64, r: u64| {
            let mut a = [0u8; 4 + REPORT_LEN];
            a[..4].copy_from_slice(CAPABILITY);
            a[4..8].copy_from_slice(CAP);
            a[8..16].copy_from_slice(&n.to_be_bytes());
            a[16..].copy_from_slice(&r.to_be_bytes());
            a
        };
        for _ in 0..4 {
            assert!(b.available(t));
            b.issued(t);
        }
        assert!(!b.available(t));
        assert!(b.available(t + SAMPLE_STEP));
        b.confirm(5, t, &report(0, 0));
        b.confirm(6, t + SAMPLE_STEP, &report(10, 2));
        assert!(b.full(t + SAMPLE_STEP));
        assert!(!b.full(t + FULL_LEASE + SAMPLE_STEP));
        b.confirm(4, t + SAMPLE_STEP * 2, &report(100, 2));
        assert!(b.full(t + SAMPLE_STEP * 2));
        b.confirm(7, t + SAMPLE_STEP * 3, &report(100, 2));
        assert!(!b.full(t + SAMPLE_STEP * 3));
    }

    #[test]
    fn requires_current_marker_and_complete_possible_feedback_only_new_probes_change_state() {
        let t = Instant::now();
        let mut b = Budget::default();
        let mut report = [0u8; 4 + REPORT_LEN + 5];
        report[..4].copy_from_slice(CAPABILITY);
        b.write(&mut report[4..]);
        let mut legacy = report;
        legacy[..4].copy_from_slice(b"FX01");
        let mut no_feedback = report;
        no_feedback[4..8].fill(0);
        let mut impossible = report;
        impossible[23] = 1;
        assert!(!b.confirm(1, t, &legacy)); // deployed R74 and experimental R72
        assert!(!b.confirm(2, t, b"")); // R69
        assert!(!b.confirm(3, t, &no_feedback));
        assert!(!b.confirm(4, t, &report[..23]));
        assert!(!b.confirm(5, t, &impossible));
        assert!(b.confirm(6, t, &report));
        assert!(b.confirm(4, t, &legacy));
        assert!(!b.confirmed_report(4));
        assert!(b.confirmed_report(6)); // delayed replay-accepted old probe
        assert!(!b.confirm(7, t, &no_feedback));
        assert!(!b.confirm(6, t, &report)); // stale capability cannot re-arm
        assert!(b.confirm(8, t, &report)); // a new valid report may re-arm
    }
}
