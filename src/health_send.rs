//! A failed send is local evidence, never a transmitted challenge or an ACK.
use crate::fec::Scope;
use serde::Serialize;
use std::time::{Duration, Instant};

const SPACING: Duration = Duration::from_millis(15);
const LEASE: Duration = Duration::from_millis(125);
#[derive(Default, Serialize)]
pub(crate) struct Stats {
    pub accepted: u64,
    pub eperm: u64,
    pub eacces: u64,
    pub other_errors: u64,
    pub withdrawals: u64,
    pub peak_streak: u8,
    pub withdrawn_epoch: Option<u64>,
}
#[derive(Default)]
pub(crate) struct HealthSends {
    pub stats: Stats,
    streak: Option<(Scope, Instant, Instant, u8)>,
}
impl HealthSends {
    pub fn accepted(&mut self) {
        self.stats.accepted += 1;
        self.streak = None;
    }
    pub fn error(&mut self, scope: Scope, errno: Option<i32>, now: Instant) -> Option<Instant> {
        match errno {
            Some(libc::EPERM) => self.stats.eperm += 1,
            Some(libc::EACCES) => self.stats.eacces += 1,
            _ => {
                self.stats.other_errors += 1;
                self.streak = None;
                return None;
            }
        }
        let (first, last, count) = match self.streak {
            Some((prior, first, last, count))
                if prior == scope && now >= last && now.duration_since(first) <= LEASE =>
            {
                if now.duration_since(last) < SPACING {
                    return None;
                }
                (first, now, count.saturating_add(1))
            }
            _ => (now, now, 1),
        };
        self.stats.peak_streak = self.stats.peak_streak.max(count);
        self.streak = Some((scope, first, last, count));
        (count >= 3).then_some(first)
    }
    pub fn withdrew(&mut self, scope: Scope) {
        self.streak = None;
        self.stats.withdrawals += 1;
        self.stats.withdrawn_epoch = Some(scope.key.epoch);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use perekat_path_policy::PathKey;
    fn scope(epoch: u64, port: u16) -> Scope {
        Scope {
            key: PathKey {
                id: 0,
                generation: 7,
                epoch,
            },
            peer: ([192, 0, 2, 7], port).into(),
        }
    }
    #[test]
    fn independent_denials_only_same_scope_success_other_and_expiration_reset() {
        let mut h = HealthSends::default();
        let t = Instant::now();
        let dt = Duration::from_millis;
        let a = scope(1, 6500);
        let perm = Some(libc::EPERM);
        let denied = Some(libc::EACCES);
        assert_eq!(h.error(a, perm, t), None);
        assert_eq!(h.error(a, perm, t + dt(1)), None);
        assert_eq!(h.error(a, denied, t + dt(20)), None);
        assert_eq!(h.error(a, perm, t + dt(40)), Some(t));
        h.accepted();
        assert_eq!(h.error(a, perm, t + dt(60)), None);
        assert_eq!(h.error(a, Some(libc::ENOBUFS), t + dt(80)), None);
        assert_eq!(h.error(a, perm, t + dt(100)), None);
        assert_eq!(h.error(a, perm, t + dt(120)), None);
        assert_eq!(h.error(scope(2, 6500), perm, t + dt(140)), None);
        assert_eq!(h.error(scope(2, 6600), perm, t + dt(160)), None);
        assert_eq!(h.error(scope(2, 6600), denied, t + dt(320)), None);
        assert_eq!(h.stats.withdrawals, 0);
        assert_eq!(h.stats.accepted, 1);
    }
}
