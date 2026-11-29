//! A single, time-separated original ciphertext copy for an already established
//! lane that hit the ordinal span limit. Fresh protected bytes fund the copies.
use crate::fec::Scope;
use serde::Serialize;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const RECORDS: usize = 96;
const BYTES: usize = 144_000;
const DENOMINATOR: u64 = 128;
const DELAY: Duration = Duration::from_millis(16);
const TTL: Duration = Duration::from_millis(54);
const SPACING: Duration = Duration::from_micros(500);
pub const HORIZON: u32 = 1024;

#[derive(Default, Serialize)]
pub struct Stats {
    pub eligible: u64,
    pub queued: u64,
    pub sent: u64,
    pub original_outer_bytes: u64,
    pub copy_outer_bytes: u64,
    pub budget_denied: u64,
    pub capacity_denied: u64,
    pub stale: u64,
    pub scope_denied: u64,
    pub mtu_denied: u64,
    pub local_busy: u64,
    pub send_errors: u64,
    pub peak_bytes: usize,
    pub peak_records: usize,
}

pub struct Copy {
    pub scope: Scope,
    pub selected_since: Instant,
    pub wire: Box<[u8]>,
    pub saved: u8,
    pub pn: u32,
    pub charge: usize,
    born: Instant,
}

impl Copy {
    pub fn recent(&self, last_sealed: u32) -> bool {
        last_sealed
            .checked_sub(self.pn)
            .is_some_and(|distance| distance < HORIZON)
    }
}

#[derive(Default)]
pub struct Queue {
    pending: VecDeque<Copy>,
    bytes: usize,
    // Credit is measured in source bytes. 128 earns one outer copy byte.
    credit: u64,
    last_earned: u64,
    next_slot: Option<Instant>,
    pub stats: Stats,
}

impl Queue {
    pub fn reset(&mut self, earned: u64) {
        self.stats.scope_denied += self.pending.len() as u64;
        self.pending.clear();
        self.bytes = 0;
        self.credit = 0;
        self.last_earned = earned;
        self.next_slot = None;
    }
    #[allow(clippy::too_many_arguments)]
    pub fn admit(
        &mut self,
        scope: Scope,
        wire: &[u8],
        saved: u8,
        now: Instant,
        earned: u64,
        selected_since: Instant,
        ip_and_carrier: usize,
    ) {
        self.stats.eligible += 1;
        let charge = wire.len() + ip_and_carrier;
        self.stats.original_outer_bytes += charge as u64;
        self.credit = self
            .credit
            .saturating_add(earned.saturating_sub(self.last_earned))
            .min(BYTES as u64 * DENOMINATOR);
        self.last_earned = earned;
        let debit = charge as u64 * DENOMINATOR;
        if self.pending.len() >= RECORDS || charge > BYTES.saturating_sub(self.bytes) {
            self.stats.capacity_denied += 1;
            return;
        }
        if self.credit < debit {
            self.stats.budget_denied += 1;
            return;
        }
        self.credit -= debit;
        self.bytes += charge;
        self.pending.push_back(Copy {
            scope,
            selected_since,
            wire: wire.into(),
            saved,
            charge,
            pn: u32::from_be_bytes(wire[..4].try_into().expect("sealed header")),
            born: now,
        });
        self.stats.queued += 1;
        self.stats.peak_bytes = self.stats.peak_bytes.max(self.bytes);
        self.stats.peak_records = self.stats.peak_records.max(self.pending.len());
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.pending.front().map(|v| {
            let due = v.born + DELAY;
            self.next_slot.map_or(due, |at| at.max(due))
        })
    }
    pub fn take_due(&mut self, now: Instant) -> Option<Copy> {
        while self.deadline().is_some_and(|t| t <= now) {
            let next = self.pending.pop_front().expect("deadline with front");
            self.bytes -= next.charge;
            if now.saturating_duration_since(next.born) >= TTL {
                self.stats.stale += 1;
                continue;
            }
            self.next_slot = Some(now + SPACING);
            return Some(next);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perekat_path_policy::PathKey;
    fn scope() -> Scope {
        Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 3,
            },
            peer: "192.0.2.2:443".parse().unwrap(),
        }
    }
    #[test]
    fn one_unchanged_sealed_record_only_when_funded_and_due() {
        let now = Instant::now();
        let s = scope();
        let wire = [0, 0, 0, 1, 11, 12, 13, 14];
        let mut q = Queue::default();
        let credit = (wire.len() as u64 + 28) * 128;
        q.admit(s, &wire, 0, now, credit - 1, now, 28);
        assert_eq!(q.stats.budget_denied, 1);
        q.admit(s, &wire, 0, now, credit, now, 28);
        assert_eq!(q.stats.queued, 1);
        assert!(q.take_due(now + DELAY - Duration::from_micros(1)).is_none());
        let v = q.take_due(now + DELAY).unwrap();
        assert_eq!(&*v.wire, &wire);
        assert_eq!(v.scope, s);
        assert!(v.recent(1024));
        assert!(!v.recent(1025));
        assert!(!v.recent(0));
        assert!(q.take_due(now + TTL).is_none());
    }
    #[test]
    fn queue_limit_spacing_expiry_and_reset_are_bounded() {
        let mut q = Queue::default();
        let s = scope();
        let t = Instant::now();
        let wire = [1; 1472];
        for _ in 0..110 {
            q.admit(s, &wire, 0, t, u64::MAX / 2, t, 28);
        }
        assert_eq!(q.stats.peak_records, 96);
        assert_eq!(q.stats.peak_bytes, 144000);
        assert!(q.take_due(t + DELAY).is_some());
        assert!(q.take_due(t + DELAY).is_none());
        assert!(q.take_due(t + TTL).is_none());
        assert_eq!(q.stats.stale, 95);
        q.reset(100_000_000);
        q.admit(s, &wire, 0, t, 100_000_000, t, 28);
        assert_eq!(q.bytes, 0);
        assert_eq!(q.stats.budget_denied, 1);
    }
}
