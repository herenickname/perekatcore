//! Direction-local affinity for already authenticated, PMTU-fit TCP paths.
use perekat_path_policy::{PathId, Route};
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

const LIMIT: usize = 4096;
const IDLE: Duration = Duration::from_secs(120);
const SWEEP: Duration = Duration::from_secs(4);
const MAX_TICKETS: u8 = 4;

pub type Flow = (u64, u64);

struct Entry {
    path: Option<PathId>,
    selected: u8,
    assigned_at: Option<Instant>,
    last_seen: Instant,
}

#[derive(Default)]
pub struct Affinities {
    entries: HashMap<Flow, Entry>,
    last_sweep: Option<Instant>,
}

impl Affinities {
    pub fn path(&mut self, flow: Flow, now: Instant) -> Option<PathId> {
        let entry = self.entries.get_mut(&flow)?;
        if now.saturating_duration_since(entry.last_seen) >= IDLE {
            return None;
        }
        entry.last_seen = now;
        entry.path
    }

    pub fn assigned_age(&self, flow: Flow, now: Instant) -> Option<Duration> {
        let entry = self.entries.get(&flow)?;
        Some(now.saturating_duration_since(entry.assigned_at?))
    }

    fn entry(&mut self, flow: Flow, now: Instant) -> Option<&mut Entry> {
        if self.entries.len() >= LIMIT
            && self
                .last_sweep
                .is_none_or(|last| now.saturating_duration_since(last) >= SWEEP)
        {
            self.entries
                .retain(|_, e| now.saturating_duration_since(e.last_seen) < IDLE);
            self.last_sweep = Some(now);
        }
        if self.entries.len() >= LIMIT && !self.entries.contains_key(&flow) {
            return None;
        }
        let fresh = || Entry {
            path: None,
            selected: 0,
            assigned_at: None,
            last_seen: now,
        };
        let entry = self.entries.entry(flow).or_insert_with(fresh);
        if now.saturating_duration_since(entry.last_seen) >= IDLE {
            *entry = fresh();
        }
        entry.last_seen = now;
        Some(entry)
    }

    pub fn insert(&mut self, flow: Flow, path: PathId, now: Instant) {
        if let Some(entry) = self.entry(flow, now) {
            entry.path = Some(path);
            entry.assigned_at = Some(now);
        }
    }

    pub fn observe(&mut self, flow: Flow, path: PathId, now: Instant) {
        if let Some(entry) = self.entry(flow, now) {
            entry.selected |= 1 << path;
        }
    }

    pub fn receipts(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = (u64, u64, Option<PathId>, u8)> + '_ {
        self.entries
            .iter()
            .filter(move |(_, e)| now.saturating_duration_since(e.last_seen) < IDLE)
            .map(|(&(left, right), e)| (left, right, e.path, e.selected))
    }
}

#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub route: Route,
    pub name: &'a str,
    pub delivery_bps: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct WeightedCandidate<'a> {
    pub route: Route,
    pub name: &'a str,
    pub cost_us: u64,
    pub tx_depth: usize,
}

fn hrw_max_ticket(flow: Flow, name: &str, tickets: u8) -> u64 {
    (0..tickets)
        .map(|ticket| {
            let mut h = DefaultHasher::new();
            (flow, name, ticket).hash(&mut h);
            h.finish()
        })
        .max()
        .unwrap_or(0)
}

/// Choose a path weighted by inverse latency/loss cost and TX queue headroom,
/// avoiding positive-feedback saturation of an already backlogged carrier.
pub fn choose_balanced<'a>(
    flow: Flow,
    candidates: impl Iterator<Item = WeightedCandidate<'a>> + Clone,
) -> Option<Route> {
    const WEIGHT_MAX_TICKETS: u64 = 8;
    let raw_weight = |c: &WeightedCandidate<'_>| -> u64 {
        let base = 1_000_000u64 / c.cost_us.max(1000);
        let queue_penalty = 1 + (c.tx_depth as u64) / 32;
        (base / queue_penalty).max(1)
    };
    let max_w = candidates
        .clone()
        .map(|c| raw_weight(&c))
        .max()
        .filter(|m| *m > 0)?;
    candidates
        .map(|c| {
            let tickets = ((raw_weight(&c) * WEIGHT_MAX_TICKETS).div_ceil(max_w))
                .clamp(1, WEIGHT_MAX_TICKETS) as u8;
            (hrw_max_ticket(flow, c.name, tickets), c.route)
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, route)| route)
}

/// Every ticket hashes independently. With fresh samples on all candidates,
/// the ratio is deliberately coarse, and every path gets at least one ticket.
/// A path with no recent loaded delivery sample has unknown capacity. In
/// that case every candidate has one ticket, just as with no sample at all.
pub fn choose<'a>(
    flow: Flow,
    candidates: impl Iterator<Item = Candidate<'a>> + Clone,
    rate_bias: bool,
) -> Option<Route> {
    let high = if rate_bias {
        candidates.clone().try_fold(0, |high, candidate| {
            candidate
                .delivery_bps
                .filter(|rate| *rate > 0)
                .map(|rate| high.max(rate))
        })
    } else {
        None
    };
    candidates
        .map(|candidate| {
            let tickets = high.map_or(1, |high| {
                (u128::from(candidate.delivery_bps.unwrap()) * u128::from(MAX_TICKETS))
                    .div_ceil(u128::from(high)) as u8
            });
            let score = (0..tickets)
                .map(|ticket| {
                    let mut h = DefaultHasher::new();
                    (flow, candidate.name, ticket).hash(&mut h);
                    h.finish()
                })
                .max()
                .unwrap_or(0);
            (score, candidate.route)
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, route)| route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perekat_path_policy::PathKey;

    fn candidate(id: u8, name: &str, rate: Option<u64>) -> Candidate<'_> {
        Candidate {
            route: Route {
                key: PathKey {
                    id,
                    generation: 1,
                    epoch: 1,
                },
                outer_l3: 1500,
                inner_mtu: 1440,
                age: Duration::ZERO,
            },
            name,
            delivery_bps: rate,
        }
    }

    #[test]
    fn rate_bias_preserves_exploration_and_unknown_paths_start_equal() {
        let sample = |rates: [Option<u64>; 3], rate_bias| {
            let choices = [
                candidate(0, "gre", rates[0]),
                candidate(1, "tls", rates[1]),
                candidate(2, "quic", rates[2]),
            ];
            let mut slots = [0; 3];
            for port in 0..4000 {
                let route = choose(
                    (0x0102_0304_0000 + port, 0x0506_0708_01bb),
                    choices.into_iter(),
                    rate_bias,
                )
                .unwrap();
                slots[usize::from(route.key.id)] += 1;
            }
            slots
        };
        let default = crate::config::Traffic::default();
        assert!(!default.multipath_rate_bias);
        let opt_in: crate::config::Traffic =
            serde_json::from_str(r#"{"multipath_rate_bias":true}"#).unwrap();
        assert!(opt_in.multipath_rate_bias);
        let rates = [Some(400), Some(200), Some(100)];
        let balanced = sample(rates, default.multipath_rate_bias);
        assert!(balanced.iter().all(|v| (1150..=1500).contains(v)));
        assert_eq!(
            balanced,
            sample([Some(400), None, Some(100)], opt_in.multipath_rate_bias)
        );
        let weighted = sample(rates, opt_in.multipath_rate_bias);
        assert!(weighted[0] > weighted[1] && weighted[1] > weighted[2] && weighted[2] > 450);
    }

    #[test]
    fn assigned_flow_remains_pinned_until_idle_or_reassigned_by_caller() {
        let mut table = Affinities::default();
        let now = Instant::now();
        table.insert((12, 34), 1, now);
        assert_eq!(table.path((12, 34), now + Duration::from_secs(60)), Some(1));
        table.observe((12, 34), 1, now + Duration::from_secs(60));
        table.insert((12, 34), 2, now + Duration::from_secs(61));
        table.observe((12, 34), 2, now + Duration::from_secs(61));
        assert_eq!(
            table
                .receipts(now + Duration::from_secs(61))
                .collect::<Vec<_>>(),
            [(12, 34, Some(2), 0b0110)]
        );
        assert_eq!(table.path((12, 34), now + Duration::from_secs(181)), None);
        assert_eq!(table.receipts(now + Duration::from_secs(181)).count(), 0);
    }

    #[test]
    fn admission_is_bounded_without_reassigning_live_flows() {
        let mut table = Affinities::default();
        let now = Instant::now();
        for id in 0..LIMIT {
            table.insert((id as u64, 3), 1, now);
        }
        table.insert((LIMIT as u64, 3), 2, now);
        assert_eq!(table.path((LIMIT as u64, 3), now), None);
        assert_eq!(table.path((0, 3), now), Some(1));
        table.insert((0, 3), 2, now);
        assert_eq!(table.path((0, 3), now), Some(2));
        table.insert((LIMIT as u64, 3), 2, now + IDLE);
        assert_eq!(table.receipts(now + IDLE).count(), 1);
    }

    #[test]
    fn queue_headroom_and_inverse_cost_shift_load_away_from_backlogged_path() {
        let make = |id: u8, name: &'static str, cost_us: u64, tx_depth: usize| WeightedCandidate {
            route: candidate(id, name, None).route,
            name,
            cost_us,
            tx_depth,
        };
        let mut counts = [0usize; 2];
        for port in 0..1000u64 {
            let cands = [
                make(0, "gre", 24_000, 0),
                make(1, "quic", 24_000, 192),
            ];
            let r = choose_balanced((0x0a00_0001_0000 + port, 0x0b00_0002_01bb), cands.into_iter()).unwrap();
            counts[usize::from(r.key.id)] += 1;
        }
        assert!(counts[0] > counts[1] * 3, "counts={counts:?}");
    }
}
