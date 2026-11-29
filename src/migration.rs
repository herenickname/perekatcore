//! A bounded, flow-fair same-ciphertext recovery burst only on a confirmed soft switch.
//! The receiver's ordinary session replay ledger accepts at most one copy across both paths.
use crate::fec::Scope;
use perekat_path_policy::{PathKey, MAX_PATHS};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

const AGE: Duration = Duration::from_millis(120);
const SAMPLE: Duration = Duration::from_millis(8);
const BURST: u64 = 4;
const GUARD: Duration = Duration::from_millis(500);
const FLOWS: usize = 32;
const SLOTS: usize = 16;
const MAX_INNER: usize = 1452;
const MAX_REPLAY: usize = 96;
const MAX_BYTES: usize = 48 * 1024;
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Flow([u8; 13]);
struct Saved {
    pn: u32,
    at: Instant,
    wire: Vec<u8>,
}
struct Lane {
    credit: u64,
    clock: Instant,
    last: Instant,
    saved: VecDeque<Saved>,
}
#[derive(Default, Serialize)]
pub struct Stats {
    pub cached: u64,
    pub cached_cipher_bytes: u64,
    pub sample_limited: u64,
    pub flow_capacity: u64,
    pub overwritten: u64,
    pub switches: u64,
    pub replays: u64,
    pub outer_bytes: u64,
    pub fail: u64,
    pub expired: u64,
    pub out_of_window: u64,
    pub oversize: u64,
    pub burst_limited: u64,
    pub last_cached_flows: usize,
    pub last_replayed_flows: usize,
    pub latest_replay_age_us: u64,
    pub oldest_replay_age_us: u64,
}
pub struct Migration {
    pub current: Option<Scope>,
    pub fast_count: u64,
    pub limits: [usize; MAX_PATHS],
    lanes: BTreeMap<Flow, Lane>,
    last: Option<Instant>,
    pub stats: Stats,
}
impl Migration {
    pub fn new() -> Self {
        Self {
            current: None,
            fast_count: 0,
            limits: [0; MAX_PATHS],
            lanes: BTreeMap::new(),
            last: None,
            stats: Default::default(),
        }
    }
    pub fn reset(&mut self) {
        self.current = None;
        self.lanes.clear();
        self.limits.fill(0);
        self.last = None;
    }
    pub fn flow(&self, key: PathKey, ip: &[u8]) -> Option<Flow> {
        if self.current.is_none_or(|o| o.key != key)
            || ip.len() < 20
            || ip.len() > MAX_INNER.min(self.limits[usize::from(key.id)])
            || ip[0] != 0x45
        {
            return None;
        }
        let mut value = [0u8; 13];
        value[..8].copy_from_slice(&ip[12..20]);
        value[8] = ip[9];
        if ip.len() >= 24
            && u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff == 0
            && matches!(ip[9], 6 | 17)
        {
            value[9..].copy_from_slice(&ip[20..24]);
        }
        Some(Flow(value))
    }
    pub fn remember(&mut self, scope: Scope, flow: Flow, wire: &[u8], now: Instant) {
        if self.current != Some(scope)
            || wire.len() <= perekat_secure_link::DATA_OVERHEAD
            || wire.len() > MAX_INNER + perekat_secure_link::DATA_OVERHEAD
        {
            return;
        }
        let pn = u32::from_be_bytes(wire[..4].try_into().expect("encrypted header"));
        if pn == 0 || pn > perekat_secure_link::RECORD_LIMIT {
            return;
        }
        if self.lanes.len() == FLOWS && !self.lanes.contains_key(&flow) {
            let old = self
                .lanes
                .iter()
                .filter(|(_, l)| now.saturating_duration_since(l.last) > AGE)
                .min_by_key(|(_, l)| l.last)
                .map(|(k, _)| *k);
            if let Some(k) = old {
                self.lanes.remove(&k);
            } else {
                self.stats.flow_capacity += 1;
                return;
            }
        }
        let unit = SAMPLE.as_nanos() as u64;
        let lane = self.lanes.entry(flow).or_insert_with(|| Lane {
            credit: unit * BURST,
            clock: now,
            last: now,
            saved: VecDeque::with_capacity(SLOTS),
        });
        let delta = now
            .saturating_duration_since(lane.clock)
            .min(AGE)
            .as_nanos() as u64;
        lane.credit = (lane.credit + delta).min(unit * BURST);
        lane.clock = now;
        lane.last = now;
        if lane.credit < unit {
            self.stats.sample_limited += 1;
            return;
        }
        lane.credit -= unit;
        let mut item = if lane.saved.len() == SLOTS {
            self.stats.overwritten += 1;
            lane.saved.pop_front().expect("full")
        } else {
            Saved {
                pn,
                at: now,
                wire: Vec::new(),
            }
        };
        item.pn = pn;
        item.at = now;
        item.wire.clear();
        if wire.len() > item.wire.capacity() {
            item.wire.reserve_exact(wire.len());
        }
        item.wire.extend_from_slice(wire);
        lane.saved.push_back(item);
        self.stats.cached += 1;
        self.stats.cached_cipher_bytes += wire.len() as u64;
    }
    /// Replays require a real fast-switch event and live source and destination authority.
    /// Each lane gets round-robin service with the same limits independent of application.
    #[allow(clippy::too_many_arguments)]
    pub fn select(
        &mut self,
        new: Option<Scope>,
        fast: u64,
        source_live: bool,
        latest: u32,
        mtu: usize,
        outer: usize,
        now: Instant,
        mut send: impl FnMut(&[u8]) -> bool,
    ) {
        if self.current == new {
            self.fast_count = fast;
            return;
        }
        let switch = self
            .current
            .zip(new)
            .is_some_and(|(a, b)| a.key.id != b.key.id && a.key.generation == b.key.generation);
        if switch
            && fast > self.fast_count
            && source_live
            && self
                .last
                .is_none_or(|t| now.saturating_duration_since(t) >= GUARD)
        {
            self.stats.switches += 1;
            self.stats.last_cached_flows = self.lanes.len();
            self.last = Some(now);
            let mut bytes = 0;
            let mut count = 0;
            let mut ages = (u64::MAX, 0);
            let mut replayed = [false; FLOWS];
            for j in 0..SLOTS {
                for (i, l) in self.lanes.values().enumerate() {
                    let Some(s) = l.saved.get(j) else {
                        continue;
                    };
                    let age = now.saturating_duration_since(s.at);
                    if age >= AGE {
                        self.stats.expired += 1;
                        continue;
                    }
                    if latest
                        .checked_sub(s.pn)
                        .is_none_or(|n| n >= perekat_secure_link::REPLAY_WINDOW as u32)
                    {
                        self.stats.out_of_window += 1;
                        continue;
                    }
                    let inner = s.wire.len() - perekat_secure_link::DATA_OVERHEAD;
                    if inner > mtu {
                        self.stats.oversize += 1;
                        continue;
                    }
                    let cost = inner + outer;
                    if count >= MAX_REPLAY || cost > MAX_BYTES - bytes {
                        self.stats.burst_limited += 1;
                        continue;
                    }
                    count += 1;
                    bytes += cost;
                    if send(&s.wire) {
                        self.stats.replays += 1;
                        self.stats.outer_bytes += cost as u64;
                        let n = age.as_micros() as u64;
                        ages = (ages.0.min(n), ages.1.max(n));
                        replayed[i] = true;
                    } else {
                        self.stats.fail += 1;
                    }
                }
            }
            self.stats.last_replayed_flows = replayed.iter().filter(|b| **b).count();
            self.stats.latest_replay_age_us = if ages.0 == u64::MAX { 0 } else { ages.0 };
            self.stats.oldest_replay_age_us = ages.1;
        }
        self.lanes.clear();
        self.current = new;
        self.fast_count = fast;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perekat_secure_link::{ClientHandshake, Identity, ServerHandshake};
    fn scope(id: u8) -> Scope {
        Scope {
            key: PathKey {
                id,
                generation: 4,
                epoch: 2,
            },
            peer: ([192, 0, 2, id + 1], 4000).into(),
        }
    }
    fn ip(port: u16, n: usize) -> Vec<u8> {
        let mut p = vec![0; n];
        p[0] = 0x45;
        p[9] = 17;
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p
    }
    fn wire(n: u32, sz: usize) -> Vec<u8> {
        let mut w = vec![19; sz + 20];
        w[..4].copy_from_slice(&n.to_be_bytes());
        w
    }
    fn init(t: Instant) -> Migration {
        let mut m = Migration::new();
        m.select(Some(scope(0)), 0, true, 0, 1452, 48, t, |_| panic!());
        m.limits[0] = 1232;
        m
    }
    #[test]
    fn rare_flows_survive_elephant_residues_and_small_bursts_and_bounds() {
        let t = Instant::now();
        let mut m = init(t);
        let f = m.flow(scope(0).key, &ip(20, 600)).unwrap();
        let slow = m.flow(scope(0).key, &ip(22, 172)).unwrap();
        assert!(m.flow(scope(0).key, &ip(20, 1452)).is_none());
        m.remember(scope(0), slow, &wire(1, 172), t);
        for i in 2..=30_000 {
            let now = t + Duration::from_micros(i as u64 * 3);
            m.remember(scope(0), f, &wire(i, 600), now);
        }
        let mut out = Vec::new();
        m.select(
            Some(scope(1)),
            1,
            true,
            30_001,
            1232,
            48,
            t + Duration::from_millis(99),
            |w| {
                out.push(u32::from_be_bytes(w[..4].try_into().unwrap()));
                true
            },
        );
        assert!(out.contains(&1));
        assert!(m.stats.sample_limited > 29_950);
        assert_eq!(m.stats.last_replayed_flows, 2);
        assert!(m.stats.outer_bytes <= MAX_BYTES as u64);
        assert!(out.len() <= MAX_REPLAY);
        assert!(m.stats.oldest_replay_age_us >= 90_000);
    }
    #[test]
    fn area_binding_generation_soft_switch_size_expiry_and_secure_horizon_are_mandatory() {
        let t = Instant::now();
        for why in [
            "metric",
            "source",
            "generation",
            "mtu",
            "age",
            "window",
            "wrong_tuple",
        ] {
            let mut m = init(t);
            let f = m.flow(scope(0).key, &ip(7, 1210)).unwrap();
            let mut source = scope(0);
            let mut dest = scope(1);
            if why == "wrong_tuple" {
                source.peer = ([192, 0, 2, 10], 4500).into();
            }
            if why == "generation" {
                dest.key.generation += 1;
            }
            m.remember(source, f, &wire(55, 1210), t);
            m.select(
                Some(dest),
                u64::from(why != "metric"),
                why != "source",
                if why == "window" { 65591 } else { 60 },
                if why == "mtu" { 1200 } else { 1232 },
                48,
                if why == "age" { t + AGE } else { t + SAMPLE },
                |_| panic!("replayed {why}"),
            );
            assert_eq!(m.stats.replays, 0);
        }
    }
    #[test]
    fn unchanged_ciphertext_delivers_once_even_if_replayed_copy_beats_primary() {
        let a = Identity::from_secret([17; 32]).unwrap();
        let b = Identity::from_secret([29; 32]).unwrap();
        let (mut h, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let mut server = ServerHandshake::new(&b, a.public_key()).unwrap();
        let (mut tx, finish) = h.finish(&server.accept(&hello).unwrap()).unwrap();
        let mut rx = server.confirm(&finish).unwrap().unwrap();
        let t = Instant::now();
        let mut m = init(t);
        let original = ip(27, 932);
        let mut first = vec![0; 952];
        tx.seal(&original, &mut first).unwrap();
        let f = m.flow(scope(0).key, &original).unwrap();
        m.remember(scope(0), f, &first, t);
        let mut encrypted = Vec::new();
        m.select(
            Some(scope(1)),
            1,
            true,
            tx.latest_sealed(),
            1232,
            48,
            t + SAMPLE,
            |w| {
                encrypted = w.to_vec();
                true
            },
        );
        assert_eq!(first, encrypted);
        assert_eq!(tx.latest_sealed(), 1);
        let mut decoded = vec![0; 952];
        assert_eq!(rx.open(&encrypted, &mut decoded).unwrap(), 932);
        assert_eq!(&decoded[..932], original);
        assert_eq!(
            rx.open(&first, &mut decoded),
            Err(perekat_secure_link::Error::Replay)
        );
        m.select(Some(scope(1)), 1, true, 1, 1232, 48, t + AGE, |_| panic!());
    }
}
