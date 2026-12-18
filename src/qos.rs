#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    target_ms: u64,
    min_kbps: u64,
    initial_kbps: u64,
    max_kbps: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            target_ms: 12,
            min_kbps: 512,
            initial_kbps: 10000,
            max_kbps: 1000000,
        }
    }
}

impl Settings {
    pub fn valid(self) -> bool {
        (2..=100).contains(&self.target_ms)
            && 256 <= self.min_kbps
            && self.min_kbps <= self.initial_kbps
            && self.initial_kbps <= self.max_kbps
            && self.max_kbps <= 10_000_000
    }
}

#[cfg(target_os = "linux")]
pub use pacing::*;
#[cfg(target_os = "linux")]
mod pacing {
    use super::Settings;
    use perekat_path_policy::PathKey;
    use std::{
        collections::VecDeque,
        net::SocketAddr,
        sync::{
            atomic::{AtomicU64, Ordering::Relaxed},
            Arc,
        },
        time::{Duration, Instant},
    };

    const MAX_WAIT: Duration = Duration::from_millis(32);

    // One writer per lane (packet loop / Split worker). Only the rate and
    // activity hints cross threads. No credit accumulates during an idle period.
    #[derive(Default)]
    struct Lane {
        next: AtomicU64,
        active: AtomicU64,
        deferred: AtomicU64,
    }
    pub struct Gate {
        start: Instant,
        rate: AtomicU64,
        lanes: [Lane; 2],
    }
    impl Gate {
        fn micros(&self, now: Instant) -> u64 {
            now.saturating_duration_since(self.start).as_micros() as u64 + 1
        }
        pub fn take(&self, now: Instant, len: usize, split: bool) -> bool {
            let t = self.micros(now);
            let lane = &self.lanes[split as usize];
            lane.active.store(t, Relaxed);
            let next = lane.next.load(Relaxed);
            if next > t + 2000 {
                lane.deferred.fetch_add(1, Relaxed);
                return false;
            }
            let other = self.lanes[(!split) as usize].active.load(Relaxed);
            let factor = if other != 0 && t.saturating_sub(other) < 20_000 {
                2
            } else {
                1
            };
            let cost = (len as u64 * 8000 * factor).div_ceil(self.rate.load(Relaxed));
            lane.next.store(next.max(t) + cost, Relaxed);
            true
        }
    }

    pub struct Packet {
        pub key: PathKey,
        pub peer: SocketAddr,
        pub bytes: Box<[u8]>,
        at: Instant,
    }

    pub struct Controller {
        cfg: Settings,
        pub gate: Arc<Gate>,
        key: Option<PathKey>,
        base: u64,
        delay: u64,
        last: Option<Instant>,
        next_backoff: Option<Instant>,
        depth: usize,
        queue: VecDeque<Packet>,
        bytes: usize,
        drops: u64,
        cuts: u64,
    }
    impl Controller {
        pub fn new(cfg: Settings, now: Instant) -> Self {
            Self {
                cfg,
                gate: Arc::new(Gate {
                    start: now,
                    rate: AtomicU64::new(cfg.initial_kbps),
                    lanes: Default::default(),
                }),
                key: None,
                base: 0,
                delay: 0,
                last: None,
                next_backoff: None,
                depth: 0,
                queue: VecDeque::new(),
                bytes: 0,
                drops: 0,
                cuts: 0,
            }
        }
        pub fn clear_peer(&mut self, now: Instant) {
            self.sync(None, now);
            for lane in &self.gate.lanes {
                lane.next.store(0, Relaxed);
                lane.active.store(0, Relaxed);
            }
        }

        pub fn sync(&mut self, key: Option<PathKey>, now: Instant) {
            if key != self.key
                || self
                    .last
                    .is_some_and(|t| now.saturating_duration_since(t) > Duration::from_secs(2))
            {
                self.key = key;
                self.last = None;
                self.next_backoff = None;
                self.base = 0;
                self.delay = 0;
                self.depth = 0;
                self.gate.rate.store(self.cfg.initial_kbps, Relaxed);
                self.drops += self.queue.len() as u64;
                self.queue.clear();
                self.bytes = 0;
            }
        }
        fn active(&self, now: Instant) -> bool {
            self.gate.lanes.iter().any(|l| {
                let at = l.active.load(Relaxed);
                at != 0 && self.gate.micros(now).saturating_sub(at) < 300_000
            })
        }

        // Probes themselves can sit behind bulk after a sudden capacity cut.
        // Never grant more bandwidth on a missing ACK.
        pub fn tick(&mut self, key: Option<PathKey>, now: Instant) {
            self.sync(key, now);
            if self.next_backoff.is_some_and(|at| now >= at) && self.active(now) {
                self.next_backoff = Some(now + Duration::from_millis(120));
                let rate = self.gate.rate.load(Relaxed);
                self.gate
                    .rate
                    .store((rate / 2).max(self.cfg.min_kbps), Relaxed);
                self.cuts += 1;
            }
        }

        pub fn sample(&mut self, key: PathKey, rtt: u64, depth: usize, now: Instant) {
            self.sync(Some(key), now);
            if self
                .last
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(80))
            {
                return;
            }
            let active = self.active(now);
            self.next_backoff = Some(now + Duration::from_millis(160));
            let first = self.last.is_none();
            self.last = Some(now);
            if first || !active {
                self.base = rtt;
                self.delay = 0;
                self.depth = depth;
                self.gate.rate.store(self.cfg.initial_kbps, Relaxed);
                return;
            }
            self.base = self.base.min(rtt);
            let previous = self.delay;
            self.delay = (self.delay * 2 + rtt - self.base) / 3;
            let target = self.cfg.target_ms * 1000;
            let rate = self.gate.rate.load(Relaxed);
            let growing = depth > self.depth + 8;
            self.depth = depth;
            let next = if rtt - self.base > target * 2 && self.delay > previous {
                self.cuts += 1;
                rate / 2
            } else if growing || (self.delay > target && self.delay >= previous) {
                self.cuts += 1;
                rate * 4 / 5
            } else if self.delay < target / 2 && depth < 8 {
                rate + (rate / 24).max(128)
            } else {
                rate
            };
            self.gate
                .rate
                .store(next.clamp(self.cfg.min_kbps, self.cfg.max_kbps), Relaxed);
        }
        pub fn defer(&mut self, key: PathKey, peer: SocketAddr, data: &[u8], now: Instant) -> bool {
            self.sync(Some(key), now);
            if self.queue.is_empty() && self.gate.take(now, data.len(), false) {
                return false;
            }
            let cap = (self.gate.rate.load(Relaxed) * 4).clamp(4096, 256 * 1024) as usize;
            if self.queue.len() >= 256 || self.bytes + data.len() > cap {
                self.drops += 1;
            } else {
                self.bytes += data.len();
                self.queue.push_back(Packet {
                    key,
                    peer,
                    bytes: data.into(),
                    at: now,
                });
            }
            true
        }
        pub fn deadline(&self) -> Option<Instant> {
            let front = self.queue.front()?;
            let due = self.gate.lanes[0].next.load(Relaxed).saturating_sub(2001);
            Some((self.gate.start + Duration::from_micros(due)).min(front.at + MAX_WAIT))
        }
        pub fn pop(&mut self, now: Instant) -> Option<Packet> {
            while let Some(p) = self.queue.front() {
                let expired = now.saturating_duration_since(p.at) >= MAX_WAIT;
                if !expired && !self.gate.take(now, p.bytes.len(), false) {
                    return None;
                }
                self.bytes -= p.bytes.len();
                let item = self.queue.pop_front();
                if !expired {
                    return item;
                }
                self.drops += 1;
            }
            None
        }
        pub fn stats(&self) -> serde_json::Value {
            serde_json::json!({"rate_kbps":self.gate.rate.load(Relaxed),"base_us":self.base,
        "queue_delay_us":self.delay,"queued_bytes":self.bytes,"drops":self.drops,"cuts":self.cuts,
        "split_deferrals":self.gate.lanes[1].deferred.load(Relaxed)})
        }
    }
    #[cfg(test)]
    mod tests;
}

#[cfg(target_os = "linux")]
pub fn control(ip: &[u8]) -> bool {
    if ip.len() < 20 {
        return false;
    }
    if ip[9] == 1 {
        return true;
    }
    let offset = usize::from(ip[0] & 15) * 4;
    if ip[9] != 6 || ip.len() < offset + 20 || u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
        return false;
    }
    let tcp = &ip[offset..];
    tcp[13] & 7 != 0 || tcp.len() == usize::from(tcp[12] >> 4) * 4
}
