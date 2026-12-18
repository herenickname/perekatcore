//! Client-only pool control. Workers sample TCP and drive the clock even
//! when the engine has no outgoing packets.
use super::{PoolCoord, RingEndpoint};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::*},
        Mutex,
    },
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_millis(250);
const COOLDOWN: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_secs(1);
const BUCKETS: usize = 4096;

struct History {
    next: Instant,
    allowed: Instant,
    high: usize,
    low: usize,
    last_data: Instant,
    received: u64,
}

struct Routing {
    pins: Vec<Option<(usize, Instant, u64)>>,
    last_send: [Instant; 4],
}

pub(super) struct Adaptive {
    pub min: usize,
    max: usize,
    pub target: AtomicUsize,
    pub enabled: AtomicUsize,
    bytes: AtomicU64,
    pub inbound: AtomicU64,
    queue: AtomicUsize,
    cleared: [AtomicU64; 4],
    delayed: AtomicUsize,
    history: Mutex<History>,
    // Colliding hashes share a socket. Never evict another active flow.
    routing: Mutex<Routing>,
}

impl Adaptive {
    pub fn new(min: usize, max: usize) -> Self {
        let now = Instant::now();
        Self {
            min,
            max,
            target: AtomicUsize::new(min),
            enabled: AtomicUsize::new(min),
            bytes: AtomicU64::new(0),
            inbound: AtomicU64::new(0),
            queue: AtomicUsize::new(0),
            cleared: Default::default(),
            delayed: AtomicUsize::new(0),
            history: Mutex::new(History {
                next: now + WINDOW,
                allowed: now,
                high: 0,
                low: 0,
                last_data: now,
                received: 0,
            }),
            routing: Mutex::new(Routing {
                pins: vec![None; BUCKETS],
                last_send: [now; 4],
            }),
        }
    }

    pub fn received(&self, n: usize) {
        self.inbound.fetch_add(1, Relaxed);
        self.bytes.fetch_add(n as u64, Relaxed);
    }

    pub fn send(
        &self,
        pool: &PoolCoord,
        rings: &[RingEndpoint],
        generation: u64,
        hash: Option<u64>,
        probe: bool,
        data: &[u8],
    ) -> io::Result<()> {
        // Only contend with a final idle retirement. Never wait in the engine.
        let mut routing = self
            .routing
            .try_lock()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let mask = pool.online_mask() & ((1 << self.enabled.load(Acquire)) - 1);
        if mask == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let healthy = pool.healthy_mask(mask);
        let preferred = mask & ((1 << self.target.load(Acquire)) - 1);
        let available = if probe || preferred == 0 {
            mask
        } else {
            pool.healthy_mask(preferred)
        };
        let mut slots = (0..rings.len()).filter(|i| available & (1 << i) != 0);
        let idx = if let Some(h) = hash {
            let now = Instant::now();
            let pin = &mut routing.pins[h as usize % BUCKETS];
            // Do not move even an idle hash until the worker has seen an
            // empty bridge, TLS writer and TCP send queue since its last use.
            // If a pinned socket becomes ECMP-degraded (excluded from `healthy`),
            // allow moving the flow as soon as its send queue has drained.
            let old = pin.filter(|(i, at, epoch)| {
                mask & (1 << i) != 0
                    && ((healthy & (1 << i) != 0 && now.duration_since(*at) < QUIET)
                        || self.cleared[*i].load(Acquire) == *epoch)
            });
            if probe {
                slots
                    .nth(h as usize % available.count_ones() as usize)
                    .unwrap()
            } else {
                let i = old.map(|p| p.0).unwrap_or_else(|| {
                    super::select_flow_slot(available, rings.len(), h).unwrap()
                });
                *pin = Some((i, now, self.cleared[i].load(Acquire)));
                i
            }
        } else {
            let rr = pool.next_rr();
            let count = available.count_ones() as usize;
            let active: Vec<usize> = slots.collect();
            let start = rr % count;
            let mut best = active[start];
            let mut best_key = (rings[best].tx_depth(), pool.slot_score(best) / 8_000);
            for step in 1..count {
                let cand = active[(start + step) % count];
                let key = (rings[cand].tx_depth(), pool.slot_score(cand) / 8_000);
                if key < best_key {
                    best_key = key;
                    best = cand;
                }
            }
            best
        };
        let result = rings[idx].send(generation, data);
        if !probe {
            self.queue.fetch_max(rings[idx].tx_depth(), Relaxed);
            if result.is_ok() {
                routing.last_send[idx] = Instant::now();
                self.bytes.fetch_add(data.len() as u64, Relaxed);
            }
        }
        result
    }

    pub fn sample(&self, pool: &PoolCoord, idx: usize, now: Instant, delayed: bool) {
        if delayed {
            self.delayed.fetch_or(1 << idx, Relaxed);
        } else {
            self.delayed.fetch_and(!(1 << idx), Relaxed);
        }
        let mut h = self.history.lock().unwrap();
        if now < h.next {
            return;
        }
        h.next = now + WINDOW;
        // The engine subtracts authenticated probes after decoding. A late
        // subtraction conservatively extends the idle period by another window.
        let received = self.inbound.load(Acquire);
        if received != h.received {
            h.last_data = now;
            h.received = received;
        }
        let bytes = self.bytes.swap(0, Relaxed);
        let depth = self.queue.swap(0, Relaxed);
        let n = self.enabled.load(Acquire);
        let degraded = self.delayed.load(Relaxed) & ((1 << n) - 1) != 0;
        let healthy = pool.online_mask().count_ones() as usize == n
            && !pool.recovering.load(Acquire)
            && pool.deferred.load(Acquire) == 0;
        let busy = bytes >= 128 * 1024 * n as u64 || depth >= 16 || (degraded && depth >= 4);
        let quiet = bytes < 16 * 1024 && depth < 4 && !degraded;
        if !healthy || busy {
            self.target.store(n, Release); // cancel any pending drain
        }
        if !healthy || now < h.allowed || self.target.load(Acquire) != n {
            h.high = 0;
            h.low = 0;
            return;
        }
        h.high = if busy { h.high + 1 } else { 0 };
        h.low = if quiet { h.low + 1 } else { 0 };
        if h.high >= 3 && n < self.max {
            self.target.store(n + 1, Release);
            self.enabled.store(n + 1, Release);
        } else if h.low >= 12 && n > self.min {
            self.target.store(n - 1, Release);
        } else {
            return;
        }
        h.allowed = now + COOLDOWN;
        h.high = 0;
        h.low = 0;
    }

    pub fn cleared(&self, idx: usize, empty: impl FnOnce() -> bool) {
        if let Ok(_guard) = self.routing.try_lock() {
            if empty() {
                self.cleared[idx].fetch_add(1, Release);
            }
        }
    }

    pub fn retire(&self, pool: &PoolCoord, idx: usize, empty: impl FnOnce() -> bool) -> bool {
        if idx < self.target.load(Acquire) {
            return false;
        }
        let mut history = self.history.lock().unwrap();
        let Ok(routing) = self.routing.try_lock() else {
            return false;
        };
        let mut progress = pool.progress.lock().unwrap();
        if idx != self.target.load(Acquire)
            || idx + 1 != self.enabled.load(Acquire)
            || pool.recovering.load(Acquire)
            || pool.deferred.load(Acquire) != 0
            || progress[..=idx].iter().any(Option::is_none)
            || routing.last_send[idx].elapsed() < QUIET
            || history.last_data.elapsed() < QUIET
            || self.inbound.load(Acquire) != history.received
            || !empty()
        {
            return false;
        }
        progress[idx] = None;
        pool.online_mask.fetch_and(!(1 << idx), AcqRel);
        self.enabled.store(idx, Release);
        history.allowed = Instant::now() + COOLDOWN;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn queue_quality_hysteresis_and_recovery() {
        let pool = PoolCoord::new(Arc::new(AtomicU64::default()));
        pool.mark_online(0);
        let a = Adaptive::new(1, 3);
        let mut now = Instant::now();
        let mut tick = |depth, delayed| {
            now += WINDOW;
            a.queue.store(depth, Relaxed);
            a.sample(&pool, 0, now, delayed);
            a.target.load(Acquire)
        };
        for _ in 0..5 {
            assert_eq!(tick(4, false), 1);
            assert_eq!(tick(16, false), 1);
        }
        assert_eq!(tick(4, false), 1);
        assert_eq!(tick(4, true), 1);
        assert_eq!(tick(4, true), 1);
        assert_eq!(tick(4, true), 2);
        pool.mark_online(1);
        for _ in 0..7 {
            assert_eq!(tick(32, false), 2);
        }
        pool.recovering.store(true, Release);
        for _ in 0..15 {
            assert_eq!(tick(0, false), 2);
        }
        pool.recovering.store(false, Release);
        for _ in 0..11 {
            assert_eq!(tick(0, false), 2);
        }
        assert_eq!(tick(0, false), 1);
        assert_eq!(a.enabled.load(Acquire), 2);
        assert_eq!(tick(16, false), 2);
    }
}
