//! Directional reachability, path selection and PLPMTU state for one authenticated peer.
//!
//! The caller owns sockets, authentication and clocks. Bind each PathKey to a specific
//! local socket/interface/peer tuple; reset it on a binding change. Call record_probe
//! only after a complete DF write and ack_probe only on the authenticated response from
//! the same binding. A response may be small: it proves the size of the original write
//! in one direction, not the return-path capacity. Use fresh random 128-bit tokens.
//! Times must come from the same monotonic clock. There are no sockets or timers here.

#[cfg(test)]
mod fallback_tests;
mod fast_health;
mod multipath_health;
mod wan;
#[cfg(test)]
mod wan_tests;
use fast_health::FastHealth;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub type PathId = u8;
pub type ProbeToken = [u8; 16];

/// Delivery semantics of the carrier outside the authenticated record layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Datagram,
    OrderedStream,
}

pub const MAX_PATHS: usize = 8;
pub const MAX_PROBES_PER_PATH: usize = 16;
/// Minimum inner MTU needed to carry standard RFC 9000 QUIC / HTTP/3 packets
/// (1200-1252 B UDP payload + IP/UDP headers) and IPv6 without DF drops.
pub const QUIC_SAFE_INNER_MTU: u16 = 1280;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathKey {
    pub id: PathId,
    pub generation: u64,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrafficClass {
    Bulk,
    Realtime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub key: PathKey,
    /// Largest currently confirmed complete outer IP packet, in bytes.
    pub outer_l3: u16,
    /// Available inner IP bytes after the caller's maximum wire overhead.
    pub inner_mtu: u16,
    /// Age of the proof for this size (a small keepalive cannot refresh it).
    pub age: Duration,
}

impl Route {
    pub fn sufficient(&self, inner_len: usize) -> bool {
        inner_len <= self.inner_mtu as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathStats {
    pub srtt: Option<Duration>,
    pub jitter: Option<Duration>,
    pub loss_per_mille: u16,
    /// Fresh measured useful bits per second. An idle path is unknown.
    pub goodput_bps: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub floor_outer_l3: u16,
    /// Worst-case total outer IP, UDP, authenticated header and AEAD tag bytes.
    pub overhead: u16,
    pub probe_ttl: Duration,
    pub health_ttl: Duration,
    pub realtime_hold: Duration,
    pub bulk_hold: Duration,
    pub min_dwell: Duration,
    /// Allow separately authenticated short receipts to preempt only realtime traffic.
    pub fast_realtime: bool,
    /// One shared selection for unclassified traffic. Health evidence applies
    /// to the active path independently of transport protocol or application.
    pub shared_fast_path: bool,
}

impl Config {
    pub fn new(floor_outer_l3: u16, overhead: u16) -> Self {
        Self {
            floor_outer_l3,
            overhead,
            probe_ttl: Duration::from_secs(1),
            health_ttl: Duration::from_secs(3),
            realtime_hold: Duration::from_millis(150),
            bulk_hold: Duration::from_millis(400),
            min_dwell: Duration::from_secs(1),
            fast_realtime: false,
            shared_fast_path: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    InvalidConfig,
    HealthDisabled,
    InvalidSize,
    InvalidQuality,
    UnknownPath,
    StalePath,
    PathDown,
    DuplicatePath,
    TooManyPaths,
    TooManyProbes,
    DuplicateToken,
    UnknownToken,
    Expired,
    ClockOrder,
    EpochExhausted,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PolicyError {}

#[derive(Clone, Copy, Debug)]
struct Probe {
    token: ProbeToken,
    size: u16,
    sent: Instant,
}
#[derive(Clone, Copy, Debug)]
struct Quality {
    loss: u16,
    at: Instant,
}

#[derive(Debug)]
struct Path {
    key: PathKey,
    delivery: Delivery,
    overhead: u16,
    up: bool,
    ceiling: u16,
    high: u16,
    confirmed: u16,
    proved_at: Option<Instant>,
    floor_at: Option<Instant>,
    floor_next: bool,
    retry_ceiling: Option<Instant>,
    pending: Vec<Probe>,
    failed_size: Option<(u16, u8)>,
    max_failures: u8,
    last_rtt: Option<u64>,
    srtt: u64,
    jitter: u64,
    probe_loss: u16,
    quality: Option<Quality>,
    goodput: Option<(u64, Instant)>,
    fast: Option<Box<FastHealth>>,
    multipath: multipath_health::Health,
}

fn age(now: Instant, then: Instant) -> Option<Duration> {
    now.checked_duration_since(then)
}
fn recent(at: Option<Instant>, now: Instant, ttl: Duration) -> bool {
    at.and_then(|v| age(now, v)).is_some_and(|v| v < ttl)
}

impl Path {
    fn fresh(key: PathKey, ceiling: u16, delivery: Delivery, overhead: u16) -> Self {
        Self {
            key,
            delivery,
            overhead,
            up: true,
            ceiling,
            high: ceiling,
            confirmed: 0,
            proved_at: None,
            floor_at: None,
            floor_next: true,
            retry_ceiling: None,
            pending: Vec::with_capacity(MAX_PROBES_PER_PATH),
            failed_size: None,
            max_failures: 0,
            last_rtt: None,
            srtt: 0,
            jitter: 0,
            probe_loss: 0,
            quality: None,
            goodput: None,
            fast: None,
            multipath: Default::default(),
        }
    }
    fn route(&self, now: Instant, c: &Config) -> Option<Route> {
        if !self.up {
            return None;
        }
        let (outer, at) = if recent(self.proved_at, now, c.health_ttl) {
            (self.confirmed, self.proved_at?)
        } else if recent(self.floor_at, now, c.health_ttl) {
            (c.floor_outer_l3, self.floor_at?)
        } else {
            return None;
        };
        Some(Route {
            key: self.key,
            outer_l3: outer,
            inner_mtu: outer - self.overhead,
            age: age(now, at)?,
        })
    }
    fn next_size(&self, floor: u16) -> u16 {
        if self.confirmed == 0 || self.floor_next {
            return floor;
        }
        if self.high <= self.confirmed {
            return self.confirmed;
        }
        if self.high == self.ceiling {
            return self.ceiling;
        }
        self.confirmed + (self.high - self.confirmed).div_ceil(2)
    }
    fn tcp_route(&self, now: Instant, c: &Config) -> Option<Route> {
        if self
            .fast
            .as_deref()
            .is_some_and(|f| f.is_sidelined(now) || f.active_failure(now).is_some())
        {
            return None;
        }
        let mut route = self.route(now, c)?;
        let (size, age) = self
            .multipath
            .size_limit(now, c.health_ttl, c.floor_outer_l3)?;
        if size <= route.outer_l3 {
            route.outer_l3 = size;
            route.inner_mtu = size - self.overhead;
            route.age = age;
        }
        Some(route)
    }
    // A prompt receipt after a fast outage can restore reachability without
    // proving that the previous upper packet size still fits. Fence old sends
    // before mutating either probe history, including late/reordered replies.
    fn note_fast_failure(&mut self, now: Instant) {
        if self
            .fast
            .as_deref()
            .is_some_and(|f| f.active_failure(now).is_some())
        {
            self.multipath.withdraw_size(now);
        }
    }
    fn quality_now(&self, now: Instant, c: &Config) -> Option<Quality> {
        self.quality
            .filter(|q| recent(Some(q.at), now, c.health_ttl))
    }
    fn latency_cost(&self, now: Instant, c: &Config) -> u64 {
        let loss = self.quality_now(now, c).map_or(self.probe_loss, |q| q.loss);
        self.srtt
            .saturating_add(self.jitter.saturating_mul(2))
            .saturating_add(u64::from(loss) * 250)
    }
    fn ordered_allowance(&self) -> u64 {
        // One lost outer segment blocks subsequent records. The allowance is a
        // bounded part of the measured RTT of this authenticated carrier.
        (self.srtt / 2).min(25_000)
    }
    fn selection_cost<const MIXED: bool>(
        &self,
        against: Delivery,
        now: Instant,
        c: &Config,
    ) -> u64 {
        let raw = self.latency_cost(now, c);
        if MIXED && self.delivery == Delivery::OrderedStream && against == Delivery::Datagram {
            raw.saturating_add(self.ordered_allowance())
        } else {
            raw
        }
    }
    fn rate_suppressed(&self, shared: bool, now: Instant) -> bool {
        shared && self.fast.as_deref().is_some_and(|f| f.is_sidelined(now))
    }
    fn rate(&self, now: Instant, c: &Config) -> u64 {
        self.goodput
            .filter(|(_, at)| recent(Some(*at), now, c.health_ttl))
            .map_or(0, |(bps, _)| bps)
    }
    fn sample_rtt(&mut self, rtt: Duration) {
        let us = u64::try_from(rtt.as_micros())
            .unwrap_or(u64::MAX / 32)
            .min(u64::MAX / 32);
        if let Some(previous) = self.last_rtt {
            self.srtt = (7 * self.srtt + us) / 8;
            self.jitter = (3 * self.jitter + us.abs_diff(previous)) / 4;
        } else {
            self.srtt = us;
        }
        self.last_rtt = Some(us);
    }
    fn finish_probe_ack(
        &mut self,
        token: ProbeToken,
        outer_l3: u16,
        cross_path: bool,
        c: &Config,
        now: Instant,
    ) -> Result<PathKey, PolicyError> {
        let i = self
            .pending
            .iter()
            .position(|pr| pr.token == token)
            .ok_or(PolicyError::UnknownToken)?;
        let pr = self.pending.swap_remove(i);
        let rtt = age(now, pr.sent).ok_or(PolicyError::ClockOrder)?;
        if rtt >= c.probe_ttl {
            return Err(PolicyError::Expired);
        }
        if pr.size != outer_l3 {
            return Err(PolicyError::InvalidSize);
        }
        if !cross_path || self.last_rtt.is_none() {
            self.sample_rtt(rtt);
        }
        self.note_fast_failure(now);
        if cross_path {
            self.multipath
                .record_cross(pr.sent, now, outer_l3, c.health_ttl);
        } else {
            self.multipath.record(pr.sent, now, outer_l3, c.health_ttl);
        }
        if outer_l3 == c.floor_outer_l3 {
            self.floor_at = Some(now);
            self.probe_loss = (u32::from(self.probe_loss) * 7 / 8) as u16;
        }
        if outer_l3 >= self.confirmed {
            self.confirmed = outer_l3;
            self.proved_at = Some(now);
            self.max_failures = 0;
            self.high = self.high.max(outer_l3);
            if self.failed_size.is_some_and(|(size, _)| outer_l3 >= size) {
                self.failed_size = None;
            }
        }
        Ok(self.key)
    }
    fn on_timeout(&mut self, pr: Probe, now: Instant, c: &Config) {
        if pr.size == c.floor_outer_l3 {
            self.probe_loss = ((u32::from(self.probe_loss) * 7 + 1000) / 8) as u16;
            return;
        }
        // A lost larger packet is inconclusive unless a newer, smaller
        // baseline succeeded on the same path. A single loss never lowers MTU.
        if !recent(self.floor_at, now, c.health_ttl) || self.floor_at.is_none_or(|f| f < pr.sent) {
            return;
        }
        // Under random packet loss (measured on floor probes or external quality
        // telemetry), two consecutive large-probe timeouts happen routinely even
        // when the path MTU is completely intact. Require proportionally more
        // consecutive misses before lowering MTU while preserving immediate
        // collapse on clean paths (loss < 3%) and immediate EMSGSIZE response.
        let observed_loss = self
            .probe_loss
            .max(self.quality_now(now, c).map_or(0, |q| q.loss));
        let required_misses: u8 = if observed_loss >= 100 {
            6
        } else if observed_loss >= 30 {
            4
        } else {
            2
        };
        if pr.size > self.confirmed && pr.size <= self.high {
            let misses = match self.failed_size {
                Some((size, n)) if size == pr.size => n.saturating_add(1),
                _ => 1,
            };
            if misses < required_misses {
                self.failed_size = Some((pr.size, misses));
                return;
            }
            self.high = pr.size - 1;
            self.failed_size = None;
            self.retry_ceiling = now.checked_add(c.health_ttl.saturating_mul(4));
        } else if pr.size == self.confirmed && self.proved_at.is_some_and(|a| a <= pr.sent) {
            self.max_failures = self.max_failures.saturating_add(1);
            if self.max_failures < required_misses {
                return;
            }
            if let Some(next) = self.key.epoch.checked_add(1) {
                self.key.epoch = next;
                self.fast = None;
                self.multipath = Default::default();
            } else {
                self.up = false;
            }
            // The fresh floor receipt is still from this exact binding.
            // Fence all outstanding upper-size acknowledgements before search.
            self.high = pr.size - 1;
            self.confirmed = c.floor_outer_l3;
            self.proved_at = self.floor_at;
            self.pending.clear();
            self.max_failures = 0;
            self.failed_size = None;
            self.floor_next = false;
            self.retry_ceiling = now.checked_add(c.health_ttl.saturating_mul(4));
        }
    }
}

#[derive(Default, Debug)]
struct Selection {
    active: Option<PathKey>,
    since: Option<Instant>,
    challenger: Option<(PathKey, Instant)>,
}

#[derive(Debug)]
pub struct Policy {
    wan: BTreeMap<PathId, u16>,
    cfg: Config,
    generation: u64,
    paths: BTreeMap<PathId, Path>,
    ordered_paths: usize,
    bulk: Selection,
    realtime: Selection,
    fast_count: u64,
    last_fast: Option<Instant>,
    last_shared_check: Option<Instant>,
}

impl Policy {
    pub fn set_roaming(&mut self, fast: bool, shared: bool) {
        self.cfg.fast_realtime = fast;
        self.cfg.shared_fast_path = shared;
    }
    pub fn new(config: Config, generation: u64) -> Result<Self, PolicyError> {
        if generation == 0
            || config.floor_outer_l3 <= config.overhead
            || config.probe_ttl.is_zero()
            || config.health_ttl < config.probe_ttl
        {
            return Err(PolicyError::InvalidConfig);
        }
        Ok(Self {
            cfg: config,
            generation,
            paths: BTreeMap::new(),
            wan: BTreeMap::new(),
            ordered_paths: 0,
            bulk: Selection::default(),
            realtime: Selection::default(),
            fast_count: 0,
            last_fast: None,
            last_shared_check: None,
        })
    }
    pub fn add_path(&mut self, id: PathId, ceiling_l3: u16) -> Result<PathKey, PolicyError> {
        self.add_path_with_delivery(id, ceiling_l3, Delivery::Datagram)
    }
    pub fn add_path_with_delivery(
        &mut self,
        id: PathId,
        ceiling_l3: u16,
        delivery: Delivery,
    ) -> Result<PathKey, PolicyError> {
        self.add_path_with_overhead(id, ceiling_l3, delivery, self.cfg.overhead)
    }
    pub fn add_path_with_overhead(
        &mut self,
        id: PathId,
        ceiling_l3: u16,
        delivery: Delivery,
        overhead: u16,
    ) -> Result<PathKey, PolicyError> {
        if ceiling_l3 < self.cfg.floor_outer_l3
            || overhead >= self.cfg.floor_outer_l3
            || overhead == 0
        {
            return Err(PolicyError::InvalidSize);
        }
        if self.paths.contains_key(&id) {
            return Err(PolicyError::DuplicatePath);
        }
        if self.paths.len() >= MAX_PATHS {
            return Err(PolicyError::TooManyPaths);
        }
        let key = PathKey {
            id,
            generation: self.generation,
            epoch: 1,
        };
        self.paths
            .insert(id, Path::fresh(key, ceiling_l3, delivery, overhead));
        self.ordered_paths += usize::from(delivery == Delivery::OrderedStream);
        Ok(key)
    }
    /// Update a path's dynamic outer wire overhead in place (e.g. toggling GRE
    /// ECMP steering's 20-byte synthetic inner IPv4 header) without disrupting
    /// the path epoch, confirmed outer L3 MTU, or RTT telemetry.
    pub fn set_overhead(&mut self, key: PathKey, overhead: u16) -> Result<(), PolicyError> {
        if overhead == 0 || overhead >= self.cfg.floor_outer_l3 {
            return Err(PolicyError::InvalidSize);
        }
        let p = self.get_mut(key)?;
        p.overhead = overhead;
        Ok(())
    }

    pub fn key(&self, id: PathId) -> Option<PathKey> {
        self.paths.get(&id).map(|p| p.key)
    }
    fn get_mut(&mut self, key: PathKey) -> Result<&mut Path, PolicyError> {
        let p = self
            .paths
            .get_mut(&key.id)
            .ok_or(PolicyError::UnknownPath)?;
        if p.key != key {
            return Err(PolicyError::StalePath);
        }
        Ok(p)
    }
    /// Withdraw old routes immediately. Keep the binding registered for new floor probes.
    pub fn hard_down(&mut self, key: PathKey) -> Result<PathKey, PolicyError> {
        let p = self.get_mut(key)?;
        let key = PathKey {
            epoch: p
                .key
                .epoch
                .checked_add(1)
                .ok_or(PolicyError::EpochExhausted)?,
            ..p.key
        };
        *p = Path::fresh(key, p.ceiling, p.delivery, p.overhead);
        Ok(key)
    }
    pub fn reset_path(&mut self, key: PathKey, ceiling_l3: u16) -> Result<PathKey, PolicyError> {
        if ceiling_l3 < self.cfg.floor_outer_l3 {
            return Err(PolicyError::InvalidSize);
        }
        let p = self.get_mut(key)?;
        let key = PathKey {
            epoch: p
                .key
                .epoch
                .checked_add(1)
                .ok_or(PolicyError::EpochExhausted)?,
            ..p.key
        };
        *p = Path::fresh(key, ceiling_l3, p.delivery, p.overhead);
        Ok(key)
    }
    /// A trusted local EMSGSIZE (or equivalently validated PMTU indication) for
    /// this exact egress. Never call this for an unauthenticated remote hint.
    /// Already-confirmed smaller traffic may continue. Loss at an active size
    /// withdraws that size immediately and waits for a fresh floor proof.
    pub fn too_large(
        &mut self,
        key: PathKey,
        attempted_outer: u16,
        now: Instant,
    ) -> Result<PathKey, PolicyError> {
        let floor = self.cfg.floor_outer_l3;
        let retry = self.cfg.health_ttl.saturating_mul(4);
        let p = self.get_mut(key)?;
        if attempted_outer == 0 || attempted_outer > p.ceiling {
            return Err(PolicyError::InvalidSize);
        }
        let next = PathKey {
            epoch: p
                .key
                .epoch
                .checked_add(1)
                .ok_or(PolicyError::EpochExhausted)?,
            ..key
        };
        p.key = next;
        p.fast = None;
        p.multipath = Default::default();
        p.pending.clear();
        p.high = p.high.min(attempted_outer.saturating_sub(1)).max(floor);
        p.retry_ceiling = now.checked_add(retry);
        p.failed_size = None;
        p.max_failures = 0;
        if p.confirmed >= attempted_outer {
            p.confirmed = 0;
            p.proved_at = None;
            p.floor_at = None;
        }
        p.floor_next = p.confirmed == 0;
        Ok(next)
    }
    pub fn set_generation(&mut self, generation: u64) -> Result<(), PolicyError> {
        if generation <= self.generation {
            return Err(PolicyError::StalePath);
        }
        self.generation = generation;
        for p in self.paths.values_mut() {
            let up = p.up;
            *p = Path::fresh(
                PathKey {
                    id: p.key.id,
                    generation,
                    epoch: 1,
                },
                p.ceiling,
                p.delivery,
                p.overhead,
            );
            p.up = up;
        }
        self.bulk = Selection::default();
        self.realtime = Selection::default();
        self.last_fast = None;
        self.last_shared_check = None;
        Ok(())
    }

    /// Seamless Noise key-phase rotation: advance the session generation in place without
    /// discarding verified PMTU, RTT/jitter, FastHealth, or multipath health telemetry.
    pub fn advance_generation_preserving_paths(
        &mut self,
        generation: u64,
    ) -> Result<(), PolicyError> {
        if generation <= self.generation {
            return Err(PolicyError::StalePath);
        }
        self.generation = generation;
        for p in self.paths.values_mut() {
            p.key.generation = generation;
        }
        if let Some(k) = &mut self.bulk.active {
            k.generation = generation;
        }
        if let Some((k, _)) = &mut self.bulk.challenger {
            k.generation = generation;
        }
        if let Some(k) = &mut self.realtime.active {
            k.generation = generation;
        }
        if let Some((k, _)) = &mut self.realtime.challenger {
            k.generation = generation;
        }
        Ok(())
    }
    pub fn probe_size(&self, key: PathKey) -> Option<u16> {
        // A carrier coming back can request an immediate probe between
        // periodic ticks. Never send one that cannot fit in the token ledger.
        self.paths
            .get(&key.id)
            .filter(|p| p.up && p.key == key && p.pending.len() < MAX_PROBES_PER_PATH)
            .map(|p| p.next_size(self.cfg.floor_outer_l3))
    }
    /// Also useful for daemon status and for checking a previously selected path.
    pub fn route(&self, key: PathKey, now: Instant) -> Option<Route> {
        self.paths
            .get(&key.id)
            .filter(|p| p.key == key)?
            .route(now, &self.cfg)
    }
    /// A current size proof usable for ordinary TCP fallback. Unlike parallel
    /// flow admission, startup needs only one proof. A superseded epoch,
    /// expired reachability lease, slow-path withdrawal or fast failure vetoes it.
    pub fn nondegraded_route(&self, key: PathKey, now: Instant) -> Option<Route> {
        let p = self.paths.get(&key.id).filter(|p| p.key == key)?;
        if !p.multipath.nondegraded(now) {
            return None;
        }
        p.tcp_route(now, &self.cfg)
    }
    /// A slow carrier can still be delivering. When every carrier is degraded,
    /// prefer those with recent authenticated size receipts over paths whose
    /// old PMTU proof is the only remaining evidence. Preserve last-resort
    /// service during a common outage. Never extend the underlying route TTL.
    pub fn split_fallback_route(&self, key: PathKey, now: Instant) -> Option<Route> {
        let p = self.paths.get(&key.id).filter(|p| p.key == key)?;
        let route = p.route(now, &self.cfg)?;
        if self.paths.len() > 1
            && !p.multipath.recent_receipt(now)
            && self.paths.values().any(|other| {
                other.multipath.recent_receipt(now) && other.route(now, &self.cfg).is_some()
            })
        {
            return None;
        }
        Some(route)
    }

    /// Parallel TCP additionally needs current round-trip evidence and a
    /// confirmed route. The single-path fallback retains normal route semantics.
    pub fn parallel_route(&self, key: PathKey, now: Instant) -> Option<Route> {
        let p = self.paths.get(&key.id).filter(|p| p.key == key)?;
        if !p.multipath.eligible(now) {
            return None;
        }
        p.tcp_route(now, &self.cfg)
    }

    /// Register only a complete, non-fragmentable outer datagram write.
    pub fn record_probe(
        &mut self,
        key: PathKey,
        token: ProbeToken,
        outer_l3: u16,
        now: Instant,
    ) -> Result<(), PolicyError> {
        let floor = self.cfg.floor_outer_l3;
        if token == [0; 16] {
            return Err(PolicyError::InvalidConfig);
        }
        if self.paths.values().any(|p| {
            p.pending.iter().any(|v| v.token == token)
                || (self.cfg.fast_realtime
                    && p.fast.as_deref().is_some_and(|f| f.contains(token, now)))
        }) {
            return Err(PolicyError::DuplicateToken);
        }
        let p = self.get_mut(key)?;
        if !p.up {
            return Err(PolicyError::PathDown);
        }
        if outer_l3 < floor || outer_l3 > p.ceiling {
            return Err(PolicyError::InvalidSize);
        }
        if p.pending.len() >= MAX_PROBES_PER_PATH {
            return Err(PolicyError::TooManyProbes);
        }
        p.pending.push(Probe {
            token,
            size: outer_l3,
            sent: now,
        });
        p.floor_next = outer_l3 != floor;
        Ok(())
    }
    /// The caller authenticates the peer, binding and ACK before entering here.
    pub fn ack_probe(
        &mut self,
        key: PathKey,
        token: ProbeToken,
        outer_l3: u16,
        now: Instant,
    ) -> Result<(), PolicyError> {
        let c = self.cfg.clone();
        let p = self.get_mut(key)?;
        if !p.up {
            return Err(PolicyError::PathDown);
        }
        p.finish_probe_ack(token, outer_l3, false, &c, now)?;
        Ok(())
    }
    /// Cross-path ACK relayed on a healthy alternate path: confirms forward
    /// A->B delivery & PMTU without letting alternate-return latency skew RTT.
    pub fn ack_probe_cross(
        &mut self,
        token: ProbeToken,
        outer_l3: u16,
        now: Instant,
    ) -> Result<PathKey, PolicyError> {
        if !self.wan.is_empty() {
            return Err(PolicyError::UnknownToken);
        }
        let c = self.cfg.clone();
        let p = self
            .paths
            .values_mut()
            .find(|p| p.up && p.pending.iter().any(|pr| pr.token == token))
            .ok_or(PolicyError::UnknownToken)?;
        p.finish_probe_ack(token, outer_l3, true, &c, now)
    }
    pub fn observe_quality(
        &mut self,
        key: PathKey,
        goodput_bps: Option<u64>,
        loss_per_mille: u16,
        now: Instant,
    ) -> Result<(), PolicyError> {
        if loss_per_mille > 1000 {
            return Err(PolicyError::InvalidQuality);
        }
        let shared = self.cfg.shared_fast_path;
        let p = self.get_mut(key)?;
        if !p.up {
            return Err(PolicyError::PathDown);
        }
        if p.quality.is_some_and(|q| q.at > now) {
            return Err(PolicyError::ClockOrder);
        }
        if let Some(bps) = goodput_bps {
            if bps == 0 {
                return Err(PolicyError::InvalidQuality);
            }
            if p.goodput.is_some_and(|(_, at)| at > now) {
                return Err(PolicyError::ClockOrder);
            }
            if !p.rate_suppressed(shared, now) {
                p.goodput = Some((bps, now));
            }
        }
        p.quality = Some(Quality {
            loss: loss_per_mille,
            at: now,
        });
        Ok(())
    }
    /// Observe delivered useful bits/second over a defined nonempty interval.
    /// This does not refresh loss telemetry, path liveness or PMTU evidence.
    pub fn observe_goodput(
        &mut self,
        key: PathKey,
        bps: u64,
        now: Instant,
    ) -> Result<(), PolicyError> {
        if bps == 0 {
            return Err(PolicyError::InvalidQuality);
        }
        let shared = self.cfg.shared_fast_path;
        let p = self.get_mut(key)?;
        if !p.up {
            return Err(PolicyError::PathDown);
        }
        if p.goodput.is_some_and(|(_, at)| at > now) {
            return Err(PolicyError::ClockOrder);
        }
        if !p.rate_suppressed(shared, now) {
            p.goodput = Some((bps, now));
        }
        Ok(())
    }
    /// Original sample time is retained across a freshly re-proved key rotation.
    /// Do not export a rate from an expired or sidelined route.
    pub fn dated_goodput(&self, key: PathKey, now: Instant) -> Option<(u64, Instant)> {
        let p = self.paths.get(&key.id).filter(|p| p.key == key)?;
        p.route(now, &self.cfg)?;
        if p.rate_suppressed(self.cfg.shared_fast_path, now) {
            return None;
        }
        p.goodput
            .filter(|(_, at)| recent(Some(*at), now, self.cfg.health_ttl))
    }

    /// An old rate cannot authorize a route, refresh its original measurement
    /// time, override newer evidence, or lift an existing health quarantine.
    pub fn restore_goodput(&mut self, key: PathKey, sample: (u64, Instant), now: Instant) -> bool {
        let cfg = &self.cfg;
        let Some(p) = self.paths.get_mut(&key.id).filter(|p| p.key == key) else {
            return false;
        };
        if sample.0 > 0
            && recent(Some(sample.1), now, cfg.health_ttl)
            && p.route(now, cfg).is_some()
            && !p.rate_suppressed(cfg.shared_fast_path, now)
            && p.goodput.is_none_or(|(_, at)| at < sample.1)
        {
            p.goodput = Some(sample);
            return true;
        }
        false
    }

    /// Read immediately after a matched same-path probe acknowledgement.
    pub fn last_rtt_us(&self, key: PathKey) -> Option<u64> {
        self.paths.get(&key.id).filter(|p| p.key == key)?.last_rtt
    }

    pub fn path_stats(&self, key: PathKey, now: Instant) -> Option<PathStats> {
        let p = self.paths.get(&key.id).filter(|p| p.key == key)?;
        let live = p.route(now, &self.cfg).is_some();
        Some(PathStats {
            srtt: live.then(|| Duration::from_micros(p.srtt)),
            jitter: live.then(|| Duration::from_micros(p.jitter)),
            loss_per_mille: p
                .quality_now(now, &self.cfg)
                .map_or(p.probe_loss, |q| q.loss),
            goodput_bps: p
                .goodput
                .filter(|(_, at)| recent(Some(*at), now, self.cfg.health_ttl))
                .map(|(bps, _)| bps),
        })
    }
    pub fn path_cost_us(&self, key: PathKey, now: Instant) -> Option<u64> {
        let p = self.paths.get(&key.id).filter(|p| p.key == key)?;
        p.route(now, &self.cfg)?;
        Some(p.latency_cost(now, &self.cfg))
    }
    pub fn expire(&mut self, now: Instant) {
        for p in self.paths.values_mut() {
            p.note_fast_failure(now);
            if p.retry_ceiling.is_some_and(|at| now >= at) {
                p.high = p.ceiling;
                p.retry_ceiling = None;
            }
            let mut i = 0;
            while i < p.pending.len() {
                if age(now, p.pending[i].sent).is_some_and(|a| a >= self.cfg.probe_ttl) {
                    let pr = p.pending.swap_remove(i);
                    p.on_timeout(pr, now, &self.cfg);
                } else {
                    i += 1;
                }
            }
        }
    }
    /// Call after a full dedicated short authenticated health request write;
    /// sent is the monotonic timestamp taken before the actual write.
    pub fn record_health(
        &mut self,
        key: PathKey,
        token: ProbeToken,
        sent: Instant,
    ) -> Result<(), PolicyError> {
        if !self.cfg.fast_realtime {
            return Err(PolicyError::HealthDisabled);
        }
        if token == [0; 16] {
            return Err(PolicyError::InvalidConfig);
        }
        if self.paths.values().any(|p| {
            p.pending.iter().any(|f| f.token == token)
                || p.fast.as_deref().is_some_and(|f| f.contains(token, sent))
        }) {
            return Err(PolicyError::DuplicateToken);
        }
        let p = self.get_mut(key)?;
        if !p.up {
            return Err(PolicyError::PathDown);
        }
        p.note_fast_failure(sent);
        p.fast.get_or_insert_with(Box::default).record(token, sent)
    }
    /// A short receipt never grants or refreshes PMTU, ordinary health, or bandwidth.
    pub fn ack_health(
        &mut self,
        key: PathKey,
        token: ProbeToken,
        now: Instant,
    ) -> Result<(), PolicyError> {
        if !self.cfg.fast_realtime {
            return Err(PolicyError::HealthDisabled);
        }
        let p = self.get_mut(key)?;
        p.note_fast_failure(now);
        p.fast
            .as_deref_mut()
            .ok_or(PolicyError::UnknownToken)?
            .ack(token, now)
    }
    /// Cross-path health reply relayed via a healthy alternate return path.
    pub fn ack_health_cross(
        &mut self,
        token: ProbeToken,
        now: Instant,
    ) -> Result<PathKey, PolicyError> {
        if !self.cfg.fast_realtime {
            return Err(PolicyError::HealthDisabled);
        }
        let p = self
            .paths
            .values_mut()
            .find(|p| p.up && p.fast.as_deref().is_some_and(|f| f.has_flight(token)))
            .ok_or(PolicyError::UnknownToken)?;
        p.note_fast_failure(now);
        p.fast
            .as_deref_mut()
            .ok_or(PolicyError::UnknownToken)?
            .ack_cross(token, now)?;
        Ok(p.key)
    }
    pub fn fast_switches(&self) -> u64 {
        self.fast_count
    }

    /// A synchronous local rejection does not create an outstanding probe.
    /// Check two real receipts on a different currently routed path before
    /// the caller abandons a repeatedly denied active egress epoch.
    pub fn alternate_after_local_denial(
        &self,
        key: PathKey,
        first: Instant,
        now: Instant,
    ) -> Option<Route> {
        if !self.cfg.fast_realtime
            || self.paths.len() < 2
            || self.bulk.active != Some(key) && self.realtime.active != Some(key)
        {
            return None;
        }
        self.route(key, now)?;
        let elapsed = age(now, first)?;
        self.paths
            .values()
            .filter(|p| p.key.id != key.id)
            .filter_map(|p| {
                Some((
                    p.fast.as_deref()?.standby_cost(first, elapsed, now)?,
                    p.route(now, &self.cfg)?,
                ))
            })
            .min_by_key(|(cost, r)| (r.inner_mtu < QUIC_SAFE_INNER_MTU, *cost, r.key.id))
            .map(|(_, r)| r)
    }

    fn fast_route(&mut self, class: TrafficClass, now: Instant) -> Option<Route> {
        if self
            .last_fast
            .is_some_and(|t| age(now, t).is_none_or(|d| d < fast_health::SWITCH_SPACING))
        {
            return None;
        }
        let selection = match class {
            TrafficClass::Bulk => &mut self.bulk,
            TrafficClass::Realtime => &mut self.realtime,
        };
        let active = selection.active?;
        let p = self.paths.get(&active.id)?;
        if p.key != active || p.route(now, &self.cfg).is_none() {
            return None;
        }
        let (earliest, lag) = p.fast.as_deref()?.active_failure(now)?;
        let (_, ch) = self
            .paths
            .values()
            .filter(|p| p.key != active)
            .filter_map(|p| {
                Some((
                    p.fast.as_deref()?.standby_cost(earliest, lag, now)?,
                    p.route(now, &self.cfg)?,
                ))
            })
            .min_by_key(|(cost, r)| (r.inner_mtu < QUIC_SAFE_INNER_MTU, *cost, r.key.id))?;
        let old = self.paths.get_mut(&active.id)?;
        old.fast.as_deref_mut()?.sidelined = Some(now);
        old.multipath.withdraw_size(now);
        if self.cfg.shared_fast_path {
            // A recent delivery report may cover the old fast interval.
            // New capacity evidence can be collected after recovery.
            old.goodput = None;
        }
        selection.active = Some(ch.key);
        selection.since = Some(now);
        selection.challenger = None;
        self.last_fast = Some(now);
        self.fast_count += 1;
        Some(ch)
    }

    /// Identity and start of the already-selected bulk path. Reading this does not rerank paths.
    pub fn bulk_selection(&self) -> Option<(PathKey, Instant)> {
        self.bulk.active.zip(self.bulk.since)
    }

    pub fn select(&mut self, class: TrafficClass, now: Instant) -> Option<Route> {
        if !self.wan.is_empty() {
            return self.select_wan(class, now);
        }
        let class = if self.cfg.shared_fast_path {
            TrafficClass::Bulk
        } else {
            class
        };
        // With one configured path there is nothing to rank. Re-read its
        // live proof on every selection and preserve dwell if a second path
        // is registered later.
        if self.paths.len() == 1 {
            let c = &self.cfg;
            let sel = match class {
                TrafficClass::Bulk => &mut self.bulk,
                TrafficClass::Realtime => &mut self.realtime,
            };
            let (_, path) = self.paths.first_key_value()?;
            let route = path.route(now, c);
            let key = route.map(|r| r.key);
            if sel.active != key {
                *sel = Selection {
                    active: key,
                    since: key.map(|_| now),
                    challenger: None,
                };
            }
            return route;
        }
        let fast = self.cfg.fast_realtime
            && (self.cfg.shared_fast_path || class == TrafficClass::Realtime);
        // In common mode every data packet asks for the same path. The
        // short-probe logic runs at most once in four milliseconds; the DF
        // proof and the eligible route are still checked for each packet.
        let check_fast = fast
            && (!self.cfg.shared_fast_path
                || self.last_shared_check.is_none_or(|last| {
                    age(now, last).is_some_and(|d| d >= Duration::from_millis(4))
                }));
        if check_fast {
            if self.cfg.shared_fast_path {
                self.last_shared_check = Some(now);
            }
            if let Some(route) = self.fast_route(class, now) {
                return Some(route);
            }
        }
        if self.ordered_paths != 0 && self.ordered_paths != self.paths.len() {
            self.select_ranked::<true>(class, now, fast)
        } else {
            self.select_ranked::<false>(class, now, fast)
        }
    }

    fn select_ranked<const MIXED: bool>(
        &mut self,
        class: TrafficClass,
        now: Instant,
        fast: bool,
    ) -> Option<Route> {
        let c = &self.cfg;
        // If all proven alternatives disappear, an otherwise routable path
        // may be used immediately, even during the soft recovery hold.
        let skip_sidelined = fast
            && self.last_fast.is_some()
            && self.paths.values().any(|p| {
                p.route(now, c).is_some() && p.fast.as_deref().is_none_or(|f| !f.is_sidelined(now))
            });
        let base_usable = |p: &Path| {
            p.route(now, c).is_some()
                && (!skip_sidelined || p.fast.as_deref().is_none_or(|f| !f.is_sidelined(now)))
        };
        let is_wide = |p: &Path| {
            p.route(now, c)
                .is_some_and(|r| r.inner_mtu >= QUIC_SAFE_INNER_MTU)
        };
        // Avoid selecting a path whose MTU collapsed below QUIC/IPv6 minimum
        // (e.g. during a QUIC PLPMTUD blackhole) whenever a full-MTU path is live.
        let has_wide = self.paths.values().any(|p| base_usable(p) && is_wide(p));
        let usable = |p: &Path| base_usable(p) && (!has_wide || is_wide(p));
        let sel = match class {
            TrafficClass::Bulk => &mut self.bulk,
            TrafficClass::Realtime => &mut self.realtime,
        };
        // A busy path has delivery feedback; an idle standby often does not.
        // Missing traffic samples say nothing about the standby's capacity.
        let compare_rates = class == TrafficClass::Bulk
            && self
                .paths
                .values()
                .filter(|p| usable(p))
                .all(|p| p.rate(now, c) > 0);
        let rank = |p: &Path| {
            let rate = if compare_rates { p.rate(now, c) } else { 0 };
            (std::cmp::Reverse(rate), p.latency_cost(now, c), p.key.id)
        };
        let eligible = self.paths.values().filter(|p| usable(p));
        let best = if MIXED {
            // Each carrier class retains its own unmodified ranking. Apply the
            // ordered-delivery allowance only across the two eligible winners.
            let mut datagram = None;
            let mut stream = None;
            for p in eligible {
                let key = rank(p);
                let slot = match p.delivery {
                    Delivery::Datagram => &mut datagram,
                    Delivery::OrderedStream => &mut stream,
                };
                if slot.as_ref().is_none_or(|(k, _)| key < *k) {
                    *slot = Some((key, p));
                }
            }
            match (datagram, stream) {
                (Some((d_key, d)), Some((mut s_key, s))) => {
                    s_key.1 = s_key.1.saturating_add(s.ordered_allowance());
                    Some(if d_key <= s_key { d } else { s })
                }
                (Some((_, p)), None) | (None, Some((_, p))) => Some(p),
                (None, None) => None,
            }
        } else {
            eligible.min_by_key(|p| rank(p))
        };
        let Some(best) = best else {
            *sel = Selection::default();
            return None;
        };
        let active = sel
            .active
            .and_then(|k| self.paths.get(&k.id).filter(|p| p.key == k && usable(p)));
        let switch = if let Some(current) = active {
            let base = current.rate(now, c);
            let candidate = best.rate(now, c);
            let faster = if compare_rates && base != candidate {
                u128::from(candidate) * 100 > u128::from(base) * 110
            } else {
                best.selection_cost::<MIXED>(current.delivery, now, c)
                    .saturating_add(2000)
                    < current.selection_cost::<MIXED>(best.delivery, now, c)
            };
            if current.key == best.key || !faster {
                sel.challenger = None;
                false
            } else {
                if !sel.challenger.is_some_and(|(k, _)| k == best.key) {
                    sel.challenger = Some((best.key, now));
                }
                let hold = if class == TrafficClass::Bulk {
                    c.bulk_hold
                } else {
                    c.realtime_hold
                };
                sel.challenger
                    .and_then(|(_, t)| age(now, t))
                    .is_some_and(|a| a >= hold)
                    && sel
                        .since
                        .and_then(|t| age(now, t))
                        .is_some_and(|a| a >= c.min_dwell)
            }
        } else {
            true
        };
        if switch {
            sel.active = Some(best.key);
            sel.since = Some(now);
            sel.challenger = None;
        }
        sel.active.and_then(|k| self.paths[&k.id].route(now, c))
    }
}
