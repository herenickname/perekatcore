//! Optional selective-repeat lane for already admitted bulk TCP. Numbers never wrap
//! within a lane. One key direction owns each lane ID for the lifetime of its session.
use crate::fec::Scope;
use perekat_path_policy::{PathId, MAX_PATHS};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

pub const DATA: u8 = 17;
pub const ACK: u8 = 18;
pub const ACK_LEN: usize = 39;
const LANES: usize = 16;
const WINDOW: usize = 256;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const HOLD: Duration = Duration::from_millis(180);
const LEASE: Duration = Duration::from_millis(800);
const TTL: Duration = Duration::from_millis(650);
const STEP: Duration = Duration::from_millis(2);
const FAST: Duration = Duration::from_millis(8);
const FIRST_RTO: Duration = Duration::from_millis(60);
const END: u32 = 65536;

fn earlier(dst: &mut Option<Instant>, at: Instant) {
    *dst = Some(dst.map_or(at, |d| d.min(at)));
}
fn ready(at: Option<Instant>, now: Instant) -> bool {
    at.is_some_and(|t| t <= now)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Flow([u8; 12]);
fn flow(p: &[u8]) -> Flow {
    Flow(p[12..24].try_into().expect("IPv4 addresses and TCP ports"))
}
fn checksum(p: &[u8]) -> u16 {
    let mut sum = 0u32;
    for (i, word) in p[..20].chunks_exact(2).enumerate() {
        if i == 5 {
            continue;
        }
        sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
pub fn eligible(ip: &[u8]) -> bool {
    crate::fec::eligible(ip) && checksum(ip) == u16::from_be_bytes([ip[10], ip[11]])
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    pub lane: u16,
    pub ordinal: u16,
}
pub(crate) fn encode(ip: &mut [u8], s: Stamp) {
    ip[0] = DATA;
    ip[2..4].copy_from_slice(&s.lane.to_be_bytes());
    ip[10..12].copy_from_slice(&s.ordinal.to_be_bytes());
}
/// Restore the exact ordinary IP header after seal or after authenticated open, before inner ACL.
pub fn restore(p: &mut [u8]) -> Option<Stamp> {
    if !(200..=perekat_secure_link::MAX_PLAINTEXT).contains(&p.len()) || p[0] != DATA {
        return None;
    }
    let lane = u16::from_be_bytes([p[2], p[3]]);
    if lane == 0 {
        return None;
    }
    let s = Stamp {
        lane,
        ordinal: u16::from_be_bytes([p[10], p[11]]),
    };
    let len = (p.len() as u16).to_be_bytes();
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len);
    p[10..12].fill(0);
    let c = checksum(p).to_be_bytes();
    p[10..12].copy_from_slice(&c);
    crate::fec::eligible(p).then_some(s)
}

#[derive(Clone, Copy)]
struct Ref {
    repaired: bool,
    slot: u16,
    len: u16,
}
struct Pool {
    stride: usize,
    bytes: Vec<u8>,
    free: Vec<u16>,
    used: usize,
}
impl Pool {
    fn new(n: usize) -> Self {
        Self {
            stride: n.clamp(200, perekat_secure_link::MAX_PLAINTEXT),
            bytes: Vec::new(),
            free: Vec::new(),
            used: 0,
        }
    }
    fn put(&mut self, p: &[u8]) -> Option<Ref> {
        if p.len() > self.stride {
            return None;
        }
        if self.free.is_empty() {
            let slots = (MAX_BYTES / self.stride).min(LANES * WINDOW);
            let first = self.bytes.len() / self.stride;
            if first == slots {
                return None;
            }
            // Reserve once so growing a busy lane never copies outstanding packets.
            // Initialize only a small run of slots at a time.
            if first == 0 {
                self.bytes.reserve_exact(slots * self.stride);
            }
            let chunk = (32 * 1024 / self.stride).max(1);
            let end = (first + chunk).min(slots);
            self.bytes.resize(end * self.stride, 0);
            self.free.extend((first as u16..end as u16).rev());
        }
        let slot = self.free.pop()?;
        let r = Ref {
            repaired: false,
            slot,
            len: p.len() as u16,
        };
        self.get_mut(r).copy_from_slice(p);
        self.used += 1;
        Some(r)
    }
    fn get(&self, r: Ref) -> &[u8] {
        let i = r.slot as usize * self.stride;
        &self.bytes[i..i + r.len as usize]
    }
    fn get_mut(&mut self, r: Ref) -> &mut [u8] {
        let i = r.slot as usize * self.stride;
        &mut self.bytes[i..i + r.len as usize]
    }
    fn release(&mut self, r: Ref) {
        self.free.push(r.slot);
        self.used -= 1;
    }
}
#[derive(Default, Serialize)]
pub struct TxStats {
    pub prepared: u64,
    pub prepared_bytes: u64,
    pub acked: u64,
    pub acked_bytes: u64,
    pub retries: u64,
    pub retry_bytes: u64,
    pub retry_refused: u64,
    pub abandoned: u64,
    pub capacity_fallback: u64,
    pub active_lanes: usize,
    pub held_packets: usize,
    pub held_bytes: usize,
    pub peak_held_bytes: usize,
}
#[derive(Clone, Copy)]
struct Sent {
    r: Ref,
    born: Instant,
    last: Instant,
    due: Instant,
    tries: u8,
    fast: bool,
}
struct Tlane {
    peer_acknowledged: bool,
    scope: Scope,
    flow: Flow,
    id: u16,
    base: u32,
    next: u32,
    until: Instant,
    rto: Duration,
    slots: Vec<Option<Sent>>,
}
impl Tlane {
    fn advance(&mut self) {
        while self.base < self.next && self.slots[self.base as usize % WINDOW].is_none() {
            self.base += 1;
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Admission {
    Other,
    Tracked,
    SpanFull,
}

pub struct Tx {
    lanes: Vec<Tlane>,
    next_id: u32,
    pool: Pool,
    wake: Option<Instant>,
    last_sweep: Option<Instant>,
    pub stats: TxStats,
}
impl Tx {
    pub fn new(max_inner: usize) -> Self {
        Self {
            lanes: Vec::new(),
            next_id: 1,
            pool: Pool::new(max_inner),
            wake: None,
            last_sweep: None,
            stats: Default::default(),
        }
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.wake
    }
    pub fn clear(&mut self) {
        self.remove_if(|_| true);
        self.next_id = 1;
        self.wake = None;
        self.last_sweep = None;
    }
    pub fn forget(&mut self, id: PathId) {
        self.remove_if(|l| l.scope.key.id == id);
    }
    fn remove_if(&mut self, mut f: impl FnMut(&Tlane) -> bool) {
        self.lanes.retain_mut(|lane| {
            if !f(lane) {
                return true;
            }
            for sent in lane.slots.iter_mut().filter_map(Option::take) {
                self.pool.release(sent.r);
                self.stats.held_packets -= 1;
                self.stats.held_bytes -= sent.r.len as usize;
                self.stats.abandoned += 1;
            }
            false
        });
        self.stats.active_lanes = self.lanes.len();
        if self.lanes.is_empty() {
            self.wake = None;
        }
    }
    /// Cache one eligible original before rewriting the caller-owned buffer. The caller
    /// restores its buffer after the initial seal, and never forwards encoded data as plain IP.
    #[cfg(test)]
    pub fn prepare(&mut self, scope: Scope, ip: &mut [u8], now: Instant, allow_new: bool) -> bool {
        self.prepare_mode(scope, ip, now, allow_new, false)
    }
    #[cfg(test)]
    pub fn prepare_mode(
        &mut self,
        scope: Scope,
        ip: &mut [u8],
        now: Instant,
        allow_new: bool,
        keep_existing: bool,
    ) -> bool {
        self.prepare_status(scope, ip, now, allow_new, keep_existing) == Admission::Tracked
    }
    pub fn prepare_status(
        &mut self,
        scope: Scope,
        ip: &mut [u8],
        now: Instant,
        allow_new: bool,
        keep_existing: bool,
    ) -> Admission {
        if (!allow_new && self.lanes.is_empty()) || ip.len() > self.pool.stride || !eligible(ip) {
            return Admission::Other;
        }
        let fid = flow(ip);
        let existing = self
            .lanes
            .iter()
            .position(|l| l.scope == scope && l.flow == fid && (allow_new || now < l.until));
        let index = if let Some(i) = existing {
            let lane = &mut self.lanes[i];
            if lane.next == END {
                // Retain the existing loss lease at the ordinal boundary. Before
                // switching lane IDs, finish the old charged window; ordinary TCP
                // is still free to pass under the explicit pressure fallback.
                if lane.base != lane.next || self.next_id >= END {
                    self.stats.capacity_fallback += 1;
                    return Admission::Other;
                }
                lane.peer_acknowledged = false;
                lane.id = self.next_id as u16;
                self.next_id += 1;
                lane.next = 0;
                lane.base = 0;
            }
            i
        } else {
            if !allow_new {
                return Admission::Other;
            }
            if self.lanes.len() >= LANES {
                self.lanes
                    .retain(|l| l.base != l.next || (now < l.until && l.next < END));
                self.stats.active_lanes = self.lanes.len();
            }
            if self.next_id >= END || self.lanes.len() >= LANES {
                self.stats.capacity_fallback += 1;
                return Admission::Other;
            }
            let id = self.next_id as u16;
            self.next_id += 1;
            self.lanes.push(Tlane {
                peer_acknowledged: false,
                scope,
                flow: fid,
                id,
                base: 0,
                next: 0,
                until: now + LEASE,
                rto: FIRST_RTO,
                slots: vec![None; WINDOW],
            });
            self.stats.active_lanes = self.lanes.len();
            self.lanes.len() - 1
        };
        let l = &mut self.lanes[index];
        if allow_new || keep_existing {
            l.until = now + LEASE;
        }
        if l.next - l.base >= WINDOW as u32 {
            self.stats.capacity_fallback += 1;
            return if l.peer_acknowledged {
                Admission::SpanFull
            } else {
                Admission::Other
            };
        }
        let Some(r) = self.pool.put(ip) else {
            self.stats.capacity_fallback += 1;
            return Admission::Other;
        };
        let stamp = Stamp {
            lane: l.id,
            ordinal: l.next as u16,
        };
        encode(ip, stamp);
        encode(self.pool.get_mut(r), stamp);
        let due = now + l.rto;
        l.slots[l.next as usize % WINDOW] = Some(Sent {
            r,
            born: now,
            last: now,
            due,
            tries: 0,
            fast: false,
        });
        l.next += 1;
        self.stats.prepared += 1;
        self.stats.prepared_bytes += ip.len() as u64;
        self.stats.held_packets += 1;
        self.stats.held_bytes += ip.len();
        self.stats.peak_held_bytes = self.stats.peak_held_bytes.max(self.stats.held_bytes);
        earlier(&mut self.wake, due);
        Admission::Tracked
    }
    /// A report concerns only an existing lane in its exact current scope.
    #[cfg(test)]
    pub fn on_ack(&mut self, scope: Scope, a: &[u8], now: Instant) -> bool {
        self.ack_with_evidence(scope, a, now, true)
    }

    pub fn ack_with_evidence(
        &mut self,
        scope: Scope,
        a: &[u8],
        now: Instant,
        extend: bool,
    ) -> bool {
        if a.len() != ACK_LEN || a[0] != ACK {
            return false;
        }
        let id = u16::from_be_bytes([a[1], a[2]]);
        let next = u32::from_be_bytes(a[3..7].try_into().expect("ACK prefix"));
        let Some(l) = self
            .lanes
            .iter_mut()
            .find(|l| l.scope == scope && l.id == id)
        else {
            return false;
        };
        if next > l.next || next.saturating_add(WINDOW as u32) <= l.base {
            return false;
        }
        let bits = &a[7..];
        let highest = bits
            .iter()
            .rposition(|b| *b != 0)
            .map(|i| next + 8 * i as u32 + 7 - bits[i].leading_zeros());
        if highest.is_some_and(|s| s >= l.next) || bits[0] & 1 != 0 {
            return false;
        }
        if next > 0 || highest.is_some() {
            l.peer_acknowledged = true;
        }
        let mut sample = None;
        for seq in l.base..l.next {
            let i = seq as usize % WINDOW;
            let Some(s) = l.slots[i].as_mut() else {
                continue;
            };
            let offset = seq.saturating_sub(next) as usize;
            if seq < next || offset < WINDOW && bits[offset / 8] & (1 << (offset % 8)) != 0 {
                if s.tries == 0 {
                    sample = now.checked_duration_since(s.born);
                }
                let sent = l.slots[i].take().expect("slot");
                self.pool.release(sent.r);
                self.stats.acked += 1;
                self.stats.acked_bytes += u64::from(sent.r.len);
                self.stats.held_packets -= 1;
                self.stats.held_bytes -= sent.r.len as usize;
            } else if highest.is_some_and(|h| h >= seq + 3) && !s.fast {
                s.fast = true;
                s.due = s.due.min(s.last + FAST);
                earlier(&mut self.wake, s.due);
                if extend {
                    l.until = now + LEASE;
                }
            }
        }
        l.advance();
        if let Some(rtt) = sample {
            let observed = (rtt * 2 + Duration::from_millis(4))
                .clamp(Duration::from_millis(14), Duration::from_millis(150));
            l.rto = (l.rto * 3 + observed) / 4;
        }
        if l.base == l.next {
            earlier(&mut self.wake, l.until);
        }
        true
    }
    pub fn poll_retries(&mut self, now: Instant, mut send: impl FnMut(Scope, &[u8]) -> bool) {
        if !ready(self.wake, now) {
            return;
        }
        if let Some(next) = self.last_sweep.map(|s| s + STEP).filter(|t| *t > now) {
            self.wake = Some(next);
            return;
        }
        self.last_sweep = Some(now);
        self.wake = None;
        let mut budget = 8usize;
        self.lanes.retain_mut(|l| {
            for seq in l.base..l.next {
                let slot = &mut l.slots[seq as usize % WINDOW];
                let Some(s) = slot.as_mut() else {
                    continue;
                };
                if now >= s.born + TTL || (s.tries >= 3 && now >= s.due) {
                    let r = s.r;
                    self.pool.release(r);
                    self.stats.held_packets -= 1;
                    self.stats.held_bytes -= r.len as usize;
                    self.stats.abandoned += 1;
                    *slot = None;
                    continue;
                }
                if now >= s.due && budget > 0 {
                    budget -= 1;
                    if send(l.scope, self.pool.get(s.r)) {
                        self.stats.retries += 1;
                        self.stats.retry_bytes += u64::from(s.r.len);
                    } else {
                        self.stats.retry_refused += 1;
                    }
                    s.tries += 1;
                    s.last = now;
                    s.due = now + l.rto * u32::from(s.tries.min(2));
                }
                earlier(&mut self.wake, s.due.max(now + STEP).min(s.born + TTL));
            }
            l.advance();
            if l.base == l.next && now >= l.until {
                return false;
            }
            if l.base == l.next {
                earlier(&mut self.wake, l.until);
            }
            true
        });
        self.stats.active_lanes = self.lanes.len();
        if self.lanes.len() > 1 {
            self.lanes.rotate_left(1);
        }
    }
}

#[derive(Default, Serialize)]
pub struct RxStats {
    pub bypass_deferred: u64,
    pub bypass_delivered: u64,
    pub bypass_sink_failed: u64,
    pub bypass_capacity_pass: u64,
    pub bypass_reset_drops: u64,
    pub bypass_held: usize,
    pub bypass_peak_held: usize,
    pub received: u64,
    pub duplicates: u64,
    pub delivered: u64,
    pub delivered_bytes: u64,
    pub sink_failed: u64,
    pub skipped: u64,
    pub timeout_flushes: u64,
    pub capacity_flushes: u64,
    pub wrong_scope: u64,
    pub reset_drops: u64,
    pub held_packets: usize,
    pub held_bytes: usize,
    pub peak_held_bytes: usize,
    pub reports: u64,
    pub report_failed: u64,
}
#[derive(Clone, Copy)]
struct Mark {
    owner: u32,
    flow: Flow,
    next: u32,
}
impl Default for Mark {
    fn default() -> Self {
        Self {
            owner: 0,
            flow: Flow([0; 12]),
            next: 0,
        }
    }
}
struct DeferredPlain {
    after: u32,
    seq: u32,
    data: Ref,
}
struct Rlane {
    plain: VecDeque<DeferredPlain>,
    scope: Scope,
    id: u16,
    last: Instant,
    held: BTreeMap<u16, Ref>,
    deadline: Option<Instant>,
    retry: Option<Instant>,
    report: Option<Instant>,
    last_report: Option<Instant>,
}
impl Rlane {
    fn dirty(&mut self, now: Instant) {
        if self.report.is_none() {
            self.report = Some(
                (now + Duration::from_millis(1)).max(self.last_report.map_or(now, |t| t + STEP)),
            );
        }
    }
}
fn note_delivery(
    scope: Scope,
    p: &[u8],
    repaired: bool,
    st: &mut RxStats,
    emit: &mut impl FnMut(Scope, &[u8], bool) -> bool,
) -> bool {
    if emit(scope, p, repaired) {
        st.delivered += 1;
        st.delivered_bytes += p.len() as u64;
        true
    } else {
        st.sink_failed += 1;
        false
    }
}
fn drop_slot(pool: &mut Pool, st: &mut RxStats, r: Ref) {
    pool.release(r);
    st.held_packets -= 1;
    st.held_bytes -= r.len as usize;
}
/// These authenticated ordinary packets have no ARQ ordinal and must never
/// appear in an ARQ acknowledgement or be counted as ARQ delivery. All use
/// the original finite receiver payload pool and already-running gap deadline.
fn release_plain(
    l: &mut Rlane,
    passed: u32,
    pool: &mut Pool,
    st: &mut RxStats,
    emit: &mut impl FnMut(Scope, &[u8], bool) -> bool,
) {
    while l.plain.front().is_some_and(|p| p.after <= passed) {
        let item = l.plain.pop_front().expect("first deferred");
        if emit(l.scope, pool.get(item.data), false) {
            st.bypass_delivered += 1;
        } else {
            st.bypass_sink_failed += 1;
        }
        st.bypass_held -= 1;
        pool.release(item.data);
    }
}
fn drain(
    l: &mut Rlane,
    m: &mut Mark,
    pool: &mut Pool,
    st: &mut RxStats,
    now: Instant,
    emit: &mut impl FnMut(Scope, &[u8], bool) -> bool,
) {
    while let Some((&n, &r)) = l.held.first_key_value() {
        if u32::from(n) != m.next {
            break;
        }
        release_plain(l, m.next, pool, st, emit);
        if !note_delivery(l.scope, pool.get(r), r.repaired, st, emit) {
            l.retry = Some(now + STEP);
            return;
        }
        l.held.pop_first();
        m.next += 1;
        drop_slot(pool, st, r);
    }
    release_plain(l, m.next, pool, st, emit);
    l.retry = None;
    if l.held.is_empty() {
        l.deadline = None;
    }
}
fn force_one(
    n: u16,
    scope: Scope,
    p: &[u8],
    repaired: bool,
    m: &mut Mark,
    st: &mut RxStats,
    emit: &mut impl FnMut(Scope, &[u8], bool) -> bool,
) {
    let seq = u32::from(n);
    if seq < m.next {
        return;
    }
    st.skipped += u64::from(seq - m.next);
    if !note_delivery(scope, p, repaired, st, emit) {
        st.skipped += 1;
    }
    m.next = seq + 1;
}
/// Merge all observed data with the exceptional incoming record without making another
/// payload copy. Crossing an unobserved ordinal permanently skips that hole.
fn force(
    l: &mut Rlane,
    m: &mut Mark,
    pool: &mut Pool,
    st: &mut RxStats,
    mut incoming: Option<(u16, &[u8], bool)>,
    emit: &mut impl FnMut(Scope, &[u8], bool) -> bool,
) {
    while let Some((n, r)) = l.held.pop_first() {
        if incoming.is_some_and(|(i, _, _)| i < n) {
            let (i, p, derived) = incoming.take().expect("checked");
            release_plain(l, u32::from(i), pool, st, emit);
            force_one(i, l.scope, p, derived, m, st, emit);
        }
        release_plain(l, u32::from(n), pool, st, emit);
        force_one(n, l.scope, pool.get(r), r.repaired, m, st, emit);
        drop_slot(pool, st, r);
    }
    if let Some((i, p, derived)) = incoming {
        release_plain(l, u32::from(i), pool, st, emit);
        force_one(i, l.scope, p, derived, m, st, emit);
    }
    release_plain(l, u32::MAX, pool, st, emit);
    l.deadline = None;
    l.retry = None;
}

pub struct Rx {
    marks: Vec<Mark>,
    owners: [Option<(Scope, u32)>; MAX_PATHS],
    owner_serial: u32,
    lanes: Vec<Rlane>,
    pool: Pool,
    wanted: usize,
    delivery_wake: Option<Instant>,
    report_wake: Option<Instant>,
    pub stats: RxStats,
}
impl Rx {
    pub fn new(max_inner: usize) -> Self {
        Self {
            marks: Vec::new(),
            owners: [None; MAX_PATHS],
            owner_serial: 0,
            lanes: Vec::new(),
            pool: Pool::new(max_inner),
            wanted: max_inner.clamp(200, perekat_secure_link::MAX_PLAINTEXT),
            delivery_wake: None,
            report_wake: None,
            stats: Default::default(),
        }
    }
    pub fn deadline(&self) -> Option<Instant> {
        match (self.delivery_wake, self.report_wake) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
    pub fn observe_probe_size(&mut self, n: usize) {
        if n <= perekat_secure_link::MAX_PLAINTEXT && n > self.wanted {
            self.wanted = n
                .max(self.wanted + self.wanted / 4)
                .min(perekat_secure_link::MAX_PLAINTEXT);
        }
        self.resize_idle();
    }
    fn resize_idle(&mut self) {
        if self.pool.used == 0 && self.pool.stride < self.wanted {
            self.pool = Pool::new(self.wanted);
        }
    }
    pub fn clear(&mut self) {
        self.remove_if(|_| true);
        self.marks = Vec::new();
        self.owners.fill(None);
        self.owner_serial = 0;
    }
    pub fn forget(&mut self, id: PathId) {
        if let Some(o) = self.owners.get_mut(usize::from(id)) {
            *o = None;
        }
        self.remove_if(|l| l.scope.key.id == id);
    }
    fn remove_if(&mut self, mut pred: impl FnMut(&Rlane) -> bool) {
        self.lanes.retain_mut(|l| {
            if !pred(l) {
                return true;
            }
            for p in l.plain.drain(..) {
                self.pool.release(p.data);
                self.stats.bypass_held -= 1;
                self.stats.bypass_reset_drops += 1;
            }
            for (_, r) in std::mem::take(&mut l.held) {
                drop_slot(&mut self.pool, &mut self.stats, r);
                self.stats.reset_drops += 1;
            }
            false
        });
        self.delivery_wake = self
            .lanes
            .iter()
            .flat_map(|l| [l.deadline, l.retry])
            .flatten()
            .min();
        self.report_wake = self.lanes.iter().filter_map(|l| l.report).min();
        self.resize_idle();
    }
    fn owner(&mut self, scope: Scope) -> Option<u32> {
        let i = usize::from(scope.key.id);
        let old = *self.owners.get(i)?;
        if let Some((s, tag)) = old {
            if s == scope {
                return Some(tag);
            }
            return None; // authority rotation is explicit via forget(id)
        }
        self.owner_serial = self.owner_serial.checked_add(1)?;
        self.owners[i] = Some((scope, self.owner_serial));
        Some(self.owner_serial)
    }
    #[cfg(test)]
    pub fn receive(
        &mut self,
        scope: Scope,
        stamp: Stamp,
        ip: &[u8],
        now: Instant,
        mut emit: impl FnMut(Scope, &[u8]) -> bool,
    ) {
        self.receive_kind(scope, stamp, ip, now, false, |s, p, _| emit(s, p));
    }
    /// Admit only an ordinary later TCP byte range behind an *observed* gap
    /// in this exact flow and path scope. An overlapping or earlier genuine
    /// retransmission remains eligible for ordinary delivery immediately.
    pub fn defer_plain(&mut self, scope: Scope, p: &[u8], now: Instant) -> bool {
        if self.stats.held_packets == 0 || !eligible(p) {
            return false;
        }
        let fid = flow(p);
        let mut found = self.lanes.iter_mut().filter(|l| {
            l.scope == scope
                && !l.held.is_empty()
                && l.deadline.is_some_and(|t| t > now)
                && self.marks[usize::from(l.id)].flow == fid
        });
        let Some(l) = found.next() else { return false };
        if found.next().is_some() {
            return false;
        }
        let seq = u32::from_be_bytes(p[24..28].try_into().expect("TCP sequence"));
        let bytes = (p.len() - 20 - usize::from(p[32] >> 4) * 4) as i64;
        let next = self.marks[usize::from(l.id)].next;
        if l.held
            .first_key_value()
            .is_none_or(|(n, _)| u32::from(*n) <= next)
        {
            return false;
        }
        let mut after = None;
        for (&ord, reference) in &l.held {
            let held = self.pool.get(*reference);
            let begin = u32::from_be_bytes(held[24..28].try_into().expect("admitted TCP sequence"));
            let length = (held.len() - 20 - usize::from(held[32] >> 4) * 4) as i64;
            let delta = i64::from(seq.wrapping_sub(begin) as i32);
            if delta < length && delta + bytes > 0 {
                return false;
            }
            if delta >= length && delta <= MAX_BYTES as i64 {
                after = Some(u32::from(ord) + 1);
            }
        }
        let Some(after) = after else { return false };
        if l.plain.len() >= WINDOW {
            self.stats.bypass_capacity_pass += 1;
            return false;
        }
        let Some(data) = self.pool.put(p) else {
            self.stats.bypass_capacity_pass += 1;
            return false;
        };
        let pos = l
            .plain
            .iter()
            .position(|v| (seq.wrapping_sub(v.seq) as i32) < 0)
            .unwrap_or(l.plain.len());
        l.plain.insert(pos, DeferredPlain { after, seq, data });
        self.stats.bypass_held += 1;
        self.stats.bypass_deferred += 1;
        self.stats.bypass_peak_held = self.stats.bypass_peak_held.max(self.stats.bypass_held);
        true
    }
    pub fn receive_kind(
        &mut self,
        scope: Scope,
        stamp: Stamp,
        ip: &[u8],
        now: Instant,
        repaired: bool,
        mut emit: impl FnMut(Scope, &[u8], bool) -> bool,
    ) {
        if stamp.lane == 0 || !eligible(ip) {
            return;
        }
        let Some(owner) = self.owner(scope) else {
            self.stats.wrong_scope += 1;
            return;
        };
        self.stats.received += 1;
        let index = usize::from(stamp.lane);
        if index >= self.marks.len() {
            // The sender normally assigns IDs consecutively. Preserve every
            // prior tombstone, including when an authenticated sparse ID arrives.
            self.marks
                .resize((index + 1).next_power_of_two(), Mark::default());
        }
        let f = flow(ip);
        let mark = self.marks[index];
        if mark.owner == 0 {
            self.marks[index] = Mark {
                owner,
                flow: f,
                next: 0,
            };
        } else if mark.owner != owner || mark.flow != f {
            self.stats.wrong_scope += 1;
            return;
        }
        let i = if let Some(i) = self.lanes.iter().position(|l| l.id == stamp.lane) {
            i
        } else {
            if self.lanes.len() == LANES {
                let old = self
                    .lanes
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, l)| (!l.held.is_empty(), l.last))
                    .map(|(i, _)| i)
                    .expect("full");
                let mut l = self.lanes.swap_remove(old);
                if !l.held.is_empty() {
                    self.stats.capacity_flushes += 1;
                    let old_index = usize::from(l.id);
                    force(
                        &mut l,
                        &mut self.marks[old_index],
                        &mut self.pool,
                        &mut self.stats,
                        None,
                        &mut emit,
                    );
                }
            }
            self.lanes.push(Rlane {
                plain: VecDeque::new(),
                scope,
                id: stamp.lane,
                last: now,
                held: BTreeMap::new(),
                deadline: None,
                retry: None,
                report: None,
                last_report: None,
            });
            self.lanes.len() - 1
        };
        let l = &mut self.lanes[i];
        let m = &mut self.marks[index];
        let n = u32::from(stamp.ordinal);
        l.last = now;
        if ready(l.deadline, now) {
            self.stats.timeout_flushes += 1;
            force(l, m, &mut self.pool, &mut self.stats, None, &mut emit);
        }
        release_plain(l, m.next, &mut self.pool, &mut self.stats, &mut emit);
        if n < m.next || l.held.contains_key(&stamp.ordinal) {
            self.stats.duplicates += 1;
        } else if n == m.next && note_delivery(scope, ip, repaired, &mut self.stats, &mut emit) {
            m.next += 1;
            drain(l, m, &mut self.pool, &mut self.stats, now, &mut emit);
        } else {
            let buffer = if n - m.next < WINDOW as u32 {
                self.pool.put(ip)
            } else {
                None
            };
            if let Some(mut r) = buffer {
                r.repaired = repaired;
                l.held.insert(stamp.ordinal, r);
                self.stats.held_packets += 1;
                self.stats.held_bytes += ip.len();
                self.stats.peak_held_bytes = self.stats.peak_held_bytes.max(self.stats.held_bytes);
                l.deadline.get_or_insert(now + HOLD);
                if n == m.next {
                    l.retry = Some(now + STEP);
                }
            } else {
                self.stats.capacity_flushes += 1;
                force(
                    l,
                    m,
                    &mut self.pool,
                    &mut self.stats,
                    Some((stamp.ordinal, ip, repaired)),
                    &mut emit,
                );
            }
        }
        l.dirty(now);
        if let Some(t) = l.report {
            earlier(&mut self.report_wake, t);
        }
        if let Some(t) = l.deadline {
            earlier(&mut self.delivery_wake, t);
        }
        if let Some(t) = l.retry {
            earlier(&mut self.delivery_wake, t);
        }
        self.resize_idle();
    }
    #[cfg(test)]
    pub fn poll_deliver(&mut self, now: Instant, mut emit: impl FnMut(Scope, &[u8]) -> bool) {
        self.poll_deliver_kind(now, |s, p, _| emit(s, p));
    }
    pub fn poll_deliver_kind(
        &mut self,
        now: Instant,
        mut emit: impl FnMut(Scope, &[u8], bool) -> bool,
    ) {
        if !ready(self.delivery_wake, now) {
            return;
        }
        self.delivery_wake = None;
        for l in &mut self.lanes {
            let m = &mut self.marks[l.id as usize];
            if ready(l.deadline, now) {
                self.stats.timeout_flushes += 1;
                force(l, m, &mut self.pool, &mut self.stats, None, &mut emit);
                l.dirty(now);
            } else if ready(l.retry, now) {
                drain(l, m, &mut self.pool, &mut self.stats, now, &mut emit);
                l.dirty(now);
            }
            for at in [l.retry, l.deadline].into_iter().flatten() {
                earlier(&mut self.delivery_wake, at);
            }
            if let Some(t) = l.report {
                earlier(&mut self.report_wake, t);
            }
        }
        self.resize_idle();
    }
    pub fn poll_reports(&mut self, now: Instant, mut send: impl FnMut(Scope, &[u8]) -> bool) {
        if !ready(self.report_wake, now) {
            return;
        }
        self.report_wake = None;
        let mut left = 8;
        for l in &mut self.lanes {
            if ready(l.report, now) && left > 0 {
                let mut a = [0u8; ACK_LEN];
                a[0] = ACK;
                a[1..3].copy_from_slice(&l.id.to_be_bytes());
                let next = self.marks[l.id as usize].next;
                a[3..7].copy_from_slice(&next.to_be_bytes());
                for n in l.held.keys() {
                    let k = u32::from(*n) - next;
                    if k != 0 && k < WINDOW as u32 {
                        a[7 + k as usize / 8] |= 1 << (k % 8);
                    }
                }
                if send(l.scope, &a) {
                    self.stats.reports += 1;
                } else {
                    self.stats.report_failed += 1;
                }
                left -= 1;
                l.report = None;
                l.last_report = Some(now);
            } else if let Some(at) = l.report {
                let at = if left == 0 {
                    at.max(now + Duration::from_millis(1))
                } else {
                    at
                };
                earlier(&mut self.report_wake, at);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perekat_path_policy::PathKey;
    #[test]
    fn pressure_requires_prior_authenticated_lane_progress_and_only_full_span() {
        let mut tx = Tx::new(1458);
        let scope = scope();
        let now = Instant::now();
        for _ in 0..WINDOW {
            assert_eq!(
                tx.prepare_status(scope, &mut ip(9, 3, 1400), now, true, true),
                Admission::Tracked
            );
        }
        assert_eq!(
            tx.prepare_status(scope, &mut ip(9, 3, 1400), now, true, true),
            Admission::Other
        );
        let mut ack = [0u8; ACK_LEN];
        ack[0] = ACK;
        ack[1..3].copy_from_slice(&1u16.to_be_bytes());
        ack[7] = 2;
        assert!(tx.on_ack(scope, &ack, now));
        assert_eq!(
            tx.prepare_status(scope, &mut ip(9, 3, 1400), now, true, true),
            Admission::SpanFull
        );
        ack[7] = 0;
        ack[3..7].copy_from_slice(&2u32.to_be_bytes());
        assert!(tx.on_ack(scope, &ack, now));
        assert_eq!(
            tx.prepare_status(scope, &mut ip(9, 3, 1400), now, true, true),
            Admission::Tracked
        );
    }
    fn scope() -> Scope {
        Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 2,
            },
            peer: ([192, 0, 2, 1], 55000).into(),
        }
    }
    fn ip(port: u16, marker: u8, len: usize) -> Vec<u8> {
        let mut p: Vec<u8> = (0..len)
            .map(|i| ((i + usize::from(marker) * 31) % 251) as u8)
            .collect();
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        p[9] = 6;
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[22..24].copy_from_slice(&4000u16.to_be_bytes());
        p[32] = 0x80;
        p[33] = 0x18;
        p[52] = marker;
        let c = checksum(&p);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }
    fn stamp(n: u16) -> Stamp {
        Stamp {
            lane: 1,
            ordinal: n,
        }
    }
    fn report(id: u16, next: u32, selected: &[u32]) -> [u8; ACK_LEN] {
        let mut a = [0; ACK_LEN];
        a[0] = ACK;
        a[1..3].copy_from_slice(&id.to_be_bytes());
        a[3..7].copy_from_slice(&next.to_be_bytes());
        for &ord in selected {
            let offset = (ord - next) as usize;
            a[7 + offset / 8] |= 1 << (offset % 8);
        }
        a
    }
    #[test]
    fn clean_bypasses_and_ordinary_header_is_restored_byte_exact_under_1500_and_1280() {
        let t = Instant::now();
        let mut tx = Tx::new(1452);
        for len in [200, 1232, 1452] {
            let mut p = ip(99, 7, len);
            let initial = p.clone();
            assert!(!tx.prepare(scope(), &mut p, t, false));
            assert_eq!(p, initial);
            assert!(tx.prepare(scope(), &mut p, t, true));
            assert_eq!(p.len(), len);
            assert_eq!(p[0], DATA);
            for i in 0..len {
                if ![0, 2, 3, 10, 11].contains(&i) {
                    assert_eq!(p[i], initial[i]);
                }
            }
            assert!(restore(&mut p).is_some());
            assert_eq!(p, initial);
            tx.clear();
        }
        let original = ip(5, 8, 300);
        for (i, v) in [
            (0, 0x46),
            (7, 1),
            (9, 17),
            (33, 0x12),
            (33, 0x11),
            (33, 0x30),
            (32, 0x10),
            (10, original[10] ^ 1),
        ] {
            let mut p = original.clone();
            p[i] = v;
            let expected = p.clone();
            assert!(!tx.prepare(scope(), &mut p, t, true));
            assert_eq!(p, expected);
        }
    }
    #[test]
    fn reliable_lane_tail_has_a_deadline_even_with_a_reordered_ack() {
        let t = Instant::now();
        for extend in [false, true] {
            let mut tx = Tx::new(1452);
            for i in 0..6 {
                assert!(tx.prepare(scope(), &mut ip(70, i, 500), t, true));
            }
            assert!(tx.ack_with_evidence(
                scope(),
                &report(1, 0, &[3, 4, 5]),
                t + LEASE - Duration::from_millis(30),
                extend
            ));
            assert_eq!(
                tx.prepare(
                    scope(),
                    &mut ip(70, 7, 500),
                    t + LEASE + Duration::from_millis(1),
                    false
                ),
                extend
            );
        }
    }

    #[test]
    fn selective_repeat_recovers_two_holes_only_then_ack_quiesces_and_true_tcp_resend_survives() {
        let t = Instant::now();
        let sc = scope();
        let mut tx = Tx::new(1452);
        let mut rx = Rx::new(1232);
        let mut records = Vec::new();
        for i in 0..6 {
            let mut p = ip(9, i, 512);
            assert!(tx.prepare(sc, &mut p, t, true));
            records.push(p);
        }
        let mut seen = Vec::new();
        for i in [1, 3, 4, 5] {
            let mut p = records[i].clone();
            let n = restore(&mut p).unwrap();
            rx.receive(sc, n, &p, t, |_, _| panic!());
        }
        let at2 = t + STEP;
        let mut reports = Vec::new();
        rx.poll_reports(at2, |s, a| {
            assert_eq!(s, sc);
            reports.push(a.to_vec());
            true
        });
        assert_eq!(reports, [report(1, 0, &[1, 3, 4, 5]).to_vec()]);
        assert!(tx.on_ack(sc, &reports[0], at2));
        assert_eq!(tx.stats.held_packets, 2);
        tx.poll_retries(t + Duration::from_millis(7), |_, _| panic!());
        let mut retry = Vec::new();
        tx.poll_retries(t + FAST, |s, p| {
            assert_eq!(s, sc);
            retry.push(p.to_vec());
            true
        });
        assert_eq!(retry, [records[0].clone(), records[2].clone()]);
        for h in retry.iter().chain(&retry).chain(&records) {
            let mut p = h.clone();
            let n = restore(&mut p).unwrap();
            rx.receive(sc, n, &p, t + FAST, |_, p| {
                seen.push(p[52]);
                true
            });
        }
        assert_eq!(seen, [0, 1, 2, 3, 4, 5]);
        assert_eq!(rx.stats.held_bytes, 0);
        let mut next = None;
        rx.poll_reports(t + FAST + STEP, |_, a| {
            next = Some(a.to_vec());
            true
        });
        assert_eq!(next.as_deref(), Some(&report(1, 6, &[])[..]));
        assert!(tx.on_ack(sc, &next.unwrap(), t + FAST + STEP));
        tx.poll_retries(t + FIRST_RTO, |_, _| panic!());
        assert_eq!(tx.stats.held_packets, 0);
        // An end-host retransmission is a separately admitted IP, even when byte-identical.
        let mut p = ip(9, 0, 512);
        assert!(tx.prepare(sc, &mut p, t + FIRST_RTO, false));
        let n = restore(&mut p).unwrap();
        assert_eq!(n.ordinal, 6);
        rx.receive(sc, n, &p, t + FIRST_RTO, |_, p| {
            seen.push(p[52]);
            true
        });
        assert_eq!(seen.last(), Some(&0));
        assert_eq!(seen.len(), 7);
    }
    #[test]
    fn no_successor_tail_retry_ceiling_byte_charge_and_idle_stop() {
        let t = Instant::now();
        let mut tx = Tx::new(1452);
        let mut p = ip(4, 9, 1452);
        assert!(tx.prepare(scope(), &mut p, t, true));
        let mut attempts = 0;
        for ms in (0..=1_000).step_by(2) {
            tx.poll_retries(t + Duration::from_millis(ms), |_, b| {
                assert_eq!(b, p);
                attempts += 1;
                attempts != 2
            });
        }
        assert_eq!(
            (
                attempts,
                tx.stats.retries,
                tx.stats.retry_refused,
                tx.stats.abandoned
            ),
            (3, 2, 1, 1)
        );
        assert_eq!(tx.stats.retry_bytes, 2 * 1452);
        assert_eq!(tx.stats.held_bytes, 0);
        assert!(tx.deadline().is_none());
        let mut fresh = ip(4, 10, 1452);
        assert!(!tx.prepare(scope(), &mut fresh, t + Duration::from_secs(2), false));
    }
    #[test]
    fn absolute_gap_timeout_preserves_order_other_flow_and_late_ordinal_is_tombstoned() {
        let t = Instant::now();
        let mut rx = Rx::new(1452);
        let s = scope();
        let mut events = Vec::new();
        let mut seen = |_: Scope, p: &[u8]| {
            events.push(p[52]);
            true
        };
        for (n, time) in [(3, 0), (1, 10), (5, 170)] {
            rx.receive(
                s,
                stamp(n),
                &ip(7, n as u8, 220),
                t + Duration::from_millis(time),
                &mut seen,
            );
        }
        rx.receive(
            s,
            Stamp {
                lane: 2,
                ordinal: 0,
            },
            &ip(9, 99, 220),
            t + Duration::from_millis(175),
            &mut seen,
        );
        rx.poll_deliver(t + HOLD - Duration::from_nanos(1), &mut seen);
        rx.poll_deliver(t + HOLD, &mut seen);
        rx.receive(s, stamp(2), &ip(7, 2, 220), t + HOLD, &mut seen);
        assert_eq!(events, [99, 1, 3, 5]);
        assert_eq!(rx.stats.skipped, 3);
        assert_eq!(rx.stats.timeout_flushes, 1);
        let mut reports = Vec::new();
        rx.poll_reports(t + HOLD + STEP, |_, b| {
            reports.push(b.to_vec());
            true
        });
        assert!(reports.contains(&report(1, 6, &[]).to_vec()));
    }
    #[test]
    fn sink_failure_retains_until_retry_and_no_positive_cumulative_receipt_on_failure() {
        let t = Instant::now();
        let mut rx = Rx::new(1452);
        let p = ip(4, 0, 220);
        rx.receive(scope(), stamp(0), &p, t, |_, _| false);
        assert_eq!(rx.stats.held_packets, 1);
        let mut reports = Vec::new();
        rx.poll_reports(t + STEP, |_, b| {
            reports.push(b.to_vec());
            true
        });
        assert_eq!(reports, [report(1, 0, &[]).to_vec()]);
        rx.poll_deliver(t + STEP, |_, b| b == p);
        assert_eq!(rx.stats.delivered, 1);
        assert_eq!(rx.stats.held_packets, 0);
        rx.poll_reports(t + STEP * 2, |_, b| {
            assert_eq!(b, report(1, 1, &[]));
            true
        });
        let mut calls = 0;
        rx.receive(scope(), stamp(1), &p, t + HOLD, |_, _| {
            calls += 1;
            false
        });
        rx.poll_deliver(t + HOLD * 2, |_, _| {
            calls += 1;
            false
        });
        assert_eq!(calls, 2);
        assert_eq!(rx.stats.skipped, 1);
        assert_eq!(rx.stats.held_bytes, 0);
    }
    #[test]
    fn capacity_forces_observed_order_and_eviction_does_not_revive_duplicates_or_different_owner() {
        let now = Instant::now();
        let mut rx = Rx::new(200);
        let s = scope();
        let mut seen = Vec::new();
        rx.receive(s, stamp(2), &ip(8, 2, 200), now, |_, _| panic!());
        rx.receive(s, stamp(1), &ip(8, 1, 201), now, |_, p| {
            seen.push(p[52]);
            true
        });
        assert_eq!(seen, [1, 2]);
        assert_eq!(rx.stats.capacity_flushes, 1);
        for lane in 2..=20 {
            rx.receive(
                s,
                Stamp { lane, ordinal: 0 },
                &ip(lane, 99, 200),
                now,
                |_, _| true,
            );
        }
        rx.receive(s, stamp(2), &ip(8, 2, 200), now, |_, _| panic!());
        rx.receive(s, stamp(3), &ip(8, 3, 200), now, |_, p| {
            seen.push(p[52]);
            true
        });
        assert_eq!(seen, [1, 2, 3]);
        rx.receive(s, stamp(4), &ip(90, 4, 200), now, |_, _| panic!());
        let mut wrong = s;
        wrong.key.epoch += 1;
        rx.receive(wrong, stamp(4), &ip(8, 4, 200), now, |_, _| panic!());
        rx.forget(0);
        rx.receive(wrong, stamp(4), &ip(8, 4, 200), now, |_, _| panic!());
        assert_eq!(rx.stats.wrong_scope, 3);
        assert_eq!(rx.lanes.len(), 0);
        rx.clear();
        rx.receive(wrong, stamp(0), &ip(8, 6, 200), now, |_, p| {
            seen.push(p[52]);
            true
        });
        assert_eq!(seen.last(), Some(&6));
    }
    #[test]
    fn pool_grows_without_moving_outstanding_payload_or_exceeding_its_byte_limit() {
        for stride in [200, 1458, perekat_secure_link::MAX_PLAINTEXT] {
            let mut pool = Pool::new(stride);
            let payload = vec![0x57; stride];
            let first = pool.put(&payload).unwrap();
            assert!(pool.bytes.len() <= (32 * 1024).max(stride));
            let address = pool.get(first).as_ptr();
            let capacity = (MAX_BYTES / stride).min(LANES * WINDOW);
            let mut slots = Vec::new();
            for _ in 1..capacity {
                slots.push(pool.put(&[0xab]).unwrap());
            }
            assert!(pool.put(&[0]).is_none());
            assert_eq!(pool.get(first).as_ptr(), address);
            assert_eq!(pool.get(first), payload);
            assert!(pool.bytes.len() <= MAX_BYTES);
            let old = slots.pop().unwrap();
            pool.release(old);
            let reused = pool.put(&[0xcd]).unwrap();
            assert_eq!(reused.slot, old.slot);
            assert_eq!(pool.get(reused), &[0xcd]);
        }
    }

    #[test]
    fn sparse_lane_growth_preserves_tombstones_and_new_session_clears_them() {
        let scoped = scope();
        let start = Instant::now();
        let mut rx = Rx::new(1458);
        let data = ip(9, 1, 200);
        let mut count = 0;
        for lane in [1, u16::MAX, 1, u16::MAX] {
            rx.receive(scoped, Stamp { lane, ordinal: 0 }, &data, start, |_, _| {
                count += 1;
                true
            });
            if lane == 1 && count == 1 {
                assert!(rx.marks.len() < 16);
            }
        }
        assert_eq!(count, 2);
        assert_eq!(rx.marks.len(), END as usize);
        rx.clear();
        assert_eq!(rx.marks.capacity(), 0);
        rx.receive(
            scoped,
            Stamp {
                lane: 1,
                ordinal: 0,
            },
            &data,
            start,
            |_, _| {
                count += 1;
                true
            },
        );
        assert_eq!(count, 3);
    }

    #[test]
    fn tx_owns_payload_bounds_active_windows_burst_and_never_reuses_ids_after_forget() {
        let t = Instant::now();
        let s = scope();
        let mut tx = Tx::new(1452);
        for i in 0..256 {
            let mut p = ip(9, i as u8, 200);
            assert!(tx.prepare(s, &mut p, t, true));
        }
        let mut extra = ip(9, 1, 200);
        let original = extra.clone();
        assert!(!tx.prepare(s, &mut extra, t, true));
        assert_eq!(extra, original);
        for i in 1..LANES {
            let mut p = ip(100 + i as u16, 1, 200);
            assert!(tx.prepare(s, &mut p, t, true));
        }
        let mut p = ip(800, 1, 200);
        assert!(!tx.prepare(s, &mut p, t, true));
        let mut num = 0;
        tx.poll_retries(t + FIRST_RTO, |_, _| {
            num += 1;
            true
        });
        assert_eq!(num, 8);
        tx.poll_retries(t + FIRST_RTO, |_, _| panic!());
        assert!(tx.pool.bytes.len() <= MAX_BYTES);
        assert!(tx.stats.held_bytes <= MAX_BYTES);
        tx.forget(0);
        assert_eq!(tx.stats.held_packets, 0);
        let mut p = ip(8, 0, 200);
        assert!(tx.prepare(s, &mut p, t, true));
        assert_eq!(restore(&mut p).unwrap().lane, 17);
        tx.clear();
        tx.next_id = 65535;
        assert!(tx.prepare(s, &mut p, t, true));
        assert_eq!(restore(&mut p).unwrap().lane, 65535);
        tx.forget(0);
        assert!(!tx.prepare(s, &mut p, t, true));
    }
    #[test]
    fn malformed_wrong_scope_or_future_ack_cannot_discard_cached_original() {
        let t = Instant::now();
        let s = scope();
        let mut tx = Tx::new(1452);
        let mut p = ip(1, 0, 200);
        assert!(tx.prepare(s, &mut p, t, true));
        let mut bad = s;
        bad.peer = ([192, 0, 2, 2], 55000).into();
        assert!(!tx.on_ack(bad, &report(1, 1, &[]), t));
        assert!(!tx.on_ack(s, &report(1, 2, &[]), t));
        assert!(!tx.on_ack(s, &report(1, 0, &[0]), t));
        assert!(!tx.on_ack(s, &report(1, 0, &[5]), t));
        assert!(!tx.on_ack(s, &report(2, 0, &[]), t));
        assert!(!tx.on_ack(s, &[DATA; 39], t));
        assert_eq!(tx.stats.held_packets, 1);
        assert!(tx.on_ack(s, &report(1, 1, &[]), t));
        assert_eq!(tx.stats.held_packets, 0);
    }
    #[test]
    fn receive_pool_and_permanent_lane_registry_remain_bounded_after_asymmetric_growth() {
        let t = Instant::now();
        let s = scope();
        let mut rx = Rx::new(1232);
        rx.observe_probe_size(1452);
        let mut p = ip(8, 0, 1452);
        for n in 1..50 {
            rx.receive(s, stamp(n), &p, t, |_, _| panic!());
        }
        assert_eq!(rx.stats.held_packets, 49);
        let stride = rx.pool.stride;
        rx.observe_probe_size(60_000);
        assert_eq!(rx.pool.stride, stride);
        rx.poll_deliver(t + HOLD, |_, _| true);
        assert!(rx.pool.stride >= 60_000);
        p = ip(8, 1, 60000);
        for lane in 1..=LANES {
            for n in 100..150 {
                rx.receive(
                    s,
                    Stamp {
                        lane: lane as u16,
                        ordinal: n,
                    },
                    &p,
                    t + HOLD,
                    |_, _| true,
                );
            }
        }
        assert!(rx.pool.bytes.len() <= MAX_BYTES);
        assert!(rx.stats.peak_held_bytes <= MAX_BYTES);
        assert!(rx.marks.len() * std::mem::size_of::<Mark>() <= 2 * 1024 * 1024);
        assert!(rx.lanes.len() <= LANES);
    }

    #[test]
    fn ordinal_65535_uses_real_final_ack_65536_then_a_fresh_id_without_needing_new_full_mode() {
        let t = Instant::now();
        let s = scope();
        let mut tx = Tx::new(1452);
        let mut p = ip(7, 0, 300);
        assert!(tx.prepare(s, &mut p, t, true));
        restore(&mut p).unwrap();
        tx.on_ack(s, &report(1, 1, &[]), t);
        tx.lanes[0].base = 65535;
        tx.lanes[0].next = 65535;
        assert!(tx.prepare(s, &mut p, t, false));
        assert_eq!(
            restore(&mut p).unwrap(),
            Stamp {
                lane: 1,
                ordinal: 65535
            }
        );
        assert!(!tx.prepare(s, &mut p, t, false)); // final old record still outstanding
        assert!(tx.on_ack(s, &report(1, 65536, &[]), t + STEP));
        tx.poll_retries(t + FIRST_RTO, |_, _| panic!());
        assert!(tx.prepare(s, &mut p, t + FIRST_RTO, false));
        assert_eq!(
            restore(&mut p).unwrap(),
            Stamp {
                lane: 2,
                ordinal: 0
            }
        );
    }
    #[test]
    fn retry_seals_with_a_new_noise_number_but_only_one_inner_record_is_delivered() {
        use perekat_secure_link::{ClientHandshake, Identity, ServerHandshake, DATA_OVERHEAD};
        let a = Identity::from_secret([41; 32]).unwrap();
        let b = Identity::from_secret([43; 32]).unwrap();
        let (mut h, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let mut server = ServerHandshake::new(&b, a.public_key()).unwrap();
        let (mut seal, finish) = h.finish(&server.accept(&hello).unwrap()).unwrap();
        let mut open = server.confirm(&finish).unwrap().unwrap();
        let t = Instant::now();
        let sc = scope();
        let mut tx = Tx::new(1452);
        let mut rx = Rx::new(1452);
        let expected = ip(19, 7, 1452);
        let mut original = expected.clone();
        assert!(tx.prepare(sc, &mut original, t, true));
        let mut a = vec![0; 1452 + DATA_OVERHEAD];
        seal.seal(&original, &mut a).unwrap();
        let mut b = a.clone();
        tx.poll_retries(t + FIRST_RTO, |_, encoded| {
            assert_eq!(encoded, original);
            seal.seal(encoded, &mut b).is_ok()
        });
        assert_eq!(b[..4], 2u32.to_be_bytes());
        assert_ne!(a, b);
        let mut ip = vec![0; a.len()];
        let mut output = 0;
        for wire in [&b, &a] {
            let n = open.open(wire, &mut ip).unwrap();
            let key = restore(&mut ip[..n]).unwrap();
            rx.receive(sc, key, &ip[..n], t + FIRST_RTO, |_, p| {
                assert_eq!(p, expected);
                output += 1;
                true
            });
        }
        assert_eq!(output, 1);
        assert_eq!(rx.stats.duplicates, 1);
    }

    fn sequenced(port: u16, i: u8, start: u32) -> Vec<u8> {
        let mut packet = ip(port, i, 256);
        let sequence = start.wrapping_add(u32::from(i) * 204);
        packet[24..28].copy_from_slice(&sequence.to_be_bytes());
        packet
    }
    #[test]
    fn known_later_plain_data_waits_for_existing_gap_and_merges_before_the_next_ordinal() {
        let s = scope();
        let t = Instant::now();
        for base in [1000, u32::MAX - 300] {
            let p: Vec<_> = (0..5).map(|i| sequenced(12, i, base)).collect();
            let mut rx = Rx::new(1452);
            let mut delivered = Vec::new();
            rx.receive(s, stamp(0), &p[0], t, |_, x| {
                delivered.push(x[52]);
                true
            });
            assert!(!rx.defer_plain(s, &p[1], t));
            rx.receive(s, stamp(2), &p[2], t, |_, _| panic!());
            assert!(!rx.defer_plain(s, &p[1], t));
            assert!(!rx.defer_plain(s, &p[2], t));
            assert!(!rx.defer_plain(s, &sequenced(13, 3, base), t));
            let mut changed = s;
            changed.key.epoch += 1;
            assert!(!rx.defer_plain(changed, &p[3], t));
            assert!(rx.defer_plain(s, &p[3], t));
            rx.receive(s, stamp(3), &p[4], t, |_, _| panic!());
            rx.receive(s, stamp(1), &p[1], t, |_, x| {
                delivered.push(x[52]);
                true
            });
            assert_eq!(delivered, [0, 1, 2, 3, 4]);
            assert_eq!(rx.stats.delivered, 4);
            assert_eq!(rx.stats.bypass_delivered, 1);
            assert_eq!(rx.stats.bypass_held, 0);
            assert_eq!(rx.pool.used, 0);
        }
    }
    #[test]
    fn later_plain_data_shares_the_original_timeout_and_never_survives_scope_reset() {
        let s = scope();
        let t = Instant::now();
        let mut rx = Rx::new(1452);
        let p: Vec<_> = (0..4).map(|i| sequenced(15, i, 1000)).collect();
        for reset in [false, true] {
            let mut seen = Vec::new();
            rx.receive(s, stamp(0), &p[0], t, |_, x| {
                seen.push(x[52]);
                true
            });
            rx.receive(s, stamp(2), &p[2], t, |_, _| panic!());
            assert!(rx.defer_plain(s, &p[3], t + HOLD - STEP));
            if reset {
                rx.forget(s.key.id);
                assert_eq!(rx.stats.bypass_reset_drops, 1);
            } else {
                rx.poll_deliver(t + HOLD, |_, x| {
                    seen.push(x[52]);
                    true
                });
                assert_eq!(seen, [0, 2, 3]);
                assert_eq!(rx.stats.timeout_flushes, 1);
            }
            assert_eq!(rx.pool.used, 0);
            assert_eq!(rx.stats.bypass_held, 0);
            rx.clear();
        }
    }
}
