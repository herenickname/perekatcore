//! Four bulk TCP records protect each other with one same-size authenticated parity record.
//! The caller admits every member and rechecks authority, IP policy, class and perekat-secure-link's
//! replay window before committing a recovered packet to the TUN. Recovered bytes never
//! become new witnesses for another parity group.
use perekat_path_policy::{PathId, PathKey, MAX_PATHS};
use perekat_secure_link::{FEC_HISTORY, MAX_PLAINTEXT, RECORD_LIMIT};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

pub const PARITY: u8 = 12;
pub const PARITY_Q: u8 = 14;
pub const ARQ_PARITY: u8 = 19;
pub const ARQ_PARITY_Q: u8 = 20;
const WEIGHTS: [u8; 4] = [1, 2, 4, 8];

// Multiplication by any of the four coefficients or their XOR, over x^8+x^4+x^3+x^2+1.
// Build division by inversion of each multiplicative permutation. Q-only cold paths
// need only small immutable tables; producing ordinary P never consults them.
const fn tables() -> ([[u8; 256]; 16], [[u8; 256]; 16]) {
    let mut mul = [[0; 256]; 16];
    let mut div = [[0; 256]; 16];
    let mut c = 1;
    while c < 16 {
        let mut v = 0;
        while v < 256 {
            let mut a = v as u8;
            let mut b = c;
            let mut x = 0;
            while b != 0 {
                if b & 1 != 0 {
                    x ^= a;
                }
                a = (a << 1) ^ if a & 0x80 != 0 { 0x1d } else { 0 };
                b >>= 1;
            }
            mul[c][v] = x;
            div[c][x as usize] = v as u8;
            v += 1;
        }
        c += 1;
    }
    (mul, div)
}
static GF: ([[u8; 256]; 16], [[u8; 256]; 16]) = tables();

pub(crate) fn weighted_header(coefficient: u8, byte: u8) -> u8 {
    GF.0[usize::from(coefficient)][usize::from(byte)]
}

/// Multiply each byte by 2 in the wire format's GF(256). The reduction
/// polynomial is 0x11d. A fixed number of independent shifts lets the
/// compiler evaluate a vector of bytes without per-byte table lookups.
#[inline]
fn xor_power_of_two<const SHIFT: u32>(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        let mut value = s;
        for _ in 0..SHIFT {
            value = (value << 1) ^ (0u8.wrapping_sub(value >> 7) & 0x1d);
        }
        *d ^= value;
    }
}

fn weighted_xor(dst: &mut [u8], src: &[u8], weight: u8) {
    match weight {
        1 => xor(dst, src),
        2 => xor_power_of_two::<1>(dst, src),
        4 => xor_power_of_two::<2>(dst, src),
        8 => xor_power_of_two::<3>(dst, src),
        _ => unreachable!("a Q coefficient must be a member of WEIGHTS"),
    }
}

fn header(out: &mut [u8], kind: u8, seq: u32, pns: [u32; 4]) {
    out[0] = kind;
    for (field, member) in out[12..20].chunks_exact_mut(2).zip(pns) {
        field.copy_from_slice(&((seq - member) as u16).to_be_bytes());
    }
}
pub const LEASE: Duration = Duration::from_millis(250);
const MIN_LEN: usize = 200;
const COUNT: usize = 4;
const ORIGINAL_BYTES: usize = 2 * 1024 * 1024;
const PARITY_BYTES: usize = 512 * 1024;
const MAX_PENDING: usize = 32;
const WINDOW: u32 = FEC_HISTORY as u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub key: PathKey,
    pub peer: SocketAddr,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Format {
    Ip,
    Arq,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Equation {
    P,
    Q,
}

impl Format {
    fn tag(self) -> u8 {
        match self {
            Self::Ip => 0x45,
            Self::Arq => crate::arq::DATA,
        }
    }

    fn parity_tag(self, equation: Equation) -> u8 {
        match (self, equation) {
            (Self::Ip, Equation::P) => PARITY,
            (Self::Ip, Equation::Q) => PARITY_Q,
            (Self::Arq, Equation::P) => ARQ_PARITY,
            (Self::Arq, Equation::Q) => ARQ_PARITY_Q,
        }
    }

    fn eligible(self, ip: &[u8]) -> bool {
        if !(MIN_LEN..=MAX_PLAINTEXT).contains(&ip.len())
            || ip[0] != self.tag()
            || u16::from_be_bytes([ip[6], ip[7]]) & !0x4000 != 0
            || ip[9] != 6
            || ip[33] & 0x10 == 0
            || ip[33] & 0x27 != 0
        {
            return false;
        }
        let field = u16::from_be_bytes([ip[2], ip[3]]);
        let valid_field = match self {
            Self::Ip => usize::from(field) == ip.len(),
            Self::Arq => field != 0,
        };
        let tcp_header = usize::from(ip[32] >> 4) * 4;
        valid_field && (20..=60).contains(&tcp_header) && 20 + tcp_header < ip.len()
    }
}

pub fn eligible(ip: &[u8]) -> bool {
    Format::Ip.eligible(ip)
}

/// Ordinary FEC groups may contain different TCP flows with matching addresses.
/// ARQ groups additionally share their directional TCP ports and lane, so their
/// size-replaced lane bytes can be checked independently of the solved ordinal.
#[derive(Clone, Copy, Eq, PartialEq)]
struct GroupShape {
    addresses: [u8; 8],
    lane_and_ports: Option<[u8; 6]>,
}

impl GroupShape {
    fn of(format: Format, ip: &[u8]) -> Self {
        Self {
            addresses: ip[12..20].try_into().expect("admitted IPv4 addresses"),
            lane_and_ports: if format == Format::Arq {
                Some([ip[2], ip[3], ip[20], ip[21], ip[22], ip[23]])
            } else {
                None
            },
        }
    }

    fn matches_equation(self, f: Frame<'_>) -> bool {
        let Some(expected) = self.lane_and_ports else {
            return true;
        };
        let p = f.bytes;
        let actual = [p[2], p[3], p[20], p[21], p[22], p[23]];
        match f.group.kind {
            Equation::P => actual == [0; 6],
            Equation::Q => actual == expected.map(|v| GF.0[15][usize::from(v)]),
        }
    }

    fn restore(self, format: Format, ip: &mut [u8]) -> bool {
        // These nine positions were replaced by the parity tag and four PN
        // offsets. Every other byte, including ARQ lane and ordinal, is solved.
        ip[0] = format.tag();
        ip[12..20].copy_from_slice(&self.addresses);
        format.eligible(ip) && (format == Format::Ip || Self::of(format, ip) == self)
    }
}

fn fresh(t: Instant, now: Instant) -> bool {
    now.checked_duration_since(t).is_some_and(|age| age < LEASE)
}
fn in_window(pn: u32, largest: u32) -> bool {
    pn != 0 && largest <= RECORD_LIMIT && largest.checked_sub(pn).is_some_and(|d| d < WINDOW)
}
fn xor(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

struct Group {
    scope: Scope,
    started: Instant,
    shape: GroupShape,
    pns: [u32; COUNT],
    count: usize,
    dual: bool,
}
#[derive(Default)]
struct Sending {
    group: Option<Group>,
    sum: Vec<u8>,
    weighted: Vec<u8>,
}
pub struct Tx {
    format: Format,
    limit: usize,
    paths: [Sending; MAX_PATHS],
}
impl Tx {
    pub fn new(max_inner: usize) -> Self {
        Self::with_format(max_inner, Format::Ip)
    }
    pub fn new_arq(max_inner: usize) -> Self {
        Self::with_format(max_inner, Format::Arq)
    }
    fn with_format(max_inner: usize, format: Format) -> Self {
        Self {
            format,
            limit: max_inner.min(MAX_PLAINTEXT),
            paths: std::array::from_fn(|_| Sending::default()),
        }
    }
    pub fn clear(&mut self) {
        for path in &mut self.paths {
            path.group = None;
        }
    }
    pub fn forget(&mut self, id: PathId) {
        if let Some(path) = self.paths.get_mut(usize::from(id)) {
            path.group = None;
        }
    }
    /// Call only for an already sealed bulk IP record. If this completes a group, seal the
    /// returned plaintext at exactly parity_pn before any other seal, or abandon the parity.
    #[cfg(test)]
    pub fn push(
        &mut self,
        scope: Scope,
        pn: u32,
        ip: &[u8],
        now: Instant,
        parity_pn: u32,
        out: &mut [u8],
    ) -> Option<usize> {
        self.push_dual(scope, pn, ip, now, parity_pn, out, None)
            .map(|(n, _)| n)
    }
    // Both scratch slices are caller-owned. A Q reservation is valid only
    // immediately after P; mode must be enabled for every member in the group.
    #[allow(clippy::too_many_arguments)]
    pub fn push_dual(
        &mut self,
        scope: Scope,
        pn: u32,
        ip: &[u8],
        now: Instant,
        parity_pn: u32,
        out: &mut [u8],
        q_out: Option<&mut [u8]>,
    ) -> Option<(usize, bool)> {
        let dual = q_out.as_ref().is_some_and(|q| q.len() >= ip.len());
        if !in_window(pn, pn) || ip.len() > self.limit || !self.format.eligible(ip) {
            return None;
        }
        let path = self.paths.get_mut(usize::from(scope.key.id))?;
        let shape = GroupShape::of(self.format, ip);
        if let Some(g) = &path.group {
            if g.scope == scope && pn <= g.pns[g.count - 1] {
                return None;
            }
        }
        let continuing = path.group.as_ref().is_some_and(|g| {
            g.scope == scope
                && fresh(g.started, now)
                && shape == g.shape
                && path.sum.len() == ip.len()
                && in_window(g.pns[0], pn)
        });
        if !continuing {
            path.sum.clear();
            if path.sum.capacity() < ip.len() {
                path.sum.reserve_exact(ip.len());
            }
            path.sum.extend_from_slice(ip);
            if dual {
                path.weighted.clear();
                if path.weighted.capacity() < ip.len() {
                    path.weighted.reserve_exact(ip.len());
                }
                path.weighted.extend_from_slice(ip);
            }
            path.group = Some(Group {
                dual,
                scope,
                started: now,
                shape,
                pns: [pn, 0, 0, 0],
                count: 1,
            });
            return None;
        }
        let g = path.group.as_mut()?;
        g.dual &= dual;
        let weight = WEIGHTS[g.count];
        g.pns[g.count] = pn;
        g.count += 1;
        if g.count < COUNT {
            xor(&mut path.sum, ip);
            if g.dual {
                weighted_xor(&mut path.weighted, ip, weight);
            }
            return None;
        }
        let g = path.group.take()?;
        if out.len() < ip.len() || parity_pn <= pn || !in_window(g.pns[0], parity_pn) {
            return None;
        }
        let result = &mut out[..ip.len()];
        for ((d, a), b) in result.iter_mut().zip(&path.sum).zip(ip) {
            *d = *a ^ *b;
        }
        header(
            result,
            self.format.parity_tag(Equation::P),
            parity_pn,
            g.pns,
        );
        if g.dual {
            if let (Some(q), Some(seq)) = (
                q_out,
                parity_pn.checked_add(1).filter(|n| in_window(g.pns[0], *n)),
            ) {
                let q = &mut q[..ip.len()];
                q.copy_from_slice(&path.weighted);
                weighted_xor(q, ip, weight);
                header(q, self.format.parity_tag(Equation::Q), seq, g.pns);
                return Some((ip.len(), true));
            }
        }
        Some((ip.len(), false))
    }
}

#[derive(Clone, Copy)]
struct Entry {
    scope: Scope,
    pn: u32,
    len: usize,
    at: Instant,
}
struct Originals {
    stride: usize,
    slots: Vec<Option<Entry>>,
    data: Vec<u8>,
}
impl Originals {
    fn new(stride: usize) -> Self {
        let slots = (ORIGINAL_BYTES / stride).min(FEC_HISTORY);
        Self {
            stride,
            slots: vec![None; slots],
            data: Vec::new(),
        }
    }
    fn bytes(&self, i: usize, len: usize) -> &[u8] {
        let start = i * self.stride;
        &self.data[start..start + len]
    }
    fn save(&mut self, e: Entry, ip: &[u8]) -> bool {
        let i = e.pn as usize % self.slots.len();
        if self.slots[i].is_some_and(|old| old.pn >= e.pn) {
            return false;
        }
        if self.data.is_empty() {
            self.data.resize(self.slots.len() * self.stride, 0);
        }
        let start = i * self.stride;
        self.data[start..start + ip.len()].copy_from_slice(ip);
        self.slots[i] = Some(e);
        true
    }
}
#[derive(Clone, Copy)]
struct Members {
    kind: Equation,
    format: Format,
    parity: Entry,
    pns: [u32; COUNT],
}
impl Members {
    fn parse(format: Format, e: Entry, p: &[u8], largest: u32) -> Option<Self> {
        let kind = if p[0] == format.parity_tag(Equation::P) {
            Equation::P
        } else if p[0] == format.parity_tag(Equation::Q) {
            Equation::Q
        } else {
            return None;
        };
        // P cancels common bytes. Q encodes them with (1^2^4^8) = 15.
        // For ARQ, the actual lane is supplied by authenticated witnesses.
        let valid = match kind {
            Equation::P => p[2..4] == [0, 0] && p[9] == 0 && p[6] & !0x40 == 0,
            Equation::Q => {
                let t = &GF.0[15];
                let size = (e.len as u16).to_be_bytes();
                let valid_field = match format {
                    Format::Ip => p[2..4] == size.map(|v| t[usize::from(v)]),
                    Format::Arq => p[2..4] != [0, 0],
                };
                valid_field && p[9] == t[6] && GF.0.iter().any(|row| row[0x40] == p[6])
            }
        };
        if !valid || p[7] != 0 {
            return None;
        }
        let mut pns = [0; COUNT];
        let mut prev = 0;
        for (member, field) in pns.iter_mut().zip(p[12..20].chunks_exact(2)) {
            let distance = u32::from(u16::from_be_bytes([field[0], field[1]]));
            let pn = e.pn.checked_sub(distance)?;
            if distance <= u32::from(kind == Equation::Q) || pn <= prev || !in_window(pn, largest) {
                return None;
            }
            *member = pn;
            prev = pn;
        }
        Some(Self {
            kind,
            format,
            parity: e,
            pns,
        })
    }
}

impl Members {
    fn p_number(self) -> u32 {
        self.parity.pn - u32::from(self.kind == Equation::Q)
    }
    fn matches(self, other: Self) -> bool {
        self.format == other.format
            && self.p_number() == other.p_number()
            && self.pns == other.pns
            && self.parity.scope == other.parity.scope
            && self.parity.len == other.parity.len
    }
}

struct Delivery {
    scratch: Vec<u8>,
    second: Vec<u8>,
    offered: Box<[u32; FEC_HISTORY]>,
}

#[derive(Clone, Copy)]
struct Frame<'a> {
    group: Members,
    bytes: &'a [u8],
}

fn residual(dst: &mut Vec<u8>, f: Frame<'_>, originals: &Originals, known: &[Option<usize>; 4]) {
    dst.clear();
    dst.extend_from_slice(f.bytes);
    for (index, slot) in known.iter().enumerate() {
        if let Some(slot) = slot {
            let data = originals.bytes(*slot, f.group.parity.len);
            if f.group.kind == Equation::P {
                xor(dst, data);
            } else {
                weighted_xor(dst, data, WEIGHTS[index]);
            }
        }
    }
}

impl Delivery {
    /// True when the descriptor can be retired (delivered, complete, or invalid).
    fn resolve(
        &mut self,
        first: Frame<'_>,
        mate: Option<Frame<'_>>,
        originals: &Originals,
        now: Instant,
        largest: u32,
        emit: &mut impl FnMut(Scope, u32, &[u8]),
    ) -> bool {
        let group = first.group;
        let e = group.parity;
        if !fresh(e.at, now) || !in_window(group.pns[0], largest) {
            return true;
        }
        let mut known = [None; 4];
        let mut lost = [0; 4];
        let mut n = 0;
        let mut shape = None;
        for (j, pn) in group.pns.into_iter().enumerate() {
            if self.offered[pn as usize % FEC_HISTORY] == pn {
                return true;
            }
            let i = pn as usize % originals.slots.len();
            if let Some(m) = originals.slots[i].filter(|x| x.pn == pn) {
                if m.scope != e.scope || m.len != e.len || !fresh(m.at, now) {
                    return true;
                }
                let witness = GroupShape::of(group.format, originals.bytes(i, m.len));
                if shape.is_some_and(|prev| prev != witness) {
                    return true;
                }
                shape = Some(witness);
                known[j] = Some(i);
            } else {
                lost[n] = j;
                n += 1;
            }
        }
        if n == 0 {
            return true;
        }
        let mate = mate.filter(|m| fresh(m.group.parity.at, now));
        if n > 1 + usize::from(mate.is_some()) {
            return false;
        }
        let a = lost[0];
        let pn_a = group.pns[a];
        let shape = shape.expect("at least two original witnesses");
        if !shape.matches_equation(first) || mate.is_some_and(|f| !shape.matches_equation(f)) {
            return true;
        }
        if n == 1 {
            residual(&mut self.scratch, first, originals, &known);
            if first.group.kind == Equation::Q {
                let div = &GF.1[WEIGHTS[a] as usize];
                for b in &mut self.scratch {
                    *b = div[*b as usize];
                }
            }
            if shape.restore(group.format, &mut self.scratch) {
                self.offered[pn_a as usize % FEC_HISTORY] = pn_a;
                emit(e.scope, pn_a, &self.scratch);
            }
            return true;
        }
        let other = mate.expect("two independent equations");
        let (p, q) = if group.kind == Equation::P {
            (first, other)
        } else {
            (other, first)
        };
        residual(&mut self.scratch, p, originals, &known);
        residual(&mut self.second, q, originals, &known);
        let b = lost[1];
        let pn_b = group.pns[b];
        let mul = &GF.0[WEIGHTS[b] as usize];
        let div = &GF.1[(WEIGHTS[a] ^ WEIGHTS[b]) as usize];
        for (p, q) in self.scratch.iter_mut().zip(&mut self.second) {
            // p=x+y, q=A*x+B*y. Divide q+B*p by A+B.
            let x = div[(*q ^ mul[*p as usize]) as usize];
            *q = *p ^ x;
            *p = x;
        }
        if shape.restore(group.format, &mut self.scratch)
            && shape.restore(group.format, &mut self.second)
        {
            self.offered[pn_a as usize % FEC_HISTORY] = pn_a;
            self.offered[pn_b as usize % FEC_HISTORY] = pn_b;
            emit(e.scope, pn_a, &self.scratch);
            emit(e.scope, pn_b, &self.second);
        }
        true
    }
}

#[derive(Clone, Copy)]
struct Pending {
    group: Members,
    slot: usize,
}

pub struct Rx {
    format: Format,
    originals: Originals,
    delivery: Delivery,
    pending: Vec<Pending>,
    parity_bytes: Vec<u8>,
    free: Vec<usize>,
}
impl Rx {
    pub fn new(max_inner: usize) -> Self {
        Self::with_format(max_inner, Format::Ip)
    }
    pub fn new_arq(max_inner: usize) -> Self {
        Self::with_format(max_inner, Format::Arq)
    }
    fn with_format(max_inner: usize, format: Format) -> Self {
        let stride = max_inner.clamp(MIN_LEN, MAX_PLAINTEXT);
        let count = (PARITY_BYTES / stride).min(MAX_PENDING);
        Self {
            format,
            originals: Originals::new(stride),
            delivery: Delivery {
                scratch: Vec::with_capacity(stride),
                second: Vec::new(),
                offered: Box::new([0; FEC_HISTORY]),
            },
            pending: Vec::with_capacity(count),
            parity_bytes: Vec::new(),
            free: (0..count).rev().collect(),
        }
    }
    /// The caller has just opened and size-checked a capability-bearing probe
    /// on the current binding. Only its actual received plaintext length is evidence.
    pub fn observe_probe_size(&mut self, received: usize) {
        let stride = self.originals.stride;
        if received <= stride || received > MAX_PLAINTEXT {
            return;
        }
        // A 1232 -> 1452 observation retains all 1024 common-size slots.
        // Existing slabs drop before any new packet body storage is allocated.
        let grown = received.max(stride + stride / 4).min(MAX_PLAINTEXT);
        let mut next = Self::with_format(grown, self.format);
        std::mem::swap(&mut next.delivery.offered, &mut self.delivery.offered);
        *self = next;
    }
    pub fn clear(&mut self) {
        self.originals.slots.fill(None);
        self.delivery.offered.fill(0);
        for p in self.pending.drain(..) {
            self.free.push(p.slot);
        }
    }
    pub fn forget(&mut self, id: PathId) {
        self.pending.retain(|p| {
            if p.group.parity.scope.key.id == id {
                self.free.push(p.slot);
                false
            } else {
                true
            }
        });
        for slot in &mut self.originals.slots {
            if slot.is_some_and(|e| e.scope.key.id == id) {
                *slot = None;
            }
        }
        // The secure session retains a single replay space across paths and epochs.
    }
    fn prune(&mut self, now: Instant, largest: u32) {
        self.pending.retain(|p| {
            if !fresh(p.group.parity.at, now) || !in_window(p.group.pns[0], largest) {
                self.free.push(p.slot);
                false
            } else {
                true
            }
        });
    }
    fn retire(&mut self, group: Members) {
        self.pending.retain(|p| {
            if group.matches(p.group) {
                self.free.push(p.slot);
                false
            } else {
                true
            }
        });
    }
    /// Original has already passed peer, inner-IP and bulk classification admission.
    pub fn original(
        &mut self,
        scope: Scope,
        pn: u32,
        ip: &[u8],
        now: Instant,
        largest: u32,
        mut emit: impl FnMut(Scope, u32, &[u8]),
    ) {
        if !in_window(pn, largest) || ip.len() > self.originals.stride || !self.format.eligible(ip)
        {
            return;
        }
        if !self.originals.save(
            Entry {
                scope,
                pn,
                len: ip.len(),
                at: now,
            },
            ip,
        ) || self.pending.is_empty()
        {
            return;
        }
        self.prune(now, largest);
        let mut i = 0;
        while i < self.pending.len() {
            let pending = self.pending[i];
            let group = pending.group;
            if !group.pns.contains(&pn) {
                i += 1;
                continue;
            }
            let stride = self.originals.stride;
            let stored = |p: Pending| {
                let start = p.slot * stride;
                Frame {
                    group: p.group,
                    bytes: &self.parity_bytes[start..start + p.group.parity.len],
                }
            };
            let mate = self
                .pending
                .iter()
                .find(|p| p.group.kind != group.kind && group.matches(p.group))
                .copied()
                .map(stored);
            if self.delivery.resolve(
                stored(pending),
                mate,
                &self.originals,
                now,
                largest,
                &mut emit,
            ) {
                self.retire(group);
            } else {
                i += 1;
            }
        }
    }
    /// Parity is an authenticated, replay-accepted control on the same admitted scope.
    pub fn parity(
        &mut self,
        scope: Scope,
        pn: u32,
        p: &[u8],
        now: Instant,
        largest: u32,
        mut emit: impl FnMut(Scope, u32, &[u8]),
    ) {
        if !in_window(pn, largest) || !(MIN_LEN..=self.originals.stride).contains(&p.len()) {
            return;
        }
        let Some(group) = Members::parse(
            self.format,
            Entry {
                scope,
                pn,
                len: p.len(),
                at: now,
            },
            p,
            largest,
        ) else {
            return;
        };
        if !self.pending.is_empty() {
            self.prune(now, largest);
            if self.pending.iter().any(|old| old.group.parity.pn == pn) {
                return;
            }
        }
        let mate = self
            .pending
            .iter()
            .find(|p| p.group.kind != group.kind && group.matches(p.group))
            .map(|pending| {
                let start = pending.slot * self.originals.stride;
                Frame {
                    group: pending.group,
                    bytes: &self.parity_bytes[start..start + group.parity.len],
                }
            });
        if self.delivery.resolve(
            Frame { group, bytes: p },
            mate,
            &self.originals,
            now,
            largest,
            &mut emit,
        ) {
            if mate.is_some() {
                self.retire(group);
            }
            return;
        }
        let Some(slot) = self.free.pop() else {
            return;
        };
        if self.parity_bytes.is_empty() {
            self.parity_bytes
                .resize((self.free.len() + 1) * self.originals.stride, 0);
        }
        let start = slot * self.originals.stride;
        self.parity_bytes[start..start + p.len()].copy_from_slice(p);
        self.pending.push(Pending { group, slot });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn q_coefficients_match_reference_for_all_bytes_and_vector_tails() {
        let source: Vec<u8> = (0..=255).cycle().take(1600).collect();
        for weight in WEIGHTS {
            for len in [1, 15, 16, 17, 31, 32, 33, 255, 256, 1236, 1448, 1456] {
                let mut got = vec![0x35; len + 2];
                let mut want = got.clone();
                for (d, &v) in want[1..len + 1].iter_mut().zip(&source[3..]) {
                    *d ^= GF.0[usize::from(weight)][usize::from(v)];
                }
                weighted_xor(&mut got[1..len + 1], &source[3..len + 3], weight);
                assert_eq!(got, want);
            }
        }
    }

    const PNS: [u32; 4] = [1, 4, 10, 16];
    const END: u32 = 19;
    fn scope() -> Scope {
        Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 2,
            },
            peer: ([192, 0, 2, 13], 48000).into(),
        }
    }
    fn data(i: usize, len: usize) -> Vec<u8> {
        // Independently varying ordinary IPv4/TCP bytes, including nonzero
        // checksums, TCP options, DSCP, flags, ID and changing TCP source port.
        let mut p: Vec<_> = (0..len)
            .map(|j| ((37 * j + 71 * i + j * i) % 251) as u8)
            .collect();
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[6..8].copy_from_slice(&(if i % 2 == 0 { 0x4000_u16 } else { 0 }).to_be_bytes());
        p[9] = 6;
        p[12..20].copy_from_slice(&[10, 7, 0, 1, 10, 7, 0, 2]);
        p[32] = (5 + i as u8 % 5) << 4;
        p[33] = [0x10, 0x90, 0x58, 0x18][i % 4];
        p
    }
    fn make(shape: usize, pns: [u32; 4], parity: u32, t: Instant) -> ([Vec<u8>; 4], Vec<u8>) {
        let src = std::array::from_fn(|i| data(i, shape));
        let mut tx = Tx::new(shape);
        let mut out = vec![222; shape + 15];
        for (i, p) in src.iter().enumerate() {
            let n = tx.push(scope(), pns[i], p, t, parity, &mut out);
            assert_eq!(n, (i == 3).then_some(shape));
        }
        assert!(out[shape..].iter().all(|b| *b == 222));
        out.truncate(shape);
        (src, out)
    }

    #[test]
    fn parity_and_witness_order_permutations_restore_exact_record() {
        let t = Instant::now();
        for len in [MIN_LEN, 201, 1232, 1452] {
            let (data, parity) = make(len, PNS, END, t);
            assert_eq!(parity[0], PARITY);
            assert_eq!(parity[12..20], [0, 18, 0, 15, 0, 9, 0, 3]);
            for lost in 0..4 {
                // Cover all six witness permutations and parity in every position.
                let witnesses: Vec<_> = (0..4).filter(|i| *i != lost).collect();
                for a in 0..3 {
                    for b in 0..3 {
                        if a == b {
                            continue;
                        }
                        let indices = [witnesses[a], witnesses[b], witnesses[3 - a - b]];
                        for parity_at in 0..=3 {
                            let mut rx = Rx::new(len);
                            let mut results = Vec::new();
                            let mut receive = |s, p, buf: &[u8]| results.push((s, p, buf.to_vec()));
                            let mut largest = 0;
                            for j in 0..=3 {
                                if j == parity_at {
                                    largest = largest.max(END);
                                    rx.parity(scope(), END, &parity, t, largest, &mut receive);
                                } else {
                                    let i = indices[if j < parity_at { j } else { j - 1 }];
                                    largest = largest.max(PNS[i]);
                                    rx.original(
                                        scope(),
                                        PNS[i],
                                        &data[i],
                                        t,
                                        largest,
                                        &mut receive,
                                    );
                                }
                            }
                            rx.parity(scope(), END, &parity, t, END, &mut receive);
                            rx.original(scope(), PNS[lost], &data[lost], t, END, &mut receive);
                            assert_eq!(results, vec![(scope(), PNS[lost], data[lost].clone())]);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn all_originals_or_two_losses_never_emit_guesses() {
        let t = Instant::now();
        let (a, p) = make(250, PNS, END, t);
        for seen in [0, 1, 2, 4] {
            let mut rx = Rx::new(250);
            for i in 0..seen {
                rx.original(scope(), PNS[i], &a[i], t, PNS[i], |_, _, _| panic!());
            }
            rx.parity(scope(), END, &p, t, END, |_, _, _| panic!());
            assert_eq!(rx.pending.len(), usize::from(seen != 4));
        }
    }
    #[test]
    fn malformed_or_out_of_window_descriptor_is_rejected_before_storage() {
        let t = Instant::now();
        let (_, p) = make(200, PNS, END, t);
        for offsets in [
            [0, 15, 9, 3],
            [18, 18, 9, 3],
            [18, 19, 9, 3],
            [19, 15, 9, 3],
            [20, 15, 9, 3],
            [2000, 15, 9, 3],
        ] {
            let mut bad = p.clone();
            for (field, value) in bad[12..20].chunks_exact_mut(2).zip(offsets) {
                field.copy_from_slice(&u16::to_be_bytes(value));
            }
            let mut rx = Rx::new(200);
            rx.parity(scope(), END, &bad, t, END, |_, _, _| panic!());
            assert!(rx.pending.is_empty());
        }
        for (i, v) in [(0, 0x45), (2, 1), (3, 2), (9, 6), (6, 0x20), (7, 1)] {
            let mut bad = p.clone();
            bad[i] = v;
            let mut rx = Rx::new(200);
            rx.parity(scope(), END, &bad, t, END, |_, _, _| panic!());
            assert!(rx.pending.is_empty());
        }
        let mut rx = Rx::new(200);
        for (pn, largest) in [
            (END, WINDOW + 1),
            (0, 0),
            (END, END - 1),
            (u32::MAX, u32::MAX),
        ] {
            rx.parity(scope(), pn, &p, t, largest, |_, _, _| panic!());
            assert!(rx.pending.is_empty());
        }
        rx.parity(scope(), END, &p[..199], t, END, |_, _, _| panic!());
        assert!(rx.pending.is_empty());
    }

    #[test]
    fn witness_scope_and_shape_must_match_and_reconstructed_packet_is_validated() {
        let t = Instant::now();
        let (a, p) = make(220, PNS, END, t);
        let good = scope();
        let mut path = good;
        path.key.id += 1;
        let mut epoch = good;
        epoch.key.epoch += 1;
        let mut generation = good;
        generation.key.generation += 1;
        let mut peer = good;
        peer.peer = ([192, 0, 2, 81], 49120).into();
        for bad_scope in [path, epoch, generation, peer] {
            let mut rx = Rx::new(220);
            for i in 0..3 {
                rx.original(
                    if i == 2 { bad_scope } else { good },
                    PNS[i],
                    &a[i],
                    t,
                    END,
                    |_, _, _| panic!(),
                );
            }
            rx.parity(good, END, &p, t, END, |_, _, _| panic!());
            assert!(rx.pending.is_empty());
        }
        for bad_image in [data(2, 219), {
            let mut b = a[2].clone();
            b[12] ^= 7;
            b
        }] {
            let mut rx = Rx::new(220);
            for i in 0..3 {
                rx.original(
                    good,
                    PNS[i],
                    if i == 2 { &bad_image } else { &a[i] },
                    t,
                    END,
                    |_, _, _| panic!(),
                );
            }
            rx.parity(good, END, &p, t, END, |_, _, _| panic!());
            assert!(rx.pending.is_empty());
        }
        let mut rx = Rx::new(220);
        for i in 0..3 {
            rx.original(good, PNS[i], &a[i], t, END, |_, _, _| panic!());
        }
        let mut bad = p.clone();
        bad[33] ^= 0x10; // remove ACK in the recovered member
        rx.parity(good, END, &bad, t, END, |_, _, _| panic!());
        assert!(rx.pending.is_empty());
    }
    #[test]
    fn lease_applies_to_each_witness_and_early_parity_in_either_arrival_order() {
        let t = Instant::now();
        let (a, p) = make(220, PNS, END, t);
        for parity_first in [true, false] {
            let mut rx = Rx::new(220);
            if parity_first {
                rx.parity(scope(), END, &p, t, END, |_, _, _| panic!());
            }
            for i in 0..3 {
                let now = if i < 2 { t } else { t + LEASE };
                rx.original(scope(), PNS[i], &a[i], now, END, |_, _, _| panic!());
            }
            if !parity_first {
                rx.parity(scope(), END, &p, t + LEASE, END, |_, _, _| panic!());
            }
            assert!(rx.pending.is_empty());
        }
    }
    #[test]
    fn forget_and_generation_clear_release_pending_and_originals() {
        let t = Instant::now();
        let (a, p) = make(220, PNS, END, t);
        for reset in [true, false] {
            let mut rx = Rx::new(220);
            rx.parity(scope(), END, &p, t, END, |_, _, _| panic!());
            for i in 0..2 {
                rx.original(scope(), PNS[i], &a[i], t, END, |_, _, _| panic!());
            }
            if reset {
                rx.clear();
            } else {
                rx.forget(scope().key.id);
            }
            rx.original(scope(), PNS[2], &a[2], t, END, |_, _, _| panic!());
            assert!(rx.pending.is_empty());
            let available = rx.originals.slots.iter().flatten().count();
            assert_eq!(available, 1);
            rx.parity(scope(), END, &p, t, END, |_, _, _| panic!());
            assert_eq!(rx.pending.len(), 1);
        }
    }
    #[test]
    fn tx_ignores_ineligible_interleaving_and_never_spans_scope_shape_or_lease() {
        let t = Instant::now();
        let good = scope();
        let ip = data(0, 200);
        let mut udp = ip.clone();
        udp[9] = 17;
        let ack = data(0, 40);
        let mut out = [0; 300];
        let mut tx = Tx::new(300);
        for (i, pn) in PNS.into_iter().enumerate() {
            assert_eq!(
                tx.push(good, pn, &ip, t, END, &mut out),
                (i == 3).then_some(ip.len())
            );
            if i < 3 {
                assert!(tx.push(good, pn, &ip, t, END, &mut out).is_none());
                assert!(tx.push(good, pn + 1, &udp, t, END, &mut out).is_none());
                assert!(tx.push(good, pn + 2, &ack, t, END, &mut out).is_none());
            }
        }
        for mode in 0..7 {
            let mut tx = Tx::new(300);
            let mut last = good;
            let mut img = ip.clone();
            let mut now = t;
            for pn in [1, 2, 3] {
                assert!(tx.push(good, pn, &ip, t, 9, &mut out).is_none());
            }
            match mode {
                0 => last.peer = ([192, 0, 2, 16], 49100).into(),
                1 => last.key.epoch += 1,
                2 => last.key.generation += 1,
                3 => img[19] ^= 2,
                4 => img = data(4, 201),
                5 => now = t + LEASE,
                6 => tx.forget(0),
                _ => unreachable!(),
            }
            assert!(tx.push(last, 4, &img, now, 9, &mut out).is_none());
        }
        for (parity, cap) in [
            (4, 300),
            (0, 300),
            (1025, 300),
            (RECORD_LIMIT + 1, 300),
            (5, 199),
        ] {
            let mut tx = Tx::new(300);
            for member in 1..=4 {
                assert!(tx
                    .push(good, member, &ip, t, parity, &mut out[..cap])
                    .is_none());
            }
        }
        let mut tx = Tx::new(300);
        for pn in 1..4 {
            tx.push(good, pn, &ip, t, 8, &mut out);
        }
        tx.clear();
        assert!(tx.push(good, 4, &ip, t, 8, &mut out).is_none());
    }
    #[test]
    fn no_udp_fragments_pure_ack_syn_rst_urg_control_or_short_payloads() {
        let p = data(0, 200);
        assert!(eligible(&p));
        assert!(!eligible(&p[..199]));
        for (i, v) in [
            (0, 0x46),
            (3, 12),
            (6, 0x20),
            (6, 0x80),
            (7, 1),
            (9, 17),
            (32, 0x10),
            (33, 0x02),
            (33, 0x11),
            (33, 0x14),
            (33, 0x30),
        ] {
            let mut bad = p.clone();
            bad[i] = v;
            assert!(!eligible(&bad));
        }
        let mut tcp = data(0, 40);
        tcp[32] = 0x50;
        assert!(!eligible(&tcp));
    }
    #[test]
    fn bounded_slots_remain_within_bytes_and_reuse_after_burst() {
        let t = Instant::now();
        for stride in [200, 1452, 9000, MAX_PLAINTEXT] {
            let (_, p) = make(stride, PNS, END, t);
            let mut rx = Rx::new(stride);
            let image = data(0, stride);
            for pn in 1..=1500 {
                rx.original(scope(), pn, &image, t, pn, |_, _, _| panic!());
            }
            assert!(rx.originals.data.len() <= ORIGINAL_BYTES);
            assert!(rx.originals.slots.len() <= FEC_HISTORY);
            let mut high = 1500;
            for j in 0..100u32 {
                high = 1520 + j;
                rx.parity(scope(), high, &p, t, high, |_, _, _| panic!());
            }
            assert!(rx.parity_bytes.len() <= PARITY_BYTES);
            assert!(rx.pending.len() <= MAX_PENDING);
            assert_eq!(rx.pending.len(), (PARITY_BYTES / stride).min(MAX_PENDING));
            rx.clear();
            assert_eq!(rx.free.len(), (PARITY_BYTES / stride).min(MAX_PENDING));
            let mut nt = rx.originals.data.as_ptr();
            rx.original(scope(), high, &image, t, high, |_, _, _| panic!());
            assert_eq!(nt, rx.originals.data.as_ptr());
            nt = rx.parity_bytes.as_ptr();
            rx.parity(scope(), high + 100, &p, t, high + 100, |_, _, _| panic!());
            assert_eq!(nt, rx.parity_bytes.as_ptr());
        }
    }

    #[test]
    fn protection_stays_in_1024_numbers_even_when_the_session_can_open_older_originals() {
        let now = Instant::now();
        let who = scope();
        let (members, parity) = make(200, PNS, END, now);
        let mut rx = Rx::new(200);
        assert_eq!(rx.delivery.offered.len(), 1024);
        assert_eq!(rx.originals.slots.len(), 1024);
        let high = PNS[0] + 1024; // pn 1 is still eligible for AEAD under R73
        assert!(high - PNS[0] < perekat_secure_link::REPLAY_WINDOW as u32);
        for i in 0..3 {
            rx.original(who, PNS[i], &members[i], now, high, |_, _, _| panic!());
        }
        rx.parity(who, END, &parity, now, high, |_, _, _| panic!());
        assert!(rx.pending.is_empty());
        assert!(rx
            .originals
            .slots
            .iter()
            .flatten()
            .all(|record| record.pn != PNS[0]));
        let mut tx = Tx::new(200);
        let mut out = [0u8; 200];
        for (i, pn) in [1, 20, 40, 1024].into_iter().enumerate() {
            assert!(tx.push(who, pn, &members[i], now, 1025, &mut out).is_none());
        }
        let mut rx = Rx::new(200);
        let newest = PNS[0] + 1023;
        for i in 0..3 {
            rx.original(who, PNS[i], &members[i], now, newest, |_, _, _| panic!());
        }
        let mut restored = false;
        rx.parity(who, END, &parity, now, newest, |_, pn, data| {
            assert_eq!(pn, PNS[3]);
            assert_eq!(data, &members[3]);
            restored = true;
        });
        assert!(restored);
    }

    #[test]
    fn asymmetric_tx_1232_authenticated_rx_1452_recovers_with_same_mtu_and_tx_ceiling() {
        let now = Instant::now();
        let (packets, parity) = make(1452, PNS, END, now);
        let who = scope();
        let mut local_tx = Tx::new(1232);
        let mut local_rx = Rx::new(1232);
        local_rx.observe_probe_size(1452); // actual 1500 outer minus 48 bytes
        let mut out = vec![0; 1452];
        let mut restored = Vec::new();
        local_rx.parity(who, END, &parity, now, END, |_, _, _| panic!());
        for i in 0..4 {
            assert!(local_tx
                .push(who, PNS[i], &packets[i], now, END, &mut out)
                .is_none());
            if i != 2 {
                local_rx.original(who, PNS[i], &packets[i], now, END, |s, pn, p| {
                    restored.push((s, pn, p.to_vec()));
                });
            }
        }
        assert_eq!(restored, vec![(who, PNS[2], packets[2].clone())]);
        assert_eq!(local_tx.limit, 1232);
        assert_eq!(local_rx.originals.slots.len(), 1024);
    }

    #[test]
    fn growing_discards_partial_witnesses_retains_recovery_dedup_and_bounds_slabs() {
        let now = Instant::now();
        let who = scope();
        let (data, p) = make(1232, PNS, END, now);
        let mut rx = Rx::new(1232);
        for i in 0..3 {
            rx.original(who, PNS[i], &data[i], now, END, |_, _, _| panic!());
        }
        let mut n = 0;
        rx.parity(who, END, &p, now, END, |_, _, _| n += 1);
        assert_eq!(n, 1);
        rx.parity(who, END + 100, &p, now, END + 100, |_, _, _| panic!());
        assert_eq!(rx.pending.len(), 1);
        let old = rx.originals.stride;
        for size in [0, 1224, 1232, MAX_PLAINTEXT + 1, usize::MAX] {
            rx.observe_probe_size(size);
        }
        assert_eq!(rx.originals.stride, old);
        assert_eq!(rx.pending.len(), 1);
        let mut grows = 0;
        for size in (1233..=MAX_PLAINTEXT).step_by(3).chain([MAX_PLAINTEXT]) {
            let before = rx.originals.stride;
            rx.observe_probe_size(size);
            if rx.originals.stride > before {
                grows += 1;
            }
            assert!(size <= rx.originals.stride && rx.originals.stride <= MAX_PLAINTEXT);
            assert!(rx.originals.slots.len() * rx.originals.stride <= ORIGINAL_BYTES);
            assert!(rx.free.len() * rx.originals.stride <= PARITY_BYTES);
        }
        assert!(grows <= 20);
        assert!(rx.pending.is_empty());
        assert!(rx.originals.slots.iter().all(Option::is_none));
        for i in 0..3 {
            rx.original(who, PNS[i], &data[i], now, END, |_, _, _| panic!());
        }
        rx.parity(who, END, &p, now, END, |_, _, _| {
            panic!("duplicate after growth")
        });
    }

    fn make_dual(
        len: usize,
        pns: [u32; 4],
        p_seq: u32,
        t: Instant,
        mask: u8,
    ) -> ([Vec<u8>; 4], Vec<u8>, Vec<u8>, bool) {
        let mut tx = Tx::new(len);
        let data = std::array::from_fn(|i| data(i, len));
        let mut p = vec![0; len];
        let mut q = vec![0; len];
        let mut emitted = false;
        for i in 0..4 {
            let result = tx.push_dual(
                scope(),
                pns[i],
                &data[i],
                t,
                p_seq,
                &mut p,
                (mask & (1 << i) != 0).then_some(q.as_mut_slice()),
            );
            if i != 3 {
                assert!(result.is_none());
            } else {
                let (n, h) = result.unwrap();
                assert_eq!(n, len);
                emitted = h;
            }
        }
        (data, p, q, emitted)
    }

    fn permutations(v: &mut [usize], i: usize, f: &mut impl FnMut(&[usize])) {
        if i == v.len() {
            f(v);
            return;
        }
        for j in i..v.len() {
            v.swap(i, j);
            permutations(v, i + 1, f);
            v.swap(i, j);
        }
    }

    #[test]
    fn gf_two_equations_all_packet_erasure_masks_and_arrival_orders() {
        let t = Instant::now();
        let (data, p, q, has_q) = make_dual(200, PNS, END, t, 15);
        assert!(has_q);
        let (_, legacy) = make(200, PNS, END, t);
        assert_eq!(p, legacy);
        assert_eq!(q[0], PARITY_Q);
        assert_eq!(&q[12..20], &[0, 19, 0, 16, 0, 10, 0, 4]);
        let actuals = [PNS[0], PNS[1], PNS[2], PNS[3], END, END + 1];
        let mut cases = 0;
        let mut rx = Rx::new(200);
        for mask in 0..64u8 {
            let wanted = (mask & 15).count_ones() as usize;
            let parity_count = 2 - ((mask >> 4).count_ones() as usize);
            let mut events: Vec<_> = (0..6).filter(|i| mask & (1 << i) == 0).collect();
            permutations(&mut events, 0, &mut |order| {
                cases += 1;
                rx.clear();
                let mut delivered = [false; 4];
                let mut largest = 0;
                for i in order.iter().copied() {
                    let pn = actuals[i];
                    largest = largest.max(pn);
                    if i < 4 {
                        if delivered[i] {
                            continue;
                        } // perekat-secure-link claim blocks late authentic duplicates
                        delivered[i] = true;
                    }
                    let mut last = None;
                    let mut callback = |o, n, bytes: &[u8]| {
                        let k = PNS.iter().position(|&x| x == n).unwrap();
                        assert_eq!(o, scope());
                        assert_eq!(bytes, data[k]);
                        assert!(!delivered[k], "duplicate offer");
                        assert!(
                            last.is_none_or(|previous| previous < n),
                            "out-of-order offer pair"
                        );
                        last = Some(n);
                        delivered[k] = true;
                    };
                    match i {
                        4 => rx.parity(scope(), pn, &p, t, largest, &mut callback),
                        5 => rx.parity(scope(), pn, &q, t, largest, &mut callback),
                        _ => rx.original(scope(), pn, &data[i], t, largest, &mut callback),
                    }
                }
                let expect = if wanted <= parity_count {
                    4
                } else {
                    4 - wanted
                };
                assert_eq!(
                    delivered.into_iter().filter(|v| *v).count(),
                    expect,
                    "mask {mask} order {order:?}"
                );
            });
        }
        assert_eq!(cases, 1957);
    }
    #[test]
    fn q_matches_independent_polynomial_reduction_and_header_constraints() {
        fn multiply(x: u8, y: u8) -> u8 {
            let mut value = 0u16;
            for i in 0..8 {
                if y & (1 << i) != 0 {
                    value ^= u16::from(x) << i;
                }
            }
            for i in (8..=14).rev() {
                if value & (1 << i) != 0 {
                    value ^= 0x11d << (i - 8);
                }
            }
            value as u8
        }
        let t = Instant::now();
        let (data, _, q, _) = make_dual(1452, PNS, END, t, 15);
        for (i, actual) in q.iter().copied().enumerate().skip(1) {
            if (12..20).contains(&i) {
                continue;
            }
            let v = (0..4).fold(0, |sum, j| sum ^ multiply(data[j][i], WEIGHTS[j]));
            assert_eq!(actual, v);
        }
        let mut rx = Rx::new(1232);
        rx.observe_probe_size(1452);
        for (index, val) in [(2, 0), (3, 0), (9, 0), (7, 1), (6, 0xff)] {
            let mut bad = q.clone();
            bad[index] = val;
            rx.parity(scope(), END + 1, &bad, t, END + 1, |_, _, _| panic!());
            assert!(rx.pending.is_empty());
        }
        let mut bad = q.clone();
        bad[18..20].copy_from_slice(&1u16.to_be_bytes());
        rx.parity(scope(), END + 1, &bad, t, END + 1, |_, _, _| panic!());
        assert!(rx.pending.is_empty());
        let mut got = Vec::new();
        rx.parity(scope(), END + 1, &q, t, END + 1, |_, _, _| panic!());
        for i in 1..4 {
            rx.original(scope(), PNS[i], &data[i], t, END + 1, |_, pn, x| {
                got.push((pn, x.to_vec()))
            });
        }
        assert_eq!(got, vec![(PNS[0], data[0].clone())]);
    }
    #[test]
    fn tx_needs_all_four_enabled_and_q_requires_its_own_horizon() {
        let t = Instant::now();
        for mask in 0..=15 {
            let (_, p, q, yes) = make_dual(200, PNS, END, t, mask);
            assert_eq!(p[0], PARITY);
            assert_eq!(yes, mask == 15);
            assert_eq!(q[0] == PARITY_Q, yes);
        }
        let (_, _, q, yes) = make_dual(200, [1, 512, 900, 1023], 1024, t, 15);
        assert!(!yes);
        assert!(q.iter().all(|x| *x == 0));
        let (_, _, _, q) = make_dual(
            200,
            [
                RECORD_LIMIT - 4,
                RECORD_LIMIT - 3,
                RECORD_LIMIT - 2,
                RECORD_LIMIT - 1,
            ],
            RECORD_LIMIT,
            t,
            15,
        );
        assert!(!q);
    }
    #[test]
    fn incompatible_and_expired_parities_never_pair_nor_share_offers() {
        let t = Instant::now();
        let (data, p, q, _) = make_dual(220, PNS, END, t, 15);
        for variant in ["scope", "members", "separation", "lease", "length"] {
            let mut rx = Rx::new(240);
            let mut bad_scope = scope();
            let mut other = q.clone();
            let mut qseq = END + 1;
            let mut when = t;
            match variant {
                "scope" => bad_scope.key.epoch += 1,
                "members" => other[12..14].copy_from_slice(&18u16.to_be_bytes()),
                "separation" => {
                    qseq += 1;
                    header(&mut other, PARITY_Q, qseq, PNS);
                }
                "lease" => when += LEASE,
                "length" => other = make_dual(221, PNS, END, t, 15).2,
                _ => unreachable!(),
            }
            rx.parity(scope(), END, &p, t, END, |_, _, _| panic!());
            rx.parity(bad_scope, qseq, &other, when, qseq, |_, _, _| panic!());
            for i in [1, 3] {
                rx.original(scope(), PNS[i], &data[i], when, qseq, |_, _, _| panic!());
            }
        }
    }
    #[test]
    fn q_and_p_use_single_bounded_shared_pool_at_jumbo() {
        let t = Instant::now();
        let size = MAX_PLAINTEXT;
        let mut rx = Rx::new(size);
        let (_, p, q, _) = make_dual(size, PNS, END, t, 15);
        for i in 0..40 {
            let n = END + 10 * i;
            rx.parity(scope(), n, &p, t, n, |_, _, _| panic!());
            rx.parity(scope(), n + 1, &q, t, n + 1, |_, _, _| panic!());
        }
        assert_eq!(rx.pending.len(), PARITY_BYTES / size);
        assert_eq!(rx.free.len(), 0);
        assert!(rx.parity_bytes.len() <= PARITY_BYTES);
        assert!(rx.delivery.second.is_empty());
        rx.clear();
        assert!(rx.pending.is_empty());
        assert_eq!(rx.free.len(), PARITY_BYTES / size);
    }

    const ARQ_LANE: u16 = 0x7391;
    const ARQ_ORDINALS: [u16; 4] = [253, 254, 256, 259];

    struct LaneGroup {
        ordinary: [Vec<u8>; 4],
        encoded: [Vec<u8>; 4],
        p: Vec<u8>,
        q: Vec<u8>,
    }

    fn lane_group(len: usize, t: Instant) -> LaneGroup {
        let ordinary = std::array::from_fn(|i| {
            let mut ip = data(i, len);
            ip[20..24].copy_from_slice(&[0x80, 0x31, 0x23, 0x4d]);
            ip[10..12].fill(0);
            let sum: u32 = ip[..20]
                .chunks_exact(2)
                .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                .sum();
            let folded = (sum & 0xffff) + (sum >> 16);
            let checksum = !(((folded & 0xffff) + (folded >> 16)) as u16);
            ip[10..12].copy_from_slice(&checksum.to_be_bytes());
            assert!(crate::arq::eligible(&ip));
            ip
        });
        let encoded = std::array::from_fn(|i| {
            let mut ip = ordinary[i].clone();
            ip[0] = crate::arq::DATA;
            ip[2..4].copy_from_slice(&ARQ_LANE.to_be_bytes());
            ip[10..12].copy_from_slice(&ARQ_ORDINALS[i].to_be_bytes());
            ip
        });
        let mut p = vec![0; len];
        let mut q = vec![0; len];
        let mut tx = Tx::new_arq(len);
        for (i, ip) in encoded.iter().enumerate() {
            assert_eq!(
                tx.push_dual(scope(), PNS[i], ip, t, END, &mut p, Some(&mut q)),
                (i == 3).then_some((len, true))
            );
        }
        assert_eq!(p[0], ARQ_PARITY);
        assert_eq!(q[0], ARQ_PARITY_Q);
        LaneGroup {
            ordinary,
            encoded,
            p,
            q,
        }
    }

    fn verify_lane_member(g: &LaneGroup, pn: u32, encoded: &[u8]) {
        let i = PNS.iter().position(|n| *n == pn).unwrap();
        assert_eq!(encoded, g.encoded[i]);
        let mut ip = encoded.to_vec();
        let stamp = crate::arq::restore(&mut ip).unwrap();
        assert_eq!((stamp.lane, stamp.ordinal), (ARQ_LANE, ARQ_ORDINALS[i]));
        assert_eq!(ip, g.ordinary[i]);
        assert!(crate::arq::eligible(&ip));
    }

    #[test]
    fn arq_dual_recovers_any_two_exact_stamps_with_both_parity_arrival_orders() {
        let t = Instant::now();
        let g = lane_group(1452, t);
        for (a, &pn_a) in PNS.iter().enumerate() {
            for (b, &pn_b) in PNS.iter().enumerate().skip(a + 1) {
                let keep: Vec<_> = (0..4).filter(|x| *x != a && *x != b).collect();
                for first in 0..4 {
                    for second in (0..4).filter(|v| *v != first) {
                        for third in (0..4).filter(|v| *v != first && *v != second) {
                            let mut rx = Rx::new_arq(1232);
                            rx.observe_probe_size(1452);
                            let mut high = 0;
                            let mut emitted = Vec::new();
                            let mut receive = |s, pn, bytes: &[u8]| {
                                assert_eq!(s, scope());
                                verify_lane_member(&g, pn, bytes);
                                emitted.push(pn);
                            };
                            for event in [first, second, third, 6 - first - second - third] {
                                let pn = [PNS[keep[0]], PNS[keep[1]], END, END + 1][event];
                                high = high.max(pn);
                                match event {
                                    0 | 1 => rx.original(
                                        scope(),
                                        pn,
                                        &g.encoded[keep[event]],
                                        t,
                                        high,
                                        &mut receive,
                                    ),
                                    2 => rx.parity(scope(), pn, &g.p, t, high, &mut receive),
                                    3 => rx.parity(scope(), pn, &g.q, t, high, &mut receive),
                                    _ => unreachable!(),
                                }
                            }
                            rx.parity(scope(), END + 1, &g.q, t, high, &mut receive);
                            rx.original(scope(), pn_a, &g.encoded[a], t, high, &mut receive);
                            assert_eq!(emitted, [pn_a, pn_b]);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn arq_q_only_restores_single_ordinal_and_ip_but_never_two_unknowns() {
        let t = Instant::now();
        let g = lane_group(1232, t);
        for (loss, &missing_pn) in PNS.iter().enumerate() {
            let mut rx = Rx::new_arq(1232);
            let mut emitted = Vec::new();
            let mut check = |_, pn, bytes: &[u8]| {
                verify_lane_member(&g, pn, bytes);
                emitted.push(pn);
            };
            rx.parity(scope(), END + 1, &g.q, t, END + 1, &mut check);
            let survivors: Vec<_> = (0..4).filter(|v| *v != loss).collect();
            for &i in &survivors[..2] {
                rx.original(scope(), PNS[i], &g.encoded[i], t, END + 1, |_, _, _| {
                    panic!("one equation for two unknowns")
                });
            }
            let i = survivors[2];
            rx.original(scope(), PNS[i], &g.encoded[i], t, END + 1, &mut check);
            assert_eq!(emitted, [missing_pn]);
        }
    }

    #[test]
    fn arq_format_flow_lane_scope_and_equations_must_agree_before_emitting() {
        let t = Instant::now();
        let g = lane_group(256, t);
        // The type is an authenticated part of the protocol. Each instance
        // ignores the originals and the two equation types of the other format.
        let (_, legacy_p, legacy_q, emitted) = make_dual(256, PNS, END, t, 0b1111);
        assert!(emitted);
        let mut rx = Rx::new_arq(256);
        for (pn, ip) in PNS.into_iter().zip(&g.ordinary) {
            rx.original(scope(), pn, ip, t, END + 1, |_, _, _| panic!());
        }
        rx.parity(scope(), END, &legacy_p, t, END + 1, |_, _, _| panic!());
        rx.parity(scope(), END + 1, &legacy_q, t, END + 1, |_, _, _| panic!());
        assert!(rx.pending.is_empty() && rx.originals.slots.iter().all(Option::is_none));
        let mut normal = Rx::new(256);
        normal.original(
            scope(),
            PNS[0],
            &g.encoded[0],
            t,
            END + 1,
            |_, _, _| panic!(),
        );
        normal.parity(scope(), END, &g.p, t, END + 1, |_, _, _| panic!());
        normal.parity(scope(), END + 1, &g.q, t, END + 1, |_, _, _| panic!());
        assert!(normal.pending.is_empty() && normal.originals.slots.iter().all(Option::is_none));

        for offset in [2usize, 3, 20, 22] {
            // Q's weighted lane and ports are checked against the genuine
            // surviving members even if P + Q otherwise has enough degrees.
            let mut rx = Rx::new_arq(256);
            let mut q = g.q.clone();
            q[offset] ^= 0x23;
            for i in [0, 3] {
                rx.original(
                    scope(),
                    PNS[i],
                    &g.encoded[i],
                    t,
                    END + 1,
                    |_, _, _| panic!(),
                );
            }
            rx.parity(scope(), END, &g.p, t, END + 1, |_, _, _| panic!());
            rx.parity(scope(), END + 1, &q, t, END + 1, |_, _, _| panic!());

            let mut rx = Rx::new_arq(256);
            let mut wrong = g.encoded[3].clone();
            wrong[offset] ^= 0x23;
            rx.original(
                scope(),
                PNS[0],
                &g.encoded[0],
                t,
                END + 1,
                |_, _, _| panic!(),
            );
            rx.original(scope(), PNS[3], &wrong, t, END + 1, |_, _, _| panic!());
            rx.parity(scope(), END, &g.p, t, END + 1, |_, _, _| panic!());
            rx.parity(scope(), END + 1, &g.q, t, END + 1, |_, _, _| panic!());
        }
        let mut wrong_scope = scope();
        wrong_scope.key.epoch += 1;
        let mut rx = Rx::new_arq(256);
        for i in [0, 3] {
            rx.original(
                scope(),
                PNS[i],
                &g.encoded[i],
                t,
                END + 1,
                |_, _, _| panic!(),
            );
        }
        rx.parity(scope(), END, &g.p, t, END + 1, |_, _, _| panic!());
        rx.parity(wrong_scope, END + 1, &g.q, t, END + 1, |_, _, _| panic!());
    }

    #[test]
    fn arq_sender_restarts_group_on_lane_or_ports_and_refuses_other_types() {
        let t = Instant::now();
        let g = lane_group(256, t);
        let mut p = vec![0; 256];
        for offset in [2usize, 20] {
            let mut tx = Tx::new_arq(256);
            let mut changed = g.encoded[0].clone();
            changed[offset] ^= 1;
            for n in 1..4 {
                assert!(tx
                    .push(scope(), n, &g.encoded[n as usize - 1], t, END, &mut p)
                    .is_none());
            }
            for n in 4..7 {
                assert!(tx.push(scope(), n, &changed, t, END, &mut p).is_none());
            }
            assert_eq!(tx.push(scope(), 7, &changed, t, END, &mut p), Some(256));
            assert_eq!(p[0], ARQ_PARITY);
        }
        let mut zero = g.encoded[0].clone();
        zero[2..4].fill(0);
        let mut tx = Tx::new_arq(256);
        for n in 1..8 {
            assert!(tx
                .push(scope(), n, &g.ordinary[0], t, END, &mut p)
                .is_none());
            assert!(tx.push(scope(), n, &zero, t, END, &mut p).is_none());
        }
    }
}
