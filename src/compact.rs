//! Four bytes of reversible framing used only at a negotiated physical MTU edge.
//! All fields are inside the existing Noise AEAD. No ciphertext or fragment is split.
use crate::{arq, fec, fec_budget};
use std::time::{Duration, Instant};
const ARQ_MARKED: u8 = 21;
pub const SAVED: usize = 4;
pub const CAP_POS: usize = 80;
pub const FAST_ACK: u8 = 22;
const FAST_POS: usize = 108;
const FAST_MAGIC: &[u8; 4] = b"VA01";
const MAGIC: &[u8; 4] = b"VI04";
const FRESH: Duration = Duration::from_secs(1);
const IP_TAGS: [u8; 4] = [0x45, fec_budget::MARKED_IP, arq::DATA, ARQ_MARKED];
const EQ_TAGS: [u8; 4] = [
    fec::PARITY,
    fec::PARITY_Q,
    fec::ARQ_PARITY,
    fec::ARQ_PARITY_Q,
];
const FIRST: u8 = 0xa0;
pub fn can_encode(tag: u8) -> bool {
    IP_TAGS.contains(&tag) || EQ_TAGS.contains(&tag)
}
pub fn tagged(tag: u8) -> bool {
    (FIRST..FIRST + 8).contains(&tag)
}

#[derive(Clone, Copy)]
pub struct Address {
    pub vip: [u8; 4],
    pub source: bool,
}
impl Address {
    fn at(self) -> usize {
        if self.source {
            12
        } else {
            16
        }
    }
}

/// Return the exact compact header. Bytes following the first 20 logical bytes
/// are identical in both layouts, for ordinary packets and both parity equations.
fn header(p: &[u8], addr: Address) -> Option<[u8; 16]> {
    if !(20..=usize::from(u16::MAX)).contains(&p.len()) {
        return None;
    }
    let mut out = [0u8; 16];
    if let Some(i) = IP_TAGS.iter().position(|tag| *tag == p[0]) {
        let pos = addr.at();
        if p[pos..pos + 4] != addr.vip
            || (i < 2 && usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len())
            || (i >= 2 && p[2..4] == [0, 0])
        {
            return None;
        }
        out[..pos].copy_from_slice(&p[..pos]);
        out[pos..].copy_from_slice(&p[pos + 4..20]);
        out[0] = FIRST + i as u8;
    } else {
        let i = EQ_TAGS.iter().position(|tag| *tag == p[0])?;
        if p[7] != 0 {
            return None;
        }
        let mut bits = 0u64;
        let mut prev = 1024;
        for b in p[12..20].chunks_exact(2) {
            let d = u16::from_be_bytes([b[0], b[1]]);
            if d <= u16::from(i % 2 == 1) || d >= prev {
                return None;
            }
            prev = d;
            bits = (bits << 10) | u64::from(d);
        }
        out[..7].copy_from_slice(&p[..7]);
        out[7..11].copy_from_slice(&p[8..12]);
        out[11..].copy_from_slice(&bits.to_be_bytes()[3..]);
        out[0] = FIRST + 4 + i as u8;
    }
    Some(out)
}

/// Immutable data (e.g. a retained retry) uses the reusable separate output.
pub fn encode(p: &[u8], addr: Address, out: &mut [u8]) -> Option<usize> {
    let head = header(p, addr)?;
    let dst = out.get_mut(..p.len() - SAVED)?;
    dst[..16].copy_from_slice(&head);
    dst[16..].copy_from_slice(&p[20..]);
    Some(dst.len())
}

/// A TUN read is mutable until sealing completes. Place the compact prefix
/// immediately before its existing body, and undo only the prefix on all exits.
pub struct InPlace<'a> {
    data: &'a mut [u8],
    original: [u8; 16],
}
impl<'a> InPlace<'a> {
    pub fn new(data: &'a mut [u8], addr: Address) -> Option<Self> {
        let original = data.get(SAVED..20)?.try_into().expect("16-byte overlap");
        if data[0] == 0x45 {
            // The untouched body, including bytes after the omitted address,
            // is already in its final position. Move only the preceding fields.
            if usize::from(u16::from_be_bytes([data[2], data[3]])) != data.len() {
                return None;
            }
            if addr.source {
                if data[12..16] != addr.vip {
                    return None;
                }
                data.copy_within(..12, SAVED);
            } else {
                if data[16..20] != addr.vip {
                    return None;
                }
                data.copy_within(..16, SAVED);
            }
            data[SAVED] = FIRST;
        } else {
            let head = header(data, addr)?;
            data[SAVED..20].copy_from_slice(&head);
        }
        Some(Self { data, original })
    }
    pub fn payload(&self) -> &[u8] {
        &self.data[SAVED..]
    }
}
impl Drop for InPlace<'_> {
    fn drop(&mut self) {
        self.data[SAVED..20].copy_from_slice(&self.original);
    }
}

fn canonical(head: &[u8], logical: usize, addr: Address) -> Option<[u8; 20]> {
    let kind = head[0].checked_sub(FIRST)? as usize;
    let mut out = [0u8; 20];
    if kind < 4 {
        if (kind < 2 && usize::from(u16::from_be_bytes([head[2], head[3]])) != logical)
            || (kind >= 2 && head[2..4] == [0, 0])
        {
            return None;
        }
        let pos = addr.at();
        out[..pos].copy_from_slice(&head[..pos]);
        out[pos..pos + 4].copy_from_slice(&addr.vip);
        out[pos + 4..].copy_from_slice(&head[pos..16]);
        out[0] = IP_TAGS[kind];
    } else {
        let i = kind - 4;
        let tag = *EQ_TAGS.get(i)?;
        out[..7].copy_from_slice(&head[..7]);
        out[8..12].copy_from_slice(&head[7..11]);
        out[0] = tag;
        let mut raw = [0u8; 8];
        raw[3..].copy_from_slice(&head[11..16]);
        let bits = u64::from_be_bytes(raw);
        let mut prev = 1024;
        for (j, field) in out[12..20].chunks_exact_mut(2).enumerate() {
            let d = ((bits >> (30 - 10 * j)) & 1023) as u16;
            if d <= u16::from(i % 2 == 1) || d >= prev {
                return None;
            }
            prev = d;
            field.copy_from_slice(&d.to_be_bytes());
        }
    }
    Some(out)
}

/// The decryptor has already placed the ciphertext body at offset SAVED.
pub fn decode_headroom(buf: &mut [u8], n: usize, addr: Address) -> Option<usize> {
    let logical = n.checked_add(SAVED)?;
    if n < 16 || logical > usize::from(u16::MAX) || logical > buf.len() {
        return None;
    }
    if buf[SAVED] == FIRST {
        if usize::from(u16::from_be_bytes([buf[SAVED + 2], buf[SAVED + 3]])) != logical {
            return None;
        }
        if addr.source {
            buf.copy_within(SAVED..SAVED + 12, 0);
            buf[12..16].copy_from_slice(&addr.vip);
        } else {
            buf.copy_within(SAVED..SAVED + 16, 0);
            buf[16..20].copy_from_slice(&addr.vip);
        }
        buf[0] = 0x45;
        return Some(logical);
    }
    let head = canonical(&buf[SAVED..20], logical, addr)?;
    buf[..20].copy_from_slice(&head);
    Some(logical)
}

#[cfg(test)]
fn decode(buf: &mut [u8], n: usize, addr: Address) -> Option<usize> {
    let logical = n.checked_add(SAVED)?;
    if n < 16 || logical > usize::from(u16::MAX) || logical > buf.len() {
        return None;
    }
    buf.copy_within(..n, SAVED);
    decode_headroom(buf, n, addr)
}

#[derive(Clone, Copy)]
struct Offer {
    scope: fec::Scope,
    at: Instant,
    token: [u8; 16],
    echo: Option<TxLease>,
    six: bool,
    max_len: usize,
    max_at: Instant,
}
#[derive(Clone, Copy)]
struct SentProbe {
    scope: fec::Scope,
    at: Instant,
    token: [u8; 16],
    physical: usize,
    fast_pending: bool,
    six_pending: bool,
}
#[derive(Clone, Copy)]
struct Grant {
    scope: fec::Scope,
    at: Instant,
    physical: usize,
}
impl Grant {
    fn permits(self, scope: fec::Scope, n: usize, now: Instant) -> bool {
        self.scope == scope && self.physical >= n && recent(self.at, now)
    }
    fn record(slot: &mut Option<Self>, scope: fec::Scope, physical: usize, now: Instant) {
        if !slot.is_some_and(|v| v.physical > physical && v.permits(scope, physical, now)) {
            *slot = Some(Self {
                scope,
                at: now,
                physical,
            });
        }
    }
}
/// The receiver's one-second window starts before its answer reaches us.
/// Reserve one measured round trip for the next data packet in flight.
#[derive(Clone, Copy)]
struct TxLease {
    scope: fec::Scope,
    physical: usize,
    accepted: Instant,
    until: Instant,
}

impl TxLease {
    fn from_probe(p: SentProbe, now: Instant) -> Option<Self> {
        let rtt = now.checked_duration_since(p.at)?;
        let until = p.at.checked_add(FRESH.checked_sub(rtt)?)?;
        (now < until).then_some(Self {
            scope: p.scope,
            physical: p.physical,
            accepted: now,
            until,
        })
    }

    fn permits(self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.scope == scope && physical <= self.physical && self.accepted <= now && now < self.until
    }
}

/// Keep a recent smaller proof when full-sized probes are lost. An ACK for
/// that smaller size cannot refresh the higher boundary.
#[derive(Default)]
struct TxGrants {
    high: Option<TxLease>,
    latest: Option<TxLease>,
}

impl TxGrants {
    fn record(&mut self, lease: TxLease) {
        let keep_high = self.high.is_some_and(|h| {
            h.permits(lease.scope, lease.physical, lease.accepted)
                && (h.physical > lease.physical || h.until >= lease.until)
        });
        if !keep_high {
            self.high = Some(lease);
        }
        self.latest = Some(lease);
    }

    fn permits(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.high.is_some_and(|v| v.permits(scope, physical, now))
            || self.latest.is_some_and(|v| v.permits(scope, physical, now))
    }
}

/// A sufficient receive proof composed from the same two leases checked by rx_slow.
/// The intersection expires at the earliest parent deadline, even with no new probes.
#[derive(Clone, Copy)]
struct RxProof {
    scope: fec::Scope,
    physical: usize,
    since: Instant,
    until: Instant,
}
impl RxProof {
    fn permits(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.physical >= physical && now >= self.since && now < self.until && self.scope == scope
    }
}
#[derive(Default)]
pub struct Agreement {
    rx_proof: Option<RxProof>,
    six_proof: Option<RxProof>,
    peer: Option<Offer>,
    newest: Option<(u64, u32)>,
    sent: [Option<SentProbe>; 16],
    fast_tx: TxGrants,
    fast_rx: Option<Grant>,
    six_tx: TxGrants,
    six_rx: Option<Grant>,
    next: usize,
}
fn recent(at: Instant, now: Instant) -> bool {
    now.checked_duration_since(at)
        .is_some_and(|age| age < FRESH)
}
impl Agreement {
    pub fn write(&self, probe: &mut [u8], scope: fec::Scope, now: Instant, vip: [u8; 4]) {
        probe[CAP_POS..CAP_POS + 4].copy_from_slice(MAGIC);
        probe[FAST_POS..FAST_POS + 4].copy_from_slice(FAST_MAGIC);
        probe[CAP_POS + 4..CAP_POS + 8].copy_from_slice(&vip);
        if let Some(p) = self.peer.filter(|p| p.scope == scope && recent(p.at, now)) {
            probe[CAP_POS + 8..CAP_POS + 24].copy_from_slice(&p.token);
            probe[CAP_POS + 24] = 1;
        }
    }
    #[cfg(test)]
    pub fn sent(&mut self, scope: fec::Scope, token: [u8; 16], physical: usize, now: Instant) {
        self.sent_offer(scope, token, physical, now, false);
    }
    pub fn sent_offer(
        &mut self,
        scope: fec::Scope,
        token: [u8; 16],
        physical: usize,
        now: Instant,
        six: bool,
    ) {
        self.sent[self.next] = Some(SentProbe {
            scope,
            at: now,
            token,
            physical,
            fast_pending: true,
            six_pending: six,
        });
        self.next = (self.next + 1) % self.sent.len();
        self.update_rx_proof();
    }
    pub fn observe(
        &mut self,
        probe: &[u8],
        scope: fec::Scope,
        pn: u32,
        now: Instant,
        vip: [u8; 4],
    ) -> bool {
        if self
            .newest
            .is_some_and(|(generation, old)| generation == scope.key.generation && pn <= old)
        {
            return false;
        }
        self.newest = Some((scope.key.generation, pn));
        let compatible = probe.get(CAP_POS..CAP_POS + 4) == Some(MAGIC)
            && probe.get(CAP_POS + 4..CAP_POS + 8) == Some(&vip)
            && matches!(probe.get(CAP_POS + 24), Some(0 | 1));
        let fast = compatible && probe.get(FAST_POS..FAST_POS + 4) == Some(FAST_MAGIC);
        let six = fast && crate::edge6::advertised(probe);
        if !six {
            self.six_tx = TxGrants::default();
            self.six_rx = None;
            self.six_proof = None;
            for p in self.sent.iter_mut().flatten() {
                p.six_pending = false;
            }
        }
        if !fast {
            self.fast_tx = TxGrants::default();
            self.fast_rx = None;
            for p in self.sent.iter_mut().flatten() {
                p.fast_pending = false;
            }
        }
        if !compatible {
            self.rx_proof = None;
            self.peer = None;
            return false;
        }
        let echo = &probe[CAP_POS + 8..CAP_POS + 24];
        let echo = (probe[CAP_POS + 24] == 1)
            .then(|| {
                self.sent
                    .iter()
                    .flatten()
                    .find(|p| p.scope == scope && echo == p.token)
            })
            .flatten()
            .and_then(|p| TxLease::from_probe(*p, now));
        let (max_len, max_at) = self
            .peer
            .filter(|p| p.scope == scope && recent(p.max_at, now) && p.max_len > probe.len())
            .map_or((probe.len(), now), |p| (p.max_len, p.max_at));
        self.peer = Some(Offer {
            scope,
            at: now,
            token: probe[1..17].try_into().expect("validated full-size probe"),
            echo,
            six,
            max_len,
            max_at,
        });
        self.update_rx_proof();
        fast
    }
    // Recompute only on control input, including replacement of a challenge in the ring.
    // A sent probe in this scope is sufficient at any receive size covered by the peer.
    // If none exists, the typed response only proves its own (possibly smaller) size.
    fn update_rx_proof(&mut self) {
        self.rx_proof = self.peer.and_then(|p| {
            let witness = self
                .sent
                .iter()
                .flatten()
                .filter(|s| s.scope == p.scope)
                .map(|s| (s.at, p.max_len))
                .max_by_key(|&(at, _)| at)
                .or_else(|| {
                    self.fast_rx
                        .filter(|g| g.scope == p.scope)
                        .map(|g| (g.at, p.max_len.min(g.physical)))
                })?;
            let oldest = p.at.min(p.max_at).min(witness.0);
            Some(RxProof {
                scope: p.scope,
                physical: witness.1,
                since: p.at.max(p.max_at).max(witness.0),
                until: oldest.checked_add(FRESH)?,
            })
        });
        self.six_proof = self.rx_proof.and_then(|basic| {
            let grant = self.six_rx?;
            if grant.scope != basic.scope || !self.peer?.six {
                return None;
            }
            // The basic proof already bounds the same offer's scope and age.
            // Intersect it with the separate size-specific VI06 grant.
            Some(RxProof {
                scope: basic.scope,
                physical: basic.physical.min(grant.physical),
                since: basic.since.max(grant.at),
                until: basic.until.min(grant.at.checked_add(FRESH)?),
            })
        });
    }
    #[inline]
    pub fn rx(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.rx_proof
            .as_ref()
            .is_some_and(|v| v.permits(scope, physical, now))
            || self.rx_slow(scope, physical, now)
    }
    #[cold]
    fn rx_slow(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.peer.is_some_and(|p| {
            p.scope == scope && recent(p.at, now) && recent(p.max_at, now) && physical <= p.max_len
        }) && (self
            .fast_rx
            .is_some_and(|g| g.permits(scope, physical, now))
            || self
                .sent
                .iter()
                .flatten()
                .any(|p| p.scope == scope && recent(p.at, now)))
    }
    /// Accepted UDP write of the typed response to this incoming PROBE.
    pub fn answered(&mut self, scope: fec::Scope, physical: usize, now: Instant) {
        Grant::record(&mut self.fast_rx, scope, physical, now);
        self.update_rx_proof();
    }
    pub fn six_offered(&self, scope: fec::Scope, now: Instant) -> bool {
        self.peer
            .is_some_and(|p| p.scope == scope && p.six && recent(p.at, now))
    }
    pub fn answered_six(&mut self, scope: fec::Scope, physical: usize, now: Instant) {
        Grant::record(&mut self.six_rx, scope, physical, now);
        self.answered(scope, physical, now);
    }
    pub fn rx_six(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.six_proof
            .is_some_and(|p| p.permits(scope, physical, now))
            || self.rx_six_slow(scope, physical, now)
    }
    #[cold]
    fn rx_six_slow(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.six_rx.is_some_and(|g| g.permits(scope, physical, now))
            && self.six_offered(scope, now)
            && self.rx(scope, physical, now)
    }
    pub fn tx_six(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.six_tx.permits(scope, physical, now)
    }
    #[cfg(test)]
    pub fn accept_answer(
        &mut self,
        scope: fec::Scope,
        pn: u32,
        token: [u8; 16],
        physical: usize,
        now: Instant,
    ) -> bool {
        self.accept_typed(scope, pn, token, physical, now, false)
    }
    /// The caller has already consumed and verified this physical PMTU token.
    pub fn accept_typed(
        &mut self,
        scope: fec::Scope,
        pn: u32,
        token: [u8; 16],
        physical: usize,
        now: Instant,
        six: bool,
    ) -> bool {
        if self
            .newest
            .is_some_and(|(g, prev)| g == scope.key.generation && pn <= prev)
        {
            return false;
        }
        let Some(p) = self.sent.iter_mut().flatten().find(|p| {
            p.fast_pending
                && (!six || p.six_pending)
                && p.scope == scope
                && p.token == token
                && p.physical == physical
                && recent(p.at, now)
        }) else {
            return false;
        };
        let offered_six = p.six_pending;
        p.fast_pending = false;
        p.six_pending = false;
        if !six && offered_six {
            // A fresh basic response to an extended offer confirms only VI04.
            self.six_tx = TxGrants::default();
        }
        if let Some(lease) = TxLease::from_probe(*p, now) {
            self.fast_tx.record(lease);
            if six {
                self.six_tx.record(lease);
            }
        }
        self.newest = Some((scope.key.generation, pn));
        true
    }
    pub fn advance_generation(&mut self, generation: u64) {
        let bump_tx = |g: &mut TxGrants| {
            if let Some(h) = &mut g.high {
                h.scope.key.generation = generation;
            }
            if let Some(l) = &mut g.latest {
                l.scope.key.generation = generation;
            }
        };
        if let Some(p) = &mut self.rx_proof {
            p.scope.key.generation = generation;
        }
        if let Some(p) = &mut self.six_proof {
            p.scope.key.generation = generation;
        }
        if let Some(p) = &mut self.peer {
            p.scope.key.generation = generation;
            if let Some(e) = &mut p.echo {
                e.scope.key.generation = generation;
            }
        }
        for s in self.sent.iter_mut().flatten() {
            s.scope.key.generation = generation;
        }
        bump_tx(&mut self.fast_tx);
        if let Some(r) = &mut self.fast_rx {
            r.scope.key.generation = generation;
        }
        bump_tx(&mut self.six_tx);
        if let Some(r) = &mut self.six_rx {
            r.scope.key.generation = generation;
        }
        self.newest = None;
    }

    pub fn tx(&self, scope: fec::Scope, physical: usize, now: Instant) -> bool {
        self.fast_tx.permits(scope, physical, now)
            || self
                .peer
                .and_then(|p| p.echo)
                .is_some_and(|v| v.permits(scope, physical, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perekat_path_policy::PathKey;
    use perekat_secure_link::{ClientHandshake, Identity, ServerHandshake, Session};
    fn scope(epoch: u64) -> fec::Scope {
        fec::Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch,
            },
            peer: ([192, 0, 2, 1], 51001).into(),
        }
    }
    fn pair() -> (Session, Session) {
        let x = Identity::from_secret([19; 32]).unwrap();
        let y = Identity::from_secret([31; 32]).unwrap();
        let (mut c, h) = ClientHandshake::start(&x, y.public_key()).unwrap();
        let mut s = ServerHandshake::new(&y, x.public_key()).unwrap();
        let r = s.accept(&h).unwrap();
        let (from, f) = c.finish(&r).unwrap();
        (from, s.confirm(&f).unwrap().unwrap())
    }
    fn ip(len: usize, addr: Address, seq: u16) -> Vec<u8> {
        let mut p = (0..len)
            .map(|i| ((i * 19 + seq as usize) % 251) as u8)
            .collect::<Vec<_>>();
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[6..8].copy_from_slice(&[0x40, 0]);
        p[9] = 6;
        p[12..20].copy_from_slice(if addr.source {
            &[10, 77, 0, 1, 192, 0, 2, 9]
        } else {
            &[192, 0, 2, 9, 10, 77, 0, 1]
        });
        p[addr.at()..addr.at() + 4].copy_from_slice(&addr.vip);
        p[20..24].copy_from_slice(&[0xc0, 1, 0xbb, 5]);
        p[32] = 0x50;
        p[33] = 0x18;
        p
    }
    fn transit(
        logical: &[u8],
        addr: Address,
        outer: usize,
        direction: &mut (Session, Session),
    ) -> Vec<u8> {
        let mut msg = vec![0; logical.len()];
        let n = encode(logical, addr, &mut msg).unwrap();
        let mut mutable = logical.to_vec();
        let before = mutable.as_ptr() as usize;
        {
            let frame = InPlace::new(&mut mutable, addr).unwrap();
            assert_eq!(frame.payload(), &msg[..n]);
            assert_eq!(frame.payload().as_ptr() as usize + 16, before + 20);
        }
        assert_eq!(mutable, logical);
        let mut headroom = vec![0x55; logical.len()];
        headroom[SAVED..].copy_from_slice(&msg[..n]);
        assert_eq!(decode_headroom(&mut headroom, n, addr), Some(logical.len()));
        assert_eq!(headroom, logical);
        assert_eq!(logical.len(), n + 4);
        let mut wire = vec![0; n + perekat_secure_link::DATA_OVERHEAD];
        assert_eq!(direction.0.seal(&msg[..n], &mut wire).unwrap(), wire.len());
        assert_eq!(wire.len() + 28, outer);
        let mut opened = vec![0; wire.len()];
        assert_eq!(direction.1.open(&wire, &mut opened).unwrap(), n);
        assert_eq!(decode(&mut opened, n, addr), Some(logical.len()));
        assert_eq!(&opened[..logical.len()], logical);
        assert!(direction.1.open(&wire, &mut opened).is_err());
        opened.truncate(logical.len());
        opened
    }
    #[test]
    fn eight_actual_forms_roundtrip_inside_noise_at_all_three_physical_edges() {
        let t = Instant::now();
        let s = scope(1);
        for source in [true, false] {
            let addr = Address {
                vip: [10, 77, 0, 1],
                source,
            };
            for cap in [1280, 1492, 1500] {
                let n = cap - 44;
                let mut session = pair();
                for arq in [false, true] {
                    let mut tx = if arq {
                        fec::Tx::new_arq(n)
                    } else {
                        fec::Tx::new(n)
                    };
                    let (mut p, mut q) = (vec![0; n], vec![0; n]);
                    for i in 0..4u16 {
                        let mut record = ip(n, addr, i);
                        if arq {
                            arq::encode(
                                &mut record,
                                arq::Stamp {
                                    lane: 10,
                                    ordinal: i,
                                },
                            );
                        }
                        transit(&record, addr, cap, &mut session);
                        let mut marked = record.clone();
                        marked[0] = if arq {
                            ARQ_MARKED
                        } else {
                            fec_budget::MARKED_IP
                        };
                        transit(&marked, addr, cap, &mut session);
                        let produced =
                            tx.push_dual(s, u32::from(i) + 1, &record, t, 5, &mut p, Some(&mut q));
                        if i == 3 {
                            assert_eq!(produced, Some((n, true)));
                        } else {
                            assert_eq!(produced, None);
                        }
                    }
                    transit(&p, addr, cap, &mut session);
                    transit(&q, addr, cap, &mut session);
                }
            }
        }
    }
    #[test]
    fn rejection_is_bounded_and_preserves_protocol_checksums_and_fragment_fields() {
        let addr = Address {
            vip: [10, 77, 0, 1],
            source: true,
        };
        for proto in [1, 4, 6, 17, 47, 50, 132, 255] {
            let mut p = ip(1401, addr, 12);
            p[9] = proto;
            p[6..8].copy_from_slice(&[0x20, 0x37]);
            let mut buf = p.clone();
            let n = encode(&p, addr, &mut buf).unwrap();
            assert_eq!(decode(&mut buf, n, addr), Some(1401));
            assert_eq!(buf, p);
            p[12] ^= 1;
            assert_eq!(encode(&p, addr, &mut buf), None);
        }
        let mut p = ip(200, addr, 3);
        let mut out = vec![0; 200];
        p[0] = fec::PARITY;
        p[12..20].copy_from_slice(&[3, 255, 0, 10, 0, 2, 0, 1]);
        p[7] = 0;
        assert_eq!(encode(&p, addr, &mut out), Some(196));
        p[12] = 4;
        assert_eq!(encode(&p, addr, &mut out), None);
        p[12] = 3;
        p[7] = 1;
        assert_eq!(encode(&p, addr, &mut out), None);
        out[11..16].fill(0);
        assert_eq!(decode(&mut out, 196, addr), None);
        assert_eq!(decode(&mut out, usize::MAX, addr), None);
    }
    #[test]
    fn negotiation_requires_live_echo_of_this_epoch_without_resurrecting_a_revocation() {
        let t = Instant::now();
        let old = scope(1);
        let next = scope(2);
        let vip = [10, 77, 0, 1];
        let (mut a, mut b) = (Agreement::default(), Agreement::default());
        let mut pa = [0; 1232];
        let mut pb = [0; 1452];
        pa[1..17].fill(11);
        pb[1..17].fill(22);
        a.write(&mut pa, old, t, vip);
        a.sent(old, [11; 16], 1232, t);
        b.observe(&pa, old, 1, t, vip);
        assert!(!b.tx(old, 1452, t));
        b.write(&mut pb, old, t, vip);
        b.sent(old, [22; 16], 1452, t);
        a.observe(&pb, old, 1, t, vip);
        assert!(a.tx(old, 1232, t));
        assert!(!a.tx(old, 1233, t));
        assert!(a.rx(old, 1452, t));
        assert!(!a.rx(old, 1453, t));
        assert!(!a.tx(next, 1452, t));
        assert!(!a.tx(old, 1452, t + FRESH));
        assert!(!a.rx(old, 1452, t + FRESH));
        a.write(&mut pa, old, t, vip);
        b.observe(&pa, old, 2, t, vip);
        assert!(b.tx(old, 1452, t));
        assert!(b.rx(old, 1232, t));
        a.sent(next, [33; 16], 1452, t);
        a.observe(&pb, next, 3, t, vip);
        assert!(!a.tx(next, 1452, t));
        let off = [0; 1452];
        b.observe(&off, old, 10, t, vip);
        b.observe(&pa, old, 9, t, vip);
        assert!(!b.tx(old, 1452, t));
        assert!(!b.rx(old, 40, t));
        a.observe(&pb, next, 11, t, [10, 77, 0, 2]);
        assert!(!a.rx(next, 40, t));
    }
    #[test]
    fn fast_answer_requires_fresh_matching_single_use_probe_and_proves_only_its_size() {
        let now = Instant::now();
        let sc = scope(9);
        let mut a = Agreement::default();
        let t = [5; 16];
        a.sent(sc, t, 1232, now);
        assert!(!a.accept_answer(scope(10), 7, t, 1232, now));
        assert!(!a.accept_answer(sc, 7, [6; 16], 1232, now));
        assert!(!a.accept_answer(sc, 7, t, 1452, now));
        assert!(a.accept_answer(sc, 7, t, 1232, now));
        assert!(a.tx(sc, 1232, now));
        assert!(!a.tx(sc, 1233, now));
        assert!(!a.tx(scope(10), 1232, now));
        assert!(!a.accept_answer(sc, 8, t, 1232, now));
        assert!(!a.tx(sc, 1232, now + FRESH));
        assert!(!a.rx(sc, 1232, now));
        a.sent(sc, [7; 16], 1452, now);
        assert!(!a.accept_answer(sc, 9, [7; 16], 1452, now + FRESH));
    }
    #[test]
    fn fast_revoke_cancels_old_challenge_and_stale_rights_but_keeps_legacy_echo_compatible() {
        let now = Instant::now();
        let sc = scope(2);
        let other = scope(3);
        let vip = [10, 77, 0, 1];
        let mut p = [0; 1452];
        let mut a = Agreement::default();
        let t = [21; 16];
        let old = [22; 16];
        a.write(&mut p, sc, now, vip);
        p[1..17].fill(17);
        assert!(a.observe(&p, sc, 3, now, vip));
        assert!(!a.rx(sc, 1452, now));
        a.answered(sc, 1452, now);
        assert!(a.rx(sc, 1452, now));
        assert!(!a.rx(sc, 1453, now));
        a.sent(sc, t, 1452, now);
        assert!(a.accept_answer(sc, 10, t, 1452, now));
        a.sent(sc, old, 1452, now);
        let mut off = p;
        off[CAP_POS..CAP_POS + 4].fill(0);
        assert!(!a.observe(&off, sc, 16, now, vip));
        assert!(!a.tx(sc, 1452, now));
        assert!(!a.rx(sc, 1452, now));
        assert!(!a.accept_answer(sc, 15, old, 1452, now));
        assert!(!a.accept_answer(sc, 17, old, 1452, now));
        assert!(!a.observe(&p, sc, 14, now, vip));
        let fresh = [23; 16];
        a.sent(sc, fresh, 1452, now);
        assert!(!a.accept_answer(other, 20, fresh, 1452, now));
        p[FAST_POS..FAST_POS + 4].copy_from_slice(b"VA02");
        p[CAP_POS + 8..CAP_POS + 24].copy_from_slice(&fresh);
        p[CAP_POS + 24] = 1;
        assert!(!a.observe(&p, sc, 21, now, vip));
        assert!(!a.accept_answer(sc, 23, fresh, 1452, now));
        assert!(a.tx(sc, 1452, now)); // bilateral legacy VI04 echo
        p[FAST_POS..FAST_POS + 4].copy_from_slice(FAST_MAGIC);
        p[CAP_POS + 4] ^= 1;
        assert!(!a.observe(&p, sc, 24, now, vip));
        assert!(!a.tx(sc, 1452, now));
    }
    #[test]
    fn six_cache_intersects_offer_grant_size_and_deadlines() {
        let t = Instant::now();
        let granted = scope(7);
        let other = scope(8);
        let vip = [10, 77, 0, 1];
        let mut a = Agreement::default();
        let mut probe = vec![0; 1452];
        a.write(&mut probe, granted, t, vip);
        crate::edge6::advertise(&mut probe);
        assert!(a.observe(&probe, granted, 1, t, vip));
        a.answered_six(granted, 1232, t + Duration::from_millis(4));
        assert!(a.six_proof.is_some());
        for s in [granted, other] {
            for len in [1232, 1233, 1452] {
                for at in [
                    t,
                    t + Duration::from_millis(4),
                    t + FRESH - Duration::from_nanos(1),
                    t + FRESH,
                ] {
                    assert_eq!(a.rx_six(s, len, at), a.rx_six_slow(s, len, at));
                }
            }
        }
        let at = t + Duration::from_millis(8);
        assert!(a.rx_six(granted, 1232, at));
        assert!(!a.rx_six(granted, 1233, at));
        probe[crate::edge6::POS] = 0;
        a.observe(&probe, granted, 2, at, vip);
        assert!(a.six_proof.is_none());
        assert!(!a.rx_six(granted, 1232, at));
    }

    #[test]
    fn cached_rx_matches_original_authority_after_overwrite_expiry_reorder_and_revoke() {
        let base = Instant::now();
        let own = scope(7);
        let alien_scope = fec::Scope {
            peer: ([192, 0, 2, 5], 51200).into(),
            ..own
        };
        let other = scope(8);
        let new_generation = fec::Scope {
            key: PathKey {
                generation: 2,
                ..own.key
            },
            ..own
        };
        let scopes = [own, alien_scope, other, new_generation];
        let vip = [10, 77, 0, 1];
        let mut a = Agreement::default();
        let mut seed = 19184731u32;
        let mut fast_hits = 0;
        for step in 0u32..400 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let sc = scopes[((seed >> 14) as usize) % scopes.len()];
            let t = base + Duration::from_millis(u64::from(step) * 23 + 400);
            let len = if step % 3 == 0 { 1232 } else { 1452 };
            let tok = [(step as u8).wrapping_add(1); 16];
            let mut p = vec![0; len];
            a.write(&mut p, sc, t, vip);
            p[1..17].copy_from_slice(&tok);
            match seed % 9 {
                0..=2 => a.sent(sc, tok, len, t),
                3 => {
                    a.answered(sc, len, t);
                }
                4 => {
                    a.accept_answer(sc, step, tok, len, t);
                }
                5 => {
                    p[CAP_POS] = 0;
                    a.observe(&p, sc, step, t, vip);
                }
                6 => {
                    p[FAST_POS] = 0;
                    a.observe(&p, sc, step, t, vip);
                }
                _ => {
                    a.observe(&p, sc, step, t, vip);
                }
            }
            for key in scopes {
                for physical in [40, 1232, 1233, 1452, 1453] {
                    for now in [
                        t - Duration::from_millis(320),
                        t,
                        t + FRESH - Duration::from_nanos(1),
                        t + FRESH,
                        t + FRESH * 2,
                    ] {
                        assert_eq!(a.rx(key, physical, now), a.rx_slow(key, physical, now));
                        fast_hits += usize::from(
                            a.rx_proof
                                .as_ref()
                                .is_some_and(|c| c.permits(key, physical, now)),
                        );
                    }
                }
            }
        }
        assert!(fast_hits > 100);
        a = Agreement::default();
        assert!(!a.rx(own, 40, base + FRESH));
    }
    #[test]
    fn common_prefix_move_is_exact_with_aliasing_misalignment_and_unmodified_rejection() {
        for i in 0..8 {
            for source in [false, true] {
                let addr = Address {
                    source,
                    vip: [10, 77, 0, 1],
                };
                for len in [56, 1233, 1236, 1448, 1456, 65535] {
                    let logical = ip(len, addr, 158);
                    let mut out = vec![0x62; len + 17];
                    let n = encode(&logical, addr, &mut out).unwrap();
                    let mut buf = vec![0xb3; len + i + 4];
                    buf[i..i + len].copy_from_slice(&logical);
                    let original = buf.clone();
                    {
                        let f = InPlace::new(&mut buf[i..i + len], addr).unwrap();
                        assert_eq!(f.payload(), &out[..n]);
                    }
                    assert_eq!(buf, original);
                    let mut bad = logical.clone();
                    bad[addr.at()] ^= 1;
                    let before = bad.clone();
                    assert!(InPlace::new(&mut bad, addr).is_none());
                    assert_eq!(before, bad);
                    buf[i + SAVED..i + len].copy_from_slice(&out[..n]);
                    assert_eq!(decode_headroom(&mut buf[i..i + len], n, addr), Some(len));
                    assert_eq!(buf, original);
                    buf[i + SAVED..i + len].copy_from_slice(&out[..n]);
                    buf[i + SAVED + 2] ^= 1;
                    let before = buf.clone();
                    assert_eq!(decode_headroom(&mut buf[i..i + len], n, addr), None);
                    assert_eq!(buf, before);
                }
            }
        }
    }
}
#[cfg(test)]
mod sender_deadline_regressions {
    use super::*;
    use perekat_path_policy::PathKey;

    fn scope() -> fec::Scope {
        fec::Scope {
            key: PathKey {
                id: 0,
                generation: 2,
                epoch: 1,
            },
            peer: ([192, 0, 2, 2], 51001).into(),
        }
    }

    #[test]
    fn delayed_answer_cannot_authorize_data_past_remote_expiry() {
        let t = Instant::now();
        let ms = |v| t + Duration::from_millis(v);
        let sc = scope();
        let vip = [10, 77, 0, 1];
        let token = [51; 16];
        let physical = 1452;
        let mut tx = Agreement::default();
        let mut rx = Agreement::default();
        let mut probe = [0; 1452];
        tx.write(&mut probe, sc, t, vip);
        crate::edge6::advertise(&mut probe);
        probe[1..17].copy_from_slice(&token);
        tx.sent_offer(sc, token, physical, t, true);
        assert!(rx.observe(&probe, sc, 1, ms(20), vip));
        rx.answered_six(sc, physical, ms(20));
        assert!(tx.accept_typed(sc, 2, token, physical, ms(100), true));
        assert!(tx.tx_six(sc, physical, ms(899)));
        assert!(rx.rx_six(sc, physical, ms(999)));
        // The receiver's independent, unchanged deadline expires at 1020ms.
        assert!(!rx.rx_six(sc, physical, ms(1020)));
        assert!(
            !tx.tx_six(sc, physical, ms(1040)),
            "sender outlived remote full-size VI06 grant"
        );
        assert!(!tx.tx_six(sc, physical, ms(900)));
        assert!(!tx.tx(sc, physical, ms(900)));
    }

    #[test]
    fn small_echo_does_not_prove_large_data_or_restart_its_lease() {
        let t = Instant::now();
        let sc = scope();
        let vip = [10, 77, 0, 1];
        let token = [31; 16];
        let mut a = Agreement::default();
        let mut b = Agreement::default();
        let mut pa = [0; 1232];
        let mut pb = [0; 1452];
        a.write(&mut pa, sc, t, vip);
        pa[1..17].copy_from_slice(&token);
        a.sent(sc, token, pa.len(), t);
        b.observe(&pa, sc, 1, t, vip);
        let reply_at = t + Duration::from_millis(40);
        b.write(&mut pb, sc, reply_at, vip);
        b.sent(sc, [2; 16], pb.len(), reply_at);
        pb[FAST_POS..FAST_POS + 4].fill(0); // Historical four-byte echo-only peer.
        a.observe(&pb, sc, 1, reply_at, vip);
        assert!(a.tx(sc, 1232, reply_at));
        assert!(!b.rx(sc, 1233, reply_at));
        assert!(
            !a.tx(sc, 1233, reply_at),
            "small echo widened the sender's VI04 proof"
        );
        assert!(!a.tx(sc, 1232, t + Duration::from_millis(960)));
    }

    #[test]
    fn later_small_proof_survives_large_expiration_without_refreshing_it() {
        let t = Instant::now();
        let sc = scope();
        let ms = |v| t + Duration::from_millis(v);
        let mut a = Agreement::default();
        a.sent_offer(sc, [1; 16], 1452, t, true);
        assert!(a.accept_typed(sc, 10, [1; 16], 1452, ms(40), true));
        a.sent_offer(sc, [2; 16], 1232, ms(700), true);
        assert!(a.accept_typed(sc, 11, [2; 16], 1232, ms(720), true));
        assert!(a.tx_six(sc, 1452, ms(959)));
        assert!(!a.tx_six(sc, 1452, ms(960)));
        assert!(a.tx_six(sc, 1232, ms(1679)));
        assert!(!a.tx_six(sc, 1232, ms(1680)));
        a.sent_offer(sc, [3; 16], 1452, ms(1800), true);
        assert!(a.accept_typed(sc, 12, [3; 16], 1452, ms(2301), true));
        assert!(
            !a.tx_six(sc, 1452, ms(2301)),
            "no time remains for another measured RTT"
        );
        assert!(!a.accept_typed(sc, 13, [3; 16], 1452, ms(2302), true));
        a.sent_offer(sc, [4; 16], 1452, ms(2600), true);
        assert!(a.accept_typed(sc, 14, [4; 16], 1452, ms(2630), true));
        assert!(a.tx_six(sc, 1452, ms(2630)));
        assert!(!a.tx_six(
            fec::Scope {
                key: PathKey { epoch: 2, ..sc.key },
                ..sc
            },
            1452,
            ms(2630)
        ));
    }
}
