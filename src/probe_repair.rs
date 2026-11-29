//! Store brief, bounded snapshots of ordinary UDP records on a confirmed lossy path.
//! They replace padding in the next scheduled PMTU probe. The original never waits.
use crate::fec::Scope;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const OFFSET: usize = 128;
pub const ACK_CAP: &[u8; 4] = b"BA01";
pub const ACK_CAP_POS: usize = OFFSET - 4;
const MAGIC: &[u8; 4] = b"PB01";
const LIMIT: usize = 16;
pub const MAX_WIRE: usize = 1000;
const MAX_AGE: Duration = Duration::from_millis(60);
const CAP_AGE: Duration = Duration::from_secs(1);
const MIN_INTERVAL: Duration = Duration::from_millis(2);
const BURST: u64 = 3;
const UNIT: u64 = MIN_INTERVAL.as_nanos() as u64;

/// The first eligible record has one slot. A quiet interval earns at most
/// three, without increasing the sustained admission rate or any wire budget.
#[derive(Default)]
struct Sampler {
    updated: Option<Instant>,
    units: u64,
}
impl Sampler {
    fn admit(&mut self, now: Instant) -> bool {
        let elapsed = match self.updated {
            None => {
                self.units = UNIT;
                0
            }
            Some(old) => match now.checked_duration_since(old) {
                Some(dt) => dt.as_nanos().min(u128::from(BURST * UNIT)) as u64,
                None => return false,
            },
        };
        self.updated = Some(now);
        self.units = (self.units + elapsed).min(BURST * UNIT);
        if self.units < UNIT {
            return false;
        }
        self.units -= UNIT;
        true
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct UdpFlow([u8; 12]);

pub fn udp_flow(ip: &[u8]) -> Option<UdpFlow> {
    if ip.len() < 28
        || ip[0] != 0x45
        || ip[9] != 17
        || u16::from_be_bytes([ip[2], ip[3]]) as usize != ip.len()
        || u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0
        || u16::from_be_bytes([ip[24], ip[25]]) as usize != ip.len() - 20
    {
        return None;
    }
    Some(UdpFlow(
        ip[12..24]
            .try_into()
            .expect("checked IPv4 and UDP addresses"),
    ))
}

pub fn eligible(ip: &[u8]) -> bool {
    ip.len() + perekat_secure_link::DATA_OVERHEAD <= MAX_WIRE && udp_flow(ip).is_some()
}

const SHORT_WIRE: usize = 512;
const MIN_COPY_AGE: Duration = Duration::from_millis(8);
const MAX_COPY_AGE: Duration = Duration::from_millis(32);
const LOAD_TTL: Duration = Duration::from_millis(100);
const REPAIR_SHARE: usize = 128;
const CREDIT_CAP: usize = REPAIR_SHARE * 2 * (SHORT_WIRE + 48);
pub const LOAD_PACKET: usize = 1000;

pub struct UdpLoad {
    pub scope: Scope,
    pub funding_flow: UdpFlow,
    pub submitted: usize,
    pub capacity: usize,
    pub header: usize,
    pub selected_since: Instant,
}

#[derive(Default)]
struct UdpFunding {
    credit: usize,
    last: Option<(Scope, UdpFlow, Instant)>,
    next_check: Option<Instant>,
    newcomers: Sampler,
}

#[derive(Clone, Copy)]
struct Advertisement {
    scope: Scope,
    pn: u32,
    at: Instant,
    probe: bool,
    ack: bool,
    recognized_ack: bool,
}

#[derive(Default)]
pub struct Cache {
    announcement: Option<Advertisement>,

    credit: u64,
    credit_anchor: Option<(Scope, u64)>,
    active: Option<Scope>,
    sampler: Sampler,
    records: VecDeque<(Instant, Vec<u8>, Option<UdpFlow>)>,
    udp_funding: UdpFunding,
    last_report: Option<(Scope, Instant)>,
}

impl Cache {
    pub fn observe(&mut self, scope: Scope, pn: u32, now: Instant, probe: bool, ack: bool) {
        let old = self.announcement;
        // Record numbers are global to one directional session. Never turn
        // back a newer grant/revocation on the same socket after reordering.
        if old.is_some_and(|v| v.scope.key.generation == scope.key.generation && pn <= v.pn) {
            return;
        }
        let same = old.filter(|v| v.scope == scope);
        if !probe || !self.probe_supported(scope, now) {
            self.records.clear();
            self.active = None;
            self.sampler = Sampler::default();
            self.udp_funding = UdpFunding::default();
            self.last_report = None;
        }
        if !probe || !ack || !self.ack_supported(scope, now) {
            self.credit = 0;
            self.credit_anchor = None;
        }
        self.announcement = Some(Advertisement {
            scope,
            pn,
            at: now,
            probe,
            ack: probe && ack,
            recognized_ack: probe && ack || same.is_some_and(|v| v.recognized_ack),
        });
    }
    pub fn probe_supported(&self, scope: Scope, now: Instant) -> bool {
        self.announcement.is_some_and(|v| {
            v.scope == scope
                && v.probe
                && now
                    .checked_duration_since(v.at)
                    .is_some_and(|age| age < CAP_AGE)
        })
    }
    pub fn ack_supported(&self, scope: Scope, now: Instant) -> bool {
        self.probe_supported(scope, now) && self.announcement.is_some_and(|v| v.ack)
    }
    // A delayed, authenticated base ACK remains decodable after a capability
    // timeout or withdrawal on this exact scope. Its suffix has separate gates.
    pub fn recognizes_ack(&self, scope: Scope) -> bool {
        self.announcement
            .is_some_and(|v| v.scope == scope && v.recognized_ack)
    }

    #[cfg(test)]
    pub fn remember(&mut self, scope: Scope, bytes: &[u8], now: Instant) {
        self.remember_udp(scope, bytes, None, now)
    }

    pub fn remember_udp(
        &mut self,
        scope: Scope,
        bytes: &[u8],
        flow: Option<UdpFlow>,
        now: Instant,
    ) {
        if self.active != Some(scope) || !self.probe_supported(scope, now) || bytes.len() > MAX_WIRE
        {
            return;
        }
        if !self.sampler.admit(now) {
            // A busy flow can spend the base sampler's slots. Under genuine
            // load, admit a bounded first record for another as-yet unseen flow.
            let distinct = self.udp_funding.last.is_some_and(|(sc, large, last)| {
                sc == scope
                    && flow.is_some_and(|f| f != large)
                    && now.saturating_duration_since(last) < LOAD_TTL
            });
            if !distinct
                || bytes.len() > SHORT_WIRE
                || self.records.len() >= LIMIT
                || self.records.iter().any(|r| r.2 == flow)
                || !self.udp_funding.newcomers.admit(now)
            {
                return;
            }
        }
        let mut data = if self.records.len() == LIMIT {
            self.records.pop_front().expect("full repair cache").1
        } else {
            Vec::new()
        };
        data.clear();
        data.extend_from_slice(bytes);
        self.records.push_back((now, data, flow));
    }

    pub fn active_for(&self, scope: Scope) -> bool {
        self.active == Some(scope)
    }

    pub fn report_sent(&mut self, scope: Scope, now: Instant) {
        self.last_report = Some((scope, now));
    }

    /// Only successful large UDP submissions earn credit. No new timer: an
    /// already submitted batch is the opportunity to copy a prior small record.
    pub fn take_on_udp_load(&mut self, grant: UdpLoad, now: Instant) -> Option<Vec<u8>> {
        let UdpLoad {
            scope,
            funding_flow,
            submitted,
            capacity,
            header,
            selected_since,
        } = grant;
        if self.active != Some(scope)
            || !self.probe_supported(scope, now)
            || submitted < LOAD_PACKET
        {
            return None;
        }
        let fund = &mut self.udp_funding;
        if fund.last.is_none_or(|(sc, _, t)| {
            sc != scope || t < selected_since || now.saturating_duration_since(t) >= LOAD_TTL
        }) {
            fund.credit = 0;
            fund.next_check = None;
        }
        fund.last = Some((scope, funding_flow, now));
        fund.credit = fund.credit.saturating_add(submitted).min(CREDIT_CAP);
        if self.records.is_empty()
            || fund.next_check.is_some_and(|t| t > now)
            || self.last_report.is_some_and(|(sc, t)| {
                sc == scope && now.saturating_duration_since(t) < Duration::from_millis(12)
            })
        {
            return None;
        }
        fund.next_check = Some(now + MIN_INTERVAL);
        let idx = self.records.iter().position(|(t, wire, flow)| {
            let age = now.saturating_duration_since(*t);
            *t >= selected_since
                && flow.is_some_and(|f| f != funding_flow)
                && (MIN_COPY_AGE..=MAX_COPY_AGE).contains(&age)
                && wire.len() <= SHORT_WIRE.min(capacity)
                && (wire.len() + header) * REPAIR_SHARE <= fund.credit
        })?;
        let wire = self.records.remove(idx)?.1;
        fund.credit -= (wire.len() + header) * REPAIR_SHARE;
        Some(wire)
    }

    /// Spend at most one byte per 64 bytes of confirmed local bulk submissions.
    /// A short packet never waits for a report; only its already-sent copy may.
    pub fn for_ack(
        &mut self,
        scope: Scope,
        sent_load: u64,
        max: usize,
        now: Instant,
    ) -> Option<Vec<u8>> {
        if self.active != Some(scope) || !self.ack_supported(scope, now) {
            self.credit_anchor = None;
            self.credit = 0;
            return None;
        }
        let units = sent_load / 64;
        match self.credit_anchor.replace((scope, units)) {
            Some((key, prev)) if key == scope && units >= prev => {
                self.credit = (self.credit + units - prev).min(2048);
            }
            _ => self.credit = 0,
        }
        while self
            .records
            .front()
            .is_some_and(|(t, _, _)| now.saturating_duration_since(*t) > MAX_AGE)
        {
            self.records.pop_front();
        }
        let idx = self.records.iter().position(|(t, data, _)| {
            now.saturating_duration_since(*t) >= Duration::from_millis(6)
                && data.len() <= max
                && data.len() as u64 <= self.credit
        })?;
        let wire = self.records.remove(idx)?.1;
        self.credit -= wire.len() as u64;
        Some(wire)
    }

    pub fn write(
        &mut self,
        scope: Scope,
        lossy: bool,
        probe: &mut [u8],
        now: Instant,
    ) -> (u64, u64) {
        let Some(dst) = probe.get_mut(OFFSET..).filter(|b| b.len() >= 5) else {
            return (0, 0);
        };
        dst[..4].copy_from_slice(MAGIC);
        let mut used = 5;
        let mut count = 0u8;
        // Newest first gives the shortest recovery time. The receiver replays
        // selected records in their original order before returning to its poll.
        if lossy && self.probe_supported(scope, now) && self.active == Some(scope) {
            for (seen, wire, _) in self.records.iter().rev() {
                if now.saturating_duration_since(*seen) > MAX_AGE {
                    break;
                }
                if used + 2 + wire.len() > dst.len() {
                    continue;
                }
                dst[used..used + 2].copy_from_slice(&(wire.len() as u16).to_be_bytes());
                dst[used + 2..used + 2 + wire.len()].copy_from_slice(wire);
                used += 2 + wire.len();
                count += 1;
            }
        }
        dst[4] = count;
        self.records.clear();
        if !lossy || self.active != Some(scope) {
            self.udp_funding = UdpFunding::default();
            self.last_report = None;
            self.credit = 0;
            self.credit_anchor = None;
        }
        self.active = (lossy && self.probe_supported(scope, now)).then_some(scope);
        (u64::from(count), (used - 5) as u64)
    }
}

/// Parse every entry before accepting any. Only records older than this probe
/// in its replay window can be considered, with strictly descending numbers.
pub fn entries(probe: &[u8], outer: u32) -> Option<[&[u8]; LIMIT]> {
    let src = probe.get(OFFSET..)?;
    if src.get(..4)? != MAGIC {
        return None;
    }
    let count = usize::from(*src.get(4)?);
    if count > LIMIT {
        return None;
    }
    let mut result = [&[][..]; LIMIT];
    let mut pos = 5;
    let mut previous = outer;
    for slot in &mut result[..count] {
        let len = usize::from(u16::from_be_bytes(src.get(pos..pos + 2)?.try_into().ok()?));
        if !(28 + perekat_secure_link::DATA_OVERHEAD..=MAX_WIRE).contains(&len) {
            return None;
        }
        let bytes = src.get(pos + 2..pos + 2 + len)?;
        let number = u32::from_be_bytes(bytes[..4].try_into().ok()?);
        if number == 0 || number >= previous || outer - number >= perekat_secure_link::REPLAY_WINDOW as u32
        {
            return None;
        }
        *slot = bytes;
        previous = number;
        pos += 2 + len;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perekat_path_policy::PathKey;

    #[test]
    fn nested_data_authenticates_before_replay_commit() {
        use perekat_secure_link::{ClientHandshake, Error, Identity, ServerHandshake, DATA_OVERHEAD};
        let a = Identity::from_secret([19; 32]).unwrap();
        let b = Identity::from_secret([28; 32]).unwrap();
        let (mut client, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let mut server = ServerHandshake::new(&b, a.public_key()).unwrap();
        let (mut tx, finish) = client.finish(&server.accept(&hello).unwrap()).unwrap();
        let mut rx = server.confirm(&finish).unwrap().unwrap();
        let mut data = [0u8; 29];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&29u16.to_be_bytes());
        data[9] = 17;
        data[24..26].copy_from_slice(&9u16.to_be_bytes());
        data[28] = 71;
        let mut record = [0; 29 + DATA_OVERHEAD];
        tx.seal(&data, &mut record).unwrap();
        let mut damaged = record;
        damaged[11] ^= 1;
        let mut clear = [0; 100];
        assert_eq!(
            rx.open_checked(&damaged, &mut clear, eligible),
            Err(Error::Authentication)
        );
        assert_eq!(
            rx.open_checked(&record, &mut clear, |_| false),
            Err(Error::InvalidPacket)
        );
        assert_eq!(rx.open_checked(&record, &mut clear, eligible).unwrap(), 29);
        assert_eq!(&clear[..29], &data);
        assert_eq!(rx.open(&record, &mut clear), Err(Error::Replay));
    }
    #[test]
    fn udp_repair_requires_real_different_flow_age_budget_and_selection() {
        let sc = Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 1,
            },
            peer: "192.0.2.1:443".parse().unwrap(),
        };
        let t = Instant::now();
        let small = UdpFlow([1; 12]);
        let large = UdpFlow([2; 12]);
        let wire = [1u8; 248];
        let load = |flow, bytes, selected_since| UdpLoad {
            scope: sc,
            funding_flow: flow,
            submitted: bytes,
            header: 28,
            capacity: 1472,
            selected_since,
        };
        let mut c = Cache::default();
        c.observe(sc, 1, t, true, true);
        c.write(sc, true, &mut [0u8; 1200], t);
        c.remember_udp(sc, &wire, Some(small), t);
        assert!(c
            .take_on_udp_load(load(large, 30_000, t), t + Duration::from_millis(4))
            .is_none());
        assert!(c
            .take_on_udp_load(load(small, 40_000, t), t + Duration::from_millis(8))
            .is_none());
        assert!(c
            .take_on_udp_load(
                load(large, 1000, t + Duration::from_millis(1)),
                t + Duration::from_millis(11)
            )
            .is_none());
        c.remember_udp(sc, &wire, Some(small), t + Duration::from_millis(12));
        c.report_sent(sc, t + Duration::from_millis(20));
        assert!(c
            .take_on_udp_load(
                load(large, 1000, t + Duration::from_millis(1)),
                t + Duration::from_millis(22)
            )
            .is_none());
        let at = t + Duration::from_millis(34);
        assert_eq!(
            c.take_on_udp_load(load(large, 10_000, t + Duration::from_millis(1)), at)
                .unwrap(),
            wire
        );
        assert!(c
            .take_on_udp_load(
                load(large, 50_000, t + Duration::from_millis(1)),
                at + MIN_INTERVAL
            )
            .is_none());

        let mut fresh = Cache::default();
        fresh.observe(sc, 1, t, true, true);
        fresh.write(sc, true, &mut [0; 1200], t);
        fresh.remember_udp(sc, &wire, Some(small), t);
        assert!(fresh
            .take_on_udp_load(
                load(large, (wire.len() + 28) * 128 - 1, t),
                t + MIN_COPY_AGE
            )
            .is_none());
        assert_eq!(
            fresh
                .take_on_udp_load(load(large, 1000, t), t + MIN_COPY_AGE + MIN_INTERVAL)
                .unwrap(),
            wire
        );
        fresh.remember_udp(sc, &wire, Some(small), at);
        fresh.write(sc, false, &mut [0; 1200], at);
        assert!(fresh
            .take_on_udp_load(load(large, 100_000, t), at + MIN_COPY_AGE)
            .is_none());
    }

    #[test]
    fn same_sealed_record_repairs_loss_once_across_authenticated_udp() {
        use perekat_secure_link::{ClientHandshake, Error, Identity, ServerHandshake};
        let client = Identity::generate().unwrap();
        let server = Identity::generate().unwrap();
        let (mut begin, hello) = ClientHandshake::start(&client, server.public_key()).unwrap();
        let mut responder = ServerHandshake::new(&server, client.public_key()).unwrap();
        let (mut tx, finish) = begin.finish(&responder.accept(&hello).unwrap()).unwrap();
        let mut rx = responder.confirm(&finish).unwrap().unwrap();
        let mut ip = [0u8; 228];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&228u16.to_be_bytes());
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        ip[20..22].copy_from_slice(&5001u16.to_be_bytes());
        ip[22..24].copy_from_slice(&6000u16.to_be_bytes());
        ip[24..26].copy_from_slice(&208u16.to_be_bytes());
        let mut other = ip;
        other[21] ^= 1;
        let mut wire = [0u8; 248];
        let n = tx.seal(&ip, &mut wire).unwrap();
        let t = Instant::now();
        let scope = Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 1,
            },
            peer: "192.0.2.2:443".parse().unwrap(),
        };
        let mut c = Cache::default();
        c.observe(scope, 1, t, true, true);
        c.write(scope, true, &mut [0; 1200], t);
        c.remember_udp(scope, &wire[..n], udp_flow(&ip), t);
        let copy = c
            .take_on_udp_load(
                UdpLoad {
                    scope,
                    funding_flow: udp_flow(&other).unwrap(),
                    submitted: 65536,
                    capacity: 1472,
                    header: 28,
                    selected_since: t,
                },
                t + MIN_COPY_AGE,
            )
            .unwrap();
        let mut clear = [0u8; 512];
        assert_eq!(
            rx.open_checked(&copy, &mut clear, eligible).unwrap(),
            ip.len()
        );
        assert_eq!(&clear[..ip.len()], &ip);
        assert_eq!(rx.open(&wire[..n], &mut clear), Err(Error::Replay));
    }

    #[test]
    fn ack_copy_requires_negotiation_age_budget_and_room() {
        let sc = Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 1,
            },
            peer: "127.0.0.1:4432".parse().unwrap(),
        };
        let t = Instant::now();
        let mut c = Cache::default();
        c.observe(sc, 1, t, true, false);
        let mut probe = [0; 512];
        c.write(sc, true, &mut probe, t);
        c.remember(sc, &[3; 128], t);
        assert!(c.for_ack(sc, 1_000_000, 150, t + MAX_AGE).is_none());
        c.observe(sc, 2, t, true, true);
        assert!(c.for_ack(sc, 1_000_000, 150, t).is_none());
        assert!(c
            .for_ack(sc, 1_020_000, 150, t + Duration::from_millis(2))
            .is_none());
        assert!(c
            .for_ack(sc, 1_020_000, 127, t + Duration::from_millis(8))
            .is_none());
        assert_eq!(
            c.for_ack(sc, 1_020_000, 150, t + Duration::from_millis(8))
                .unwrap()
                .len(),
            128
        );
        assert!(c
            .for_ack(sc, 1_020_000, 150, t + Duration::from_millis(9))
            .is_none());
    }
    #[test]
    fn scoped_limited_padding_retains_wire_bytes_and_rejects_bad_lists() {
        let k = Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 1,
            },
            peer: "127.0.0.1:51344".parse().unwrap(),
        };
        let mut c = Cache::default();
        let t = Instant::now();
        c.observe(k, 1, t, true, false);
        let mut p = [0; 300];
        assert_eq!(c.write(k, true, &mut p, t), (0, 0));
        for n in 1u32..=4 {
            let mut w = [0; 50];
            w[..4].copy_from_slice(&n.to_be_bytes());
            c.remember(k, &w, t + Duration::from_millis(u64::from(n) * 3));
        }
        assert_eq!(
            c.write(k, true, &mut p, t + Duration::from_millis(20)),
            (3, 156)
        );
        let q = entries(&p, 10).unwrap();
        assert_eq!(q[0][3], 4);
        assert_eq!(q[2][3], 2);
        assert!(entries(&p, 3).is_none());
        assert!(entries(&p[..270], 10).is_none());
        p[OFFSET + 4] = 17;
        assert!(entries(&p, 10).is_none());
        assert_eq!(c.write(k, false, &mut p, t + MAX_AGE), (0, 0));
    }
    #[test]
    fn old_reports_cannot_revive_grants_or_credit_and_new_scope_starts_empty() {
        let k = Scope {
            key: PathKey {
                id: 0,
                generation: 2,
                epoch: 3,
            },
            peer: "127.0.0.1:4123".parse().unwrap(),
        };
        let t = Instant::now();
        let mut c = Cache::default();
        let mut probe = [0; 512];
        c.observe(k, 15, t, true, true);
        c.write(k, true, &mut probe, t);
        c.remember(k, &[4; 100], t);
        c.for_ack(k, 8000, 512, t);
        c.observe(k, 16, t, false, false);
        c.observe(k, 14, t, true, true);
        assert!(!c.ack_supported(k, t));
        assert!(c.recognizes_ack(k));
        assert!(c.for_ack(k, 8000000, 512, t + MAX_AGE).is_none());
        assert_eq!(c.write(k, true, &mut probe, t).0, 0);
        c.observe(k, 17, t, true, true);
        assert!(c.probe_supported(k, t));
        assert!(!c.ack_supported(k, t + CAP_AGE));
        assert!(c.recognizes_ack(k));
        c.observe(k, 17, t + CAP_AGE, true, true);
        assert!(!c.ack_supported(k, t + CAP_AGE)); // duplicate cannot refresh lease
        let n = Scope {
            key: PathKey { epoch: 4, ..k.key },
            ..k
        };
        assert!(!c.recognizes_ack(n));
        c.observe(n, 18, t + CAP_AGE, true, false);
        assert!(!c.recognizes_ack(n));
        assert!(!c.probe_supported(k, t + CAP_AGE));
        c.observe(k, 13, t + CAP_AGE, true, true);
        assert!(!c.ack_supported(k, t + CAP_AGE));
    }
    #[test]
    fn three_earned_slots_catch_two_coalesced_packets_without_renewing_a_full_bucket() {
        let t = Instant::now();
        let mut r = Sampler::default();
        assert!(r.admit(t));
        assert!(!r.admit(t));
        let at = t + Duration::from_secs(3);
        for _ in 0..3 {
            assert!(r.admit(at));
        }
        assert!(!r.admit(at));
        assert!(!r.admit(at + MIN_INTERVAL - Duration::from_nanos(1)));
        assert!(r.admit(at + MIN_INTERVAL));
        assert!(!r.admit(at));
        assert!(!r.admit(at + MIN_INTERVAL));
        let mut count = 0;
        for tick in 1..=1000 {
            if r.admit(at + MIN_INTERVAL + Duration::from_micros(100 * tick)) {
                count += 1
            }
        }
        assert_eq!(count, 50);
    }
    #[test]
    fn missed_scope_or_expired_capability_cannot_spend_an_earned_burst() {
        let t = Instant::now();
        let scope = Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch: 3,
            },
            peer: "127.0.0.1:42899".parse().unwrap(),
        };
        let moved = Scope {
            key: PathKey {
                epoch: 4,
                ..scope.key
            },
            ..scope
        };
        let mut c = Cache::default();
        let mut p = [0; 512];
        let mut record = [0; 80];
        c.observe(scope, 10, t, true, true);
        c.write(scope, true, &mut p, t);
        record[3] = 1;
        c.remember(scope, &record, t);
        assert_eq!(c.records.len(), 1);
        c.remember(moved, &record, t + MIN_INTERVAL * 4);
        assert_eq!(c.records.len(), 1);
        c.observe(scope, 11, t + MIN_INTERVAL * 4, false, false);
        c.remember(scope, &record, t + MIN_INTERVAL * 4);
        assert!(c.records.is_empty());
        c.observe(moved, 12, t + MIN_INTERVAL * 4, true, true);
        c.write(moved, true, &mut p, t + MIN_INTERVAL * 4);
        for _ in 0..2 {
            record[3] += 1;
            c.remember(moved, &record, t + MIN_INTERVAL * 4);
        }
        assert_eq!(c.records.len(), 1);
        c.remember(moved, &record, t + CAP_AGE + MIN_INTERVAL * 4);
        assert_eq!(c.records.len(), 1);
        assert!(c.records.len() <= LIMIT);
    }
}
