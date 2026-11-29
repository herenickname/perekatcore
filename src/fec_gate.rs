//! A reverse-direction SACK arms parity for only its associated TCP flow.
use std::time::{Duration, Instant};

const LIMIT: usize = 32;
pub const SEND_LEASE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Flow {
    src: [u8; 4],
    dst: [u8; 4],
    ports: [u8; 4],
}

impl Flow {
    fn read(p: &[u8]) -> Option<Self> {
        if p.len() < 40
            || p[0] != 0x45
            || p[9] != 6
            || usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len()
            || u16::from_be_bytes([p[6], p[7]]) & 0xbfff != 0
        {
            return None;
        }
        Some(Self {
            src: p[12..16].try_into().ok()?,
            dst: p[16..20].try_into().ok()?,
            ports: p[20..24].try_into().ok()?,
        })
    }
    fn reverse(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            ports: [self.ports[2], self.ports[3], self.ports[0], self.ports[1]],
        }
    }
}

fn reported_flow(p: &[u8]) -> Option<Flow> {
    let flow = Flow::read(p)?;
    if p[33] & 0x17 != 0x10 {
        return None;
    }
    let end = 20 + usize::from(p[32] >> 4) * 4;
    let mut opts = p.get(40..end)?;
    let mut saw = false;
    while let Some((&kind, rest)) = opts.split_first() {
        match kind {
            0 => break,
            1 => opts = rest,
            _ => {
                let len = usize::from(*rest.first()?);
                let body = opts.get(2..len)?;
                if kind == 5 {
                    if !matches!(len, 10 | 18 | 26 | 34) {
                        return None;
                    }
                    for block in body.chunks_exact(8) {
                        let left = u32::from_be_bytes(block[..4].try_into().ok()?);
                        let right = u32::from_be_bytes(block[4..].try_into().ok()?);
                        if right.wrapping_sub(left) as i32 <= 0 {
                            return None;
                        }
                    }
                    saw = true;
                }
                opts = &opts[len..];
            }
        }
    }
    saw.then_some(flow.reverse())
}

#[derive(Default)]
pub struct Flows {
    entries: Vec<(Flow, Instant)>,
    last_until: Option<Instant>,
}
impl Flows {
    pub fn clear(&mut self) {
        self.entries.clear();
        self.last_until = None;
    }
    pub fn observe_sack(&mut self, p: &[u8], now: Instant, duration: Duration) -> bool {
        let Some(key) = reported_flow(p) else {
            return false;
        };
        let until = now + duration;
        if let Some(row) = self.entries.iter_mut().find(|(flow, _)| *flow == key) {
            row.1 = until;
        } else if self.entries.len() < LIMIT {
            self.entries.push((key, until));
        } else if let Some(old) = self.entries.iter_mut().min_by_key(|(_, t)| *t) {
            *old = (key, until);
        }
        self.last_until = Some(until);
        true
    }
    pub fn awake(&self, now: Instant) -> bool {
        self.last_until.is_some_and(|until| now < until)
    }
    pub fn active(&self, p: &[u8], now: Instant) -> bool {
        self.awake(now)
            && Flow::read(p)
                .is_some_and(|key| self.entries.iter().any(|(f, t)| *f == key && now < *t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ack() -> Vec<u8> {
        let mut p = vec![0; 52];
        p[0] = 0x45;
        p[3] = 52;
        p[9] = 6;
        p[12] = 1;
        p[16] = 2;
        p[20..24].copy_from_slice(&[0, 3, 0, 4]);
        p[32] = 8 << 4;
        p[33] = 0x10;
        p[40..52].copy_from_slice(&[1, 1, 5, 10, 255, 255, 255, 250, 0, 0, 0, 5]);
        p
    }
    #[test]
    fn only_a_real_sack_arms_the_reverse_tuple_until_lease_expiry() {
        let p = ack();
        let mut rev = p.clone();
        rev.swap(12, 16);
        rev.swap(21, 23);
        let now = Instant::now();
        let mut flows = Flows::default();
        assert!(flows.observe_sack(&p, now, SEND_LEASE));
        assert!(flows.active(&rev, now));
        assert!(!flows.active(&p, now));
        rev[21] += 1;
        assert!(!flows.active(&rev, now));
        assert!(!flows.awake(now + SEND_LEASE));
        for (off, val) in [(43, 2), (43, 15), (42, 4), (33, 0x12), (7, 1), (32, 4 << 4)] {
            let mut bad = p.clone();
            bad[off] = val;
            assert!(!flows.observe_sack(&bad, now, SEND_LEASE));
        }
        let mut empty = p;
        empty[44..52].fill(0);
        assert!(!flows.observe_sack(&empty, now, SEND_LEASE));
        flows.clear();
        assert!(!flows.awake(now));
    }
}
