//! Inner IPv4 PMTU hints. Only authenticated ingress may supply feedback.
use crate::packet::internet_checksum;
use perekat_path_policy::PathKey;
use std::collections::{hash_map::RandomState, HashMap};
use std::hash::BuildHasher;
use std::time::{Duration, Instant};

const MIN: u16 = 576;
const RECENT: usize = 4096;
const MAX: usize = 512;
const WINDOW: Duration = Duration::from_secs(10);
const HOLD: u64 = 600;
const STEP: u64 = 60;
const TTL: u64 = HOLD + 16 * STEP;

type Destination = (u8, u64, u64, [u8; 4]);

#[derive(Clone, Copy)]
struct Sent {
    token: u64,
    path: PathKey,
    at: Instant,
}

struct Limit {
    mtu: u16,
    at: Instant,
}

pub struct Cache {
    hash: RandomState,
    recent: Vec<Option<Sent>>,
    limits: HashMap<Destination, Limit>,
    accepted: u64,
    rejected: u64,
}

fn index(key: PathKey, addr: [u8; 4]) -> Destination {
    (key.id, key.generation, key.epoch, addr)
}

impl Cache {
    pub fn new() -> Self {
        Self {
            hash: RandomState::new(),
            recent: vec![None; RECENT],
            limits: HashMap::with_capacity(MAX),
            accepted: 0,
            rejected: 0,
        }
    }

    pub fn clear_peer(&mut self) {
        self.recent.fill(None);
        self.limits.clear();
    }

    // Hash only the minimum ICMP quote. Routers may rewrite TTL, DSCP and
    // header checksum. A slot collision merely loses a learning opportunity.
    fn token(&self, ip: &[u8]) -> u64 {
        self.hash.hash_one((&ip[2..8], ip[9], &ip[12..28]))
    }

    pub fn sent(&mut self, path: PathKey, ip: &[u8], now: Instant) {
        if ip.len() <= usize::from(MIN)
            || ip[0] != 0x45
            || ip[6..8] != [64, 0]
            || !matches!(ip[9], 6 | 17) && !(ip[9] == 1 && ip[20] == 8)
        {
            return;
        }
        let token = self.token(ip);
        self.recent[token as usize % RECENT] = Some(Sent {
            token,
            path,
            at: now,
        });
    }

    pub fn cap(&self, path: PathKey, addr: &[u8], ceiling: u16, now: Instant) -> u16 {
        let Some(limit) = self.limits.get(&index(path, addr.try_into().unwrap())) else {
            return ceiling;
        };
        let age = now.saturating_duration_since(limit.at).as_secs();
        if age >= TTL {
            return ceiling;
        }
        let steps = age.saturating_sub(HOLD - STEP) / STEP;
        ceiling.min(limit.mtu.saturating_add(64 * steps as u16))
    }

    pub fn feedback(&mut self, ip: &[u8], now: Instant, live: impl FnOnce(PathKey) -> Option<u16>) {
        if ip.len() < 22 || ip[0] != 0x45 || ip[9] != 1 || ip[20..22] != [3, 4] {
            return;
        }
        self.rejected += 1;
        if ip.len() < 56
            || usize::from(u16::from_be_bytes([ip[2], ip[3]])) != ip.len()
            || ip[6] & !64 != 0
            || ip[7] != 0
            || internet_checksum(&ip[..20]) != 0
            || internet_checksum(&ip[20..]) != 0
        {
            return;
        }
        let mtu = u16::from_be_bytes([ip[26], ip[27]]);
        let q = &ip[28..];
        if q[0] != 0x45
            || q[6..8] != [64, 0]
            || q[12..16] != ip[16..20]
            || internet_checksum(&q[..20]) != 0
            || mtu < MIN
            || mtu >= u16::from_be_bytes([q[2], q[3]])
        {
            return;
        }
        let token = self.token(q);
        let slot = token as usize % RECENT;
        let Some(sent) = self.recent[slot] else {
            return;
        };
        if sent.token != token || now.saturating_duration_since(sent.at) >= WINDOW {
            return;
        }
        let Some(ceiling) = live(sent.path) else {
            return;
        };
        let addr = &q[16..20];
        if mtu >= self.cap(sent.path, addr, ceiling, now) {
            return;
        }
        let key = index(sent.path, addr.try_into().unwrap());
        if self.limits.len() == MAX && !self.limits.contains_key(&key) {
            return;
        }
        self.recent[slot] = None;
        self.limits.insert(key, Limit { mtu, at: now });
        self.rejected -= 1;
        self.accepted += 1;
    }

    pub fn expire(&mut self, now: Instant, current: impl Fn(u8) -> Option<PathKey>) {
        self.limits.retain(|&(id, generation, epoch, _), v| {
            now.saturating_duration_since(v.at).as_secs() < TTL
                && current(id).is_some_and(|k| k.generation == generation && k.epoch == epoch)
        });
    }

    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({"entries":self.limits.len(),"accepted":self.accepted,"rejected":self.rejected})
    }
}

#[cfg(test)]
mod tests;
