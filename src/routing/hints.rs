use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

type Key = (Ipv4Addr, Ipv4Addr, bool);
pub(super) const LIMIT: usize = 65536;

#[derive(Default)]
pub(super) struct Hints {
    // A restored tunnel hold rounds up for routing, but cannot prove coverage
    // for a new answer until refreshed.
    entries: HashMap<Key, (Instant, bool)>,
    expiry: BTreeSet<(Instant, Key)>,
}
impl Hints {
    pub(super) fn clear_direct(&mut self) {
        self.entries.retain(|k, _| !k.2);
        self.expiry.retain(|(_, k)| !k.2);
    }
    pub(super) fn snapshot(&self) -> HashMap<Key, Instant> {
        self.entries.iter().map(|(k, v)| (*k, v.0)).collect()
    }
    pub(super) fn get(&self, key: &Key) -> Option<Instant> {
        self.entries.get(key).map(|v| v.0)
    }
    #[cfg(test)]
    pub(super) fn index_len(&self) -> usize {
        self.expiry.len()
    }
    pub(super) fn insert(&mut self, key: Key, end: Instant, confirmed: bool) -> io::Result<()> {
        if self.entries.len() >= LIMIT && !self.entries.contains_key(&key) {
            return Err(io::Error::other("DNS policy set full"));
        }
        if let Some((old, _)) = self.entries.insert(key, (end, confirmed)) {
            self.expiry.remove(&(old, key));
        }
        self.expiry.insert((end, key));
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn live(&self, key: Key, now: Instant) -> bool {
        self.entries.get(&key).is_some_and(|&(end, _)| end > now)
    }
    pub(super) fn prepare(
        &mut self,
        client: Ipv4Addr,
        direct: bool,
        records: &[(Ipv4Addr, u32)],
        now: Instant,
    ) -> io::Result<Vec<(Ipv4Addr, u64)>> {
        while let Some(&(end, key)) = self.expiry.first() {
            if end > now {
                break;
            }
            self.expiry.pop_first();
            self.entries.remove(&key);
        }
        let mut updates = std::collections::BTreeMap::new();
        let mut count = self.entries.len();
        for &(ip, ttl) in records {
            let mut ms = u64::from(ttl.max(1)) * 1000;
            if let Some(&(end, confirmed)) = self.entries.get(&(client, ip, direct)) {
                let remaining = end.duration_since(now);
                if confirmed && remaining >= Duration::from_millis(ms) {
                    continue;
                }
                ms = ms.max(remaining.as_nanos().div_ceil(1_000_000) as u64);
            } else if !updates.contains_key(&ip) {
                count += 1;
                if count > LIMIT {
                    return Err(io::Error::other("DNS policy set full"));
                }
            }
            let entry = updates.entry(ip).or_insert(ms);
            *entry = ms.max(*entry);
        }
        Ok(updates.into_iter().collect())
    }
}
