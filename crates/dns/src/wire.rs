// DNS names are octet strings. Keep their wire spelling for synthetic replies
// and compare ASCII case-insensitively when checking an upstream response.
use std::io;

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid DNS message")
}
fn u16_at(b: &[u8], p: usize) -> io::Result<u16> {
    let x = b.get(p..p + 2).ok_or_else(bad)?;
    Ok(u16::from_be_bytes([x[0], x[1]]))
}
fn name(b: &[u8], start: usize) -> io::Result<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut p = start;
    let mut end = None;
    let mut pointers = 0;
    loop {
        let n = *b.get(p).ok_or_else(bad)?;
        if n & 0xc0 == 0xc0 {
            let target = (u16_at(b, p)? & 0x3fff) as usize;
            if target < 12 || target >= p || pointers >= 32 {
                return Err(bad());
            }
            end.get_or_insert(p + 2);
            p = target;
            pointers += 1;
            continue;
        }
        if n > 63 || out.len() + 1 + n as usize > 255 {
            return Err(bad());
        }
        out.push(n);
        p += 1;
        if n == 0 {
            return Ok((out, end.unwrap_or(p)));
        }
        let label = b.get(p..p + n as usize).ok_or_else(bad)?;
        out.extend_from_slice(label);
        p += n as usize;
    }
}

#[derive(Debug)]
pub(crate) struct Question {
    name: Vec<u8>,
    kind: u16,
    class: u16,
}
impl Question {
    fn parse(b: &[u8]) -> io::Result<(Self, usize)> {
        if b.len() < 12 || u16_at(b, 4)? != 1 {
            return Err(bad());
        }
        let (name, end) = name(b, 12)?;
        let q = Self {
            name,
            kind: u16_at(b, end)?,
            class: u16_at(b, end + 2)?,
        };
        Ok((q, end + 4))
    }
    fn matches(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.class == other.class
            && self.name.eq_ignore_ascii_case(&other.name)
    }
}

struct Records {
    opt: Option<(u16, u32)>,
    signed: bool,
    only_empty_opt: bool,
    opt_data: bool,
}
fn records(b: &[u8], mut p: usize) -> io::Result<Records> {
    let mut opt = None;
    let mut signed = false;
    let mut only_empty_opt = true;
    let mut opt_data = false;
    for (section, count) in [u16_at(b, 6)?, u16_at(b, 8)?, u16_at(b, 10)?]
        .into_iter()
        .enumerate()
    {
        for _ in 0..count {
            let (owner, end) = name(b, p)?;
            let kind = u16_at(b, end)?;
            let class = u16_at(b, end + 2)?;
            let len = usize::from(u16_at(b, end + 8)?);
            p = end + 10 + len;
            if p > b.len() {
                return Err(bad());
            }
            only_empty_opt &= kind == 41 && len == 0;
            if kind == 41 {
                if section != 2 || owner != [0] || opt.is_some() {
                    return Err(bad());
                }
                let ttl = u32::from_be_bytes(b[end + 4..end + 8].try_into().map_err(|_| bad())?);
                opt = Some((class.max(512), ttl));
                opt_data = len != 0;
            }
            if section == 2 && (kind == 250 || kind == 24) {
                signed = true;
            }
        }
    }
    if p != b.len() {
        return Err(bad());
    }
    Ok(Records {
        opt,
        signed,
        only_empty_opt,
        opt_data,
    })
}

/// A query without options can still receive client-specific EDNS metadata.
/// Only inspect a reply again when there are actual waiting recipients.
pub(super) fn shareable_reply(b: &[u8]) -> bool {
    Question::parse(b)
        .and_then(|(_, end)| records(b, end))
        .is_ok_and(|r| !r.opt_data && !r.signed)
}

pub(crate) struct Query {
    pub question: Question,
    pub udp_limit: usize,
    pub cacheable: bool,
    opt_flags: Option<u16>,
}
pub(crate) fn query(b: &[u8], cap: u16) -> Result<Query, u8> {
    let flags = u16_at(b, 2).map_err(|_| 1u8)?;
    if flags & 0x8000 != 0 {
        return Err(1);
    }
    if flags & 0x7800 != 0 {
        return Err(4);
    } // standard QUERY only
    let (q, end) = Question::parse(b).map_err(|_| 1u8)?;
    if matches!(q.kind, 251 | 252) {
        return Err(5);
    } // zone transfers are multi-message
    let ext = records(b, end).map_err(|_| 1u8)?;
    if ext.signed {
        return Err(5);
    }
    Ok(Query {
        question: q,
        udp_limit: usize::from(ext.opt.map_or(512, |(n, _)| n).min(cap)),
        // Never share client-specific data (e.g. COOKIE or Client Subnet).
        // A bare question or one empty OPT also keeps the key size bounded.
        cacheable: ext.only_empty_opt,
        opt_flags: ext.opt.map(|(_, ttl)| (ttl as u16) & 0x8000),
    })
}
pub(crate) fn answer(b: &[u8], id: u16, q: &Question) -> io::Result<bool> {
    let flags = u16_at(b, 2)?;
    if u16_at(b, 0)? != id || flags & 0xf800 != 0x8000 {
        return Err(bad());
    }
    let (found, end) = Question::parse(b)?;
    if !q.matches(&found) {
        return Err(bad());
    }
    let truncated = flags & 0x0200 != 0;
    if !truncated {
        records(b, end)?;
    }
    Ok(truncated)
}
pub(crate) fn rcode(b: &[u8]) -> u16 {
    let ext = Question::parse(b)
        .and_then(|(_, end)| records(b, end))
        .ok()
        .and_then(|r| r.opt);
    ((ext.map_or(0, |(_, ttl)| (ttl >> 24) as u16)) << 4) | u16::from(b[3] & 15)
}
pub(crate) fn local_reply(req: &[u8], q: Option<&Query>, rcode: u16, truncated: bool) -> Vec<u8> {
    let mut reply = vec![0; 12];
    if let Some(id) = req.get(..2) {
        reply[..2].copy_from_slice(id)
    }
    let flags = 0x8080
        | (u16_at(req, 2).unwrap_or_default() & 0x0110)
        | (rcode & 15)
        | if truncated { 0x0200 } else { 0 };
    reply[2..4].copy_from_slice(&flags.to_be_bytes());
    if let Some(q) = q {
        reply[5] = 1;
        reply.extend_from_slice(&q.question.name);
        reply.extend_from_slice(&q.question.kind.to_be_bytes());
        reply.extend_from_slice(&q.question.class.to_be_bytes());
        if let Some(flags) = q.opt_flags {
            reply[11] = 1;
            reply.extend_from_slice(&[0, 0, 41]);
            reply.extend_from_slice(&(q.udp_limit as u16).to_be_bytes());
            let ttl = (u32::from(rcode >> 4) << 24) | u32::from(flags);
            reply.extend_from_slice(&ttl.to_be_bytes());
            reply.extend_from_slice(&[0, 0]);
        }
    }
    reply
}

impl Question {
    pub(super) fn kind(&self) -> u16 {
        self.kind
    }
    pub(super) fn hostname(&self) -> Option<String> {
        let mut labels = Vec::new();
        let mut rest = self.name.as_slice();
        while let Some((&n, tail)) = rest.split_first() {
            if n == 0 {
                break;
            }
            let (label, next) = tail.split_at(usize::from(n));
            if !label
                .iter()
                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
            {
                return None;
            }
            labels.push(std::str::from_utf8(label).ok()?);
            rest = next;
        }
        Some(if labels.is_empty() {
            ".".into()
        } else {
            labels.join(".").to_ascii_lowercase()
        })
    }
}

pub(super) fn ipv4_query(hostname: &str) -> io::Result<Vec<u8>> {
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    if hostname.is_empty() || hostname.len() > 253 {
        return Err(bad());
    }
    let mut req = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in hostname.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
        {
            return Err(bad());
        }
        req.push(label.len() as u8);
        req.extend_from_slice(label.as_bytes());
    }
    req.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(req)
}

/// Associate only A RRs at the terminal name in the question's CNAME chain.
/// Additional-section glue, unrelated answers and truncated messages cannot
/// establish a name/address association for policy routing.
pub(super) fn reachable_a(b: &[u8]) -> io::Result<Vec<(std::net::Ipv4Addr, u32)>> {
    use std::collections::{HashMap, HashSet};
    use std::net::Ipv4Addr;
    let (q, mut p) = Question::parse(b)?;
    if !matches!(q.kind, 1 | 255)
        || q.class != 1
        || u16_at(b, 2)? & 0xfa00 != 0x8000
        || rcode(b) != 0
    {
        return Ok(Vec::new());
    }
    let mut aliases = HashMap::new();
    let mut addresses = HashMap::<Vec<u8>, Vec<(Ipv4Addr, u32)>>::new();
    for _ in 0..u16_at(b, 6)? {
        let (mut owner, end) = name(b, p)?;
        owner.make_ascii_lowercase();
        let kind = u16_at(b, end)?;
        let class = u16_at(b, end + 2)?;
        let ttl = u32::from_be_bytes(
            b.get(end + 4..end + 8)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        );
        let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
        let size = usize::from(u16_at(b, end + 8)?);
        let data = end + 10;
        p = data + size;
        let val = b.get(data..p).ok_or_else(bad)?;
        if class == 1 && kind == 5 {
            let (mut target, after) = name(b, data)?;
            if after != p {
                return Err(bad());
            }
            target.make_ascii_lowercase();
            if aliases.insert(owner, (target, ttl)).is_some() {
                return Err(bad());
            }
        } else if class == 1 && kind == 1 {
            let octets: [u8; 4] = val.try_into().map_err(|_| bad())?;
            addresses
                .entry(owner)
                .or_default()
                .push((Ipv4Addr::from(octets), ttl));
        }
    }
    let mut owner = q.name.to_ascii_lowercase();
    let mut limit = u32::MAX;
    let mut visited = HashSet::new();
    while let Some((next, ttl)) = aliases.get(&owner) {
        if addresses.contains_key(&owner) || !visited.insert(owner.clone()) {
            return Err(bad());
        }
        owner = next.clone();
        limit = limit.min(*ttl);
    }
    let mut found = addresses.remove(&owner).unwrap_or_default();
    for (_, ttl) in &mut found {
        *ttl = limit.min(*ttl);
    }
    Ok(found)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CacheAction {
    Store(u32),
    Evict,
    KeepStale,
}

/// Classify an upstream DNS reply for positive caching vs stale-cache eviction.
/// Authoritative NXDOMAIN, empty NOERROR (NODATA), and zero-TTL NOERROR answers
/// evict any stale record; transient errors (SERVFAIL/REFUSED/truncated) keep it.
pub(super) fn cache_action(b: &[u8]) -> CacheAction {
    let Ok(flags) = u16_at(b, 2) else {
        return CacheAction::KeepStale;
    };
    if flags & 0xfa00 != 0x8000 {
        return CacheAction::KeepStale;
    }
    let rc = rcode(b);
    if rc != 0 && rc != 3 {
        return CacheAction::KeepStale;
    }
    let Ok((_, mut p)) = Question::parse(b) else {
        return CacheAction::KeepStale;
    };
    let Ok(counts) =
        (|| -> io::Result<[u16; 3]> { Ok([u16_at(b, 6)?, u16_at(b, 8)?, u16_at(b, 10)?]) })()
    else {
        return CacheAction::KeepStale;
    };
    let mut min_ttl: Option<u32> = None;
    for (section, count) in counts.into_iter().enumerate() {
        for _ in 0..count {
            let Ok((_, end)) = name(b, p) else {
                return CacheAction::KeepStale;
            };
            let Ok(kind) = u16_at(b, end) else {
                return CacheAction::KeepStale;
            };
            let Some(ttl_bytes) = b.get(end + 4..end + 8) else {
                return CacheAction::KeepStale;
            };
            let ttl = u32::from_be_bytes(ttl_bytes.try_into().unwrap());
            let Ok(len) = u16_at(b, end + 8) else {
                return CacheAction::KeepStale;
            };
            p = end + 10 + usize::from(len);
            if p > b.len() {
                return CacheAction::KeepStale;
            }
            if section == 2 && matches!(kind, 24 | 250) {
                return CacheAction::Evict;
            }
            if kind == 41 {
                // Response-specific options must not be replayed to another client.
                if len != 0 {
                    return CacheAction::Evict;
                }
            } else {
                let bounded = if ttl > i32::MAX as u32 { 0 } else { ttl };
                min_ttl = Some(min_ttl.map_or(bounded, |cur| cur.min(bounded)));
            }
        }
    }
    if p != b.len() {
        return CacheAction::KeepStale;
    }
    if rc == 3 {
        return CacheAction::Evict;
    }
    match min_ttl.filter(|&ttl| ttl > 0) {
        Some(ttl) => CacheAction::Store(ttl),
        None => CacheAction::Evict,
    }
}

/// Decrement non-OPT RR TTLs in a cached wire reply by `elapsed_secs` (clamped >= 1).
pub(super) fn decrement_ttls(b: &mut [u8], elapsed_secs: u32) {
    rewrite_ttls(b, |ttl| ttl.saturating_sub(elapsed_secs).max(1));
}

/// Clamp non-OPT RR TTLs in a serve-stale wire reply to `max_ttl`.
pub(super) fn clamp_ttls(b: &mut [u8], max_ttl: u32) {
    rewrite_ttls(b, |ttl| ttl.min(max_ttl).max(1));
}

fn rewrite_ttls(b: &mut [u8], map: impl Fn(u32) -> u32) {
    let Ok((_, mut p)) = Question::parse(b) else {
        return;
    };
    let Ok(counts) =
        (|| -> io::Result<[u16; 3]> { Ok([u16_at(b, 6)?, u16_at(b, 8)?, u16_at(b, 10)?]) })()
    else {
        return;
    };
    for count in counts {
        for _ in 0..count {
            let Ok((_, end)) = name(b, p) else {
                return;
            };
            let Ok(kind) = u16_at(b, end) else {
                return;
            };
            let Ok(len) = u16_at(b, end + 8) else {
                return;
            };
            let next = end + 10 + usize::from(len);
            if next > b.len() {
                return;
            }
            if kind != 41 {
                if let Ok(raw) = <[u8; 4]>::try_from(&b[end + 4..end + 8]) {
                    let ttl = u32::from_be_bytes(raw);
                    let updated = map(ttl);
                    b[end + 4..end + 8].copy_from_slice(&updated.to_be_bytes());
                }
            }
            p = next;
        }
    }
}
