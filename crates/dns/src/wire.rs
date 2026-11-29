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
}
fn records(b: &[u8], mut p: usize) -> io::Result<Records> {
    let mut opt = None;
    let mut signed = false;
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
            if kind == 41 {
                if section != 2 || owner != [0] || opt.is_some() {
                    return Err(bad());
                }
                let ttl = u32::from_be_bytes(b[end + 4..end + 8].try_into().map_err(|_| bad())?);
                opt = Some((class.max(512), ttl));
            }
            if section == 2 && (kind == 250 || kind == 24) {
                signed = true;
            }
        }
    }
    if p != b.len() {
        return Err(bad());
    }
    Ok(Records { opt, signed })
}

pub(crate) struct Query {
    pub question: Question,
    pub udp_limit: usize,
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
