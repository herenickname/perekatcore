//! Only public Initial keys are used, solely on first-flight LAN datagrams.
use rustls::{
    crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256, quic::Version, server::Acceptor, Side,
};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub struct Flow {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    ports: [u8; 4],
}
pub fn from_ipv4(frame: &[u8]) -> Option<(Flow, &[u8])> {
    if frame.len() < 28 || frame[0] >> 4 != 4 || frame[9] != 17 {
        return None;
    }
    let ip_len = usize::from(frame[0] & 15) * 4;
    let end = usize::from(u16::from_be_bytes(frame[2..4].try_into().ok()?));
    if ip_len < 20 || u16::from_be_bytes(frame[6..8].try_into().ok()?) & 0x3fff != 0 {
        return None;
    }
    let udp = frame.get(ip_len..end)?;
    if udp.len() < 8 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    let data = udp.get(8..udp_len)?;
    Some((
        Flow {
            source: Ipv4Addr::new(frame[12], frame[13], frame[14], frame[15]),
            destination: Ipv4Addr::new(frame[16], frame[17], frame[18], frame[19]),
            ports: udp[..4].try_into().ok()?,
        },
        data,
    ))
}
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    Ordinary,
    Opaque,
    Partial,
    Name(String),
}
const MAX_HELLO: usize = 48 * 1024;
#[derive(Default)]
pub struct Flight {
    dcid: Option<(u32, Vec<u8>)>,
    data: Vec<u8>,
    known: Vec<bool>,
    largest: Option<u64>,
}
fn take<'a>(p: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = p.split_at_checked(n)?;
    *p = tail;
    Some(head)
}
fn varint(p: &mut &[u8]) -> Option<u64> {
    let n = 1usize << (*p.first()? >> 6);
    let b = take(p, n)?;
    Some(
        b[1..]
            .iter()
            .fold(u64::from(b[0] & 0x3f), |x, v| (x << 8) | u64::from(*v)),
    )
}
fn count(p: &mut &[u8]) -> Option<usize> {
    usize::try_from(varint(p)?).ok()
}
fn cid<'a>(p: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = usize::from(take(p, 1)?[0]);
    if n > 20 {
        return None;
    }
    take(p, n)
}
fn packet_number(encoded: &[u8], expected: u64) -> u64 {
    let window = 1u64 << (encoded.len() * 8);
    let truncated = encoded.iter().fold(0, |n, v| (n << 8) | u64::from(*v));
    let candidate = (expected & !(window - 1)) | truncated;
    if candidate + window / 2 <= expected && candidate + window < 1 << 62 {
        candidate + window
    } else if candidate > expected + window / 2 && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

impl Flight {
    fn fragments(&mut self, mut plain: &[u8]) -> Option<()> {
        while !plain.is_empty() {
            match varint(&mut plain)? {
                0 | 1 => {}
                // ACK fields can precede a retransmitted client Initial.
                typ @ (2 | 3) => {
                    varint(&mut plain)?;
                    varint(&mut plain)?;
                    let ranges = count(&mut plain)?;
                    varint(&mut plain)?;
                    if ranges > 256 {
                        return None;
                    }
                    for _ in 0..ranges {
                        varint(&mut plain)?;
                        varint(&mut plain)?;
                    }
                    if typ == 3 {
                        for _ in 0..3 {
                            varint(&mut plain)?;
                        }
                    }
                }
                6 => {
                    let offset = count(&mut plain)?;
                    let len = count(&mut plain)?;
                    let end = offset.checked_add(len)?;
                    if end > MAX_HELLO {
                        return None;
                    }
                    let bytes = take(&mut plain, len)?;
                    if end > self.data.len() {
                        self.data.resize(end, 0);
                        self.known.resize(end, false);
                    }
                    for (i, &b) in (offset..end).zip(bytes) {
                        if self.known[i] && self.data[i] != b {
                            return None;
                        }
                        self.known[i] = true;
                        self.data[i] = b;
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }
    fn hello(&self) -> Option<Found> {
        let prefix = self
            .known
            .iter()
            .position(|v| !v)
            .unwrap_or(self.data.len());
        if prefix < 4 {
            return Some(Found::Partial);
        }
        let length = 4 + usize::from_be_bytes({
            let mut n = [0; std::mem::size_of::<usize>()];
            let end = n.len();
            n[end - 3..].copy_from_slice(&self.data[1..4]);
            n
        });
        if self.data[0] != 1 || length > MAX_HELLO {
            return None;
        }
        if prefix < length {
            return Some(Found::Partial);
        }
        // The QUIC CRYPTO stream carries TLS handshake messages without a
        // record header. Wrap complete bytes locally for rustls' ClientHello parser.
        let mut a = Acceptor::default();
        for piece in self.data[..length].chunks(16 * 1024) {
            let mut record = vec![22, 3, 3];
            record.extend_from_slice(&(piece.len() as u16).to_be_bytes());
            record.extend_from_slice(piece);
            let mut input = record.as_slice();
            while !input.is_empty() {
                if a.read_tls(&mut input).ok()? == 0 {
                    return None;
                }
                if let Some(hello) = a.accept().ok()? {
                    return Some(
                        hello
                            .client_hello()
                            .server_name()
                            .map_or(Found::Opaque, |n| Found::Name(n.to_owned())),
                    );
                }
            }
        }
        None
    }
    fn initial(
        &mut self,
        wire: &[u8],
        version: Version,
        num: u32,
        dcid: &[u8],
        p: &mut &[u8],
    ) -> Option<(usize, Found)> {
        if let Some((v, id)) = &self.dcid {
            if *v != num || id != dcid {
                return None;
            }
        } else {
            self.dcid = Some((num, dcid.to_vec()));
        }
        let t = count(p)?;
        take(p, t)?;
        let length = count(p)?;
        let pn_offset = wire.len() - p.len();
        let mut pkt = wire.get(..pn_offset.checked_add(length)?)?.to_vec();
        let keys = TLS13_AES_128_GCM_SHA256
            .tls13()?
            .quic_suite()?
            .keys(dcid, Side::Server, version)
            .remote;
        let sample = <[u8; 16]>::try_from(pkt.get(pn_offset + 4..pn_offset + 20)?).ok()?;
        let (start, end) = pkt.split_at_mut(pn_offset);
        keys.header
            .decrypt_in_place(&sample, &mut start[0], end.get_mut(..4)?)
            .ok()?;
        if start[0] & 0x0c != 0 {
            return None;
        }
        let size = usize::from(start[0] & 3) + 1;
        let pn = packet_number(&end[..size], self.largest.map_or(0, |v| v + 1));
        let (header, encrypted) = pkt.split_at_mut(pn_offset + size);
        let plaintext = keys.packet.decrypt_in_place(pn, header, encrypted).ok()?;
        self.largest = Some(self.largest.map_or(pn, |v| v.max(pn)));
        self.fragments(plaintext)?;
        Some((pn_offset + length, self.hello()?))
    }
    pub fn inspect(&mut self, mut wire: &[u8]) -> Found {
        if wire.len() < 5 || wire[0] & 0xc0 != 0xc0 {
            return Found::Ordinary;
        }
        let mut found = Found::Opaque;
        for _ in 0..4 {
            if wire.len() < 7 || wire[0] & 0xc0 != 0xc0 {
                break;
            }
            let num = u32::from_be_bytes(wire[1..5].try_into().unwrap());
            let mut p = &wire[5..];
            let (Some(d), Some(_scid)) = (cid(&mut p), cid(&mut p)) else {
                return if matches!(num, 1 | 0x6b3343cf) {
                    Found::Opaque
                } else {
                    Found::Ordinary
                };
            };
            let flag = (wire[0] >> 4) & 3;
            let version = match (num, flag) {
                (1, 0) => Version::V1,
                (0x6b3343cf, 1) => Version::V2,
                _ => {
                    return if self.dcid.is_some() {
                        found
                    } else if matches!(num, 1 | 0x6b3343cf) || wire.len() >= 1200 {
                        Found::Opaque
                    } else {
                        Found::Ordinary
                    }
                }
            };
            let Some((used, result)) = self.initial(wire, version, num, d, &mut p) else {
                return Found::Opaque;
            };
            if result != Found::Partial {
                return result;
            }
            found = result;
            wire = &wire[used..];
            if wire.is_empty() {
                break;
            }
        }
        found
    }
}
