//! Lossless VI06 edge codec. Logical bytes after the first IPv4 header stay in place.
use crate::{arq, compact::Address, fec, fec_budget};
pub const SAVED: usize = 6;
pub const ACK: u8 = 23;
pub const POS: usize = 116;
pub const OFFER: &[u8; 4] = b"VI06";
pub const ACK_OFFER: &[u8; 4] = b"VA06";
pub fn advertised(p: &[u8]) -> bool {
    p.get(POS..POS + 4) == Some(OFFER) && p.get(POS + 4..POS + 8) == Some(ACK_OFFER)
}
pub fn advertise(p: &mut [u8]) {
    p[POS..POS + 4].copy_from_slice(OFFER);
    p[POS + 4..POS + 8].copy_from_slice(ACK_OFFER);
}
const FIRST: u8 = 0xb0;
const TYPES: u8 = 42;
const MARKED_ARQ: u8 = 21;
const SHORT: usize = 20 - SAVED;
pub fn tagged(t: u8) -> bool {
    (FIRST..FIRST + TYPES).contains(&t)
}
fn tuple(addr: Address) -> (usize, usize) {
    if addr.source {
        (12, 16)
    } else {
        (16, 12)
    }
}
fn frag_code(flags: u8) -> Option<u8> {
    match flags {
        0 => Some(0),
        0x40 => Some(1),
        _ => None,
    }
}
fn header(p: &[u8], addr: Address) -> Option<[u8; SHORT]> {
    if !(20..=usize::from(u16::MAX)).contains(&p.len()) {
        return None;
    }
    let mut out = [0; SHORT];
    match p[0] {
        t @ (0x45 | fec_budget::MARKED_IP | arq::DATA | MARKED_ARQ) => {
            let (vip, peer) = tuple(addr);
            if p[vip..vip + 4] != addr.vip {
                return None;
            }
            out[10..14].copy_from_slice(&p[peer..peer + 4]);
            if t == 0x45 || t == fec_budget::MARKED_IP {
                if usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len() {
                    return None;
                }
                out[0] = FIRST + u8::from(t == fec_budget::MARKED_IP);
                out[1] = p[1];
                out[2..10].copy_from_slice(&p[4..12]); // Includes every checksum and fragment bit.
            } else {
                if p[2..4] == [0, 0] || p[7] != 0 || p[9] != 6 {
                    return None;
                }
                out[0] = FIRST + 2 + 2 * u8::from(t == MARKED_ARQ) + frag_code(p[6])?;
                out[1..6].copy_from_slice(&p[1..6]);
                out[6..10].copy_from_slice(&p[8..12]);
            }
        }
        t @ (fec::PARITY | fec::ARQ_PARITY | fec::PARITY_Q | fec::ARQ_PARITY_Q) => {
            let q = matches!(t, fec::PARITY_Q | fec::ARQ_PARITY_Q);
            let lane = matches!(t, fec::ARQ_PARITY | fec::ARQ_PARITY_Q);
            if p[7] != 0 || p[9] != if q { fec::weighted_header(15, 6) } else { 0 } {
                return None;
            }
            out[0] = if q {
                FIRST
                    + 10
                    + 16 * u8::from(lane)
                    + (0u8..16).find(|&c| fec::weighted_header(c, 0x40) == p[6])?
            } else {
                FIRST + 6 + 2 * u8::from(lane) + frag_code(p[6])?
            };
            out[1..6].copy_from_slice(&p[1..6]);
            out[6] = p[8];
            out[7..9].copy_from_slice(&p[10..12]);
            let mut bits = 0u64;
            let mut previous = 1024;
            for field in p[12..20].chunks_exact(2) {
                let d = u16::from_be_bytes([field[0], field[1]]);
                if d <= u16::from(q) || d >= previous {
                    return None;
                }
                bits = (bits << 10) | u64::from(d);
                previous = d;
            }
            out[9..].copy_from_slice(&bits.to_be_bytes()[3..]);
        }
        _ => return None,
    }
    Some(out)
}
pub fn encode(p: &[u8], addr: Address, out: &mut [u8]) -> Option<usize> {
    let head = header(p, addr)?;
    let dst = out.get_mut(..p.len() - SAVED)?;
    dst[..SHORT].copy_from_slice(&head);
    dst[SHORT..].copy_from_slice(&p[20..]);
    Some(dst.len())
}
pub struct InPlace<'a> {
    data: &'a mut [u8],
    saved: [u8; SHORT],
}
impl<'a> InPlace<'a> {
    pub fn new(data: &'a mut [u8], addr: Address) -> Option<Self> {
        let saved = data.get(SAVED..20)?.try_into().ok()?;
        if data[0] == 0x45 {
            let (vip, _) = tuple(addr);
            if usize::from(u16::from_be_bytes([data[2], data[3]])) != data.len()
                || data[vip..vip + 4] != addr.vip
            {
                return None;
            }
            if !addr.source {
                data.copy_within(12..16, 16);
            }
            // The body and, for a source VIP, the other address are in place.
            data.copy_within(4..12, SAVED + 2);
            data[SAVED] = FIRST;
            data[SAVED + 1] = data[1];
        } else {
            let head = header(data, addr)?;
            data[SAVED..20].copy_from_slice(&head);
        }
        Some(Self { data, saved })
    }
    pub fn payload(&self) -> &[u8] {
        &self.data[SAVED..]
    }
}
impl Drop for InPlace<'_> {
    fn drop(&mut self) {
        self.data[SAVED..20].copy_from_slice(&self.saved)
    }
}
pub fn decode_headroom(buf: &mut [u8], n: usize, addr: Address) -> Option<usize> {
    let logical = n.checked_add(SAVED)?;
    if n < SHORT || logical > usize::from(u16::MAX) || logical > buf.len() {
        return None;
    }
    if buf[SAVED] == FIRST {
        buf[1] = buf[SAVED + 1];
        buf.copy_within(SAVED + 2..SAVED + 10, 4);
        if addr.source {
            buf[12..16].copy_from_slice(&addr.vip);
        } else {
            buf.copy_within(16..20, 12);
            buf[16..20].copy_from_slice(&addr.vip);
        }
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&(logical as u16).to_be_bytes());
        return Some(logical);
    }
    let i = buf[SAVED].checked_sub(FIRST)?;
    if i >= TYPES {
        return None;
    }
    let head = &buf[SAVED..20];
    let mut out = [0; 20];
    if i < 6 {
        let (vip, peer) = tuple(addr);
        out[vip..vip + 4].copy_from_slice(&addr.vip);
        out[peer..peer + 4].copy_from_slice(&head[10..14]);
        if i < 2 {
            out[0] = if i == 0 { 0x45 } else { fec_budget::MARKED_IP };
            out[1] = head[1];
            out[2..4].copy_from_slice(&(logical as u16).to_be_bytes());
            out[4..12].copy_from_slice(&head[2..10]);
        } else {
            if head[2..4] == [0, 0] || head[7] != 6 {
                return None;
            }
            out[0] = if i < 4 { arq::DATA } else { MARKED_ARQ };
            out[1..6].copy_from_slice(&head[1..6]);
            out[6] = (i & 1) * 0x40;
            out[8..12].copy_from_slice(&head[6..10]);
        }
    } else {
        let q = i >= 10;
        if q {
            out[0] = if i < 26 {
                fec::PARITY_Q
            } else {
                fec::ARQ_PARITY_Q
            };
            out[6] = fec::weighted_header((i - 10) % 16, 0x40);
            out[9] = fec::weighted_header(15, 6);
        } else {
            out[0] = if i < 8 { fec::PARITY } else { fec::ARQ_PARITY };
            out[6] = (i & 1) * 0x40;
        }
        out[1..6].copy_from_slice(&head[1..6]);
        out[8] = head[6];
        out[10..12].copy_from_slice(&head[7..9]);
        let mut w = [0; 8];
        w[3..].copy_from_slice(&head[9..]);
        let bits = u64::from_be_bytes(w);
        let mut previous = 1024;
        for (j, field) in out[12..20].chunks_exact_mut(2).enumerate() {
            let d = ((bits >> (30 - 10 * j)) & 1023) as u16;
            if d <= u16::from(q) || d >= previous {
                return None;
            }
            field.copy_from_slice(&d.to_be_bytes());
            previous = d;
        }
    }
    buf[..20].copy_from_slice(&out);
    Some(logical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compact;
    use perekat_path_policy::PathKey;
    use perekat_secure_link::{ClientHandshake, Identity, ServerHandshake, Session};
    use std::collections::BTreeSet;
    use std::time::Instant;
    fn addr(source: bool) -> Address {
        Address {
            vip: [10, 178, 3, 9],
            source,
        }
    }
    fn scope(epoch: u64) -> fec::Scope {
        fec::Scope {
            key: PathKey {
                id: 0,
                generation: 1,
                epoch,
            },
            peer: ([192, 0, 2, 9], 42202).into(),
        }
    }
    fn pair() -> (Session, Session) {
        let (a, b) = (
            Identity::from_secret([7; 32]).unwrap(),
            Identity::from_secret([9; 32]).unwrap(),
        );
        let (mut client, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let mut server = ServerHandshake::new(&b, a.public_key()).unwrap();
        let reply = server.accept(&hello).unwrap();
        let (tx, f) = client.finish(&reply).unwrap();
        (tx, server.confirm(&f).unwrap().unwrap())
    }
    fn ipv4(n: usize, ad: Address, df: bool, i: u8) -> Vec<u8> {
        let mut p: Vec<_> = (0..n)
            .map(|j| ((103 * j + 17 * i as usize) % 251) as u8)
            .collect();
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(n as u16).to_be_bytes());
        p[6..8].copy_from_slice(&[u8::from(df) * 64, 0]);
        p[9] = 6;
        p[12..20].copy_from_slice(if ad.source {
            &[10, 178, 3, 9, 203, 0, 113, 23]
        } else {
            &[203, 0, 113, 23, 10, 178, 3, 9]
        });
        p[20..24].copy_from_slice(&[1, 99, 2, 5]);
        p[32] = 0x50;
        p[33] = 0x18;
        p
    }
    fn roundtrip(data: &[u8], ad: Address, tx: &mut Session, rx: &mut Session, outer: usize) -> u8 {
        let mut compact = vec![0; data.len() - SAVED];
        assert_eq!(encode(data, ad, &mut compact), Some(data.len() - SAVED));
        let mut original = data.to_vec();
        let ptr = original.as_ptr() as usize;
        let mut wire = vec![0; compact.len() + perekat_secure_link::DATA_OVERHEAD];
        {
            let g = InPlace::new(&mut original, ad).unwrap();
            assert_eq!(g.payload(), compact);
            assert_eq!(g.payload().as_ptr() as usize + SHORT, ptr + 20);
            assert_eq!(tx.seal(g.payload(), &mut wire).unwrap(), wire.len());
        }
        assert_eq!(wire.len() + 28, outer);
        assert_eq!(original, data);
        let mut room = vec![0; wire.len() + SAVED];
        let n = rx.open(&wire, &mut room[SAVED..]).unwrap();
        assert_eq!(n, compact.len());
        assert_eq!(decode_headroom(&mut room, n, ad), Some(data.len()));
        assert_eq!(&room[..data.len()], data);
        compact[0]
    }
    #[test]
    fn all_42_codes_roundtrip_every_admitted_equation_with_full_noise_tag() {
        let mut tags = BTreeSet::new();
        let t = Instant::now();
        let sc = scope(1);
        let (mut tx, mut rx) = pair();
        for outer in [1280, 1492, 1500] {
            for src in [true, false] {
                let ad = addr(src);
                let n = outer - 42;
                for is_arq in [false, true] {
                    for mask in 0..16u8 {
                        let mut f = if is_arq {
                            fec::Tx::new_arq(n)
                        } else {
                            fec::Tx::new(n)
                        };
                        let mut p = vec![0; n];
                        let mut q = p.clone();
                        for j in 0..4u8 {
                            let mut original = ipv4(n, ad, mask & (1 << j) != 0, j);
                            if is_arq {
                                arq::encode(
                                    &mut original,
                                    arq::Stamp {
                                        lane: 0xfffe,
                                        ordinal: 65532 + u16::from(j),
                                    },
                                );
                            }
                            tags.insert(roundtrip(&original, ad, &mut tx, &mut rx, outer));
                            let mut marked = original.clone();
                            marked[0] = if is_arq {
                                MARKED_ARQ
                            } else {
                                fec_budget::MARKED_IP
                            };
                            tags.insert(roundtrip(&marked, ad, &mut tx, &mut rx, outer));
                            let found = f.push_dual(
                                sc,
                                3 + u32::from(j) * 17,
                                &original,
                                t,
                                60,
                                &mut p,
                                Some(&mut q),
                            );
                            if j == 3 {
                                assert_eq!(found, Some((n, true)));
                            }
                        }
                        tags.insert(roundtrip(&p, ad, &mut tx, &mut rx, outer));
                        tags.insert(roundtrip(&q, ad, &mut tx, &mut rx, outer));
                    }
                }
            }
        }
        assert_eq!(tags, (FIRST..FIRST + TYPES).collect());
        for x in 0u8..=255 {
            assert_eq!(tagged(x), tags.contains(&x));
            if tagged(x) {
                assert!(!compact::tagged(x));
                assert!(!compact::can_encode(x));
                assert!(x > ACK);
            }
        }
    }
    #[test]
    fn ordinary_raw_protocol_checksum_fragment_and_acl_fields_are_not_normalized() {
        let (mut tx, mut rx) = pair();
        for src in [true, false] {
            let ad = addr(src);
            for proto in [1, 4, 6, 17, 41, 47, 50, 132, 255] {
                for frag in [0, 0x4000, 0x2001, 0xffff] {
                    let mut p = ipv4(1458, ad, false, 6);
                    p[6..8].copy_from_slice(&u16::to_be_bytes(frag));
                    p[9] = proto;
                    p[10..12].copy_from_slice(&[0xac, 0x3b]);
                    roundtrip(&p, ad, &mut tx, &mut rx, 1500);
                    let wrong = Address {
                        vip: [10, 178, 3, 8],
                        ..ad
                    };
                    assert!(encode(&p, wrong, &mut vec![0; 1452]).is_none());
                }
            }
        }
    }
    #[test]
    fn malformed_or_unknown_tags_distances_flags_and_lengths_are_rejected() {
        let ad = addr(true);
        let mut buf = vec![0; 1460];
        let mut ip = ipv4(1458, ad, false, 0);
        for tag in [0x01, 0x45, 0xa0, FIRST - 1, FIRST + TYPES, 0xff] {
            buf[SAVED] = tag;
            assert_eq!(decode_headroom(&mut buf, 1452, ad), None);
        }
        buf[SAVED] = FIRST + 10;
        assert_eq!(decode_headroom(&mut buf, 1452, ad), None);
        assert_eq!(decode_headroom(&mut buf, usize::MAX, ad), None);
        ip[3] ^= 1;
        assert_eq!(encode(&ip, ad, &mut buf), None);
        ip[0] = arq::DATA;
        ip[7] = 1;
        assert_eq!(encode(&ip, ad, &mut buf), None);
        ip[0] = fec::PARITY;
        ip[7] = 0;
        ip[9] = 0;
        ip[12..20].copy_from_slice(&[4, 0, 3, 20, 0, 3, 0, 1]);
        assert_eq!(encode(&ip, ad, &mut buf), None);
        ip[12] = 3;
        ip[13] = 255;
        assert_eq!(encode(&ip, ad, &mut buf), Some(1452));
        ip[6] = 1;
        assert_eq!(encode(&ip, ad, &mut buf), None);
    }
    #[test]
    fn va06_needs_its_own_pending_size_epoch_and_vip_and_never_revives_on_reorder() {
        let t = Instant::now();
        let sc = scope(1);
        let mut a = compact::Agreement::default();
        let mut p = [0; 1452];
        a.write(&mut p, sc, t, addr(true).vip);
        advertise(&mut p);
        a.sent_offer(sc, [7; 16], 1452, t, false);
        assert!(!a.accept_typed(sc, 1, [7; 16], 1452, t, true));
        a.sent_offer(sc, [8; 16], 1452, t, true);
        assert!(!a.accept_typed(scope(2), 2, [8; 16], 1452, t, true));
        assert!(!a.accept_typed(sc, 2, [8; 16], 1232, t, true));
        assert!(a.accept_typed(sc, 2, [8; 16], 1452, t, true));
        assert!(a.tx_six(sc, 1452, t));
        assert!(!a.tx_six(sc, 1453, t));
        assert!(!a.rx_six(sc, 1452, t));
        assert!(a.observe(&p, sc, 3, t, addr(true).vip));
        a.answered_six(sc, 1452, t);
        assert!(a.rx_six(sc, 1452, t));
        assert!(!a.rx_six(scope(2), 1452, t));
        a.sent_offer(sc, [9; 16], 1452, t, true);
        p[POS + 4..POS + 8].copy_from_slice(b"VA99");
        assert!(a.observe(&p, sc, 8, t, addr(true).vip));
        assert!(!a.six_offered(sc, t));
        assert!(!a.tx_six(sc, 1452, t));
        assert!(!a.rx_six(sc, 1452, t));
        assert!(!a.accept_typed(sc, 7, [9; 16], 1452, t, true));
        assert!(!a.accept_typed(sc, 9, [9; 16], 1452, t, true));
        advertise(&mut p);
        assert!(!a.observe(&p, sc, 6, t, addr(true).vip));
        p[compact::CAP_POS + 4] ^= 1;
        assert!(!a.observe(&p, sc, 11, t, addr(true).vip));
    }
}
