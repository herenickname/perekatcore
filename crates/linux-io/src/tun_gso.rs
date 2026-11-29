//! Parser for an owned Linux TUN record with the 10-byte native-endian legacy
//! virtio_net_hdr. Only Internet partial checksums and TCPv4 segmentation are negotiated.
use std::{
    fs::File,
    io::{self, Read},
};
pub(super) const VNET: usize = 10;
// Linux BIG TCP may represent more than 65,535 bytes using IPv4 tot_len=0.
// Keep a sentinel so an unexpectedly oversized kernel read can never be forwarded truncated.
const MAX_RECORD: usize = 512 * 1024;
#[derive(Clone, Copy, Default, Debug)]
pub struct TunGsoStats {
    pub read_calls: u64,
    pub records: u64,
    pub aggregates: u64,
    pub segments: u64,
    pub ordinary: u64,
    pub ignored_ipv6: u64,
    pub partial_completed: u64,
    pub partial_noncanonical: u64,
    pub rejected: u64,
}
#[derive(Clone, Copy)]
enum Mode {
    Plain {
        partial: Option<(usize, usize)>,
    },
    Tcp {
        header: usize,
        ihl: usize,
        mss: usize,
        cursor: usize,
        index: u16,
        pseudo: u64,
    },
}
pub(super) struct Reader {
    raw: Vec<u8>,
    size: usize,
    mode: Option<Mode>,
    pub(super) stats: TunGsoStats,
}
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn be16(p: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([p[i], p[i + 1]])
}
fn native(p: &[u8], i: usize) -> usize {
    u16::from_ne_bytes([p[i], p[i + 1]]) as usize
}
pub(super) fn sum(bytes: &[u8], mut n: u64) -> u64 {
    let mut words = bytes.chunks_exact(4);
    for p in &mut words {
        n += u64::from(u32::from_be_bytes([p[0], p[1], p[2], p[3]]));
    }
    let mut tail = words.remainder();
    if tail.len() >= 2 {
        n += u64::from(be16(tail, 0));
        tail = &tail[2..];
    }
    if let Some(&last) = tail.first() {
        n += u64::from(last) << 8;
    }
    n
}
pub(super) fn fold(mut n: u64) -> u16 {
    while n >> 16 != 0 {
        n = (n & 0xffff) + (n >> 16);
    }
    !(n as u16)
}
fn parse(record: &[u8]) -> io::Result<Mode> {
    if record.len() < VNET + 20 || record.len() > VNET + MAX_RECORD {
        return Err(invalid("invalid TUN offload record length"));
    }
    let p = &record[VNET..];
    let flags = record[0];
    let gso = record[1];
    let hint = native(record, 2);
    let mss = native(record, 4);
    let start = native(record, 6);
    let at = start + native(record, 8);
    let ihl = usize::from(p[0] & 15) * 4;
    if p[0] >> 4 != 4 || ihl < 20 || ihl > p.len() || flags > 2 || hint > p.len() {
        return Err(invalid("invalid TUN IPv4 or virtio header"));
    }
    let total = usize::from(be16(p, 2));
    if total != p.len() && !(gso == 1 && total == 0 && p.len() > usize::from(u16::MAX)) {
        return Err(invalid("inconsistent IPv4 length"));
    }
    let fragment = be16(p, 6) & !0x4000 != 0;
    if gso == 0 {
        if mss != 0 {
            return Err(invalid("GSO size on ordinary TUN packet"));
        }
        let partial = if flags == 1 {
            // Virtio supplies offsets into the entire IP packet. For example an
            // IPIP packet can request the checksum of its inner UDP datagram.
            // The IP envelope is already validated. Keep its header intact.
            if start < ihl || at + 2 > p.len() {
                return Err(invalid("partial checksum outside IPv4 payload"));
            }
            Some((start, at))
        } else {
            None
        };
        return Ok(Mode::Plain { partial });
    }
    if gso != 1
        || flags != 1
        || mss == 0
        || p[9] != 6
        || fragment
        || start != ihl
        || at != ihl + 16
        || p.len() < ihl + 20
    {
        return Err(invalid("unsupported or malformed TCPv4 GSO record"));
    }
    let th = usize::from(p[ihl + 12] >> 4) * 4;
    let header = ihl + th;
    if th < 20 || header >= p.len() || p[ihl + 13] & 0x06 != 0 {
        return Err(invalid("invalid TSO TCP flags or headers"));
    }
    Ok(Mode::Tcp {
        ihl,
        header,
        mss,
        cursor: 0,
        index: 0,
        pseudo: sum(&p[12..20], 6),
    })
}
impl Reader {
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn new() -> Self {
        Self {
            raw: vec![0; VNET + MAX_RECORD + 1],
            size: 0,
            mode: None,
            stats: Default::default(),
        }
    }
    pub(super) fn pending(&self) -> bool {
        self.mode.is_some()
    }
    fn start(&mut self, n: usize) -> io::Result<()> {
        self.mode = None;
        self.size = n;
        self.stats.records += 1;
        match parse(&self.raw[..n]) {
            Ok(mode) => {
                if matches!(mode, Mode::Tcp { .. }) {
                    self.stats.aggregates += 1;
                }
                self.mode = Some(mode);
                Ok(())
            }
            Err(e) => {
                self.stats.rejected += 1;
                Err(e)
            }
        }
    }
    pub(super) fn read(&mut self, file: &File, dst: &mut [u8], mtu: u16) -> io::Result<usize> {
        loop {
            if let Some(n) = self.read_once(file, dst, mtu, mtu)? {
                return Ok(n);
            }
        }
    }
    pub(super) fn read_once(
        &mut self,
        mut file: &File,
        dst: &mut [u8],
        mtu: u16,
        plain_limit: u16,
    ) -> io::Result<Option<usize>> {
        if dst.len() < usize::from(mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "short TUN destination",
            ));
        }
        if !self.pending() {
            self.stats.read_calls += 1;
            let n = file.read(&mut self.raw)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if n >= VNET + 40 && self.raw[VNET] >> 4 == 6 {
                // The IPv4 tunnel may still see Linux link-local IPv6 discovery.
                self.stats.records += 1;
                self.stats.ignored_ipv6 += 1;
                return Ok(None);
            }
            self.start(n)?;
        }
        let limit = if matches!(self.mode, Some(Mode::Plain { .. })) {
            plain_limit
        } else {
            mtu
        };
        self.next(dst, limit).map(Some)
    }
    fn next(&mut self, dst: &mut [u8], mtu: u16) -> io::Result<usize> {
        let Some(mode) = self.mode else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let p = &self.raw[VNET..self.size];
        let mtu = usize::from(mtu);
        match mode {
            Mode::Plain { partial } => {
                if p.len() > mtu {
                    self.mode = None;
                    self.stats.rejected += 1;
                    return Err(invalid("ordinary TUN IP exceeds read limit"));
                }
                if dst.len() < p.len() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let q = &mut dst[..p.len()];
                q.copy_from_slice(p);
                if let Some((start, at)) = partial {
                    // The existing field carries the stack's seed. Complete the
                    // one's-complement Internet checksum over exactly this span.
                    // Use the nonzero representation of zero: the target may
                    // be an encapsulated UDP checksum, where zero disables it.
                    let checksum = fold(sum(&q[start..], 0));
                    let wire = if checksum == 0 { u16::MAX } else { checksum };
                    q[at..at + 2].copy_from_slice(&wire.to_be_bytes());
                    self.stats.partial_completed += 1;
                    let ihl = usize::from(q[0] & 15) * 4;
                    if start != ihl || !matches!((q[9], at - start), (6, 16) | (17, 6)) {
                        self.stats.partial_noncanonical += 1;
                    }
                }
                self.mode = None;
                self.stats.ordinary += 1;
                Ok(p.len())
            }
            Mode::Tcp {
                ihl,
                header,
                mss,
                cursor,
                index,
                pseudo,
            } => {
                if mtu <= header {
                    self.mode = None;
                    self.stats.rejected += 1;
                    return Err(invalid("TCP headers exceed current link MTU"));
                }
                let begin = header + cursor;
                let n = (p.len() - begin).min(mss).min(mtu - header);
                let size = header + n;
                if dst.len() < size {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let q = &mut dst[..size];
                q[..header].copy_from_slice(&p[..header]);
                q[header..].copy_from_slice(&p[begin..begin + n]);
                q[2..4].copy_from_slice(&(size as u16).to_be_bytes());
                q[4..6].copy_from_slice(&be16(p, 4).wrapping_add(index).to_be_bytes());
                q[10..12].fill(0);
                let c = fold(sum(&q[..ihl], 0));
                q[10..12].copy_from_slice(&c.to_be_bytes());
                let seq = u32::from_be_bytes(p[ihl + 4..ihl + 8].try_into().expect("TCP sequence"));
                q[ihl + 4..ihl + 8].copy_from_slice(&seq.wrapping_add(cursor as u32).to_be_bytes());
                let last = begin + n == p.len();
                if !last {
                    q[ihl + 13] &= !0x09;
                } // PSH and FIN are on the last logical segment.
                if cursor != 0 {
                    q[ihl + 13] &= !0x80; // classic CWR is on the first logical segment.
                    if q[ihl + 13] & 0x20 != 0 {
                        let urgent = usize::from(be16(p, ihl + 18)).saturating_sub(cursor);
                        if urgent == 0 {
                            q[ihl + 13] &= !0x20;
                        }
                        q[ihl + 18..ihl + 20].copy_from_slice(&(urgent as u16).to_be_bytes());
                    }
                }
                q[ihl + 16..ihl + 18].fill(0);
                let tcp = fold(sum(&q[ihl..], pseudo + (size - ihl) as u64));
                q[ihl + 16..ihl + 18].copy_from_slice(&tcp.to_be_bytes());
                self.stats.segments += 1;
                self.mode = (!last).then_some(Mode::Tcp {
                    ihl,
                    header,
                    mss,
                    cursor: cursor + n,
                    index: index.wrapping_add(1),
                    pseudo,
                });
                Ok(size)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ref_checksum(p: &[u8]) -> u16 {
        let mut sum = 0u32;
        for w in p.chunks(2) {
            sum += u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    fn pseudo(ip: &[u8], length: usize) -> Vec<u8> {
        let mut x = ip[12..20].to_vec();
        x.extend_from_slice(&[0, ip[9]]);
        x.extend_from_slice(&(length as u16).to_be_bytes());
        x
    }
    fn frame(body: usize, mss: u16) -> Vec<u8> {
        let ihl = 24;
        let th = 32;
        let mut f = vec![0; VNET + ihl + th + body];
        f[0] = 1;
        f[1] = 1;
        f[2..4].copy_from_slice(&((ihl + th + 3) as u16).to_ne_bytes());
        f[4..6].copy_from_slice(&mss.to_ne_bytes());
        f[6..8].copy_from_slice(&(ihl as u16).to_ne_bytes());
        f[8..10].copy_from_slice(&16u16.to_ne_bytes());
        let p = &mut f[VNET..];
        p[0] = 0x46;
        if p.len() <= 65535 {
            let size = p.len() as u16;
            p[2..4].copy_from_slice(&size.to_be_bytes());
        }
        p[4..6].copy_from_slice(&65534u16.to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 6;
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[20..24].copy_from_slice(&[1, 1, 0, 0]);
        p[ihl..ihl + 4].copy_from_slice(&[0, 80, 0x10, 1]);
        p[ihl + 4..ihl + 8].copy_from_slice(&(u32::MAX - 800).to_be_bytes());
        p[ihl + 12] = 0x80;
        p[ihl + 13] = 0xf9;
        p[ihl + 18..ihl + 20].copy_from_slice(&1473u16.to_be_bytes());
        p[ihl + 20..ihl + 32].copy_from_slice(&[1, 1, 8, 10, 0, 1, 2, 3, 4, 5, 6, 7]);
        for (i, b) in p[ihl + th..].iter_mut().enumerate() {
            *b = ((i * 41 + 19) % 251) as u8;
        }
        f
    }
    fn reset(r: &mut Reader, f: &[u8]) -> io::Result<()> {
        r.raw[..f.len()].copy_from_slice(f);
        r.start(f.len())
    }

    #[test]
    fn tcp_options_mss_dynamic_mtu_wrap_flags_and_independent_checksums() {
        let f = frame(3173, 1400);
        let p = &f[VNET..];
        let mut r = Reader::new();
        reset(&mut r, &f).unwrap();
        let mut out = [0; 1500];
        let mut joined = Vec::new();
        assert_eq!(
            r.next(&mut out[..90], 1452).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let mut flags = Vec::new();
        let mut lengths = Vec::new();
        let mut seqs = Vec::new();
        let mut urgent = Vec::new();
        while r.pending() {
            let mtu = if joined.is_empty() { 1452 } else { 1232 };
            let n = r.next(&mut out, mtu).unwrap();
            let q = &out[..n];
            assert!(n <= usize::from(mtu));
            assert_eq!(usize::from(be16(q, 2)), n);
            assert_eq!(ref_checksum(&q[..24]), 0);
            let mut c = pseudo(q, n - 24);
            c.extend_from_slice(&q[24..]);
            assert_eq!(ref_checksum(&c), 0);
            assert_eq!(&q[20..24], &p[20..24]);
            assert_eq!(&q[44..56], &p[44..56]);
            assert_eq!(be16(q, 4), 65534u16.wrapping_add(flags.len() as u16));
            assert_eq!(q[24 + 12], 0x80);
            seqs.push(u32::from_be_bytes(q[28..32].try_into().unwrap()));
            urgent.push(be16(q, 42));
            flags.push(q[37]);
            lengths.push(n - 56);
            joined.extend_from_slice(&q[56..]);
        }
        assert_eq!(joined, p[56..]);
        assert_eq!(lengths, [1396, 1176, 601]);
        assert_eq!(flags, [0xf0, 0x70, 0x59]);
        assert_eq!(urgent, [1473, 77, 0]);
        assert_eq!(seqs, [u32::MAX - 800, 595, 1771]);
        assert_eq!(r.stats.segments, 3);
    }

    #[test]
    fn big_tcp_uses_zero_host_totlen_and_never_emits_big_datagram() {
        let f = frame(128 * 1024 + 9, 1431);
        let mut r = Reader::new();
        reset(&mut r, &f).unwrap();
        let mut out = [0; 1500];
        let mut restored = Vec::new();
        while r.pending() {
            let n = r.next(&mut out, 1500).unwrap();
            assert!(n <= 1487);
            assert_eq!(be16(&out, 2) as usize, n);
            restored.extend_from_slice(&out[56..n]);
        }
        assert_eq!(restored, f[VNET + 56..]);
        assert!(r.stats.segments > 32);
        let f = frame(65535 - 56, 1);
        reset(&mut r, &f).unwrap();
        for _ in 0..32 {
            assert_eq!(r.next(&mut out, 1500).unwrap(), 57);
        }
        assert!(r.pending());
    }
    fn udp(payload: &[u8]) -> Vec<u8> {
        let len = 28 + payload.len();
        let mut f = vec![0; VNET + len];
        f[0] = 1;
        f[6..8].copy_from_slice(&20u16.to_ne_bytes());
        f[8..10].copy_from_slice(&6u16.to_ne_bytes());
        let p = &mut f[VNET..];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[9] = 17;
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[20..24].copy_from_slice(&[0, 80, 0, 21]);
        p[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let seed = !ref_checksum(&pseudo(p, len - 20));
        p[26..28].copy_from_slice(&seed.to_be_bytes());
        f
    }
    #[test]
    fn handles_partial_udp_odd_even_zero_result_and_tcp_seeds() {
        let mut r = Reader::new();
        let mut out = [0; 1500];
        for payload in [vec![], vec![77], vec![3, 4, 5], vec![7, 7]] {
            let f = udp(&payload);
            reset(&mut r, &f).unwrap();
            let n = r.next(&mut out, 1500).unwrap();
            let mut sum = pseudo(&out, n - 20);
            sum.extend_from_slice(&out[20..n]);
            assert_eq!(ref_checksum(&sum), 0);
            assert_eq!(&out[28..n], payload);
        }
        let f = udp(&[0, 0]);
        let word = ref_checksum(&f[VNET + 20..]);
        let f = udp(&word.to_be_bytes());
        reset(&mut r, &f).unwrap();
        r.next(&mut out, 1500).unwrap();
        assert_eq!(be16(&out, 26), 65535);
        let mut f = frame(49, 20);
        f[1] = 0;
        f[4..6].fill(0);
        let l4 = f.len() - VNET - 24;
        let seed = !ref_checksum(&pseudo(&f[VNET..], l4));
        f[VNET + 40..VNET + 42].copy_from_slice(&seed.to_be_bytes());
        reset(&mut r, &f).unwrap();
        let n = r.next(&mut out, 1500).unwrap();
        let mut sum = pseudo(&out, n - 24);
        sum.extend_from_slice(&out[24..n]);
        assert_eq!(ref_checksum(&sum), 0);
        assert_eq!(r.stats.partial_completed, 6);
    }
    #[test]
    fn plain_data_valid_and_fragments_pass_exactly_invalid_metadata_never_leaks_previous_tail() {
        let mut r = Reader::new();
        let mut out = [0; 1500];
        for flags in [0, 2] {
            let mut f = udp(b"transparent");
            f[0] = flags;
            f[VNET + 6] = 0x20;
            reset(&mut r, &f).unwrap();
            let n = r.next(&mut out, 1500).unwrap();
            assert_eq!(&out[..n], &f[VNET..]);
        }
        let good = frame(2000, 128);
        for (pos, new) in [
            (0, 3),
            (1, 3),
            (1, 4),
            (1, 0x81),
            (VNET, 0x44),
            (VNET + 6, 0x20),
            (VNET + 7, 1),
            (VNET + 9, 17),
            (VNET + 24 + 12, 0x10),
            (VNET + 24 + 13, 0x06),
        ] {
            reset(&mut r, &good).unwrap();
            assert!(r.pending());
            let mut invalid = good.clone();
            invalid[pos] = new;
            assert!(reset(&mut r, &invalid).is_err());
            assert!(!r.pending());
        }
        assert!(reset(&mut r, &good[..20]).is_err());
        let mut f = good.clone();
        f[4..6].fill(0);
        assert!(reset(&mut r, &f).is_err());
        let mut f = good.clone();
        f[6..8].copy_from_slice(&25_u16.to_ne_bytes());
        assert!(reset(&mut r, &f).is_err());
        let mut f = udp(b"plain");
        f[8..10].copy_from_slice(&u16::MAX.to_ne_bytes());
        assert!(reset(&mut r, &f).is_err());
        let huge = vec![0; VNET + MAX_RECORD + 1];
        assert!(reset(&mut r, &huge).is_err());
        let short = frame(200, 512);
        reset(&mut r, &short).unwrap();
        assert!(r.next(&mut out, 56).is_err());
        assert!(!r.pending());
    }
    #[test]
    fn inner_udp_in_ipip_is_completed_from_kernel_offsets() {
        // The inner UDP fixture includes a valid pseudo-header seed.
        let inner = udp(b"checksum inside IPv4 in IPv4");
        let inner = &inner[VNET..];
        let mut wire = vec![0; VNET + 20 + inner.len()];
        wire[0] = 1;
        wire[6..8].copy_from_slice(&40u16.to_ne_bytes());
        wire[8..10].copy_from_slice(&6u16.to_ne_bytes());
        let ip = &mut wire[VNET..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + inner.len()) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 4;
        ip[12..20].copy_from_slice(&[10, 4, 0, 1, 10, 4, 0, 2]);
        ip[20..].copy_from_slice(inner);
        let hdr_sum = ref_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&hdr_sum.to_be_bytes());
        let mut r = Reader::new();
        let mut out = [0; 1500];
        reset(&mut r, &wire).unwrap();
        let n = r.next(&mut out, 1500).unwrap();
        let mut checked = pseudo(inner, inner.len() - 20);
        checked.extend_from_slice(&out[40..n]);
        assert_eq!(ref_checksum(&checked), 0);
        assert_eq!(&out[..46], &wire[VNET..VNET + 46]);
        assert_eq!(&out[48..n], &wire[VNET + 48..]);
        assert_eq!(r.stats.partial_noncanonical, 1);
        wire[6..8].copy_from_slice(&19u16.to_ne_bytes());
        assert!(reset(&mut r, &wire).is_err());
        wire[6..8].copy_from_slice(&u16::MAX.to_ne_bytes());
        wire[8..10].copy_from_slice(&u16::MAX.to_ne_bytes());
        assert!(reset(&mut r, &wire).is_err());
    }

    #[test]
    fn completes_generic_internet_checksum_and_preserves_complete_non_tcp_packets() {
        let mut packet = udp(b"odd");
        let ip = &mut packet[VNET..];
        ip[9] = 47; // GRE with a checksum and IPv4 payload.
        let end = ip.len();
        ip[20..end].copy_from_slice(&[0x80, 0, 0x08, 0, 0, 0, 0, 0, 1, 2, 3]);
        packet[8..10].copy_from_slice(&4u16.to_ne_bytes());
        let mut r = Reader::new();
        let mut out = [0; 1500];
        reset(&mut r, &packet).unwrap();
        let n = r.next(&mut out, 1500).unwrap();
        assert_eq!(ref_checksum(&out[20..n]), 0);
        assert_eq!(&out[26..n], &packet[VNET + 26..]);
        assert_eq!(r.stats.partial_noncanonical, 1);
        // The legacy virtio header exposes Internet sums. A software-completed
        // SCTP CRC32c or ICMP checksum arrives without NEEDS_CSUM.
        packet[0] = 0;
        for outer_protocol in [1, 47, 132] {
            packet[VNET + 9] = outer_protocol;
            reset(&mut r, &packet).unwrap();
            let n = r.next(&mut out, 1500).unwrap();
            assert_eq!(&out[..n], &packet[VNET..]);
        }
    }

    #[test]
    fn one_physical_read_survives_a_32_packet_fairness_boundary() {
        use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
        let (a, b) = UnixDatagram::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        let f = frame(180, 4);
        a.send(&f).unwrap();
        let fd = File::from(OwnedFd::from(b));
        let mut r = Reader::new();
        let mut out = [0; 1500];
        for _ in 0..32 {
            assert_eq!(r.read(&fd, &mut out, 1500).unwrap(), 60);
        }
        assert!(r.pending());
        assert_eq!(r.stats.read_calls, 1);
        for _ in 32..45 {
            assert_eq!(r.read(&fd, &mut out, 1500).unwrap(), 60);
        }
        assert!(!r.pending());
        assert_eq!(
            r.read(&fd, &mut out, 1500).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            (
                r.stats.read_calls,
                r.stats.records,
                r.stats.aggregates,
                r.stats.segments
            ),
            (2, 1, 1, 45)
        );
    }

    #[test]
    fn routing_read_keeps_queued_ordinary_ip_and_segments_only_gso_at_current_mtu() {
        use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
        let (writer, reader) = UnixDatagram::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let fd = File::from(OwnedFd::from(reader));
        let mut r = Reader::new();
        let mut out = vec![0; usize::from(u16::MAX)];
        let plain = udp(&vec![0x7a; 1424]);
        writer.send(&plain).unwrap();
        assert_eq!(r.read(&fd, &mut out, 1232).unwrap_err().kind(), io::ErrorKind::InvalidData);
        writer.send(&plain).unwrap();
        assert_eq!(r.read_once(&fd, &mut out, 1232, u16::MAX).unwrap(), Some(1452));
        let mut check = pseudo(&out, 1452 - 20);
        check.extend_from_slice(&out[20..1452]);
        assert_eq!(ref_checksum(&check), 0);
        assert_eq!(&out[28..1452], &plain[VNET + 28..]);

        writer.send(&plain[..plain.len() - 1]).unwrap();
        assert_eq!(r.read_once(&fd, &mut out, 1232, u16::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidData);
        assert!(!r.pending());
        let aggregate = frame(1540, 1400);
        writer.send(&aggregate).unwrap();
        let mut restored = Vec::new();
        for (mtu, expected) in [(1232, 1232), (300, 300), (300, 176)] {
            let n = r.read_once(&fd, &mut out, mtu, u16::MAX).unwrap().unwrap();
            assert_eq!(n, expected);
            restored.extend_from_slice(&out[56..n]);
        }
        assert!(!r.pending());
        assert_eq!(restored, aggregate[VNET + 56..]);
    }
}
