//! Assemble only adjacent, compatible, checksum-valid ordinary TCPv4 IPs. The
//! original bytes remain owned so an unaccepted aggregate can fall back exactly.
use crate::tun_gso::{fold, sum, VNET};
use std::io::{self, IoSlice, Write};

pub const GRO_LIMIT: usize = 8;
const MAX_HEADER: usize = 80;
const MAX_STORED: usize = u16::MAX as usize + (GRO_LIMIT - 1) * MAX_HEADER;
fn u16be(p: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([p[off], p[off + 1]])
}
fn u32be(p: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(p[off..off + 4].try_into().expect("complete TCP header"))
}
fn checksum_ok(p: &[u8]) -> bool {
    fold(sum(&p[..20], 0)) == 0
        && fold(sum(&p[20..], sum(&p[12..20], 6) + (p.len() - 20) as u64)) == 0
}
fn options(mut p: &[u8]) -> bool {
    while let Some((&kind, rest)) = p.split_first() {
        match kind {
            0 => return rest.iter().all(|b| *b == 0),
            1 => p = rest,
            8 if p.len() >= 10 && p[1] == 10 => p = &p[10..],
            _ => return false,
        }
    }
    true
}
fn header(p: &[u8]) -> Option<usize> {
    if p.len() < 41
        || p[0] != 0x45
        || u16be(p, 2) as usize != p.len()
        || p[9] != 6
        || u16be(p, 6) & !0x4000 != 0
        || p[32] & 15 != 0
        || p[33] & !0x09 != 0x10
        || u16be(p, 38) != 0
    {
        return None;
    }
    let n = 20 + usize::from(p[32] >> 4) * 4;
    (n >= 40 && n < p.len() && options(&p[40..n])).then_some(n)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroStage {
    Added,
    Incompatible,
    Bypass,
    InvalidChecksum,
}

#[derive(Default)]
pub struct TunGro {
    storage: Vec<u8>,
    ends: [usize; GRO_LIMIT],
    count: usize,
    header: usize,
    mss: usize,
    payload: usize,
    terminal: bool,
}
impl TunGro {
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn bytes(&self) -> usize {
        self.storage.len()
    }
    pub fn full(&self) -> bool {
        self.terminal || self.count == GRO_LIMIT
    }
    pub fn packet(&self, i: usize) -> &[u8] {
        assert!(i < self.count);
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.storage[start..self.ends[i]]
    }
    pub fn clear(&mut self) {
        self.count = 0;
        self.payload = 0;
        self.terminal = false;
        self.storage.clear();
    }
    pub fn push(&mut self, p: &[u8]) -> GroStage {
        let Some(h) = header(p) else {
            return GroStage::Bypass;
        };
        let n = p.len() - h;
        let final_flags = p[33] & 0x09 != 0;
        if self.count == 0 {
            if final_flags {
                return GroStage::Bypass;
            }
            self.header = h;
            self.mss = n;
        } else {
            let first = self.packet(0);
            let id_ok = (u16be(p, 4) == 0 && u16be(first, 4) == 0 && (p[6] & 0x40) != 0)
                || u16be(p, 4) == u16be(first, 4).wrapping_add(self.count as u16);
            if self.full()
                || self.header != h
                || n > self.mss
                || h + self.payload + n > u16::MAX as usize
                || self.storage.len() + p.len() > MAX_STORED
                || p[1] != first[1]
                || p[6..10] != first[6..10]
                || p[12..24] != first[12..24]
                || p[28..33] != first[28..33]
                || p[34..36] != first[34..36]
                || p[40..h] != first[40..h]
                || !id_ok
                || u32be(p, 24) != u32be(first, 24).wrapping_add(self.payload as u32)
            {
                return GroStage::Incompatible;
            }
            // Singletons are always injected with their original checksum bytes.
            if (self.count == 1 && !checksum_ok(first)) || !checksum_ok(p) {
                return GroStage::InvalidChecksum;
            }
        }
        if self.storage.is_empty() && self.storage.capacity() == 0 {
            self.storage.reserve_exact(MAX_STORED);
        }
        self.storage.extend_from_slice(p);
        self.ends[self.count] = self.storage.len();
        self.count += 1;
        self.payload += n;
        self.terminal = final_flags || n < self.mss;
        GroStage::Added
    }
    pub(super) fn submit(&self, file: &std::fs::File) -> io::Result<bool> {
        let mut fd = file;
        self.write_to(|iov| fd.write_vectored(iov))
    }
    /// Ok(false) means a positive but short write: delivery is ambiguous and the
    /// caller must not retry the original packets. Errors or zero accepted bytes
    /// mean the aggregate was not submitted.
    fn write_to(
        &self,
        mut write: impl FnMut(&[IoSlice<'_>]) -> io::Result<usize>,
    ) -> io::Result<bool> {
        if self.count < 2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let first = self.packet(0);
        let last = self.packet(self.count - 1);
        let size = self.header + self.payload;
        let mut head = [0u8; MAX_HEADER];
        head[..self.header].copy_from_slice(&first[..self.header]);
        head[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        head[10..12].fill(0);
        let c = fold(sum(&head[..20], 0));
        head[10..12].copy_from_slice(&c.to_be_bytes());
        head[33] = last[33];
        let seed = !fold(sum(&head[12..20], 6) + (size - 20) as u64);
        head[36..38].copy_from_slice(&seed.to_be_bytes());
        let mut v = [0u8; VNET];
        v[0] = 1;
        v[1] = 1;
        v[2..4].copy_from_slice(&(self.header as u16).to_ne_bytes());
        v[4..6].copy_from_slice(&(self.mss as u16).to_ne_bytes());
        v[6..8].copy_from_slice(&20_u16.to_ne_bytes());
        v[8..10].copy_from_slice(&16_u16.to_ne_bytes());
        let mut iov = std::array::from_fn::<_, { GRO_LIMIT + 2 }, _>(|_| IoSlice::new(&[]));
        iov[0] = IoSlice::new(&v);
        iov[1] = IoSlice::new(&head[..self.header]);
        for (i, slice) in iov[2..2 + self.count].iter_mut().enumerate() {
            *slice = IoSlice::new(&self.packet(i)[self.header..]);
        }
        let n = crate::retry(|| write(&iov[..2 + self.count]))?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(n == VNET + size)
    }
}

pub const GRO_TABLE_SLOTS: usize = 8;

struct TableSlot<S> {
    scope: Option<S>,
    flow: [u8; 12],
    last_used: u64,
    batch: TunGro,
}

impl<S> Default for TableSlot<S> {
    fn default() -> Self {
        Self {
            scope: None,
            flow: [0; 12],
            last_used: 0,
            batch: TunGro::default(),
        }
    }
}

/// Multi-flow TCPv4 GRO coalescing table holding up to 8 concurrent flows
/// so interleaved multi-stream TCP bursts coalesce independently before flush.
pub struct TunGroTable<S> {
    slots: [TableSlot<S>; GRO_TABLE_SLOTS],
    clock: u64,
}

impl<S> Default for TunGroTable<S> {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| TableSlot::default()),
            clock: 0,
        }
    }
}

impl<S: Copy + Eq> TunGroTable<S> {
    fn flush_slot(slot: &mut TableSlot<S>, on_flush: &mut impl FnMut(S, &TunGro)) {
        if let Some(scope) = slot.scope.take() {
            if slot.batch.count() > 0 {
                on_flush(scope, &slot.batch);
            }
        }
        slot.batch.clear();
    }

    pub fn push(
        &mut self,
        scope: S,
        ip: &[u8],
        on_checksum_bypass: &mut impl FnMut(),
        on_flush: &mut impl FnMut(S, &TunGro),
    ) -> bool {
        if header(ip).is_none() {
            return false;
        }
        let flow: [u8; 12] = ip[12..24].try_into().expect("validated IPv4+ports");
        let idx = if let Some(i) = self
            .slots
            .iter()
            .position(|s| s.scope == Some(scope) && s.flow == flow)
        {
            i
        } else if let Some(i) = self.slots.iter().position(|s| s.scope.is_none()) {
            i
        } else {
            let lru = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_used)
                .map(|(i, _)| i)
                .unwrap_or(0);
            Self::flush_slot(&mut self.slots[lru], on_flush);
            lru
        };
        let slot = &mut self.slots[idx];
        let stage = slot.batch.push(ip);
        match stage {
            GroStage::Added => {
                self.clock += 1;
                slot.scope = Some(scope);
                slot.flow = flow;
                slot.last_used = self.clock;
                if slot.batch.full() {
                    Self::flush_slot(slot, on_flush);
                }
                true
            }
            GroStage::Bypass => {
                Self::flush_slot(slot, on_flush);
                false
            }
            GroStage::Incompatible | GroStage::InvalidChecksum => {
                if stage == GroStage::InvalidChecksum {
                    on_checksum_bypass();
                }
                Self::flush_slot(slot, on_flush);
                if slot.batch.push(ip) == GroStage::Added {
                    self.clock += 1;
                    slot.scope = Some(scope);
                    slot.flow = flow;
                    slot.last_used = self.clock;
                    if slot.batch.full() {
                        Self::flush_slot(slot, on_flush);
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn flush_all(&mut self, mut on_flush: impl FnMut(S, &TunGro)) {
        for slot in &mut self.slots {
            if slot.scope.is_some() {
                Self::flush_slot(slot, &mut on_flush);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn independent(p: &[u8]) -> u16 {
        let mut s = 0u32;
        for b in p.chunks(2) {
            s += u32::from(u16::from_be_bytes([b[0], *b.get(1).unwrap_or(&0)]));
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }
    fn fix(p: &mut [u8]) {
        p[10..12].fill(0);
        let c = independent(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p[36..38].fill(0);
        let mut ps = p[12..20].to_vec();
        ps.extend_from_slice(&[0, 6]);
        ps.extend_from_slice(&((p.len() - 20) as u16).to_be_bytes());
        ps.extend_from_slice(&p[20..]);
        let c = independent(&ps);
        p[36..38].copy_from_slice(&c.to_be_bytes());
    }
    fn frame(i: u16, len: usize, flags: u8) -> Vec<u8> {
        let mut p = vec![0; 52 + len];
        p[0] = 0x45;
        p[1] = 2;
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[4..6].copy_from_slice(&65534_u16.wrapping_add(i).to_be_bytes());
        p[6] = 0x40;
        p[8] = 63;
        p[9] = 6;
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[20..24].copy_from_slice(&[5, 16, 0, 80]);
        let seq = (u32::MAX - 100).wrapping_add(u32::from(i) * 391);
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&9173u32.to_be_bytes());
        p[32] = 0x80;
        p[33] = flags;
        p[34..36].copy_from_slice(&8192u16.to_be_bytes());
        p[40..52].copy_from_slice(&[1, 1, 8, 10, 0, 0, 1, 6, 0, 0, 1, 7]);
        for (n, x) in p[52..].iter_mut().enumerate() {
            *x = ((n * 5 + usize::from(i) * 31) % 251) as u8;
        }
        fix(&mut p);
        p
    }
    #[test]
    fn submitted_header_seed_length_flags_and_payloads_allow_exact_resegmentation() {
        use std::{
            fs::File,
            os::{fd::OwnedFd, unix::net::UnixDatagram},
        };
        let packets = [
            frame(0, 391, 0x10),
            frame(1, 391, 0x10),
            frame(2, 157, 0x19),
        ];
        let mut b = TunGro::default();
        for p in &packets {
            assert_eq!(b.push(p), GroStage::Added);
        }
        assert!(b.full());
        let mut record = Vec::new();
        assert!(b
            .write_to(|iov| {
                for p in iov {
                    record.extend_from_slice(p);
                }
                Ok(record.len())
            })
            .unwrap());
        assert_eq!(&record[..2], &[1, 1]);
        assert_eq!(u16::from_ne_bytes(record[4..6].try_into().unwrap()), 391);
        let ip = &record[VNET..];
        assert_eq!(independent(&ip[..20]), 0);
        assert_eq!(u16be(ip, 2) as usize, ip.len());
        assert_eq!(ip[33], 0x19);
        let mut pseudo = ip[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((ip.len() - 20) as u16).to_be_bytes());
        assert_eq!(u16be(ip, 36), !independent(&pseudo));
        let (a, z) = UnixDatagram::pair().unwrap();
        a.send(&record).unwrap();
        let f = File::from(OwnedFd::from(z));
        let mut split = crate::tun_gso::Reader::new();
        let mut out = [0; 1500];
        for expected in packets {
            let n = split.read(&f, &mut out, 1500).unwrap();
            assert_eq!(&out[..n], expected);
        }
        assert_eq!(split.stats.read_calls, 1);
    }
    #[test]
    fn any_changing_fields_or_ineligible_control_and_bad_checksums_bypass_without_repair() {
        let a = frame(0, 391, 0x10);
        let good = frame(1, 391, 0x10);
        for (i, v) in [
            (1, 46),
            (5, 8),
            (6, 0),
            (8, 55),
            (12, 7),
            (20, 8),
            (24, 9),
            (28, 4),
            (34, 2),
            (49, 0x7f),
        ] {
            let mut b = TunGro::default();
            assert_eq!(b.push(&a), GroStage::Added);
            let mut p = good.clone();
            p[i] = v;
            fix(&mut p);
            assert_eq!(b.push(&p), GroStage::Incompatible, "byte {i}");
            assert_eq!(b.packet(0), a);
        }
        for (i, v) in [
            (0, 0x46),
            (6, 0x20),
            (7, 1),
            (9, 17),
            (32, 0x81),
            (33, 0x12),
            (33, 0x14),
            (33, 0x50),
            (33, 0x30),
            (42, 5),
        ] {
            let mut b = TunGro::default();
            let mut p = a.clone();
            p[i] = v;
            assert_eq!(b.push(&p), GroStage::Bypass);
        }
        for pos in [10, 36, 53] {
            let mut b = TunGro::default();
            let mut bad = a.clone();
            bad[pos] ^= 1;
            assert_eq!(b.push(&bad), GroStage::Added);
            assert_eq!(b.push(&good), GroStage::InvalidChecksum);
            assert_eq!(b.packet(0), bad);
        }
        let mut b = TunGro::default();
        b.push(&a);
        let mut bad = good;
        bad[65] ^= 1;
        assert_eq!(b.push(&bad), GroStage::InvalidChecksum);
        assert_eq!(b.count(), 1);
    }
    #[test]
    fn limit_terminal_records_buffer_ownership_and_write_return_values() {
        let mut b = TunGro::default();
        let mut first = frame(0, 391, 0x10);
        let saved = first.clone();
        b.push(&first);
        first[62] ^= 1;
        assert_eq!(b.packet(0), saved);
        for i in 1..8 {
            assert_eq!(b.push(&frame(i, 391, 0x10)), GroStage::Added);
        }
        assert!(b.full());
        assert!(b.write_to(|_| Ok(1)).is_ok_and(|complete| !complete));
        assert_eq!(
            b.write_to(|_| Ok(0)).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(
            b.write_to(|_| Err(io::ErrorKind::WouldBlock.into()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(b.push(&frame(8, 391, 0x10)), GroStage::Incompatible);
        b.clear();
        assert_eq!(b.push(&frame(0, 391, 0x11)), GroStage::Bypass);
        for i in 0..2 {
            assert_eq!(
                b.push(&frame(i, if i == 0 { 391 } else { 15 }, 0x10)),
                GroStage::Added
            );
        }
        assert!(b.full());
    }

    #[test]
    fn coalesces_rfc6864_zero_ip_id_and_interleaved_multi_flow_table() {
        let mut z0 = frame(0, 391, 0x10);
        let mut z1 = frame(1, 391, 0x10);
        for p in [&mut z0, &mut z1] {
            p[4..6].fill(0);
            p[6] = 0x40;
            fix(p);
        }
        let mut b = TunGro::default();
        assert_eq!(b.push(&z0), GroStage::Added);
        assert_eq!(b.push(&z1), GroStage::Added);
        assert_eq!(b.count(), 2);

        let f1 = [frame(0, 391, 0x10), frame(1, 391, 0x10)];
        let mut f2 = [frame(0, 391, 0x10), frame(1, 391, 0x10)];
        for p in &mut f2 {
            p[21] ^= 0x55;
            fix(p);
        }
        let mut table: TunGroTable<u8> = TunGroTable::default();
        let mut flushes = Vec::new();
        assert!(table.push(1, &f1[0], &mut || {}, &mut |s, g| flushes.push((s, g.count()))));
        assert!(table.push(1, &f2[0], &mut || {}, &mut |s, g| flushes.push((s, g.count()))));
        assert!(table.push(1, &f1[1], &mut || {}, &mut |s, g| flushes.push((s, g.count()))));
        assert!(table.push(1, &f2[1], &mut || {}, &mut |s, g| flushes.push((s, g.count()))));
        assert!(flushes.is_empty());
        table.flush_all(|s, g| flushes.push((s, g.count())));
        assert_eq!(flushes, vec![(1, 2), (1, 2)]);
    }
}
