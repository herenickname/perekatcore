//! Lightweight 5-tuple Stochastic Fair Queuing with sparse-flow boost.
//! Ensures unlabeled short/interactive flows (UDP gaming/voice, DNS, TCP ACK/SYN)
//! bypass bulk bursts during TUN queue drains without port or DSCP rules.
use std::collections::VecDeque;

const BUCKETS: usize = 64;
const PER_BUCKET_LIMIT: usize = 64;
const TOTAL_LIMIT: usize = 512;
const SPARSE_QUANTUM: i32 = 2048;
const BULK_QUANTUM: i32 = 3072;
const POOL_LIMIT: usize = 128;

#[derive(Default)]
struct FlowBucket {
    queue: VecDeque<Vec<u8>>,
    deficit: i32,
    active: bool,
    sparse: bool,
}

pub struct FqScheduler {
    buckets: [FlowBucket; BUCKETS],
    sparse_list: VecDeque<usize>,
    bulk_list: VecDeque<usize>,
    pool: Vec<Vec<u8>>,
    total_queued: usize,
}

impl Default for FqScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl FqScheduler {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| FlowBucket::default()),
            sparse_list: VecDeque::with_capacity(BUCKETS),
            bulk_list: VecDeque::with_capacity(BUCKETS),
            pool: Vec::with_capacity(POOL_LIMIT),
            total_queued: 0,
        }
    }

    #[inline]
    pub fn flow_bucket(ip: &[u8]) -> usize {
        if ip.len() < 20 || ip[0] >> 4 != 4 {
            return 0;
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let proto = ip[9];
        let frag_off = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x1000_0000_01b3);
            }
        };
        mix(&mut h, &[proto]);
        mix(&mut h, &ip[12..20]);
        if frag_off == 0 && (proto == 6 || proto == 17) && ip.len() >= ihl + 4 {
            mix(&mut h, &ip[ihl..ihl + 4]);
        }
        ((h ^ (h >> 32)) as usize) & (BUCKETS - 1)
    }

    pub fn enqueue(&mut self, packet: &[u8]) -> bool {
        if self.total_queued >= TOTAL_LIMIT {
            return false;
        }
        let idx = Self::flow_bucket(packet);
        let bucket = &mut self.buckets[idx];
        if bucket.queue.len() >= PER_BUCKET_LIMIT {
            return false;
        }
        let mut buf = self.pool.pop().unwrap_or_else(|| Vec::with_capacity(packet.len().max(1500)));
        buf.clear();
        buf.extend_from_slice(packet);
        bucket.queue.push_back(buf);
        self.total_queued += 1;
        if !bucket.active {
            bucket.active = true;
            bucket.sparse = true;
            bucket.deficit = SPARSE_QUANTUM;
            self.sparse_list.push_back(idx);
        }
        true
    }

    pub fn dequeue(&mut self) -> Option<Vec<u8>> {
        if self.total_queued == 0 {
            return None;
        }
        if let Some(pkt) = self.dequeue_from_sparse() {
            return Some(pkt);
        }
        self.dequeue_from_bulk()
    }

    fn dequeue_from_sparse(&mut self) -> Option<Vec<u8>> {
        let max_steps = self.sparse_list.len();
        for _ in 0..max_steps {
            let idx = self.sparse_list.pop_front()?;
            let bucket = &mut self.buckets[idx];
            let Some(pkt) = bucket.queue.front() else {
                bucket.active = false;
                bucket.sparse = false;
                continue;
            };
            let len = pkt.len() as i32;
            if len <= bucket.deficit {
                let pkt = bucket.queue.pop_front()?;
                bucket.deficit -= len;
                self.total_queued -= 1;
                if bucket.queue.is_empty() {
                    bucket.active = false;
                    bucket.sparse = false;
                } else {
                    self.sparse_list.push_back(idx);
                }
                return Some(pkt);
            }
            // Exhausted sparse quantum with backlog remaining: demote to bulk DRR.
            bucket.sparse = false;
            bucket.deficit += BULK_QUANTUM;
            self.bulk_list.push_back(idx);
        }
        None
    }

    fn dequeue_from_bulk(&mut self) -> Option<Vec<u8>> {
        while let Some(idx) = self.bulk_list.pop_front() {
            let bucket = &mut self.buckets[idx];
            let Some(pkt) = bucket.queue.front() else {
                bucket.active = false;
                continue;
            };
            let len = pkt.len() as i32;
            if len <= bucket.deficit {
                let pkt = bucket.queue.pop_front()?;
                bucket.deficit -= len;
                self.total_queued -= 1;
                if bucket.queue.is_empty() {
                    bucket.active = false;
                } else {
                    self.bulk_list.push_back(idx);
                }
                return Some(pkt);
            }
            bucket.deficit += BULK_QUANTUM;
            self.bulk_list.push_back(idx);
        }
        None
    }

    pub fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.pool.len() < POOL_LIMIT && buf.capacity() <= 8192 {
            buf.clear();
            self.pool.push(buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4(proto: u8, src_ip: [u8; 4], src_port: u16, dst_port: u16, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len.max(40)];
        p[0] = 0x45;
        let tot = p.len() as u16;
        p[2..4].copy_from_slice(&tot.to_be_bytes());
        p[9] = proto;
        p[12..16].copy_from_slice(&src_ip);
        p[16..20].copy_from_slice(&[203, 0, 113, 80]);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn sparse_unlabeled_udp_bypasses_saturated_bulk_tcp() {
        let mut fq = FqScheduler::new();
        // Saturate 4 distinct bulk TCP flows (10 * 1450B each = 40 bulk packets).
        for round in 0..10 {
            for f in 0..4u16 {
                let tcp = make_ipv4(6, [10, 0, 0, 2], 40000 + f, 5201 + round % 2, 1450);
                assert!(fq.enqueue(&tcp));
            }
        }
        // Enqueue 3 unlabeled short UDP packets on arbitrary ports AFTER the bulk burst.
        for port in [51820u16, 27015, 53] {
            let udp = make_ipv4(17, [10, 0, 0, 99], 30000 + port % 100, port, 84);
            assert!(fq.enqueue(&udp));
        }

        // First few dequeues must serve the bulk flows' sparse quantum at most twice,
        // and all 3 short UDP packets must dequeue well before the bulk tail!
        let mut udp_positions = Vec::new();
        let mut idx = 0usize;
        while let Some(pkt) = fq.dequeue() {
            if pkt[9] == 17 {
                udp_positions.push(idx);
            }
            fq.recycle(pkt);
            idx += 1;
        }
        assert_eq!(idx, 43);
        assert_eq!(udp_positions.len(), 3);
        // All 3 UDP packets must finish in the sparse pass before bulk queue drains (<= 8 out of 43).
        assert!(udp_positions.iter().all(|&pos| pos <= 8), "positions={udp_positions:?}");
    }
}
