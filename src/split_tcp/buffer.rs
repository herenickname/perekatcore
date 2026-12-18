//! Shared payload budget for a single-threaded mux. Charges pending writes,
//! outstanding chunks and the full receive span, including gaps the sender
//! must still fill. Carrier queues and kernel socket buffers have separate limits.
use super::{StreamEntry, StreamState, MAX_RECORD_MTU, TCP_READ_CHUNK};
use bytes::Bytes;
use std::rc::Rc;
use tokio::sync::Notify;

const MAX_PENDING: usize = 1024 * 1024;
const FIRST_RECORD: usize = MAX_RECORD_MTU as usize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Wait {
    Stream,
    Pool,
}

pub(super) struct Pool {
    pub limit: usize,
    common: usize,
    directional_limit: usize,
    tx: usize,
    rx: usize,
    pub peak: usize,
    pub pressure_events: u64,
    under_pressure: bool,
    waiting: bool,
    pub available: Rc<Notify>,
}

impl Pool {
    pub fn new(limit: usize) -> Self {
        // Keep a small allowance in each direction. Otherwise both endpoints
        // can fill their entire budget with data awaiting the other's ACK.
        let spare = (limit / 8).min(128 * 1024);
        Self {
            limit,
            common: limit - 2 * spare,
            directional_limit: limit - spare,
            tx: 0,
            rx: 0,
            peak: 0,
            pressure_events: 0,
            under_pressure: false,
            waiting: false,
            available: Rc::new(Notify::new()),
        }
    }

    pub fn used(&self) -> usize {
        self.tx + self.rx
    }

    fn credit(&self, direction: usize, stream: usize) -> usize {
        let used = self.used();
        // After filling the pool, wait for a whole record of common space.
        // Otherwise every small write can reopen every throttled stream for
        // just a few bytes, causing a burst of tiny competing retries.
        let free = self.common.saturating_sub(used);
        let bulk = if self.under_pressure && free < FIRST_RECORD {
            0
        } else {
            free
        };
        bulk.max(FIRST_RECORD.saturating_sub(stream))
            .min(self.directional_limit.saturating_sub(direction))
            .min(self.limit.saturating_sub(used))
    }

    fn tx_limits(&self, st: &StreamEntry, window: usize) -> (usize, usize) {
        let pending = st.pending_tx_len();
        // A partially acknowledged chunk is still retained in full.
        let outstanding = st.unacked.first_key_value().map_or(0, |(&first, _)| {
            st.tx_next_offset.saturating_sub(first) as usize
        });
        let stored = pending + outstanding;
        // One queued byte is enough to start persist if a window update is lost.
        let peer = (st.peer_rwnd as usize).saturating_sub(st.inflight_tx_len() as usize);
        let local = TCP_READ_CHUNK
            .min(MAX_PENDING.saturating_sub(pending))
            .min(window.saturating_sub(stored))
            .min(peer.max(1).saturating_sub(pending));
        (local, self.credit(self.tx, stored))
    }

    pub fn tx_credit(&self, st: &StreamEntry, window: usize) -> usize {
        let (local, shared) = self.tx_limits(st, window);
        local.min(shared)
    }

    /// Only global pressure needs a notification from other streams. An
    /// opening or flow-controlled socket waits on its own stream instead.
    pub fn read_wait(&mut self, st: &StreamEntry, window: usize) -> Option<Wait> {
        if st.state != StreamState::Established {
            return Some(Wait::Stream);
        }
        let (local, shared) = self.tx_limits(st, window);
        if local == 0 {
            Some(Wait::Stream)
        } else if shared == 0 {
            self.waiting = true;
            Some(Wait::Pool)
        } else {
            None
        }
    }

    pub fn rx_credit(&self, st: &StreamEntry, window: usize) -> usize {
        let span = st.rx_buffered_bytes;
        let available = st.rx_window_cap(window);
        available
            .saturating_sub(span)
            .min(self.credit(self.rx, span))
    }

    /// Compute the fair-share receive buffer water level across currently
    /// active RX streams `(buffered_span, stream_window_cap)` so their
    /// combined advertised windows do not overcommit the shared pool.
    pub fn rx_water_level(&self, active: &[(usize, usize)]) -> usize {
        let used = self.used();
        let free = self
            .common
            .saturating_sub(used)
            .min(self.directional_limit.saturating_sub(self.rx))
            .min(self.limit.saturating_sub(used));
        if active.is_empty() {
            return free;
        }
        if self.under_pressure && self.common.saturating_sub(used) < FIRST_RECORD {
            return 0;
        }
        let mut unfrozen: Vec<(usize, usize)> = active
            .iter()
            .copied()
            .filter(|&(span, cap)| span < cap)
            .collect();
        if unfrozen.is_empty() {
            return 0;
        }
        let mut rem = free;
        loop {
            if unfrozen.len() == 1 {
                return unfrozen[0].0.saturating_add(rem).min(unfrozen[0].1);
            }
            unfrozen.sort_unstable_by_key(|&(span, _)| span);
            let mut level = unfrozen[0].0;
            let mut left = rem;
            let mut count = 1usize;
            for &(span, _) in &unfrozen[1..] {
                let gap = span.saturating_sub(level);
                let needed = gap.saturating_mul(count);
                if left >= needed {
                    left -= needed;
                    level = span;
                    count += 1;
                } else {
                    level = level.saturating_add(left / count);
                    left = 0;
                    break;
                }
            }
            if left > 0 {
                level = level.saturating_add(left / count);
            }
            let mut shrunk = false;
            unfrozen.retain(|&(span, cap)| {
                if cap <= level {
                    rem = rem.saturating_sub(cap - span);
                    shrunk = true;
                    false
                } else {
                    true
                }
            });
            if !shrunk || unfrozen.is_empty() {
                return level;
            }
        }
    }

    pub fn rx_credit_with_level(
        &self,
        st: &StreamEntry,
        window: usize,
        water_level: Option<usize>,
    ) -> usize {
        let raw = self.rx_credit(st, window);
        let Some(level) = water_level else {
            return raw;
        };
        let span = st.rx_buffered_bytes;
        let share = level
            .saturating_sub(span)
            .max(FIRST_RECORD.saturating_sub(span));
        raw.min(share)
    }

    fn record_peak(&mut self) {
        let used = self.used();
        debug_assert!(used <= self.limit);
        self.peak = self.peak.max(used);
        if used >= self.common && !self.under_pressure {
            self.under_pressure = true;
            self.pressure_events += 1;
        }
    }

    pub fn charge_tx(&mut self, n: usize) {
        self.tx += n;
        self.record_peak();
    }

    pub fn charge_rx(&mut self, n: usize) {
        self.rx += n;
        self.record_peak();
    }

    pub fn release(&mut self, tx: usize, rx: usize) {
        if tx == 0 && rx == 0 {
            return;
        }
        debug_assert!(tx <= self.tx && rx <= self.rx);
        self.tx = self.tx.saturating_sub(tx);
        self.rx = self.rx.saturating_sub(rx);
        if self.used() < self.common - self.common / 8 {
            self.under_pressure = false;
        }
        if std::mem::take(&mut self.waiting) {
            self.available.notify_waiters();
        }
    }
}

impl StreamEntry {
    fn rx_end(&self) -> u64 {
        self.reorder
            .last_key_value()
            .map_or(self.rx_next_offset, |(&offset, bytes)| {
                offset + bytes.len() as u64
            })
    }

    pub(super) fn rx_window_cap(&self, window: usize) -> usize {
        if self.state == StreamState::AwaitingOrigin {
            window.min(self.init_rwnd as usize)
        } else {
            window
        }
    }

    #[cfg(test)]
    pub(super) fn receive_window(&self, pool: &Pool, window: usize) -> u32 {
        self.receive_window_with_level(pool, window, None)
    }

    pub(super) fn receive_window_with_level(
        &self,
        pool: &Pool,
        window: usize,
        water_level: Option<usize>,
    ) -> u32 {
        // The sender subtracts outstanding bytes from rwnd. Include the
        // already reserved span so missing prefixes never consume it twice.
        let reserved = self.rx_end() - self.rx_next_offset;
        (reserved + pool.rx_credit_with_level(self, window, water_level) as u64)
            .min(u64::from(u32::MAX)) as u32
    }

    /// Accept only new bytes. The reorder map holds non-overlapping intervals,
    /// so a duplicate with a different MTU cannot inflate usage or counters.
    pub(super) fn receive_payload(
        &mut self,
        pool: &mut Pool,
        window: usize,
        offset: u64,
        payload: &[u8],
    ) -> usize {
        let start = offset.max(self.rx_next_offset);
        let requested = offset + payload.len() as u64;
        if requested <= start {
            return 0;
        }
        let old_end = self.rx_end();
        let right = old_end + pool.rx_credit(self, window) as u64;
        let end = requested.min(right);
        if end < requested || start != self.rx_next_offset {
            self.ack_due = true;
        }
        if end <= start {
            return 0;
        }
        let growth = end.saturating_sub(old_end) as usize;
        pool.charge_rx(growth);
        self.rx_buffered_bytes += growth;

        let contiguous = start == self.rx_next_offset;
        if contiguous && self.reorder.is_empty() {
            let bytes = Bytes::copy_from_slice(
                &payload[(start - offset) as usize..(end - offset) as usize],
            );
            let n = bytes.len();
            self.rx_next_offset = end;
            self.rx_ready.push_back(bytes);
            self.rx_delivered_since_ack = self.rx_delivered_since_ack.saturating_add(n as u32);
            self.rx_write_notify.notify_one();
            return n;
        }
        let mut added = 0;
        let mut at = start;
        while at < end {
            if let Some((&p, data)) = self.reorder.range(..=at).next_back() {
                let existing_end = p + data.len() as u64;
                if existing_end > at {
                    at = existing_end;
                    continue;
                }
            }
            let until = self.reorder.range(at..end).next().map_or(end, |(&p, _)| p);
            let bytes =
                Bytes::copy_from_slice(&payload[(at - offset) as usize..(until - offset) as usize]);
            added += bytes.len();
            if at == self.rx_next_offset {
                self.rx_ready.push_back(bytes);
                self.rx_next_offset = until;
            } else {
                self.reorder.insert(at, bytes);
            }
            at = until;
        }
        if !contiguous {
            return added;
        }
        while let Some(bytes) = self.reorder.remove(&self.rx_next_offset) {
            self.rx_next_offset += bytes.len() as u64;
            self.rx_ready.push_back(bytes);
        }
        self.rx_delivered_since_ack = self
            .rx_delivered_since_ack
            .saturating_add((self.rx_next_offset - start).min(u64::from(u32::MAX)) as u32);
        self.rx_write_notify.notify_one();
        added
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn stream(window: u32) -> StreamEntry {
        StreamEntry::new(
            1,
            None,
            StreamState::Established,
            None,
            window,
            window,
            Instant::now(),
        )
    }

    #[test]
    fn full_window_still_accepts_a_missing_prefix_and_never_charges_overlap_twice() {
        let mut pool = Pool::new(256 * 1024);
        let mut st = stream(12);
        assert_eq!(st.receive_payload(&mut pool, 12, 8, b"ijkl"), 4);
        assert_eq!(pool.used(), 12);
        assert_eq!(st.receive_window(&pool, 12), 12);
        assert_eq!(st.receive_payload(&mut pool, 12, 5, b"fghij"), 3);
        assert_eq!(st.receive_payload(&mut pool, 12, 6, b"ghijkl"), 0);
        assert_eq!(st.receive_payload(&mut pool, 12, 3, b"defghijk"), 2);
        assert_eq!(pool.used(), 12);
        assert_eq!(st.receive_payload(&mut pool, 12, 0, b"abcdefghijklmnop"), 3);
        assert_eq!(
            st.rx_ready.iter().flatten().copied().collect::<Vec<_>>(),
            b"abcdefghijkl"
        );
        assert!(st.reorder.is_empty());
        assert_eq!(st.rx_next_offset, 12);
        assert_eq!(pool.peak, 12);
        assert_eq!(st.receive_window(&pool, 12), 0);
        // Simulate writing the contiguous prefix to the local socket.
        st.rx_ready.clear();
        st.rx_buffered_bytes -= 12;
        pool.release(0, 12);
        assert_eq!(st.receive_payload(&mut pool, 12, 0, b"abcdefghijklmnop"), 4);
        assert_eq!(st.rx_ready[0], &b"mnop"[..]);
        assert_eq!(pool.used(), 4);
    }

    #[test]
    fn shuffled_overlapping_frames_preserve_bytes_and_bound_the_receive_span() {
        let mut pool = Pool::new(256 * 1024);
        let mut seed = 41_u32;
        let input: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        for _ in 0..50 {
            let mut st = stream(4096);
            let mut added = 0;
            for _ in 0..128 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let i = (seed as usize >> 12) % input.len();
                let j = (i + 1 + seed as usize % 311).min(input.len());
                added += st.receive_payload(&mut pool, 4096, i as u64, &input[i..j]);
                assert_eq!(pool.used(), st.rx_end() as usize);
                assert_eq!(pool.used(), st.rx_buffered_bytes);
                assert_eq!(
                    st.receive_window(&pool, 4096) as u64 + st.rx_next_offset,
                    4096
                );
            }
            added += st.receive_payload(&mut pool, 4096, 0, &input);
            assert_eq!(added, input.len());
            assert_eq!(
                st.rx_ready.iter().flatten().copied().collect::<Vec<_>>(),
                input
            );
            assert!(st.reorder.is_empty());
            pool.release(0, st.rx_buffered_bytes);
            assert_eq!(pool.used(), 0);
        }
    }

    #[test]
    fn small_streams_can_still_send_and_receive_when_the_shared_part_is_full() {
        let mut pool = Pool::new(1024 * 1024);
        let mut st = stream(256 * 1024);
        pool.charge_tx(pool.common);
        assert_eq!(pool.pressure_events, 1);
        let allowance = pool.tx_credit(&st, 256 * 1024);
        assert_eq!(allowance, FIRST_RECORD);
        st.pending_tx.resize(allowance, 1);
        pool.charge_tx(allowance);
        assert_eq!(pool.tx_credit(&st, 256 * 1024), 0);
        assert_eq!(st.receive_payload(&mut pool, 256 * 1024, 0, b"hello"), 5);
        assert_eq!(pool.pressure_events, 1);
        pool.release(allowance + 6, 0);
        assert_eq!(pool.used(), pool.common - 1);
        assert_eq!(pool.tx_credit(&st, 256 * 1024), 0);
        pool.release(FIRST_RECORD - 1, 0);
        assert_eq!(pool.tx_credit(&st, 256 * 1024), FIRST_RECORD);
        pool.release(pool.tx, pool.rx);
        pool.charge_rx(pool.common);
        assert_eq!(pool.pressure_events, 2);
        assert!(pool.peak <= pool.limit);
    }

    #[test]
    fn persist_can_queue_one_byte_but_a_far_offset_cannot_allocate_a_gap() {
        let mut st = stream(0);
        let mut pool = Pool::new(256 * 1024);
        assert_eq!(pool.tx_credit(&st, 256 * 1024), 1);
        st.pending_tx.push(41);
        pool.charge_tx(1);
        assert_eq!(pool.tx_credit(&st, 256 * 1024), 0);
        assert_eq!(
            st.receive_payload(&mut pool, 256 * 1024, 1 << 40, b"skip"),
            0
        );
        assert!(st.ack_due);
        assert_eq!(pool.used(), 1);
        assert!(st.reorder.is_empty());
    }
}
