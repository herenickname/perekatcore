use perekat_path_policy::PathKey;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Probe {
    key: PathKey,
    token: [u8; 16],
    sent: Instant,
}

/// Size of an original bulk IP datagram eligible for local load evidence.
/// IPv4 admission and the traffic class are checked by the sender before this point.
pub fn bulk_load_bytes(ip: &[u8]) -> u16 {
    if ip.len() < 512
        || ip.len() > u16::MAX as usize
        || ip[0] != 0x45
        || u16::from_be_bytes([ip[6], ip[7]]) & !0x4000 != 0
    {
        return 0;
    }
    match ip[9] {
        // At this size even the longest valid TCP header leaves user data.
        6 if (5..=15).contains(&(ip[32] >> 4)) && ip[33] & 0x07 == 0 => ip.len() as u16,
        17 if usize::from(u16::from_be_bytes([ip[24], ip[25]])) == ip.len() - 20 => ip.len() as u16,
        _ => 0,
    }
}

struct Report {
    key: PathKey,
    delivered: u64,
    local_load: u64,
    when: Instant,
}
/// Authenticate a peer's withdrawal of the path on which it received this
/// probe. A newer acknowledged probe cancels the authority of older tokens.
#[derive(Default)]
pub struct Receipts {
    sent: [Option<Probe>; 16],
    next: usize,
    newest_ack: Option<Probe>,
    pub peer_probe: Option<([u8; 16], Instant)>,
    pub received_data: u64,
    local_load: u64,
    report: Option<Report>,
}
impl Receipts {
    pub fn sent(&mut self, key: PathKey, token: [u8; 16], now: Instant) {
        self.sent[self.next] = Some(Probe {
            key,
            token,
            sent: now,
        });
        self.next = (self.next + 1) % self.sent.len();
    }
    pub fn acknowledged(&mut self, key: PathKey, token: [u8; 16]) {
        if let Some(pr) = self
            .sent
            .iter()
            .flatten()
            .find(|p| p.key == key && p.token == token)
        {
            if self
                .newest_ack
                .is_none_or(|old| old.key != key || old.sent <= pr.sent)
            {
                self.newest_ack = Some(*pr);
            }
        }
    }
    pub fn can_withdraw(&self, key: PathKey, token: &[u8], now: Instant) -> bool {
        self.sent.iter().flatten().any(|p| {
            p.key == key
                && p.token.as_slice() == token
                && now.saturating_duration_since(p.sent) < Duration::from_secs(1)
                && self
                    .newest_ack
                    .is_none_or(|ack| ack.key != key || ack.sent <= p.sent)
        })
    }
    pub fn advance_generation(&mut self, generation: u64) {
        for p in self.sent.iter_mut().flatten() {
            p.key.generation = generation;
        }
        if let Some(p) = &mut self.newest_ack {
            p.key.generation = generation;
        }
        if let Some(r) = &mut self.report {
            r.key.generation = generation;
        }
    }

    /// A failed send, parity or a realtime datagram never reaches this hook.
    pub fn local_bulk_bytes(&self) -> u64 {
        self.local_load
    }
    pub fn forwarded_bulk(&mut self, load: u16) {
        self.local_load += u64::from(load);
    }
    pub fn goodput(&mut self, key: PathKey, delivered: u64, now: Instant) -> Option<u64> {
        let snapshot = Report {
            key,
            delivered,
            local_load: self.local_load,
            when: now,
        };
        let Some(previous) = self.report.as_ref().filter(|r| r.key == key) else {
            self.report = Some(snapshot);
            return None;
        };
        let elapsed = now.saturating_duration_since(previous.when);
        if delivered < previous.delivered || elapsed < Duration::from_millis(500) {
            return None;
        }
        // The peer receipt includes all data, including pure TCP ACKs and realtime
        // traffic. Cap its delta by eligible bytes actually submitted on this path
        // in the same interval; neither observation alone demonstrates loaded bulk.
        let bytes = (delivered - previous.delivered).min(self.local_load - previous.local_load);
        self.report = Some(snapshot);
        (bytes >= 64 * 1024 && elapsed < Duration::from_secs(2))
            .then(|| (u128::from(bytes) * 8_000_000_000 / elapsed.as_nanos()) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delayed_withdrawal_cannot_retire_newer_proof() {
        let key = PathKey {
            id: 1,
            generation: 2,
            epoch: 3,
        };
        let now = Instant::now();
        let mut p = Receipts::default();
        p.sent(key, [1; 16], now);
        p.sent(key, [2; 16], now + Duration::from_millis(80));
        p.acknowledged(key, [2; 16]);
        p.acknowledged(key, [1; 16]);
        let end = now + Duration::from_millis(100);
        assert!(!p.can_withdraw(key, &[1; 16], end));
        assert!(p.can_withdraw(key, &[2; 16], end));
        assert!(!p.can_withdraw(PathKey { epoch: 4, ..key }, &[2; 16], end));
        assert!(!p.can_withdraw(key, &[2; 16], end + Duration::from_secs(1)));
    }

    fn packet(len: usize, proto: u8, flags: u8) -> Vec<u8> {
        let mut p = vec![0; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[9] = proto;
        p[32] = 0x50;
        p[33] = flags;
        if proto == 17 {
            p[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        }
        p
    }
    fn key() -> PathKey {
        PathKey {
            id: 0,
            generation: 1,
            epoch: 1,
        }
    }

    #[test]
    fn ack_only_leg_cannot_measure_bulk_rate_while_a_real_loaded_leg_still_does() {
        let start = Instant::now();
        let key = key();
        let mut outbound = Receipts::default();
        let mut reverse = Receipts::default();
        assert_eq!(outbound.goodput(key, 0, start), None);
        assert_eq!(reverse.goodput(key, 0, start), None);
        // Simulate successful local sends on each endpoint and the peer's aggregate report.
        let ack = packet(52, 6, 0x10);
        let data = packet(1452, 6, 0x18);
        for _ in 0..24_000 {
            reverse.forwarded_bulk(bulk_load_bytes(&ack));
        }
        for _ in 0..512 {
            outbound.forwarded_bulk(bulk_load_bytes(&data));
        }
        let end = start + Duration::from_millis(500);
        assert_eq!(reverse.goodput(key, 24_000 * 52, end), None);
        assert_eq!(
            outbound.goodput(key, 512 * 1452, end),
            Some(512 * 1452 * 16)
        );
        // A small amount of new data plus many unrelated peer receipts cannot refresh a sample.
        reverse.forwarded_bulk(bulk_load_bytes(&data));
        assert_eq!(
            reverse.goodput(key, 2_000_000, end + Duration::from_millis(500)),
            None
        );
        assert_eq!(
            outbound.goodput(key, 2_000_000, end + Duration::from_millis(500)),
            None
        );
    }
    #[test]
    fn report_capped_at_smaller_delta_skips_small_short_stale_and_reordered_windows() {
        let start = Instant::now();
        let key = key();
        let mut r = Receipts::default();
        r.goodput(key, 400, start);
        for _ in 0..64 {
            r.forwarded_bulk(1024);
        }
        assert_eq!(
            r.goodput(key, 500_000, start + Duration::from_millis(499)),
            None
        );
        assert_eq!(
            r.goodput(key, 399, start + Duration::from_millis(500)),
            None
        );
        assert_eq!(
            r.goodput(key, 500_000, start + Duration::from_millis(500)),
            Some(65536 * 16)
        );
        for _ in 0..128 {
            r.forwarded_bulk(1024);
        }
        assert_eq!(
            r.goodput(key, 580_000, start + Duration::from_secs(1)),
            Some(80_000 * 16)
        );
        for _ in 0..128 {
            r.forwarded_bulk(1024);
        }
        assert_eq!(
            r.goodput(key, 700_000, start + Duration::from_secs(3)),
            None
        );
    }
    #[test]
    fn new_epoch_and_session_require_new_local_and_peer_evidence() {
        let start = Instant::now();
        let old = key();
        for new in [
            PathKey {
                generation: 2,
                ..old
            },
            PathKey { epoch: 2, ..old },
        ] {
            let mut r = Receipts::default();
            r.goodput(old, 100, start);
            for _ in 0..100 {
                r.forwarded_bulk(1452);
            }
            let t = start + Duration::from_secs(1);
            assert_eq!(r.goodput(new, 800_000, t), None);
            assert_eq!(
                r.goodput(new, 1_000_000, t + Duration::from_millis(500)),
                None
            );
            for _ in 0..100 {
                r.forwarded_bulk(1452);
            }
            assert_eq!(
                r.goodput(new, 1_100_000, t + Duration::from_secs(1)),
                Some(100_000 * 16)
            );
        }
    }
    #[test]
    fn eligible_load_has_substantial_tcp_or_udp_payload() {
        assert_eq!(bulk_load_bytes(&packet(511, 6, 0x18)), 0);
        assert_eq!(bulk_load_bytes(&packet(512, 6, 0x10)), 512);
        assert_eq!(bulk_load_bytes(&packet(80, 6, 0x10)), 0);
        assert_eq!(bulk_load_bytes(&packet(1452, 6, 0x12)), 0);
        assert_eq!(bulk_load_bytes(&packet(1452, 1, 0)), 0);
        assert_eq!(bulk_load_bytes(&packet(1452, 17, 0)), 1452);
        let mut p = packet(1452, 17, 0);
        p[25] ^= 1;
        assert_eq!(bulk_load_bytes(&p), 0);
        let mut p = packet(1452, 6, 0x18);
        p[7] = 1;
        assert_eq!(bulk_load_bytes(&p), 0);
        p[7] = 0;
        p[32] = 0x10;
        assert_eq!(bulk_load_bytes(&p), 0);
    }
}
