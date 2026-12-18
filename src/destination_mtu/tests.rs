use super::*;
use crate::packet::frag_needed;

const PATH: PathKey = PathKey {
    id: 1,
    generation: 2,
    epoch: 3,
};

fn packet(last: u8) -> Vec<u8> {
    let mut ip = vec![0; 1400];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&1400u16.to_be_bytes());
    ip[6] = 64;
    ip[8] = 62;
    ip[9] = 17;
    ip[12..20].copy_from_slice(&[10, 0, 0, 1, 203, 0, 113, last]);
    let c = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip
}

fn reply(ip: &[u8], mtu: u16) -> [u8; 56] {
    let mut out = [0; 56];
    assert_eq!(
        frag_needed(ip, [10, 0, 0, 2].into(), mtu, &mut out),
        Some(56)
    );
    out
}

#[test]
fn separate_paths_destinations_recovery_and_migration() {
    let now = Instant::now();
    let mut cache = Cache::new();
    let migrated = PathKey { epoch: 4, ..PATH };
    for (last, mtu) in [(1, 1000), (2, 1200)] {
        let ip = packet(last);
        cache.sent(PATH, &ip, now);
        cache.feedback(&reply(&ip, mtu), now, |_| Some(1450));
    }
    for (last, mtu) in [(1, 1000), (2, 1200)] {
        let addr = &packet(last)[16..20];
        let cap = |age| cache.cap(PATH, addr, 1450, now + Duration::from_secs(age));
        assert_eq!(cap(HOLD - 1), mtu);
        assert_eq!(cap(HOLD), mtu + 64);
        assert_eq!(cap(TTL), 1450);
        assert_eq!(cache.cap(PATH, addr, 900, now), 900);
        assert_eq!(cache.cap(migrated, addr, 1450, now), 1450);
    }
    assert_eq!(
        cache.status(),
        serde_json::json!({"entries":2,"accepted":2,"rejected":0})
    );
    cache.expire(now, |_| Some(migrated));
    assert!(cache.limits.is_empty());
}

#[test]
fn only_live_unconsumed_matching_feedback_can_lower() {
    let mut cache = Cache::new();
    let now = Instant::now();
    let ip = packet(3);
    let valid = reply(&ip, 1100);
    cache.feedback(&valid, now, |_| Some(1450));
    cache.sent(PATH, &ip, now);
    let mut bad = valid;
    bad[26] ^= 1;
    let mut other = ip.clone();
    other[21] = 1;
    for invalid in [
        bad,
        reply(&other, 1100),
        reply(&ip, 575),
        reply(&packet(4), 1100),
    ] {
        cache.feedback(&invalid, now, |_| Some(1450));
    }
    cache.feedback(&valid, now, |_| None);
    cache.feedback(&valid, now, |_| Some(1100));
    cache.feedback(&valid, now + WINDOW, |_| Some(1450));
    assert!(cache.limits.is_empty());
    cache.feedback(&valid, now, |_| Some(1450));
    cache.feedback(&reply(&ip, 900), now, |_| Some(1450));
    assert_eq!(cache.cap(PATH, &ip[16..20], 1450, now), 1100);
    cache.expire(now + Duration::from_secs(TTL), |_| Some(PATH));
    assert!(cache.limits.is_empty());
}

#[test]
fn capacity_is_fixed() {
    let now = Instant::now();
    let mut cache = Cache::new();
    for i in 0..=MAX {
        let ip = packet(i as u8);
        cache.sent(
            PathKey {
                epoch: i as u64,
                ..PATH
            },
            &ip,
            now,
        );
        cache.feedback(&reply(&ip, 1000), now, |_| Some(1450));
    }
    assert_eq!(cache.limits.len(), MAX);
}

#[test]
fn server_switch_forgets_limits_and_pending_quotes() {
    let now = Instant::now();
    let mut cache = Cache::new();
    let ip = packet(1);
    let feedback = reply(&ip, 1100);
    cache.sent(PATH, &ip, now);
    cache.feedback(&feedback, now, |_| Some(1450));
    assert_eq!(cache.cap(PATH, &ip[16..20], 1450, now), 1100);
    cache.sent(PATH, &ip, now);
    cache.clear_peer();
    cache.feedback(&feedback, now, |_| Some(1450));
    assert_eq!(cache.cap(PATH, &ip[16..20], 1450, now), 1450);
}
