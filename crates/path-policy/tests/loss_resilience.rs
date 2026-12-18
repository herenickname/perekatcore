use perekat_path_policy::{Config, Delivery, Policy, PolicyError, TrafficClass};
use std::time::{Duration, Instant};

fn tok(n: u8) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[0] = n.max(1);
    t[15] = n.wrapping_mul(17).wrapping_add(3);
    t
}

#[test]
fn random_loss_does_not_collapse_confirmed_mtu_after_two_misses() {
    let mut cfg = Config::new(1220, 44);
    cfg.probe_ttl = Duration::from_millis(200);
    cfg.health_ttl = Duration::from_secs(3);
    let mut policy = Policy::new(cfg, 1).unwrap();
    let key = policy.add_path(0, 1500).unwrap();
    let mut now = Instant::now();

    // Establish floor and full 1500B MTU.
    assert_eq!(policy.probe_size(key), Some(1220));
    policy.record_probe(key, tok(1), 1220, now).unwrap();
    now += Duration::from_millis(20);
    policy.ack_probe(key, tok(1), 1220, now).unwrap();

    assert_eq!(policy.probe_size(key), Some(1500));
    policy.record_probe(key, tok(2), 1500, now).unwrap();
    now += Duration::from_millis(20);
    policy.ack_probe(key, tok(2), 1500, now).unwrap();
    assert_eq!(policy.route(key, now).unwrap().outer_l3, 1500);

    // Simulate 18% random packet loss via quality telemetry + floor probe loss.
    policy.observe_quality(key, None, 180, now).unwrap();

    // Lose 5 consecutive 1500B probes while floor probes succeed cleanly after each.
    for round in 0u8..5 {
        let big = tok(10 + round * 2);
        let floor = tok(11 + round * 2);
        policy.record_probe(key, big, 1500, now).unwrap();
        now += Duration::from_millis(50);
        policy.record_probe(key, floor, 1220, now).unwrap();
        now += Duration::from_millis(20);
        policy.ack_probe(key, floor, 1220, now).unwrap();
        now += Duration::from_millis(200);
        policy.expire(now);
        // Must STILL retain confirmed 1500B MTU through 5 consecutive losses at 18% loss.
        assert_eq!(
            policy.key(0),
            Some(key),
            "unexpected epoch bump on miss {}",
            round + 1
        );
        assert_eq!(
            policy.route(key, now).unwrap().outer_l3,
            1500,
            "MTU collapsed prematurely on miss {}",
            round + 1
        );
    }

    // A 6th consecutive loss (genuine MTU blackhole) DOES lower MTU cleanly.
    policy.record_probe(key, tok(40), 1500, now).unwrap();
    now += Duration::from_millis(50);
    policy.record_probe(key, tok(41), 1220, now).unwrap();
    now += Duration::from_millis(20);
    policy.ack_probe(key, tok(41), 1220, now).unwrap();
    now += Duration::from_millis(200);
    policy.expire(now);

    let next_key = policy.key(0).unwrap();
    assert_eq!(next_key.epoch, key.epoch + 1);
    assert_eq!(policy.route(next_key, now).unwrap().outer_l3, 1220);
}

#[test]
fn clean_path_still_collapses_mtu_after_two_misses() {
    let mut cfg = Config::new(1220, 44);
    cfg.probe_ttl = Duration::from_millis(200);
    cfg.health_ttl = Duration::from_secs(3);
    let mut policy = Policy::new(cfg, 1).unwrap();
    let key = policy.add_path(0, 1500).unwrap();
    let mut now = Instant::now();

    policy.record_probe(key, tok(1), 1220, now).unwrap();
    now += Duration::from_millis(10);
    policy.ack_probe(key, tok(1), 1220, now).unwrap();

    policy.record_probe(key, tok(2), 1500, now).unwrap();
    now += Duration::from_millis(10);
    policy.ack_probe(key, tok(2), 1500, now).unwrap();

    // Two misses on a 0%-loss path lower MTU immediately (preserving existing behavior).
    for round in 0u8..2 {
        let big = tok(10 + round * 2);
        let floor = tok(11 + round * 2);
        policy.record_probe(key, big, 1500, now).unwrap();
        now += Duration::from_millis(50);
        policy.record_probe(key, floor, 1220, now).unwrap();
        now += Duration::from_millis(10);
        policy.ack_probe(key, floor, 1220, now).unwrap();
        now += Duration::from_millis(200);
        policy.expire(now);
    }

    let next_key = policy.key(0).unwrap();
    assert_eq!(next_key.epoch, key.epoch + 1);
    assert_eq!(policy.route(next_key, now).unwrap().outer_l3, 1220);
}

#[test]
fn set_overhead_adjusts_inner_mtu_in_place_without_resetting_path() {
    let mut policy = Policy::new(Config::new(1220, 44), 1).unwrap();
    let key = policy
        .add_path_with_overhead(0, 1500, Delivery::Datagram, 44)
        .unwrap();
    let mut now = Instant::now();

    policy.record_probe(key, tok(1), 1220, now).unwrap();
    now += Duration::from_millis(15);
    policy.ack_probe(key, tok(1), 1220, now).unwrap();
    policy.record_probe(key, tok(2), 1500, now).unwrap();
    now += Duration::from_millis(15);
    policy.ack_probe(key, tok(2), 1500, now).unwrap();

    let before = policy.select(TrafficClass::Bulk, now).unwrap();
    assert_eq!(before.outer_l3, 1500);
    assert_eq!(before.inner_mtu, 1456);

    // Enable GRE lane steering (+20 bytes overhead) without changing epoch.
    policy.set_overhead(key, 64).unwrap();
    assert_eq!(policy.key(0), Some(key));
    let steered = policy.route(key, now).unwrap();
    assert_eq!(steered.outer_l3, 1500);
    assert_eq!(steered.inner_mtu, 1436);

    // Revert to normal 0x88b5 overhead (44 bytes).
    policy.set_overhead(key, 44).unwrap();
    let reverted = policy.route(key, now).unwrap();
    assert_eq!(reverted.outer_l3, 1500);
    assert_eq!(reverted.inner_mtu, 1456);

    // Invalid overheads rejected cleanly.
    assert_eq!(policy.set_overhead(key, 0), Err(PolicyError::InvalidSize));
    assert_eq!(policy.set_overhead(key, 1220), Err(PolicyError::InvalidSize));
}
