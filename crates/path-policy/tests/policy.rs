use perekat_path_policy::{
    Config, PathKey, Policy, PolicyError, ProbeToken, TrafficClass, MAX_PROBES_PER_PATH,
};
use std::time::{Duration, Instant};
fn ms(x: u64) -> Duration {
    Duration::from_millis(x)
}
fn token(x: u128) -> ProbeToken {
    x.to_be_bytes()
}
fn policy() -> Policy {
    Policy::new(Config::new(1200, 52), 1).unwrap()
}
fn prove(p: &mut Policy, k: PathKey, n: u128, size: u16, sent: Instant, rtt: u64) {
    p.record_probe(k, token(n), size, sent).unwrap();
    p.ack_probe(k, token(n), size, sent + ms(rtt)).unwrap();
}

#[test]
fn first_confirm_floor_then_ceiling_without_preclaiming_mtu() {
    let t = Instant::now();
    let mut p = policy();
    let k = p.add_path(1, 1500).unwrap();
    assert!(p.select(TrafficClass::Bulk, t).is_none());
    assert_eq!(p.probe_size(k), Some(1200));
    prove(&mut p, k, 1, 1200, t, 20);
    assert_eq!(p.probe_size(k), Some(1500));
    let floor = p.select(TrafficClass::Realtime, t + ms(21)).unwrap();
    assert_eq!(floor.inner_mtu, 1148);
    assert!(!floor.sufficient(1149));
    prove(&mut p, k, 2, 1500, t + ms(100), 20);
    let route = p.select(TrafficClass::Bulk, t + ms(122)).unwrap();
    assert_eq!(route.outer_l3, 1500);
    assert_eq!(route.inner_mtu, 1448);
    assert!(route.sufficient(1448));
    assert!(!route.sufficient(1449));
    assert_eq!(route.age, ms(2));
    assert_eq!(p.probe_size(k), Some(1200));
}

#[test]
fn wrong_binding_size_duplicate_and_expired_ack_never_grant_floor() {
    let t = Instant::now();
    let mut p = policy();
    let a = p.add_path(0, 1500).unwrap();
    let b = p.add_path(1, 1500).unwrap();
    p.record_probe(a, token(1), 1200, t).unwrap();
    assert_eq!(
        p.record_probe(b, token(1), 1200, t),
        Err(PolicyError::DuplicateToken)
    );
    assert_eq!(
        p.ack_probe(b, token(1), 1200, t + ms(1)),
        Err(PolicyError::UnknownToken)
    );
    assert_eq!(
        p.ack_probe(a, token(1), 1500, t + ms(1)),
        Err(PolicyError::InvalidSize)
    );
    assert_eq!(
        p.ack_probe(a, token(1), 1200, t + ms(1)),
        Err(PolicyError::UnknownToken)
    );
    p.record_probe(a, token(2), 1200, t).unwrap();
    assert_eq!(
        p.ack_probe(a, token(2), 1200, t + ms(1000)),
        Err(PolicyError::Expired)
    );
    assert!(p.select(TrafficClass::Bulk, t + ms(1000)).is_none());
    assert!(p.record_probe(a, token(3), 1501, t + ms(1001)).is_err());
}

#[test]
fn live_token_storage_bounded_and_cleared_on_epoch_and_generation() {
    let t = Instant::now();
    let mut p = policy();
    let k = p.add_path(7, 1500).unwrap();
    for i in 1..=MAX_PROBES_PER_PATH {
        p.record_probe(k, token(i as u128), 1200, t).unwrap();
    }
    assert_eq!(p.probe_size(k), None);
    assert_eq!(
        p.record_probe(k, token(99), 1200, t),
        Err(PolicyError::TooManyProbes)
    );
    p.expire(t + ms(1000));
    assert!(p.probe_size(k).is_some());
    p.record_probe(k, token(99), 1200, t + ms(1001)).unwrap();
    let k2 = p.reset_path(k, 1280).unwrap();
    assert_eq!(
        p.ack_probe(k, token(99), 1200, t + ms(1002)),
        Err(PolicyError::StalePath)
    );
    assert_eq!(
        p.ack_probe(k2, token(99), 1200, t + ms(1002)),
        Err(PolicyError::UnknownToken)
    );
    prove(&mut p, k2, 100, 1200, t + ms(1003), 1);
    assert_eq!(p.probe_size(k2), Some(1280));
    p.set_generation(2).unwrap();
    let k3 = p.key(7).unwrap();
    assert_eq!(k3.generation, 2);
    assert!(p.route(k2, t + ms(1005)).is_none());
    assert!(p.route(k3, t + ms(1005)).is_none());
    assert_eq!(p.probe_size(k3), Some(1200));
    assert!(p.set_generation(1).is_err());
}

#[test]
fn hard_down_ignores_dwell_and_probe_can_restore_same_address() {
    let t = Instant::now();
    let mut p = policy();
    let a = p.add_path(0, 1500).unwrap();
    let b = p.add_path(1, 1500).unwrap();
    prove(&mut p, a, 1, 1200, t, 10);
    prove(&mut p, b, 2, 1200, t, 20);
    assert_eq!(p.select(TrafficClass::Realtime, t + ms(21)).unwrap().key, a);
    assert_eq!(p.select(TrafficClass::Bulk, t + ms(21)).unwrap().key, a);
    p.record_probe(a, token(3), 1500, t + ms(22)).unwrap();
    let fresh = p.hard_down(a).unwrap();
    for class in [TrafficClass::Realtime, TrafficClass::Bulk] {
        assert_eq!(p.select(class, t + ms(23)).unwrap().key, b);
    }
    assert_eq!(
        p.ack_probe(a, token(3), 1500, t + ms(24)),
        Err(PolicyError::StalePath)
    );
    assert_eq!(p.probe_size(fresh), Some(1200));
    prove(&mut p, fresh, 4, 1200, t + ms(25), 1);
    assert!(p.route(fresh, t + ms(27)).is_some());
}

#[test]
fn two_classes_can_select_different_paths_at_the_same_instant() {
    let t = Instant::now();
    let mut p = policy();
    let a = p.add_path(1, 1500).unwrap();
    let b = p.add_path(2, 1500).unwrap();
    prove(&mut p, a, 1, 1200, t, 5);
    prove(&mut p, b, 2, 1200, t, 45);
    let at = t + ms(46);
    p.observe_quality(a, Some(10_000_000), 0, at).unwrap();
    p.observe_quality(b, Some(500_000_000), 5, at).unwrap();
    assert_eq!(p.select(TrafficClass::Bulk, at).unwrap().key, b);
    assert_eq!(p.select(TrafficClass::Realtime, at).unwrap().key, a);
    p.observe_quality(a, Some(900_000_000), 400, at + ms(10))
        .unwrap();
    assert_eq!(p.select(TrafficClass::Bulk, at + ms(11)).unwrap().key, b);
    assert_eq!(
        p.select(TrafficClass::Realtime, at + ms(11)).unwrap().key,
        a
    );
    assert_eq!(
        p.select(TrafficClass::Realtime, at + ms(1001)).unwrap().key,
        b
    );
    assert_eq!(p.select(TrafficClass::Bulk, at + ms(1001)).unwrap().key, a);
    assert_eq!(
        p.observe_quality(a, None, 1001, at),
        Err(PolicyError::InvalidQuality)
    );
}

#[test]
fn kernel_too_large_fences_stale_ack_and_preserves_only_smaller_proved_size() {
    let t = Instant::now();
    let mut p = policy();
    let k = p.add_path(1, 1500).unwrap();
    prove(&mut p, k, 1, 1200, t, 2);
    p.record_probe(k, token(2), 1500, t + ms(3)).unwrap();
    let k = p.too_large(k, 1450, t + ms(4)).unwrap();
    assert_eq!(p.route(k, t + ms(5)).unwrap().outer_l3, 1200);
    assert_eq!(
        p.ack_probe(k, token(2), 1500, t + ms(6)),
        Err(PolicyError::UnknownToken)
    );
    assert!(p.probe_size(k).unwrap() < 1450);
    let k = p.too_large(k, 1000, t + ms(7)).unwrap();
    assert!(p.route(k, t + ms(8)).is_none());
    assert_eq!(p.probe_size(k), Some(1200));
}

#[test]
fn same_address_silent_shrink_reproves_base_without_reviving_old_ceiling() {
    let t = Instant::now();
    let mut p = policy();
    let original = p.add_path(1, 1500).unwrap();
    prove(&mut p, original, 1, 1200, t, 1);
    prove(&mut p, original, 2, 1500, t + ms(10), 1);
    let mut last = 0;
    let mut demoted_at = None;
    for i in 1..=80 {
        let now = t + ms(i * 100);
        p.expire(now);
        let k = p.key(1).unwrap();
        let size = p.probe_size(k).unwrap();
        let n = token(10 + i as u128);
        p.record_probe(k, n, size, now).unwrap();
        if size <= 1280 {
            p.ack_probe(k, n, size, now + ms(5)).unwrap();
        }
        let route = p
            .select(TrafficClass::Realtime, now + ms(6))
            .expect("healthy floor remains routable");
        if route.key.epoch != original.epoch {
            demoted_at.get_or_insert(i * 100);
            assert!(route.outer_l3 <= 1280);
        }
        last = route.outer_l3;
    }
    assert!(demoted_at.unwrap() <= 1600);
    assert!(last > 1200 && last <= 1280);
    assert_eq!(
        p.ack_probe(original, token(12), 1500, t + ms(8100)),
        Err(PolicyError::StalePath)
    );
}

#[test]
fn stale_max_cannot_be_refreshed_by_small_keepalive_or_external_quality() {
    let t = Instant::now();
    let mut p = policy();
    let k = p.add_path(0, 1500).unwrap();
    prove(&mut p, k, 1, 1500, t, 1);
    prove(&mut p, k, 2, 1200, t + ms(2800), 1);
    p.observe_quality(k, Some(999_000_000), 0, t + ms(3050))
        .unwrap();
    assert_eq!(p.route(k, t + ms(3050)).unwrap().outer_l3, 1200);
    assert!(p.route(k, t + ms(5900)).is_none());
}

#[test]
fn registration_caps_and_invalid_config() {
    assert!(Policy::new(Config::new(52, 52), 1).is_err());
    assert!(Policy::new(Config::new(1200, 52), 0).is_err());
    let mut p = policy();
    assert_eq!(p.add_path(0, 1100), Err(PolicyError::InvalidSize));
    for i in 0..8 {
        p.add_path(i, 1500).unwrap();
    }
    assert_eq!(p.add_path(2, 1500), Err(PolicyError::DuplicatePath));
    assert_eq!(p.add_path(8, 1500), Err(PolicyError::TooManyPaths));
}

#[test]
fn independent_goodput_feedback_cannot_refresh_or_clear_probe_evidence() {
    let t = Instant::now();
    let mut p = policy();
    let k = p.add_path(0, 1500).unwrap();
    prove(&mut p, k, 1, 1200, t, 10);
    let mut loss_token = 2;
    for i in 1..=3 {
        p.record_probe(k, token(loss_token), 1200, t + ms(i * 100))
            .unwrap();
        loss_token += 1;
    }
    p.expire(t + ms(1400));
    let measured = p.path_stats(k, t + ms(1401)).unwrap();
    assert!(measured.loss_per_mille > 0);
    assert_eq!(measured.srtt, Some(ms(10)));
    p.observe_goodput(k, 100_000_000, t + ms(1402)).unwrap();
    let after = p.path_stats(k, t + ms(1403)).unwrap();
    assert_eq!(after.loss_per_mille, measured.loss_per_mille);
    assert_eq!(after.goodput_bps, Some(100_000_000));
    assert_eq!(
        p.observe_goodput(k, 0, t + ms(1404)),
        Err(PolicyError::InvalidQuality)
    );
    p.observe_quality(k, None, 200, t + ms(1405)).unwrap();
    assert_eq!(
        p.path_stats(k, t + ms(1406)).unwrap().goodput_bps,
        Some(100_000_000)
    );
    assert!(p.path_stats(k, t + ms(4500)).unwrap().goodput_bps.is_none());
    assert!(p.path_stats(k, t + ms(4500)).unwrap().srtt.is_none());
}

#[test]
fn a_loaded_path_does_not_monopolize_bulk_against_a_faster_unmeasured_standby() {
    let t = Instant::now();
    let mut p = policy();
    let loaded = p.add_path(0, 1500).unwrap();
    let standby = p.add_path(1, 1500).unwrap();
    prove(&mut p, loaded, 1, 1200, t, 55);
    p.observe_goodput(loaded, 450_000_000, t + ms(56)).unwrap();
    assert_eq!(
        p.select(TrafficClass::Bulk, t + ms(56)).unwrap().key,
        loaded
    );
    prove(&mut p, standby, 2, 1200, t + ms(60), 4);
    assert_eq!(
        p.select(TrafficClass::Bulk, t + ms(65)).unwrap().key,
        loaded
    );
    assert_eq!(
        p.select(TrafficClass::Bulk, t + ms(1060)).unwrap().key,
        standby
    );
}

#[test]
fn one_path_matches_ranking_with_an_unproven_standby() {
    // The reference always executes the multi-path selector, but has exactly
    // the same usable paths as the single-path side throughout this test.
    let t = Instant::now();
    let mut one = policy();
    let mut many = policy();
    let home = one.add_path(3, 1500).unwrap();
    assert_eq!(many.add_path(3, 1500).unwrap(), home);
    let alt = many.add_path(7, 1280).unwrap();
    let compare = |a: &mut Policy, b: &mut Policy, at: Instant| {
        for class in [TrafficClass::Realtime, TrafficClass::Bulk] {
            assert_eq!(a.select(class, at), b.select(class, at));
        }
    };
    compare(&mut one, &mut many, t);
    for p in [&mut one, &mut many] {
        prove(p, home, 1, 1200, t, 4);
        prove(p, home, 2, 1500, t + ms(5), 50);
    }
    compare(&mut one, &mut many, t + ms(60));
    // Upper proof expires before a newer floor proof.
    for p in [&mut one, &mut many] {
        prove(p, home, 3, 1200, t + ms(1000), 40);
    }
    compare(&mut one, &mut many, t + ms(3100));
    compare(&mut one, &mut many, t + ms(4100));
    for p in [&mut one, &mut many] {
        let fresh = p.hard_down(home).unwrap();
        assert!(p.route(home, t + ms(4200)).is_none());
        prove(p, fresh, 4, 1200, t + ms(4200), 40);
    }
    compare(&mut one, &mut many, t + ms(4250));
    assert_eq!(one.add_path(7, 1280).unwrap(), alt);
    for p in [&mut one, &mut many] {
        prove(p, alt, 5, 1200, t + ms(4260), 2);
    }
    // Newly available challenger must observe the same hold and dwell.
    for dt in [4263, 4500, 4700, 5300] {
        compare(&mut one, &mut many, t + ms(dt));
    }
}
