use super::*;

struct Probes {
    start: Instant,
    next_token: u128,
}

impl Probes {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            next_token: 0,
        }
    }
    fn at(&self, ms: u64) -> Instant {
        self.start + Duration::from_millis(ms)
    }
    fn token(&mut self) -> ProbeToken {
        self.next_token += 1;
        self.next_token.to_be_bytes()
    }
    fn receipt(&mut self, p: &mut Policy, k: PathKey, size: u16, sent: u64, rtt: u64) {
        let token = self.token();
        p.record_probe(k, token, size, self.at(sent)).unwrap();
        p.ack_probe(k, token, size, self.at(sent + rtt)).unwrap();
    }
    fn short(&mut self, p: &mut Policy, k: PathKey, sent: u64, rtt: Option<u64>) {
        let token = self.token();
        p.record_health(k, token, self.at(sent)).unwrap();
        if let Some(rtt) = rtt {
            p.ack_health(k, token, self.at(sent + rtt)).unwrap();
        }
    }
}

#[test]
fn split_fallback_excludes_a_silent_carrier_while_a_slow_one_still_delivers() {
    let mut p = Policy::new(Config::new(1200, 48), 1).unwrap();
    let mut probes = Probes::new();
    let silent = p.add_path(0, 1500).unwrap();
    let slow = p.add_path(1, 1500).unwrap();
    probes.receipt(&mut p, silent, 1500, 0, 10);
    probes.receipt(&mut p, slow, 1500, 10, 10);
    probes.receipt(&mut p, slow, 1500, 100, 110);
    probes.receipt(&mut p, slow, 1200, 240, 130);
    let now = probes.at(380);
    assert!(p.nondegraded_route(silent, now).is_none());
    assert!(p.nondegraded_route(slow, now).is_none());
    assert!(p.route(silent, now).is_some());
    assert!(p.split_fallback_route(silent, now).is_none());
    assert!(p.split_fallback_route(slow, now).is_some());
    // Both probes age out. Keep the existing last resort until PMTU expires.
    assert!(p.split_fallback_route(silent, probes.at(800)).is_some());
    assert!(p.split_fallback_route(slow, probes.at(800)).is_some());
    assert!(p.split_fallback_route(silent, probes.at(3010)).is_none());
    let reset = p.hard_down(slow).unwrap();
    assert!(p.split_fallback_route(slow, probes.at(3011)).is_none());
    assert!(p.split_fallback_route(reset, probes.at(3011)).is_none());
}

#[test]
fn single_path_requires_one_fresh_proof_after_start_or_epoch_reset() {
    let mut p = Policy::new(Config::new(1200, 48), 1).unwrap();
    let mut probes = Probes::new();
    let old = p.add_path(0, 1500).unwrap();
    assert!(p.nondegraded_route(old, probes.at(0)).is_none());
    probes.receipt(&mut p, old, 1400, 0, 5);
    assert_eq!(
        p.nondegraded_route(old, probes.at(5)).unwrap().inner_mtu,
        1352
    );
    assert!(p.parallel_route(old, probes.at(5)).is_none());
    // A local EMSGSIZE above the confirmed size retains it in ordinary route
    // state, but must not confer a receipt for the new epoch.
    let new = p.too_large(old, 1500, probes.at(6)).unwrap();
    assert!(p.route(new, probes.at(6)).is_some());
    assert!(p.nondegraded_route(new, probes.at(6)).is_none());
    assert!(p.nondegraded_route(old, probes.at(6)).is_none());
    let new = p.hard_down(new).unwrap();
    probes.receipt(&mut p, new, 1200, 10, 5);
    let floor = p.nondegraded_route(new, probes.at(16)).unwrap();
    assert!(floor.sufficient(1152));
    assert!(!floor.sufficient(1153));
    assert!(p.parallel_route(new, probes.at(16)).is_none());
}

#[test]
fn expired_lease_and_repeated_slow_acks_cannot_spend_an_old_mtu() {
    let mut p = Policy::new(Config::new(1200, 48), 1).unwrap();
    let mut probes = Probes::new();
    let k = p.add_path(0, 1500).unwrap();
    probes.receipt(&mut p, k, 1500, 0, 10);
    probes.receipt(&mut p, k, 1500, 100, 10);
    assert!(p.parallel_route(k, probes.at(110)).is_some());
    let late = probes.token();
    p.record_probe(k, late, 1500, probes.at(300)).unwrap();
    assert_eq!(p.route(k, probes.at(461)).unwrap().inner_mtu, 1452);
    assert!(p.nondegraded_route(k, probes.at(461)).is_none());
    probes.receipt(&mut p, k, 1200, 470, 10);
    assert!(p.nondegraded_route(k, probes.at(480)).is_none());
    probes.receipt(&mut p, k, 1200, 570, 10);
    p.ack_probe(k, late, 1500, probes.at(585)).unwrap();
    assert_eq!(p.route(k, probes.at(585)).unwrap().outer_l3, 1500);
    for r in [
        p.parallel_route(k, probes.at(585)),
        p.nondegraded_route(k, probes.at(585)),
    ] {
        assert_eq!(r.unwrap().outer_l3, 1200);
    }
    probes.receipt(&mut p, k, 1200, 670, 100);
    assert!(p.nondegraded_route(k, probes.at(770)).is_some());
    probes.receipt(&mut p, k, 1500, 780, 100);
    assert!(p.nondegraded_route(k, probes.at(880)).is_none());
    probes.receipt(&mut p, k, 1200, 900, 10);
    assert!(p.nondegraded_route(k, probes.at(910)).is_none());
    probes.receipt(&mut p, k, 1300, 1000, 10);
    assert_eq!(p.parallel_route(k, probes.at(1010)).unwrap().outer_l3, 1300);
    assert_eq!(
        p.nondegraded_route(k, probes.at(1010)).unwrap().outer_l3,
        1300
    );
    probes.receipt(&mut p, k, 1500, 1100, 10);
    assert_eq!(p.parallel_route(k, probes.at(1110)).unwrap().outer_l3, 1500);
}

#[test]
fn fast_failure_withdraws_large_route_and_leaves_only_the_smaller_proof() {
    let mut cfg = Config::new(1200, 48);
    cfg.fast_realtime = true;
    cfg.shared_fast_path = true;
    let mut p = Policy::new(cfg, 1).unwrap();
    let mut probes = Probes::new();
    let wide = p.add_path(0, 1500).unwrap();
    let narrow = p.add_path(1, 1280).unwrap();
    probes.receipt(&mut p, wide, 1500, 0, 1);
    probes.receipt(&mut p, narrow, 1280, 0, 5);
    probes.receipt(&mut p, wide, 1500, 10, 1);
    assert_eq!(
        p.select(TrafficClass::Bulk, probes.at(12)).unwrap().key,
        wide
    );
    for sent in [40, 60, 80] {
        probes.short(&mut p, wide, sent, Some(1));
    }
    for sent in [100, 120] {
        probes.short(&mut p, wide, sent, None);
        probes.short(&mut p, narrow, sent, Some(5));
    }
    assert!(p.nondegraded_route(wide, probes.at(140)).is_some());
    let failed = probes.at(146);
    assert!(p.route(wide, failed).unwrap().sufficient(1440));
    assert!(p.nondegraded_route(wide, failed).is_none());
    let fallback = p.nondegraded_route(narrow, failed).unwrap();
    assert_eq!(fallback.inner_mtu, 1232);
    assert!(p.parallel_route(narrow, failed).is_none());
    assert_eq!(p.select(TrafficClass::Bulk, failed).unwrap().key, narrow);
    probes.short(&mut p, wide, 150, Some(1));
    assert!(p.nondegraded_route(wide, probes.at(152)).is_none());
    for sent in [200, 400, 600, 800] {
        probes.receipt(&mut p, wide, 1200, sent, 1);
    }
    for sent in [900, 920, 940] {
        probes.short(&mut p, wide, sent, Some(1));
    }
    assert_eq!(p.route(wide, probes.at(942)).unwrap().outer_l3, 1500);
    assert_eq!(
        p.parallel_route(wide, probes.at(942)).unwrap().outer_l3,
        1200
    );
}

#[test]
fn long_stable_rtt_allows_single_path_before_and_after_parallel_qualification() {
    let mut p = Policy::new(Config::new(1200, 48), 1).unwrap();
    let k = p.add_path(0, 1500).unwrap();
    let mut probes = Probes::new();
    probes.receipt(&mut p, k, 1200, 0, 600);
    assert_eq!(
        p.nondegraded_route(k, probes.at(1000)).unwrap().outer_l3,
        1200
    );
    probes.receipt(&mut p, k, 1500, 1100, 600);
    assert_eq!(p.parallel_route(k, probes.at(1800)).unwrap().outer_l3, 1500);
}

#[test]
fn narrow_collapsed_path_yields_immediately_to_full_mtu_path_until_recovered() {
    let mut p = Policy::new(Config::new(1200, 48), 1).unwrap();
    let mut probes = Probes::new();
    let quic = p
        .add_path_with_overhead(0, 1500, Delivery::Datagram, 56)
        .unwrap();
    let gre = p
        .add_path_with_overhead(1, 1500, Delivery::Datagram, 44)
        .unwrap();

    // Both start wide; lower-latency QUIC wins.
    probes.receipt(&mut p, quic, 1500, 0, 30);
    probes.receipt(&mut p, gre, 1500, 0, 40);
    assert_eq!(
        p.select(TrafficClass::Bulk, probes.at(50)).unwrap().key,
        quic
    );
    assert_eq!(
        p.select(TrafficClass::Realtime, probes.at(50)).unwrap().key,
        quic
    );

    // QUIC collapses via too_large and re-proves only floor/1222 (< 1280 inner).
    let quic = p.too_large(quic, 1500, probes.at(100)).unwrap();
    assert_eq!(
        p.select(TrafficClass::Bulk, probes.at(100)).unwrap().key,
        gre
    );
    assert_eq!(
        p.select(TrafficClass::Realtime, probes.at(100)).unwrap().key,
        gre
    );

    // Even well past min_dwell and bulk_hold, a faster narrow (< 1280) path
    // must not preempt a healthy full-MTU path.
    for sec in 0..8u64 {
        let base = 200 + sec * 1000;
        probes.receipt(&mut p, quic, 1200, base, 30);
        probes.receipt(&mut p, quic, 1222, base + 200, 30);
        probes.receipt(&mut p, gre, 1500, base, 40);
        let check = probes.at(base + 300);
        assert!(p.route(quic, check).unwrap().inner_mtu < QUIC_SAFE_INNER_MTU);
        assert_eq!(p.select(TrafficClass::Bulk, check).unwrap().key, gre);
        assert_eq!(p.select(TrafficClass::Realtime, check).unwrap().key, gre);
    }

    // Once QUIC recovers >= QUIC_SAFE_INNER_MTU (1336 - 56 = 1280), it becomes
    // eligible again and wins back after the hold interval.
    probes.receipt(&mut p, quic, 1336, 9000, 30);
    probes.receipt(&mut p, gre, 1500, 9000, 40);
    assert_eq!(
        p.route(quic, probes.at(9050)).unwrap().inner_mtu,
        QUIC_SAFE_INNER_MTU
    );
    assert_eq!(
        p.select(TrafficClass::Bulk, probes.at(9050)).unwrap().key,
        gre
    );
    assert_eq!(
        p.select(TrafficClass::Realtime, probes.at(9050)).unwrap().key,
        gre
    );
    for sec in 10..12u64 {
        let base = sec * 1000;
        probes.receipt(&mut p, quic, 1336, base, 30);
        probes.receipt(&mut p, gre, 1500, base, 40);
    }
    assert_eq!(
        p.select(TrafficClass::Realtime, probes.at(11200))
            .unwrap()
            .key,
        quic
    );
    for sec in 12..16u64 {
        let base = sec * 1000;
        probes.receipt(&mut p, quic, 1336, base, 30);
        probes.receipt(&mut p, gre, 1500, base, 40);
    }
    assert_eq!(
        p.select(TrafficClass::Bulk, probes.at(15200)).unwrap().key,
        quic
    );

    // Last-resort fallback: if no wide path exists, a narrow path is still usable.
    let quic = p.too_large(quic, 1336, probes.at(16000)).unwrap();
    probes.receipt(&mut p, quic, 1200, 16010, 30);
    let _ = p.hard_down(gre).unwrap();
    let only = p.select(TrafficClass::Bulk, probes.at(16050)).unwrap();
    assert_eq!(only.key, quic);
    assert!(only.inner_mtu < QUIC_SAFE_INNER_MTU);
}

#[test]
fn fast_route_prefers_full_mtu_standby_over_collapsed_narrow_standby() {
    let mut cfg = Config::new(1200, 48);
    cfg.fast_realtime = true;
    cfg.shared_fast_path = true;
    let mut p = Policy::new(cfg, 1).unwrap();
    let mut probes = Probes::new();
    let active = p.add_path(0, 1500).unwrap();
    let narrow = p.add_path(1, 1500).unwrap();
    let wide = p.add_path(2, 1500).unwrap();

    probes.receipt(&mut p, active, 1500, 0, 20);
    probes.receipt(&mut p, narrow, 1200, 0, 10);
    probes.receipt(&mut p, wide, 1500, 0, 30);
    assert_eq!(
        p.select(TrafficClass::Bulk, probes.at(40)).unwrap().key,
        active
    );

    // Warm fast-health on active path, then fail it while both standbys respond.
    for sent in [60, 80, 100] {
        probes.short(&mut p, active, sent, Some(20));
    }
    for sent in [140, 160] {
        probes.short(&mut p, active, sent, None);
        probes.short(&mut p, narrow, sent, Some(10));
        probes.short(&mut p, wide, sent, Some(30));
    }
    let failed = probes.at(260);
    assert!(p.route(narrow, failed).unwrap().inner_mtu < QUIC_SAFE_INNER_MTU);
    assert!(p.route(wide, failed).unwrap().inner_mtu >= QUIC_SAFE_INNER_MTU);
    assert_eq!(p.select(TrafficClass::Bulk, failed).unwrap().key, wide);
    assert_eq!(p.fast_switches(), 1);
}
