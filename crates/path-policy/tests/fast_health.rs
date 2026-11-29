use perekat_path_policy::{Config, PathKey, Policy, PolicyError, TrafficClass};
use std::time::{Duration, Instant};
fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
fn tok(n: u32) -> [u8; 16] {
    (n as u128 + 1).to_be_bytes()
}
fn probe(p: &mut Policy, k: PathKey, t: Instant, size: u16, id: u32, rtt: u64) {
    p.record_probe(k, tok(id), size, t).unwrap();
    p.ack_probe(k, tok(id), size, t + ms(rtt)).unwrap();
}
fn health(p: &mut Policy, k: PathKey, start: Instant, id: u32, rtt: u64) {
    p.record_health(k, tok(id), start).unwrap();
    p.ack_health(k, tok(id), start + ms(rtt)).unwrap();
}
struct Pair {
    p: Policy,
    t: Instant,
    a: PathKey,
    b: PathKey,
}
fn ready() -> Pair {
    ready_mode(false)
}
fn ready_mode(shared: bool) -> Pair {
    let t = Instant::now();
    let mut c = Config::new(1200, 48);
    c.fast_realtime = true;
    c.shared_fast_path = shared;
    let mut p = Policy::new(c, 1).unwrap();
    let a = p.add_path(0, 1500).unwrap();
    let b = p.add_path(1, 1280).unwrap();
    probe(&mut p, a, t, 1500, 1, 1);
    probe(&mut p, b, t, 1280, 2, 12);
    assert_eq!(p.select(TrafficClass::Bulk, t + ms(13)).unwrap().key, a);
    assert_eq!(p.select(TrafficClass::Realtime, t + ms(13)).unwrap().key, a);
    for i in 1..=3u32 {
        let at = t + ms(20 * u64::from(i));
        health(&mut p, a, at, 100 + i, 1);
        health(&mut p, b, at, 200 + i, 12);
    }
    Pair { p, t, a, b }
}
fn fail(x: &mut Pair) {
    for i in 4..=5u32 {
        let at = x.t + ms(20 * u64::from(i));
        x.p.record_health(x.a, tok(100 + i), at).unwrap();
        health(&mut x.p, x.b, at, 200 + i, 12);
    }
}

#[test]
fn early_move_requires_two_spaced_overdue_requests_and_a_recent_proven_alternate() {
    let mut x = ready();
    fail(&mut x);
    let t = x.t;
    assert_eq!(
        x.p.select(TrafficClass::Realtime, t + ms(124)).unwrap().key,
        x.a
    );
    let rt = x.p.select(TrafficClass::Realtime, t + ms(126)).unwrap();
    assert_eq!(rt.key, x.b);
    assert_eq!(rt.inner_mtu, 1232);
    assert_eq!(
        x.p.select(TrafficClass::Bulk, t + ms(126)).unwrap().key,
        x.a
    );
    assert_eq!(x.p.fast_switches(), 1);
    // This is selection only, not a path-down event or revocation of its valid large MTU.
    assert_eq!(x.p.route(x.a, t + ms(127)).unwrap().outer_l3, 1500);
}
#[test]
fn one_loss_a_reordered_old_ack_or_two_burst_writes_do_not_preempt() {
    let mut x = ready();
    let t = x.t;
    x.p.record_health(x.a, tok(500), t + ms(80)).unwrap();
    health(&mut x.p, x.b, t + ms(80), 600, 8);
    health(&mut x.p, x.b, t + ms(100), 601, 8);
    assert_eq!(
        x.p.select(TrafficClass::Realtime, t + ms(125)).unwrap().key,
        x.a
    );
    health(&mut x.p, x.a, t + ms(126), 501, 4); // proves responsiveness past the first hole
    x.p.ack_health(x.a, tok(500), t + ms(135)).unwrap();
    x.p.record_health(x.a, tok(502), t + ms(140)).unwrap();
    x.p.record_health(x.a, tok(503), t + ms(141)).unwrap();
    health(&mut x.p, x.b, t + ms(142), 602, 8);
    health(&mut x.p, x.b, t + ms(162), 603, 8);
    assert_eq!(
        x.p.select(TrafficClass::Realtime, t + ms(185)).unwrap().key,
        x.a
    );
    assert_eq!(x.p.fast_switches(), 0);
}
#[test]
fn missing_or_asymmetric_standby_is_not_eligible_for_fast_preemption() {
    for mode in ["stale", "one", "slow", "newer_miss", "unproved"] {
        let mut x = ready();
        let t = x.t;
        for (seq, at) in [(501, 100), (502, 120)] {
            x.p.record_health(x.a, tok(seq), t + ms(at)).unwrap();
        }
        if mode == "unproved" {
            x.b = x.p.reset_path(x.b, 1280).unwrap();
        }
        if mode != "stale" {
            health(
                &mut x.p,
                x.b,
                t + ms(100),
                601,
                if mode == "slow" { 65 } else { 8 },
            );
            if mode != "one" {
                health(
                    &mut x.p,
                    x.b,
                    t + ms(120),
                    602,
                    if mode == "slow" { 65 } else { 8 },
                );
            }
        }
        if mode == "newer_miss" {
            x.p.record_health(x.b, tok(603), t + ms(140)).unwrap();
        }
        assert_eq!(
            x.p.select(TrafficClass::Realtime, t + ms(200)).unwrap().key,
            x.a,
            "{mode}"
        );
    }
}
#[test]
fn idle_or_unsupported_health_does_not_blacklist_a_path_forever() {
    let mut x = ready();
    fail(&mut x);
    assert_eq!(
        x.p.select(TrafficClass::Realtime, x.t + ms(126))
            .unwrap()
            .key,
        x.b
    );
    // Ordinary authenticated PMTU and RTT evidence remains good on A. The
    // dedicated health stream stops entirely when the application is idle.
    for i in 1..=4u32 {
        let at = x.t + ms(1000 * u64::from(i));
        probe(&mut x.p, x.a, at, 1500, 800 + i, 2);
        probe(&mut x.p, x.b, at, 1280, 900 + i, 25);
        x.p.select(TrafficClass::Realtime, at + ms(26));
    }
    assert_eq!(
        x.p.select(TrafficClass::Realtime, x.t + ms(4250))
            .unwrap()
            .key,
        x.a
    );
}
#[test]
fn newest_route_epoch_disallows_old_fast_receipts_and_old_quarantine() {
    for mode in ["hard", "reset", "generation", "too_large", "silent"] {
        let mut x = ready();
        let t = x.t;
        x.p.record_health(x.a, tok(600), t + ms(75)).unwrap();
        let old = x.a;
        match mode {
            "hard" => {
                x.a = x.p.hard_down(old).unwrap();
            }
            "reset" => {
                x.a = x.p.reset_path(old, 1500).unwrap();
            }
            "generation" => {
                x.p.set_generation(2).unwrap();
                x.a = x.p.key(0).unwrap();
            }
            "too_large" => {
                x.a = x.p.too_large(old, 1500, t + ms(80)).unwrap();
            }
            _ => {
                for (id, at) in [(701, 100), (702, 200)] {
                    x.p.record_probe(old, tok(id), 1500, t + ms(at)).unwrap();
                }
                probe(&mut x.p, old, t + ms(210), 1200, 703, 2);
                x.p.expire(t + ms(1250));
                x.a = x.p.key(0).unwrap();
            }
        }
        assert_ne!(x.a, old, "{mode}");
        assert_eq!(
            x.p.ack_health(old, tok(600), t + ms(1280)),
            Err(PolicyError::StalePath),
            "{mode}"
        );
        assert_eq!(
            x.p.ack_health(x.a, tok(600), t + ms(1280)),
            Err(PolicyError::UnknownToken),
            "{mode}"
        );
    }
}
#[test]
fn a_health_receipt_never_grants_mtu_or_revives_expired_routes() {
    let t = Instant::now();
    let mut c = Config::new(1200, 48);
    c.fast_realtime = true;
    let mut p = Policy::new(c, 1).unwrap();
    let a = p.add_path(0, 1500).unwrap();
    health(&mut p, a, t, 1, 1);
    assert!(p.select(TrafficClass::Realtime, t + ms(2)).is_none());
    probe(&mut p, a, t + ms(5), 1500, 2, 1);
    health(&mut p, a, t + ms(2990), 3, 1);
    assert!(p.select(TrafficClass::Realtime, t + ms(3010)).is_none());
}
#[test]
fn disabled_policy_does_not_report_or_preempt_and_slots_are_bounded() {
    let t = Instant::now();
    let mut p = Policy::new(Config::new(1200, 48), 1).unwrap();
    let a = p.add_path(0, 1500).unwrap();
    assert_eq!(
        p.record_health(a, tok(1), t),
        Err(PolicyError::HealthDisabled)
    );
    let mut x = ready();
    for i in 0..16u32 {
        x.p.record_health(x.a, tok(1600 + i), x.t + ms(80 + u64::from(i)))
            .unwrap();
    }
    assert_eq!(
        x.p.record_health(x.a, tok(1600), x.t + ms(96)),
        Err(PolicyError::DuplicateToken)
    );
    assert_eq!(
        x.p.record_health(x.a, tok(1800), x.t + ms(96)),
        Err(PolicyError::TooManyProbes)
    );
    assert_eq!(
        x.p.ack_health(x.a, tok(1600), x.t + ms(330)),
        Err(PolicyError::Expired)
    );
    x.p.record_health(x.a, tok(1800), x.t + ms(340)).unwrap();
}
#[test]
fn hard_down_of_the_only_alternate_overrides_soft_recovery_hold() {
    let mut x = ready();
    fail(&mut x);
    assert_eq!(
        x.p.select(TrafficClass::Realtime, x.t + ms(126))
            .unwrap()
            .key,
        x.b
    );
    x.p.hard_down(x.b).unwrap();
    assert_eq!(
        x.p.select(TrafficClass::Realtime, x.t + ms(127))
            .unwrap()
            .key,
        x.a
    );
    assert_eq!(x.p.fast_switches(), 1);
}

#[test]
fn health_and_mtu_token_namespaces_cannot_cross_confirm_or_reuse_pending_tokens() {
    let mut x = ready();
    let t = x.t + ms(80);
    x.p.record_health(x.a, tok(7001), t).unwrap();
    assert_eq!(
        x.p.record_probe(x.a, tok(7001), 1500, t),
        Err(PolicyError::DuplicateToken)
    );
    assert_eq!(
        x.p.ack_probe(x.a, tok(7001), 1500, t + ms(4)),
        Err(PolicyError::UnknownToken)
    );
    x.p.record_probe(x.b, tok(7002), 1280, t).unwrap();
    assert_eq!(
        x.p.record_health(x.a, tok(7002), t),
        Err(PolicyError::DuplicateToken)
    );
    assert_eq!(
        x.p.ack_health(x.b, tok(7002), t + ms(4)),
        Err(PolicyError::UnknownToken)
    );
    assert_eq!(
        x.p.ack_health(x.b, tok(7001), t + ms(4)),
        Err(PolicyError::UnknownToken)
    );
    x.p.ack_health(x.a, tok(7001), t + ms(4)).unwrap();
    assert_eq!(
        x.p.ack_health(x.a, tok(7001), t + ms(5)),
        Err(PolicyError::UnknownToken)
    );
}
#[test]
fn late_packets_do_not_clear_quarantine_without_three_independent_new_timely_replies() {
    let t = Instant::now();
    let mut cfg = Config::new(1200, 48);
    cfg.fast_realtime = true;
    cfg.realtime_hold = Duration::ZERO;
    cfg.min_dwell = Duration::ZERO;
    let mut p = Policy::new(cfg, 1).unwrap();
    let a = p.add_path(0, 1500).unwrap();
    let b = p.add_path(1, 1280).unwrap();
    probe(&mut p, a, t, 1500, 1, 1);
    probe(&mut p, b, t, 1280, 2, 12);
    assert_eq!(p.select(TrafficClass::Realtime, t + ms(14)).unwrap().key, a);
    for i in 1..=3 {
        health(&mut p, a, t + ms(i * 20), 10 + i as u32, 1);
        health(&mut p, b, t + ms(i * 20), 20 + i as u32, 12);
    }
    for i in 4..=5 {
        p.record_health(a, tok(10 + i as u32), t + ms(i * 20))
            .unwrap();
        health(&mut p, b, t + ms(i * 20), 20 + i as u32, 12);
    }
    assert_eq!(
        p.select(TrafficClass::Realtime, t + ms(126)).unwrap().key,
        b
    );
    // Very late primary ACKs are authenticated but not permission to fail back.
    p.ack_health(a, tok(14), t + ms(160)).unwrap();
    p.ack_health(a, tok(15), t + ms(170)).unwrap();
    for (i, at) in [(0, 800), (1, 820)] {
        health(&mut p, a, t + ms(at), 50 + i, 1);
    }
    assert_eq!(
        p.select(TrafficClass::Realtime, t + ms(877)).unwrap().key,
        b
    );
    health(&mut p, a, t + ms(878), 52, 1);
    assert_eq!(
        p.select(TrafficClass::Realtime, t + ms(880)).unwrap().key,
        a
    );
    assert_eq!(p.fast_switches(), 1);
}

#[test]
fn unclassified_bulk_and_realtime_share_the_same_proven_switch_and_cooldown() {
    let mut x = ready_mode(true);
    fail(&mut x);
    let now = x.t + ms(126);
    let b = x.p.select(TrafficClass::Bulk, now).unwrap();
    assert_eq!(b.key, x.b);
    assert_eq!(b.inner_mtu, 1232);
    assert_eq!(x.p.select(TrafficClass::Realtime, now), Some(b));
    assert_eq!(x.p.fast_switches(), 1);
    assert_eq!(
        x.p.select(TrafficClass::Bulk, now + ms(10)).unwrap().key,
        x.b
    );
    // The original larger DF proof is still available for an individual
    // packet that cannot fit on the preferred path.
    assert_eq!(x.p.route(x.a, now).unwrap().inner_mtu, 1452);
}

#[test]
fn general_mode_ignores_rate_samples_from_a_demoted_path_until_recovery() {
    let mut x = ready_mode(true);
    x.p.observe_goodput(x.a, 4_000_000_000, x.t + ms(75))
        .unwrap();
    fail(&mut x);
    let switched = x.t + ms(126);
    assert_eq!(x.p.select(TrafficClass::Bulk, switched).unwrap().key, x.b);
    assert_eq!(x.p.path_stats(x.a, switched).unwrap().goodput_bps, None);
    // These ACKs can still count bytes sent before a newly established fault.
    x.p.observe_goodput(x.a, 614_000_000, x.t + ms(900))
        .unwrap();
    x.p.observe_goodput(x.b, 340_000_000, x.t + ms(1000))
        .unwrap();
    assert_eq!(
        x.p.path_stats(x.a, x.t + ms(1000)).unwrap().goodput_bps,
        None
    );
    assert_eq!(
        x.p.path_stats(x.b, x.t + ms(1000)).unwrap().goodput_bps,
        Some(340_000_000)
    );
    x.p.observe_goodput(x.a, 40_000_000, x.t + ms(3200))
        .unwrap();
    assert_eq!(
        x.p.path_stats(x.a, x.t + ms(3200)).unwrap().goodput_bps,
        Some(40_000_000)
    );
}

#[test]
fn local_denial_needs_an_active_epoch_and_two_new_authenticated_standby_receipts() {
    let mut s = ready_mode(true);
    let t = s.t;
    assert!(s
        .p
        .alternate_after_local_denial(s.a, t + ms(80), t + ms(125))
        .is_none());
    health(&mut s.p, s.b, t + ms(80), 1800, 10);
    assert!(s
        .p
        .alternate_after_local_denial(s.a, t + ms(80), t + ms(125))
        .is_none());
    health(&mut s.p, s.b, t + ms(100), 1801, 11);
    assert_eq!(
        s.p.alternate_after_local_denial(s.a, t + ms(80), t + ms(125))
            .unwrap()
            .key,
        s.b
    );
    assert!(s
        .p
        .alternate_after_local_denial(s.b, t + ms(80), t + ms(125))
        .is_none());
    let next = s.p.hard_down(s.a).unwrap();
    assert!(s.p.route(s.a, t + ms(125)).is_none());
    assert!(s.p.route(next, t + ms(125)).is_none());
    assert!(s
        .p
        .alternate_after_local_denial(s.a, t + ms(80), t + ms(125))
        .is_none());
    assert_eq!(
        s.p.select(TrafficClass::Bulk, t + ms(126)).unwrap().key,
        s.b
    );
    assert!(s.p.ack_probe(next, tok(1), 1500, t + ms(127)).is_err());
    // The existing ordinary floor and full-size DF protocol reacquire the
    // configured transport without an interface bounce or a synthetic ACK.
    probe(&mut s.p, next, t + ms(150), 1200, 1900, 3);
    probe(&mut s.p, next, t + ms(175), 1500, 1901, 4);
    assert_eq!(s.p.route(next, t + ms(181)).unwrap().outer_l3, 1500);
}

#[test]
fn adaptive_fast_switch_works_at_42ms_and_80ms_rtt() {
    for (rtt_ms, max_switch_ms) in [(42u64, 130u64), (80u64, 210u64)] {
        let t = Instant::now();
        let mut cfg = Config::new(1200, 48);
        cfg.fast_realtime = true;
        cfg.shared_fast_path = true;
        let mut p = Policy::new(cfg, 1).unwrap();
        let a = p.add_path(0, 1500).unwrap();
        let b = p.add_path(1, 1460).unwrap();
        probe(&mut p, a, t, 1500, 1, rtt_ms);
        probe(&mut p, b, t, 1460, 2, rtt_ms + 4);
        assert_eq!(
            p.select(TrafficClass::Bulk, t + ms(rtt_ms + 5)).unwrap().key,
            a
        );
        for i in 1..=3u32 {
            let at = t + ms(20 * u64::from(i));
            health(&mut p, a, at, 100 + i, rtt_ms);
            health(&mut p, b, at, 200 + i, rtt_ms + 4);
        }
        let fail_start = t + ms(120 + rtt_ms);
        for step in 0..2u32 {
            let at = fail_start + ms(20 * u64::from(step));
            p.record_health(a, tok(300 + step), at).unwrap();
            health(&mut p, b, at, 400 + step, rtt_ms + 4);
        }
        let switch_at = fail_start + ms(max_switch_ms);
        assert_eq!(
            p.select(TrafficClass::Bulk, switch_at).unwrap().key,
            b,
            "expected fast switch within {max_switch_ms}ms at {rtt_ms}ms RTT"
        );
        assert_eq!(p.fast_switches(), 1);
    }
}

#[test]
fn asymmetric_cross_path_ack_preserves_live_forward_lane_without_skewing_rtt() {
    let t = Instant::now();
    let mut cfg = Config::new(1200, 48);
    cfg.fast_realtime = true;
    cfg.shared_fast_path = true;
    let mut p = Policy::new(cfg, 1).unwrap();
    let a = p.add_path(0, 1500).unwrap();
    let b = p.add_path(1, 1460).unwrap();
    probe(&mut p, a, t, 1500, 1, 24);
    probe(&mut p, b, t, 1460, 2, 60);
    assert_eq!(p.select(TrafficClass::Bulk, t + ms(65)).unwrap().key, a);
    for i in 1..=3u32 {
        let at = t + ms(70 + 20 * u64::from(i));
        health(&mut p, a, at, 100 + i, 24);
        health(&mut p, b, at, 200 + i, 60);
    }
    let direct_srtt = p.path_stats(a, t + ms(160)).unwrap().srtt.unwrap();
    // Simulate B->A cut on path 0: A receives CROSS_PROBE_ACK & CROSS_HEALTH_REPLY via path 1 (higher latency ~90ms).
    for i in 1..=4u32 {
        let at = t + ms(160 + 20 * u64::from(i));
        p.record_health(a, tok(300 + i), at).unwrap();
        p.ack_health_cross(tok(300 + i), at + ms(90)).unwrap();
        p.record_probe(a, tok(400 + i), 1500, at).unwrap();
        assert_eq!(p.ack_probe_cross(tok(400 + i), 1500, at + ms(90)).unwrap(), a);
        health(&mut p, b, at, 500 + i, 60);
    }
    assert_eq!(p.select(TrafficClass::Bulk, t + ms(335)).unwrap().key, a);
    assert_eq!(p.fast_switches(), 0);
    // Cross-path latency must not inflate path 0's own RTT estimate.
    assert_eq!(p.path_stats(a, t + ms(335)).unwrap().srtt.unwrap(), direct_srtt);
}
