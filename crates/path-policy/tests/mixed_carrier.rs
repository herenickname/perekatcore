use perekat_path_policy::{Config, Delivery, PathKey, Policy, TrafficClass};
use std::time::{Duration, Instant};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn policy() -> Policy {
    let mut cfg = Config::new(1200, 48);
    cfg.fast_realtime = true;
    cfg.shared_fast_path = true;
    Policy::new(cfg, 1).unwrap()
}

fn prove(p: &mut Policy, k: PathKey, start: Instant, rtt: u64) {
    let token = (u128::from(k.id) + 1).to_be_bytes();
    p.record_probe(k, token, 1200, start).unwrap();
    p.ack_probe(k, token, 1200, start + ms(rtt)).unwrap();
}

fn choices(t: Instant, stream_id: u8, stream_ms: u64, dg_ms: u64) -> (Policy, PathKey, PathKey) {
    let mut p = policy();
    let s = p
        .add_path_with_delivery(stream_id, 1500, Delivery::OrderedStream)
        .unwrap();
    let d = p.add_path(255 - stream_id, 1500).unwrap();
    prove(&mut p, s, t, stream_ms);
    prove(&mut p, d, t, dg_ms);
    (p, s, d)
}

fn picked(p: &mut Policy, t: Instant) -> PathKey {
    p.select(TrafficClass::Bulk, t).unwrap().key
}

#[test]
fn close_comparisons_choose_datagrams_in_both_registration_orders_and_classes() {
    let t = Instant::now();
    for id in [0, 255] {
        let (mut p, _, d) = choices(t, id, 28, 34);
        for class in [TrafficClass::Bulk, TrafficClass::Realtime] {
            assert_eq!(p.select(class, t + ms(35)).unwrap().key, d);
        }
    }
    let mut p = policy();
    let d = p.add_path(0, 1500).unwrap();
    let s = p
        .add_path_with_delivery(1, 1500, Delivery::OrderedStream)
        .unwrap();
    prove(&mut p, d, t, 34);
    prove(&mut p, s, t, 28);
    assert_eq!(picked(&mut p, t + ms(35)), d);
}

#[test]
fn a_faster_stream_substantial_loss_or_comparable_measured_rates_can_win() {
    let t = Instant::now();
    // Selection is local to this sender. The reverse direction has its own independent proof.
    let (mut fwd, _, d) = choices(t, 0, 28, 34);
    let (mut rev, s, _) = choices(t, 0, 28, 48);
    assert_eq!(picked(&mut fwd, t + ms(50)), d);
    assert_eq!(picked(&mut rev, t + ms(50)), s);
    let (mut lost, s, d) = choices(t, 0, 28, 28);
    lost.observe_quality(d, None, 80, t + ms(29)).unwrap();
    assert_eq!(picked(&mut lost, t + ms(30)), s);
    let (mut bulk, s, d) = choices(t, 0, 28, 28);
    bulk.observe_goodput(s, 200_000_000, t + ms(29)).unwrap();
    bulk.observe_goodput(d, 100_000_000, t + ms(29)).unwrap();
    assert_eq!(picked(&mut bulk, t + ms(30)), s);
}

#[test]
fn half_srtt_is_small_on_lan_and_capped_on_a_long_path() {
    let t = Instant::now();
    for (s_rtt, d_rtt) in [(2, 4), (180, 206)] {
        let (mut p, s, _) = choices(t, 0, s_rtt, d_rtt);
        assert_eq!(picked(&mut p, t + ms(210)), s);
    }
}

#[test]
fn live_fallback_and_fresh_return_obey_epoch_proof_hold_and_dwell() {
    let t = Instant::now();
    let (mut p, s, d) = choices(t, 0, 28, 34);
    assert_eq!(picked(&mut p, t + ms(35)), d);
    let d2 = p.hard_down(d).unwrap();
    assert!(p.route(d, t + ms(36)).is_none());
    assert_eq!(picked(&mut p, t + ms(36)), s);
    assert_eq!(picked(&mut p, t + ms(50)), s);
    prove(&mut p, d2, t + ms(50), 34);
    assert_eq!(picked(&mut p, t + ms(85)), s);
    assert_eq!(picked(&mut p, t + ms(490)), s);
    assert_eq!(picked(&mut p, t + ms(1040)), d2);
    p.set_generation(2).unwrap();
    assert!(p.select(TrafficClass::Bulk, t + ms(1041)).is_none());
    let s2 = p.key(s.id).unwrap();
    let d3 = p.key(d.id).unwrap();
    prove(&mut p, s2, t + ms(1050), 28);
    prove(&mut p, d3, t + ms(1050), 34);
    assert_eq!(picked(&mut p, t + ms(1090)), d3);
    prove(&mut p, s2, t + ms(3900), 28);
    assert_eq!(picked(&mut p, t + ms(4090)), s2);
}

#[test]
fn homogeneous_paths_keep_original_latency_order_including_rate_ties() {
    let t = Instant::now();
    for delivery in [Delivery::Datagram, Delivery::OrderedStream] {
        let mut p = policy();
        let a = p.add_path_with_delivery(1, 1500, delivery).unwrap();
        let b = p.add_path_with_delivery(2, 1500, delivery).unwrap();
        prove(&mut p, a, t, 18);
        prove(&mut p, b, t, 23);
        // Raw costs 24.25ms vs 23ms. Applying the stream bias to all
        // streams would reverse this legitimate within-carrier ordering.
        p.observe_quality(a, Some(1000), 25, t + ms(25)).unwrap();
        p.observe_goodput(b, 1000, t + ms(25)).unwrap();
        assert_eq!(picked(&mut p, t + ms(30)), b);
    }
}

#[test]
fn two_streams_use_raw_latency_even_with_an_unavailable_configured_datagram() {
    let t = Instant::now();
    let mut p = policy();
    p.add_path(0, 1500).unwrap();
    let a = p
        .add_path_with_delivery(1, 1500, Delivery::OrderedStream)
        .unwrap();
    let b = p
        .add_path_with_delivery(2, 1500, Delivery::OrderedStream)
        .unwrap();
    prove(&mut p, a, t, 18);
    p.observe_quality(a, None, 40, t + ms(19)).unwrap();
    assert_eq!(picked(&mut p, t + ms(20)), a);
    prove(&mut p, b, t + ms(30), 25);
    assert_eq!(picked(&mut p, t + ms(56)), a);
    // A costs 28ms, B 25ms. B clears the regular 2ms margin and the dwell.
    // Adding half-RTT within TLS would instead rank A at 37ms before B at 37.5ms.
    assert_eq!(picked(&mut p, t + ms(1050)), b);
}

#[test]
fn best_of_two_datagrams_then_stream_respects_comparable_rates_in_each_order() {
    let t = Instant::now();
    for ids in [[0, 1, 2], [2, 0, 1], [1, 2, 0]] {
        let [sid, aid, bid] = ids;
        let mut p = policy();
        let s = p
            .add_path_with_delivery(sid, 1500, Delivery::OrderedStream)
            .unwrap();
        let a = p.add_path(aid, 1500).unwrap();
        let b = p.add_path(bid, 1500).unwrap();
        for (key, rtt) in [(s, 20), (a, 29), (b, 25)] {
            prove(&mut p, key, t, rtt);
            p.observe_goodput(key, 100_000_000, t + ms(30)).unwrap();
        }
        assert_eq!(picked(&mut p, t + ms(31)), b);
        p.observe_goodput(s, 105_000_000, t + ms(32)).unwrap();
        assert_eq!(picked(&mut p, t + ms(1200)), b);
        p.observe_goodput(s, 125_000_000, t + ms(1201)).unwrap();
        assert_eq!(picked(&mut p, t + ms(1202)), b);
        assert_eq!(picked(&mut p, t + ms(1700)), s);
    }
}

#[test]
fn same_outer_proof_has_a_carrier_specific_payload_size_after_path_reset() {
    let t = Instant::now();
    let mut p = policy();
    let udp = p.add_path(0, 1500).unwrap();
    let gre = p
        .add_path_with_overhead(1, 1500, Delivery::Datagram, 44)
        .unwrap();
    for (k, overhead) in [(udp, 48u16), (gre, 44u16)] {
        prove(&mut p, k, t, 1);
        let token = [42; 16];
        p.record_probe(k, token, 1500, t + ms(2)).unwrap();
        p.ack_probe(k, token, 1500, t + ms(3)).unwrap();
        let route = p.route(k, t + ms(4)).unwrap();
        assert_eq!(route.outer_l3, 1500);
        assert_eq!(route.inner_mtu, 1500 - overhead);
        let fresh = p.reset_path(k, 1492).unwrap();
        assert!(p.route(fresh, t + ms(5)).is_none());
        prove(&mut p, fresh, t + ms(5), 1);
        assert_eq!(
            p.route(fresh, t + ms(7)).unwrap().inner_mtu,
            1200 - overhead
        );
    }
}
