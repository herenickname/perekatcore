use super::*;
use TrafficClass::{Bulk, Realtime};

#[test]
fn wan_degradation_holds_and_link_loss_preempts() {
    let mut p = Policy::new(Config::new(1200, 48), 1).unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let wire = p.add_path(0, 1500).unwrap();
    let cell = p.add_path(1, 1400).unwrap();
    for (key, cost, size) in [(wire, 0, 1500), (cell, 25, 1400)] {
        p.set_wan_cost(key.id, cost);
        let token = [key.id + 1; 16];
        p.record_probe(key, token, size, start).unwrap();
        assert!(p.ack_probe_cross(token, size, at(1)).is_err());
        assert!(p.route(key, at(1)).is_none());
        p.ack_probe(key, token, size, at(10)).unwrap();
    }
    for class in [Bulk, Realtime] {
        assert_eq!(p.select(class, at(10)).unwrap().key, wire);
    }
    p.observe_quality(wire, None, 300, at(1000)).unwrap();
    assert_eq!(p.select(Realtime, at(1000)).unwrap().key, wire);
    assert_eq!(p.wan_reason(Realtime), Some("hysteresis"));
    assert_eq!(p.select(Realtime, at(1150)).unwrap().key, cell);
    assert_eq!(p.select(Bulk, at(1150)).unwrap().key, wire);
    p.observe_quality(wire, None, 0, at(1200)).unwrap();
    assert_eq!(p.select(Realtime, at(1200)).unwrap().key, cell);
    assert_eq!(p.select(Realtime, at(2000)).unwrap().key, cell);
    assert_eq!(p.select(Realtime, at(2150)).unwrap().key, wire);
    p.hard_down(wire).unwrap();
    for class in [Bulk, Realtime] {
        let r = p.select(class, at(2151)).unwrap();
        assert_eq!(r.key, cell);
        assert_eq!(r.inner_mtu, 1352);
        assert!(p.select(class, at(3011)).is_none());
    }
}
