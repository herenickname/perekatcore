use perekat_path_policy::{Config, Policy};
use std::time::{Duration, Instant};
#[test]
fn goodput_cannot_revive_an_old_path_and_retains_its_original_expiration() {
    let cfg = Config::new(1200, 48);
    let ttl = cfg.health_ttl;
    let mut p = Policy::new(cfg, 1).unwrap();
    let start = Instant::now();
    let old = p.add_path(0, 1500).unwrap();
    p.record_probe(old, [1; 16], 1500, start).unwrap();
    p.ack_probe(old, [1; 16], 1500, start).unwrap();
    p.observe_goodput(old, 32000, start).unwrap();
    let rate = p.dated_goodput(old, start).unwrap();
    p.record_probe(old, [2; 16], 1500, start).unwrap();
    p.set_generation(2).unwrap();
    let key = p.key(0).unwrap();
    p.restore_goodput(key, rate, start);
    assert!(p.route(key, start).is_none());
    assert!(p.dated_goodput(key, start).is_none());
    assert!(p.ack_probe(key, [2; 16], 1500, start).is_err());
    let t = start + Duration::from_millis(80);
    p.record_probe(key, [3; 16], 1500, t).unwrap();
    p.ack_probe(key, [3; 16], 1500, t).unwrap();
    p.restore_goodput(key, rate, t);
    assert_eq!(p.dated_goodput(key, t), Some((32000, start)));
    assert_eq!(p.dated_goodput(key, start + ttl), None);
    p.observe_goodput(key, 48000, t).unwrap();
    p.restore_goodput(key, rate, t);
    assert_eq!(p.dated_goodput(key, t), Some((48000, t)));
    let down = p.hard_down(key).unwrap();
    p.restore_goodput(down, rate, t);
    assert!(p.route(down, t).is_none());
    assert!(p.dated_goodput(down, t).is_none());
}

#[test]
fn seamless_rekey_preserves_route_mtu_and_selection() {
    use perekat_path_policy::TrafficClass;
    let cfg = Config::new(1200, 44);
    let mut p = Policy::new(cfg, 1).unwrap();
    let t = Instant::now();
    let k1 = p.add_path(0, 1500).unwrap();
    p.record_probe(k1, [9; 16], 1500, t).unwrap();
    p.ack_probe(k1, [9; 16], 1500, t + Duration::from_millis(20)).unwrap();
    let selected = p.select(TrafficClass::Bulk, t + Duration::from_millis(20)).unwrap();
    assert_eq!(selected.outer_l3, 1500);
    assert_eq!(selected.inner_mtu, 1456);

    p.advance_generation_preserving_paths(2).unwrap();
    let k2 = p.key(0).unwrap();
    assert_eq!(k2.generation, 2);
    let r2 = p.route(k2, t + Duration::from_millis(25)).unwrap();
    assert_eq!(r2.outer_l3, 1500);
    assert_eq!(r2.inner_mtu, 1456);
    assert_eq!(p.select(TrafficClass::Bulk, t + Duration::from_millis(25)).unwrap().key, k2);
}
