use super::*;

const KEY: PathKey = PathKey {
    id: 0,
    generation: 1,
    epoch: 1,
};

#[test]
fn bounds_and_defaults() {
    assert!(serde_json::from_str::<Settings>("{}").unwrap().valid());
    for bad in [
        r#"{"target_ms":1}"#,
        r#"{"target_ms":101}"#,
        r#"{"min_kbps":255}"#,
        r#"{"initial_kbps":100}"#,
        r#"{"max_kbps":9999}"#,
        r#"{"max_kbps":10000001}"#,
    ] {
        assert!(!serde_json::from_str::<Settings>(bad).unwrap().valid());
    }
    assert!(serde_json::from_str::<Settings>(r#"{"rate":1}"#).is_err());
}

#[test]
fn fresh_samples_hysteresis_floor_and_idle() {
    let mut t = Instant::now();
    let mut q = Controller::new(Settings::default(), t);
    q.sample(KEY, 20000, 0, t);
    let initial = q.cfg.initial_kbps;
    q.gate.take(t, 1200, true);
    q.sample(KEY, 100000, 30, t);
    assert_eq!(q.gate.rate.load(Relaxed), initial);
    for i in 1..=24 {
        t += Duration::from_millis(100);
        assert!(q.gate.take(t, 1200, true));
        q.sample(KEY, 100000, i * 10, t);
    }
    assert_eq!(q.gate.rate.load(Relaxed), q.cfg.min_kbps);
    for _ in 0..12 {
        t += Duration::from_millis(100);
        q.gate.take(t, 1200, false);
        q.sample(KEY, 20000, 0, t);
    }
    assert!(q.gate.rate.load(Relaxed) > q.cfg.min_kbps);
    q.sync(Some(KEY), t + Duration::from_secs(3));
    assert_eq!(q.gate.rate.load(Relaxed), initial);
    assert_eq!(q.base, 0);
}

#[test]
fn bounded_fifo_expiry_and_epoch() {
    let t = Instant::now();
    let mut q = Controller::new(Settings::default(), t);
    let peer = "127.0.0.1:99".parse().unwrap();
    for i in 0..1000 {
        q.defer(KEY, peer, &[i as u8; 1250], t);
    }
    assert!(q.drops > 0 && q.bytes <= 40000);
    assert!(q.pop(t).is_none());
    assert_eq!(q.pop(q.deadline().unwrap()).unwrap().bytes[0], 3);
    assert!(q.pop(t + MAX_WAIT).is_none());
    assert_eq!(q.bytes, 0);
    for _ in 0..8 {
        q.defer(KEY, peer, &[0; 1250], t + MAX_WAIT);
    }
    assert!(q.bytes > 0);
    q.sync(Some(PathKey { epoch: 2, ..KEY }), t + MAX_WAIT);
    assert!(q.deadline().is_none());
}

#[test]
fn independent_paths_and_lanes() {
    let t = Instant::now();
    let a = Controller::new(Settings::default(), t);
    let b = Controller::new(Settings::default(), t);
    for _ in 0..3 {
        assert!(a.gate.take(t, 1250, true));
    }
    assert!(!a.gate.take(t, 1250, true));
    assert!(b.gate.take(t, 1250, true));
    assert!(a.gate.take(t, 1250, false));
    assert!(a.gate.take(t, 1250, false));
    assert!(!a.gate.take(t, 1250, false));
    assert!(a.gate.take(t + Duration::from_millis(2), 1250, true));
}

#[test]
fn tcp_ack_options_and_control_bypass() {
    let mut ip = [0; 53];
    ip[0] = 0x45;
    ip[9] = 6;
    ip[32] = 8 << 4;
    ip[33] = 16;
    assert!(crate::qos::control(&ip[..52]));
    assert!(!crate::qos::control(&ip));
    ip[33] = 2;
    assert!(crate::qos::control(&ip));
}

#[test]
fn overdue_probes_back_off_once_per_interval_only_under_load() {
    let t = Instant::now();
    let mut q = Controller::new(Settings::default(), t);
    q.sample(KEY, 20000, 0, t);
    let late = t + Duration::from_millis(170);
    q.tick(Some(KEY), late);
    assert_eq!(q.cuts, 0);
    q.gate.take(late, 1200, true);
    q.tick(Some(KEY), late);
    q.tick(Some(KEY), late);
    assert_eq!(q.cuts, 1);
    assert_eq!(q.gate.rate.load(Relaxed), q.cfg.initial_kbps / 2);
}

#[test]
fn server_switch_drops_deferred_packets_and_pacing_debt() {
    let now = Instant::now();
    let mut q = Controller::new(Settings::default(), now);
    let peer = "192.0.2.1:443".parse().unwrap();
    for _ in 0..8 {
        q.defer(KEY, peer, &[0; 1400], now);
        q.gate.take(now, 1400, true);
    }
    assert!(q.deadline().is_some());
    q.clear_peer(now);
    assert!(q.deadline().is_none());
    assert!(q.pop(now + Duration::from_secs(1)).is_none());
    assert!(q.gate.take(now, 1400, true));
    assert!(q.gate.take(now, 1400, false));
}
