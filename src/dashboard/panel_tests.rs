use super::{tests::sample, *};

#[test]
fn report_and_prometheus_are_numeric_and_private() {
    let mut h = History::new("hidden.example".into());
    let mut s = sample();
    s.paths[0].name = "private 192.0.2.1".into();
    s.paths[0].jitter_us = Some(1250);
    s.paths[0].probe_loss_per_mille = Some(40);
    h.started_ms = 0;
    h.push(h.started, s);
    let initial = String::from_utf8(h.query(http::Query::Metrics)).unwrap();
    assert!(initial.contains(r#"perekat_path_jitter_seconds{path="0"} 0.00125"#));
    assert!(initial.contains(r#"perekat_path_probe_loss_ratio{path="0"} 0.04"#));
    assert!(!initial.contains("private"));
    h.push(h.started + Duration::from_secs(1), sample());
    let report = String::from_utf8(h.query(http::Query::Report)).unwrap();
    let metrics = String::from_utf8(h.query(http::Query::Metrics)).unwrap();
    for body in [&report, &metrics] {
        for secret in [
            "hidden.example",
            "192.0.2.1",
            "private",
            "tls443",
            "carrier_peer",
        ] {
            assert!(!body.contains(secret))
        }
    }
    assert!(metrics.contains(
        "# TYPE perekat_received_bytes_total counter\nperekat_received_bytes_total 60\n"
    ));
    assert!(metrics.contains("perekat_path_ready{path=\"0\"} 1\n"));
    assert!(metrics.ends_with('\n'));
    let json: Value = serde_json::from_str(&report).unwrap();
    let path = &json["history"]["levels"][0][0]["paths"][0];
    assert_eq!(path["jitter"][0], 1250);
    assert_eq!(path["loss"][0], 40);
}

#[test]
fn brief_failures_survive_rollup_and_gaps_are_unknown() {
    let mut h = History::new(String::new());
    h.started_ms = 0;
    for t in [0, 500, 1000, 7000] {
        let mut s = sample();
        s.paths[0].link_down = t == 500;
        s.fast_switches = if t < 1000 { 1 } else { 3 };
        h.push(h.started + Duration::from_millis(t), s);
    }
    for i in 0..3 {
        let json: Value = serde_json::from_slice(&h.query(http::Query::Level(i))).unwrap();
        let b = &json[1][0];
        assert_eq!(b["observed"], 1000);
        assert_eq!(b["switches"], 2);
        assert_eq!(
            b["paths"][0]["state"],
            serde_json::json!([500, 500, 0, 0, 0])
        );
    }
    let s = sample();
    for t in 1..=70000 {
        h.archive.record(t * 10000, None, &s);
    }
    assert_eq!(
        h.archive.levels.each_ref().map(VecDeque::len),
        [361, 481, 673]
    );
}

#[test]
fn disk_restart_does_not_bridge_downtime_or_overwrite_inputs() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = std::env::temp_dir().join(format!("panel-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("archive");
    let mut a = archive::Archive::default();
    a.record(12000, None, &sample());
    let save = |inputs| {
        let w = crate::stats_writer::StatsWriter::start(file.clone(), inputs).unwrap();
        w.publish(Arc::new(serde_json::json!([1, 42, a])), false);
        drop(w);
    };
    save(vec![]);
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut restored = archive::Archive::load(&file, 42, 1, 16000).unwrap();
    restored.record(16000, None, &sample());
    assert_eq!(
        serde_json::to_value(restored).unwrap()["levels"][0][0]["observed"],
        0
    );
    assert!(archive::Archive::load(&file, 43, 1, 16000).is_err());
    fs::write(&file, b"invalid").unwrap();
    save(vec![file.clone()]);
    assert_eq!(fs::read(&file).unwrap(), b"invalid");
    assert!(archive::Archive::load(&file, 42, 1, 16000).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "run only with bench/test_panel.sh in a private netns"]
fn real_lan_meters() {
    use perekat_gateway::{ClientPolicy, Gateway, GatewayConfig};
    use std::{collections::BTreeMap, os::unix::fs::MetadataExt, process::Command};
    let parent: u64 = std::env::var("PANEL_PARENT_NET").unwrap().parse().unwrap();
    assert_ne!(
        std::fs::metadata("/proc/self/ns/net").unwrap().ino(),
        parent
    );
    let cfg = GatewayConfig::Client {
        lan_interface: "lan0".into(),
        source_cidr: "192.168.66.0/24".parse().unwrap(),
        table_id: 48060,
        rule_priority: 18060,
    };
    let policy = ClientPolicy {
        devices: vec![],
        domain_digest: None,
        device_mode: false,
        direct: vec!["192.0.2.0/24".parse().unwrap()],
        peers: vec![],
        quic_queue: None,
        split_port: Some(12345),
        direct_gateway: None,
    };
    let index = unsafe { libc::if_nametoindex(c"pktest".as_ptr()) };
    let mut gw = Gateway::apply_dual(
        &cfg,
        "pktest",
        index,
        "198.18.66.1".parse().unwrap(),
        "198.18.66.2".parse().unwrap(),
        Some(policy),
        true,
        None,
        true,
    )
    .unwrap();
    for dst in ["192.0.2.2", "203.0.113.1"] {
        let status = Command::new("ip")
            .args(["netns", "exec", "client", "ping", "-c1", "-W1", "-s56", dst])
            .status()
            .unwrap();
        assert!(status.success());
    }
    let source = gw.meter_source().unwrap();
    let mut ids = BTreeMap::new();
    let devices = lan::read(&source, &mut ids).unwrap();
    assert_eq!(
        serde_json::to_value(devices).unwrap()["rows"],
        serde_json::json!({"1":[84,84,84,84]})
    );
    gw.close().unwrap();
}

#[tokio::test]
async fn scrape_local_metrics_and_report() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    let mut h = History::new("secret.example".into());
    h.push(h.started, sample());
    let h = Arc::new(h);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(http::serve(Arc::new(|_, _| None), listener, None, move |q| {
        h.query(q)
    }));
    for path in ["/metrics", "/api/report"] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 OK"));
        assert!(!body.contains("secret.example"));
        if path == "/metrics" {
            assert!(headers.contains("text/plain; version=0.0.4"));
            assert!(body.contains("perekat_snapshot_fresh 1\n"));
        } else {
            assert_eq!(serde_json::from_str::<Value>(body).unwrap()["version"], 1);
        }
    }
    server.abort();
}

#[test]
fn completed_probe_between_snapshots_is_counted_once() {
    let mut h = History::new(String::new());
    h.started_ms = 0;
    for t in [0, 500, 1000] {
        let mut s = sample();
        s.reachability = Some(
            serde_json::from_value(serde_json::json!({
                "state":"online","interruptions":u64::from(t!=0),"last_gap_ms":225
            }))
            .unwrap(),
        );
        h.push(h.started + Duration::from_millis(t), s);
    }
    let report: Value = serde_json::from_slice(&h.query(http::Query::Report)).unwrap();
    for level in report["history"]["levels"].as_array().unwrap() {
        assert_eq!(level[0]["probe_gaps"], 1);
        assert_eq!(level[0]["probe_gap_ms"], 225);
    }
}

#[test]
fn server_changes_on_same_path_and_timeout_across_gap() {
    let mut h = History::new("pk0".into());
    h.started_ms = 0;
    for t in [0, 500, 1000, 1500, 6000] {
        let mut s = sample();
        s.failover = Some(Failover {
            backup_active: t >= 500,
            switches: u64::from(t >= 500),
            unavailable: t >= 1000,
            timeouts: u64::from(t >= 1000),
            ..Default::default()
        });
        h.push(h.started + Duration::from_millis(t), s);
    }
    let live: Value = serde_json::from_slice(&h.reply(None)).unwrap();
    assert_eq!(live["latest"]["failover"]["unavailable"], true);
    for i in 0..3 {
        let json: Value = serde_json::from_slice(&h.query(http::Query::Level(i))).unwrap();
        let b = &json[1][0];
        assert_eq!(b["server_switches"], 1);
        assert_eq!(b["switches"], 1);
        assert_eq!(b["server_timeouts"], 1);
        assert_eq!(b["backup_ms"], 500);
        assert_eq!(b["unavailable_ms"], 500);
    }
}

#[test]
fn repair_and_qos_survive_each_rollup_without_addresses() {
    let mut h = History::new("hidden".into());
    h.started_ms = 0;
    for n in 0..=1 {
        let mut s = sample();
        s.gateway_repair = Some(Repair {
            checks: n + 1,
            failures: n,
            repairs: n,
            conflicts: 0,
            consecutive_failures: 0,
        });
        s.paths[0].qos = Some(Pacing {
            rate_kbps: 1200,
            base_us: 500,
            queue_delay_us: 125,
            queued_bytes: 0,
            drops: 0,
            cuts: 0,
            split_deferrals: 1,
        });
        h.push(h.started + Duration::from_millis(n * 500), s);
    }
    for i in 0..3 {
        let json: Value = serde_json::from_slice(&h.query(http::Query::Level(i))).unwrap();
        let b = &json[1][0];
        assert_eq!(b["repairs"], 1);
        assert_eq!(b["repair_failures"], 1);
        assert_eq!(b["paths"][0]["qos_rate"][0], 1200);
        assert_eq!(b["paths"][0]["qos_delay"][0], 125);
    }
    let metrics = String::from_utf8(h.query(http::Query::Metrics)).unwrap();
    assert!(metrics.contains("perekat_gateway_failures_total 1"));
    assert!(metrics.contains(r#"perekat_path_qos_rate_kbps{path="0"} 1200"#));
    assert!(!metrics.contains("hidden"));
}

#[test]
fn diagnostics_require_current_authenticated_snapshot() {
    let mut h = History::new("test".into());
    assert!(h.diagnostic_snapshot().is_none());
    h.push(h.started, sample());
    assert!(h.diagnostic_snapshot().is_some());
    h.latest.as_mut().unwrap().authenticated = false;
    assert!(h.diagnostic_snapshot().is_none());
    h.latest.as_mut().unwrap().authenticated = true;
    h.started -= Duration::from_secs(4);
    assert!(h.diagnostic_snapshot().is_none());
    assert!(String::from_utf8(h.query(http::Query::Metrics))
        .unwrap()
        .contains("perekat_snapshot_fresh 0\n"));
}
