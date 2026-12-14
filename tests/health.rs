use serde_json::{json, Value};
use std::{
    fs::{self, File},
    path::PathBuf,
    process::{Command, Output},
    time::{Duration, SystemTime},
};

struct Node(PathBuf);

impl Node {
    fn new() -> Self {
        let mut suffix = [0; 8];
        getrandom::getrandom(&mut suffix).unwrap();
        let dir = std::env::temp_dir().join(format!("perekat-health-{}", hex::encode(suffix)));
        fs::create_dir(&dir).unwrap();
        let node = Self(dir);
        fs::write(
            node.0.join("node.json"),
            r#"{"identity":{},"stats_file":"stats.json"}"#,
        )
        .unwrap();
        node
    }

    fn publish(&self, snapshot: &Value) -> File {
        let file = File::create(self.0.join("stats.json")).unwrap();
        serde_json::to_writer(&file, snapshot).unwrap();
        file
    }

    fn run(&self, command: &str, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_perekatd"))
            .args([command, "--config"])
            .arg(self.0.join("node.json"))
            .args(extra)
            .output()
            .unwrap()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn snapshot() -> Value {
    json!({
        "running": true, "authenticated": true, "bulk_path": 0, "realtime_path": 1,
        "paths": [
            {"id": 1, "name": "fast\npath", "transport_ready": true, "link_down": false},
            {"id": 0, "name": "main", "transport_ready": true, "link_down": false}
        ]
    })
}

fn success(out: Output) -> String {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn failure(out: Output) {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!out.stderr.is_empty(), "{out:?}");
}

#[test]
fn selected_paths_are_resolved_by_id_and_can_share_one_live_transport() {
    let node = Node::new();
    let mut stats = snapshot();
    node.publish(&stats);
    let line = success(node.run("health", &[]));
    assert_eq!(line.lines().count(), 1);
    assert!(line.contains("main") && line.contains(r"fast\npath"));

    stats["realtime_path"] = json!(0);
    stats["paths"][0]["link_down"] = json!(true);
    node.publish(&stats);
    let line = success(node.run("health", &[]));
    assert!(line.contains("main") && !line.contains("fast"));
}

#[test]
fn health_rejects_missing_or_invalid_snapshots_and_unusable_routes() {
    let node = Node::new();
    failure(node.run("health", &[]));
    node.publish(&json!([true, true, 0, 0, [[0, "main", true, false]]]));
    failure(node.run("health", &[]));
    failure(node.run("status", &[]));
    for (field, value) in [
        ("/authenticated", json!(false)),
        ("/bulk_path", Value::Null),
        ("/realtime_path", json!(7)),
        ("/paths/0", json!([1, "fast", true, false])),
        ("/paths/0/id", json!(0)),
        ("/paths/0/link_down", json!(true)),
        ("/paths/1/transport_ready", json!(false)),
    ] {
        let mut stats = snapshot();
        *stats.pointer_mut(field).unwrap() = value;
        node.publish(&stats);
        failure(node.run("health", &[]));
    }
}

#[test]
fn health_checks_file_time_and_validates_the_age_limit() {
    let node = Node::new();
    let mut stats = snapshot();
    stats["snapshot_age_ms"] = json!(0);
    let file = node.publish(&stats);
    for invalid in ["0", "-1", "abc"] {
        failure(node.run("health", &["--max-age-ms", invalid]));
    }
    let now = SystemTime::now();
    file.set_modified(now - Duration::from_secs(6)).unwrap();
    failure(node.run("health", &[]));
    success(node.run("health", &["--max-age-ms", "60000"]));
    file.set_modified(now + Duration::from_secs(60)).unwrap();
    failure(node.run("health", &[]));
}

#[test]
fn status_does_not_print_a_node_config_at_the_snapshot_path() {
    let node = Node::new();
    let stats = node.0.join("stats.json");
    fs::hard_link(node.0.join("node.json"), &stats).unwrap();
    let output = node.run("status", &[]);
    assert!(output.stdout.is_empty());
    failure(output);
    fs::remove_file(stats).unwrap();
    node.publish(&json!({"identity": {"private_key": "do-not-print"}, "running": true}));
    let output = node.run("status", &[]);
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("do-not-print"));
    failure(output);
}

#[test]
fn status_preserves_the_full_snapshot_even_when_the_daemon_has_stopped() {
    let node = Node::new();
    let mut stats = snapshot();
    stats["running"] = json!(false);
    stats["counters"] = json!({"sent": 42});
    node.publish(&stats);
    failure(node.run("health", &[]));
    let mut status: Value = serde_json::from_str(&success(node.run("status", &[]))).unwrap();
    assert!(status["snapshot_age_ms"].is_u64());
    status.as_object_mut().unwrap().remove("snapshot_age_ms");
    assert_eq!(status, stats);
}
