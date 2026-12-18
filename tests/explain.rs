use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn explain_cli() {
    let path = std::env::temp_dir().join(format!("pk-explain-{}.json", std::process::id()));
    let cfg = json!({
        "role":"client","private_key_file":"/unused","peer_public_key":"02".repeat(32),
        "tun":{"name":"pkdiag","local":"10.77.0.1","peer":"10.77.0.2"},
        "paths":[{"name":"udp","local":"192.0.2.2:0","peer":"203.0.113.1:443"}],
        "gateway":{"mode":"client","lan_interface":"lan0","source_cidr":"192.168.1.0/24","table_id":48060,"rule_priority":18060},
        "routing":{"direct_cidrs":["192.0.2.0/24"],"devices":[{"client":"192.168.1.9","direct_domains":["cdn.test","hidden.test"],"tunnel_cidrs":["192.0.2.1/32"]}]}
    });
    let file = fs::File::create_new(&path).unwrap();
    serde_json::to_writer(file, &cfg).unwrap();
    let run = |target: &str, client: &str, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_perekatd"))
            .args(["explain", target, "--client", client, "--config"])
            .arg(&path)
            .args(extra)
            .output()
            .unwrap()
    };
    let a = run("192.0.2.1", "192.168.1.8", &["--json"]);
    let b = run("192.0.2.1", "192.168.1.9", &["--json"]);
    let domain = run("www.cdn.test", "192.168.1.9", &[]);
    for (name, client, flags) in [
        ("bad/name", "192.168.1.8", &[][..]),
        ("a.test", "192.168.2.8", &[]),
        ("a.test", "::1", &[]),
        ("a.test", "192.168.1.8", &["--json", "--json"]),
    ] {
        assert!(!run(name, client, flags).status.success());
    }
    fs::remove_file(path).unwrap();
    for (out, action) in [(a, "direct"), (b, "tunnel")] {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["route"], action);
    }
    let text = String::from_utf8(domain.stdout).unwrap();
    assert!(text.contains("cdn.test") && !text.contains("hidden.test"));
}
