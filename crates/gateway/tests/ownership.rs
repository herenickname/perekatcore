#![cfg(target_os = "linux")]

use perekat_gateway::{Gateway, GatewayConfig};
use std::{env, fs, net::Ipv4Addr, os::unix::fs::MetadataExt, process::Command};

fn cmd(tool: &str, args: &[&str]) -> String {
    let result = Command::new(tool).args(args).output().unwrap();
    assert!(
        result.status.success(),
        "{tool} {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}
fn require_cell() {
    let parent: u64 = env::var("RTGW_PARENT_NET")
        .expect("run in isolated test namespace")
        .parse()
        .unwrap();
    assert_ne!(
        fs::metadata("/proc/thread-self/ns/net").unwrap().ino(),
        parent
    );
}
fn config() -> (GatewayConfig, Ipv4Addr, Ipv4Addr) {
    let cfg=serde_json::from_str(r#"{"mode":"client","lan_interface":"lan0","source_cidr":"192.168.66.0/24","table_id":48060,"rule_priority":18060}"#).unwrap();
    (
        cfg,
        "198.18.66.1".parse().unwrap(),
        "198.18.66.2".parse().unwrap(),
    )
}
fn make_tun() {
    cmd("ip", &["tuntap", "add", "dev", "pkgwtest", "mode", "tun"]);
    cmd(
        "ip",
        &[
            "addr",
            "add",
            "198.18.66.1/32",
            "peer",
            "198.18.66.2/32",
            "dev",
            "pkgwtest",
        ],
    );
    cmd("ip", &["link", "set", "pkgwtest", "up"]);
}
#[test]
#[ignore = "started only by the isolated ownership test"]
fn terminate_after_install() {
    require_cell();
    let (cfg, local, peer) = config();
    let _g = Gateway::apply(&cfg, "pkgwtest", local, peer).unwrap();
    std::process::exit(0);
}
#[test]
#[ignore = "requires a private Linux mount/network/PID namespace and root"]
fn real_gateway_ownership_restart_and_collision() {
    require_cell();
    cmd("sysctl", &["-qw", "net.ipv4.ip_forward=1"]);
    cmd("ip", &["link", "add", "lan0", "type", "dummy"]);
    cmd("ip", &["addr", "add", "192.168.66.1/24", "dev", "lan0"]);
    cmd("ip", &["link", "set", "lan0", "up"]);
    make_tun();
    let (cfg, local, peer) = config();
    let main = cmd("ip", &["-j", "route", "show", "default"]);
    let mut g = Gateway::apply(&cfg, "pkgwtest", local, peer).unwrap();
    assert!(Gateway::apply(&cfg, "pkgwtest", local, peer).is_err());
    assert!(cmd(
        "ip",
        &[
            "route",
            "get",
            "9.9.9.9",
            "from",
            "192.168.66.2",
            "iif",
            "lan0"
        ]
    )
    .contains("dev pkgwtest"));
    cmd(
        "ip",
        &[
            "route",
            "add",
            "blackhole",
            "203.0.113.0/24",
            "table",
            "48060",
        ],
    );
    assert!(g.close().is_err());
    assert!(cmd("ip", &["route", "show", "table", "48060"]).contains("203.0.113.0/24"));
    cmd(
        "ip",
        &[
            "route",
            "del",
            "blackhole",
            "203.0.113.0/24",
            "table",
            "48060",
        ],
    );
    let table = "pkgw_706b677774657374";
    cmd("nft", &["add", "chain", "ip", table, "foreign"]);
    assert!(g.close().is_err());
    assert!(cmd("nft", &["list", "table", "ip", table]).contains("foreign"));
    cmd("nft", &["delete", "chain", "ip", table, "foreign"]);
    g.close().unwrap();
    g.close().unwrap();
    drop(g);

    let output = Command::new(env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "terminate_after_install",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    cmd("ip", &["link", "del", "pkgwtest"]);
    assert!(cmd("ip", &["route", "show", "table", "48060"]).contains("blackhole default"));
    assert!(!Command::new("ip")
        .args([
            "route",
            "get",
            "9.9.9.9",
            "from",
            "192.168.66.2",
            "iif",
            "lan0"
        ])
        .output()
        .unwrap()
        .status
        .success());
    make_tun();
    let mut restored = Gateway::apply(&cfg, "pkgwtest", local, peer).unwrap();
    assert!(cmd(
        "ip",
        &[
            "route",
            "get",
            "9.9.9.9",
            "from",
            "192.168.66.2",
            "iif",
            "lan0"
        ]
    )
    .contains("dev pkgwtest"));
    restored.close().unwrap();
    assert!(!cmd("nft", &["list", "tables"]).contains(table));
    assert!(!cmd("ip", &["rule", "show"]).contains("48060"));
    assert_eq!(cmd("ip", &["-j", "route", "show", "default"]), main);
    cmd(
        "ip",
        &[
            "rule",
            "add",
            "priority",
            "18060",
            "from",
            "192.0.2.3",
            "lookup",
            "main",
        ],
    );
    assert!(Gateway::apply(&cfg, "pkgwtest", local, peer).is_err());
    assert!(cmd("ip", &["rule", "show"]).contains("192.0.2.3"));
    server_reply_cannot_fall_back_after_tun_removal();
}

// Model a delayed service reply at the forwarding hook, after conntrack has
// restored its peer-VIP destination. The authenticated E2E fixture separately
// verifies that both real NAT transformations produce this tuple.
fn server_reply_cannot_fall_back_after_tun_removal() {
    let (_, local, peer) = config();
    let service = "192.0.3.2";
    cmd("ip", &["netns", "add", "pkgw-service"]);
    cmd(
        "ip",
        &[
            "link",
            "add",
            "eg0",
            "type",
            "veth",
            "peer",
            "name",
            "svc0",
            "netns",
            "pkgw-service",
        ],
    );
    cmd("ip", &["addr", "add", "192.0.3.1/24", "dev", "eg0"]);
    cmd("ip", &["link", "set", "eg0", "up"]);
    cmd(
        "ip",
        &[
            "-n",
            "pkgw-service",
            "addr",
            "add",
            "192.0.3.2/24",
            "dev",
            "svc0",
        ],
    );
    cmd("ip", &["-n", "pkgw-service", "link", "set", "svc0", "up"]);
    cmd(
        "ip",
        &[
            "-n",
            "pkgw-service",
            "route",
            "add",
            "default",
            "via",
            "192.0.3.1",
        ],
    );
    cmd("ip", &["link", "add", "fallback0", "type", "dummy"]);
    cmd("ip", &["link", "set", "fallback0", "up"]);
    cmd("ip", &["route", "add", "default", "dev", "fallback0"]);
    let c = GatewayConfig::Server {
        egress_interface: "eg0".to_string(),
        egress_source_ip: "192.0.3.1".parse().unwrap(),
    };
    let mut server = Gateway::apply(&c, "pkgwtest", local, peer).unwrap();
    cmd("ip", &["link", "delete", "pkgwtest"]);
    assert!(cmd(
        "ip",
        &[
            "route",
            "get",
            &peer.to_string(),
            "from",
            service,
            "iif",
            "eg0"
        ]
    )
    .contains("dev fallback0"));
    cmd("nft", &["create", "table", "ip", "observation"]);
    for (name, priority) in [("before_guard", "-20"), ("after_guard", "10")] {
        cmd(
            "nft",
            &[
                "add",
                "chain",
                "ip",
                "observation",
                name,
                &format!("{{ type filter hook forward priority {priority}; policy accept; }}"),
            ],
        );
        cmd(
            "nft",
            &[
                "add",
                "rule",
                "ip",
                "observation",
                name,
                "iifname",
                "eg0",
                "oifname",
                "fallback0",
                "ip",
                "saddr",
                service,
                "ip",
                "daddr",
                &peer.to_string(),
                "counter",
            ],
        );
    }
    cmd("ip",&["netns","exec","pkgw-service","python3","-c","import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b'reply',('198.18.66.2',44333));s.close()"]);
    std::thread::sleep(std::time::Duration::from_millis(75));
    let count = |chain| {
        let text = cmd("nft", &["-j", "list", "chain", "ip", "observation", chain]);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r.pointer("/rule/expr").and_then(|x| x.as_array()))
            .flatten()
            .filter_map(|x| x.pointer("/counter/packets").and_then(|x| x.as_u64()))
            .sum::<u64>()
    };
    assert_eq!(
        count("before_guard"),
        1,
        "probe did not reach the fallback route"
    );
    assert_eq!(
        count("after_guard"),
        0,
        "cleartext service reply entered the unrelated fallback route"
    );
    server.close().unwrap();
    cmd("nft", &["delete", "table", "ip", "observation"]);
    cmd("ip", &["netns", "del", "pkgw-service"]);
}
