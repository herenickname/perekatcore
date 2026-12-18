#![cfg(target_os = "linux")]
use perekat_gateway::{ClientPolicy, Gateway, GatewayConfig};
use std::{
    collections::HashMap,
    os::unix::fs::MetadataExt,
    process::Command,
    time::{Duration, Instant},
};

fn run(line: &str) -> String {
    let mut args = line.split_whitespace();
    let out = Command::new(args.next().unwrap())
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{line}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
fn apply(json: &str, policy: Option<ClientPolicy>) -> Gateway {
    let cfg: GatewayConfig = serde_json::from_str(json).unwrap();
    let idx = run("ip -o link show tun0")
        .split(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    Gateway::apply_dual(
        &cfg,
        "tun0",
        idx,
        "198.18.66.1".parse().unwrap(),
        "198.18.66.2".parse().unwrap(),
        policy,
        true,
        None,
        false,
    )
    .unwrap()
}
fn packets() -> u64 {
    let stats: serde_json::Value = serde_json::from_str(&run("ip -s -j link show wan0")).unwrap();
    stats[0]["stats64"]["tx"]["packets"].as_u64().unwrap()
}
fn send() {
    let out=Command::new("ip").args(["netns","exec","sender","python3","-c","import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'test',('203.0.113.8',9876))"]).status().unwrap();
    assert!(out.success());
    std::thread::sleep(Duration::from_millis(100));
}

#[test]
#[ignore = "root in disposable mount and network namespaces only"]
fn repair_cycle() {
    let parent: u64 = std::env::var("RTGW_PARENT_NET").unwrap().parse().unwrap();
    assert_ne!(
        std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino(),
        parent
    );
    for line in [
        "sysctl -qw net.ipv4.ip_forward=1",
        "ip tuntap add dev tun0 mode tun",
        "ip addr add 198.18.66.1/32 peer 198.18.66.2/32 dev tun0",
        "ip link set tun0 up",
        "ip netns add sender",
        "ip link add lan0 type veth peer name eth0 netns sender",
        "ip addr add 192.168.66.1/24 dev lan0",
        "ip link set lan0 up",
        "ip -n sender addr add 192.168.66.2/24 dev eth0",
        "ip -n sender link set eth0 up",
        "ip -n sender route add default via 192.168.66.1",
        "ip link add wan0 type dummy",
        "ip addr add 192.0.2.1/24 dev wan0",
        "ip link set wan0 up",
        "ip route add default dev wan0",
        "ip neigh add 203.0.113.8 lladdr 02:00:00:00:00:44 dev wan0 nud permanent",
        "ip link add bt0 type dummy",
        "ip addr add 192.0.3.1/24 dev bt0",
        "ip link set bt0 up",
    ] {
        run(line);
    }
    let before = packets();
    send();
    assert!(packets() > before);
    let mut gw = apply(
        r#"{"mode":"client","lan_interface":"lan0","source_cidr":"192.168.66.0/24","table_id":48060,"rule_priority":18060}"#,
        Some(ClientPolicy {
            domain_digest: None,
            device_mode: false,
            devices: vec![],
            direct: vec!["192.0.2.0/24".parse().unwrap()],
            peers: vec![],
            quic_queue: None,
            split_port: None,
            direct_gateway: None,
        }),
    );
    let hints = HashMap::from([
        (
            (
                "192.168.66.2".parse().unwrap(),
                "203.0.113.7".parse().unwrap(),
                true,
            ),
            Instant::now() + Duration::from_secs(30),
        ),
        (
            (
                "192.168.66.2".parse().unwrap(),
                "203.0.113.6".parse().unwrap(),
                false,
            ),
            Instant::now(),
        ),
    ]);
    for _ in 0..2 {
        run("nft flush ruleset");
        run("ip rule del priority 18060");
        run("ip route flush table 48060");
        let before = packets();
        send();
        assert_eq!(before, packets());
        assert_eq!(gw.reconcile(&hints, false).unwrap(), "firewall_restored");
        assert!(run("ip route show table 48060").contains("blackhole"));
        assert!(run("ip route get 203.0.113.8 mark 0x504b02").contains("tun0"));
        let listing = run("nft list table inet pkgw_74756e30");
        assert!(listing.contains("203.0.113.7"));
        assert!(!listing.contains("203.0.113.6"));
        assert_eq!(gw.reconcile(&hints, false).unwrap(), "healthy");
    }
    run("ip -6 rule del priority 18063");
    assert_eq!(gw.reconcile(&hints, false).unwrap(), "repaired");
    assert!(run("ip -6 rule show").contains("18063:"));
    run("nft flush set inet pkgw_74756e30 dns_direct");
    assert_eq!(gw.reconcile(&hints, false).unwrap(), "dns_restored");
    run("nft flush set inet pkgw_74756e30 direct4");
    assert_eq!(gw.reconcile(&hints, false).unwrap(), "firewall_restored");
    assert!(run("nft list set inet pkgw_74756e30 direct4").contains("192.0.2.0"));
    run("nft flush chain inet pkgw_74756e30 forward_guard");
    assert_eq!(gw.reconcile(&hints, false).unwrap(), "firewall_restored");
    run("nft add rule inet pkgw_74756e30 forward_guard counter");
    assert!(gw.reconcile(&hints, false).is_err());
    assert!(run("nft list table inet pkgw_74756e30").contains("counter"));
    run("nft flush ruleset");
    run("ip rule del priority 18060");
    run("ip rule add priority 18060 lookup main");
    assert!(gw.reconcile(&hints, false).is_err());
    assert!(run("ip rule show").contains("18060:"));
    run("ip rule del priority 18060");
    run("ip rule del priority 18063");
    gw.reconcile(&hints, false).unwrap();
    assert!(run("ip rule show").contains("18063:"));
    gw.close().unwrap();
    drop(gw);
    assert!(!run("ip -6 rule show").contains("18063:"));
    assert!(!run("ip rule show").contains("1806"));
    let mut server = apply(
        r#"{"mode":"server","egress_interface":"wan0","egress_source_ip":"192.0.2.1","bittorrent":{"interface":"bt0"}}"#,
        None,
    );
    run("ip addr del 192.0.3.1/24 dev bt0");
    assert!(server.reconcile(&HashMap::new(), false).is_err());
    run("ip addr add 192.0.3.2/24 dev bt0");
    assert_eq!(
        server.reconcile(&HashMap::new(), false).unwrap(),
        "egress_changed"
    );
    assert!(run("nft list table ip pkgw_74756e30").contains("snat to 192.0.3.2"));
    run("ip addr del 192.0.2.1/24 dev wan0");
    run("ip addr add 192.0.2.2/24 dev wan0");
    assert!(server.reconcile(&HashMap::new(), false).is_err());
    assert!(!run("ip rule show").contains("18062:"));
    assert!(run("ip rule show").contains("18064:"));
    run("ip addr add 192.0.2.1/24 dev wan0");
    server.reconcile(&HashMap::new(), false).unwrap();
    assert!(run("ip rule show").contains("18062:"));
    server.close().unwrap();
    assert!(!run("ip rule show").contains("1806"));
    run("ip netns del sender");
}
