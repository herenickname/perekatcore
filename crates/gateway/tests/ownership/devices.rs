use super::*;
use perekat_gateway::{policy_table, ClientPolicy, DIRECT, TUNNEL};

#[test]
#[ignore = "requires root inside a private net and mount namespace"]
fn device_marks() {
    require_cell();
    cmd(
        "bash",
        &[
            "-ec",
            r#"
        sysctl -qw net.ipv4.ip_forward=1
        ip netns add devices
        ip link add lan0 type veth peer name client netns devices
        ip addr add 192.168.66.1/24 dev lan0
        ip link set lan0 up
        ip -n devices addr add 192.168.66.2/24 dev client
        ip -n devices addr add 192.168.66.3/24 dev client
        ip -n devices link set client up
        ip -n devices route add default via 192.168.66.1
        ip link add wan0 type dummy
        ip link set wan0 up
        ip route add default dev wan0
    "#,
        ],
    );
    make_tun();
    let (cfg, local, peer) = config();
    let index = cmd("ip", &["-o", "link", "show", "dev", "pkgwtest"])
        .split(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let dst = "203.0.113.7/32".parse().unwrap();
    let policy = ClientPolicy {
        device_mode: true,
        devices: vec![
            ("192.168.66.3/32".parse().unwrap(), dst, false),
            ("192.168.66.0/24".parse().unwrap(), dst, true),
        ],
        split_port: Some(12345),
        ..Default::default()
    };
    let mut gateway =
        Gateway::apply_policy(&cfg, "pkgwtest", index, local, peer, Some(policy)).unwrap();
    cmd("nft", &["add table inet verify"]);
    cmd(
        "nft",
        &["add chain inet verify marks { type filter hook prerouting priority -149; }"],
    );
    for (host, mark) in [(2, DIRECT), (3, TUNNEL), (2, TUNNEL)] {
        cmd("nft",&[&format!("add rule inet verify marks ip saddr 192.168.66.{host} ip daddr 203.0.113.7 meta mark {mark} counter")]);
    }
    let send = |host, port| {
        cmd("ip",&["netns","exec","devices","python3","-c",&format!("import socket; s=socket.socket(2,2); s.bind(('192.168.66.{host}',{port})); s.sendto(b'x',('203.0.113.7',443))")]);
    };
    send(2, 20001);
    send(3, 20001);
    let marks = || cmd("nft", &["list chain inet verify marks"]);
    assert_eq!(marks().matches("counter packets 1 ").count(), 2);
    // A DNS veto affects the next tuple but leaves the existing direct flow pinned.
    cmd(
        "nft",
        &[&format!(
            "add element inet {} dns_tunnel {{ 192.168.66.2 . 203.0.113.7 timeout 60s }}",
            policy_table("pkgwtest")
        )],
    );
    send(2, 20001);
    send(2, 20002);
    let after = marks();
    assert_eq!(after.matches("counter packets 2 ").count(), 1);
    assert_eq!(after.matches("counter packets 1 ").count(), 2);
    assert!(
        after.lines().any(|line| line.contains("192.168.66.2")
            && line.contains(&format!("0x{TUNNEL:08x}"))
            && line.contains("counter packets 1 ")),
        "{after}"
    );
    gateway.close().unwrap();
    cmd("ip", &["netns", "del", "devices"]);
}
