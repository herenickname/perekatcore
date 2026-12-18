use perekat_gateway::{GatewayConfig, Ipv6};
use serde_json::json;

fn client() -> (GatewayConfig, Ipv6) {
    let gw = serde_json::from_value(json!({
        "mode":"client","lan_interface":"lan0","source_cidr":"192.168.10.0/24",
        "table_id":48060,"rule_priority":18060
    }))
    .unwrap();
    let v = serde_json::from_value(json!({
        "local":"fd77::1","peer":"fd77::2","lan":"fd10::/64"
    }))
    .unwrap();
    (gw, v)
}

#[test]
fn validate_prefix_and_role() {
    let (gw, v) = client();
    v.validate(&gw).unwrap();
    for lan in ["::/0", "fd10::1/64", "fd77::/64", "fe80::/64", "ff00::/64"] {
        assert!(Ipv6 {
            lan: lan.parse().unwrap(),
            ..v
        }
        .validate(&gw)
        .is_err());
    }
    for peer in ["::", "::1", "fd77::1", "fd10::1", "::ffff:10.1.1.1"] {
        assert!(Ipv6 {
            peer: peer.parse().unwrap(),
            ..v
        }
        .validate(&gw)
        .is_err());
    }
    assert!(Ipv6 {
        egress: Some("2001:db8::1".parse().unwrap()),
        ..v
    }
    .validate(&gw)
    .is_err());
}

#[test]
fn ipv6_direction_length_and_protocol() {
    let (_, v) = client();
    let mut p = [0u8; 48];
    p[0] = 0x6f;
    p[5] = 8;
    p[6] = 58;
    p[40] = 128;
    p[8..24].copy_from_slice(&"fd10::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    p[24..40].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    assert!(v.allowed(&p, true));
    assert!(!v.allowed(&p, false));
    p[8..40].rotate_left(16);
    p[40] = 2;
    assert!(v.allowed(&p, false));
    for n in 0..48 {
        assert!(!v.allowed(&p[..n], false));
    }
    p[40] = 134;
    assert!(!v.allowed(&p, false));
    for next in [0, 43, 44, 60] {
        p[6] = next;
        assert!(!v.allowed(&p, false));
    }
    p[6] = 17;
    p[8] = 0xff;
    assert!(!v.allowed(&p, false));
}
