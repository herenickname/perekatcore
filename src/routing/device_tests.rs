use super::*;
use serde_json::json;

fn policy() -> Policy {
    let config=serde_json::from_value(json!({
        "direct_domains":["inherited.test"],"direct_dns":{"upstream":"192.0.2.1:53"},
        "devices":[
            {"client":"192.168.1.0/24","direct_domains":["cdn.test"],"direct_cidrs":["203.0.113.0/24"]},
            {"client":"192.168.1.9","tunnel_domains":["cdn.test","both.test"],"direct_domains":["static.cdn.test","BOTH.test"],
            "tunnel_cidrs":["203.0.113.0/25"],"direct_cidrs":["203.0.113.0/25","203.0.113.2/32"]}
        ]
    })).unwrap();
    devices::validate(&config, "192.168.1.0/24".parse().unwrap()).unwrap();
    Policy::offline(config)
}

#[test]
fn same_destination_distinct_clients_and_inheritance() {
    let p = policy();
    let a = "192.168.1.8".parse().unwrap();
    let b = "192.168.1.9".parse().unwrap();
    let ip = "203.0.113.1".parse().unwrap();
    assert!(p.cidr(a, ip).unwrap().2);
    assert!(!p.cidr(b, ip).unwrap().2);
    assert!(p.cidr(b, "203.0.113.2".parse().unwrap()).unwrap().2);
    assert!(p.cidr(b, "203.0.113.140".parse().unwrap()).unwrap().2);
    assert!(matches!(
        p.select(a.into(), "cdn.test", 1),
        DnsView::Secondary
    ));
    assert!(matches!(
        p.select(b.into(), "cdn.test", 1),
        DnsView::Primary
    ));
    assert!(matches!(
        p.select(b.into(), "static.cdn.test", 28),
        DnsView::NoData
    ));
    assert!(!p.domain(b, "both.test").unwrap().2);
    assert!(p.domain(b, "A.static.CDN.test.").unwrap().2);
    assert!(p.domain(b, "inherited.test").unwrap().2);
    assert!(!p.direct_sni(b, ip, "static.cdn.test"));
}

#[test]
fn tunnel_hold_is_client_scoped_and_expires() {
    let p = policy();
    let a = "192.168.1.8".parse().unwrap();
    let b = "192.168.1.9".parse().unwrap();
    let ip = "192.0.2.5".parse().unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    for (key, end) in [
        ((a, ip, true), end),
        ((b, ip, true), end),
        ((b, ip, false), end),
    ] {
        p.hints.write().unwrap().insert(key, end, true).unwrap();
    }
    assert!(p.direct_hint(a, ip));
    assert!(!p.direct_hint(b, ip));
    assert!(!p.direct_sni(b, ip, "static.cdn.test"));
    p.hints
        .write()
        .unwrap()
        .insert((b, ip, false), Instant::now(), true)
        .unwrap();
    assert!(p.direct_hint(b, ip));
    assert!(p.direct_sni(b, ip, "static.cdn.test"));
    p.hints
        .write()
        .unwrap()
        .insert((b, ip, true), Instant::now(), true)
        .unwrap();
    assert!(!p.direct_hint(b, ip));
}

#[test]
fn reject_ambiguous_or_foreign_sources() {
    for source in ["192.168.1.1/24", "192.168.2.0/24", "192.168.1.9/32"] {
        let r =
            serde_json::from_value(json!({"devices":[{"client":"192.168.1.9"},{"client":source}]}))
                .unwrap();
        assert!(devices::validate(&r, "192.168.1.0/24".parse().unwrap()).is_err());
    }
}

#[test]
fn no_direct_on_pending_update_or_zero_ttl() {
    let p = policy();
    let client = "192.168.1.8".parse::<Ipv4Addr>().unwrap();
    let ip = "192.0.2.5".parse().unwrap();
    p.observe(client.into(), "cdn.test", &[(ip, 0)]).unwrap();
    assert!(!p.direct_hint(client, ip));
    let _tx = p.nft_lock.lock().unwrap();
    assert!(!p.direct_sni(client, ip, "cdn.test"));
}
