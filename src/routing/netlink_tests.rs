use super::*;
fn nft(script: &str) {
    assert!(std::process::Command::new("nft")
        .arg(script)
        .status()
        .unwrap()
        .success());
}
#[test]
#[ignore = "requires isolated nft namespace"]
fn kernel_batch() {
    let table = perekat_gateway::policy_table("test");
    nft(&format!("add table inet {table}"));
    for name in ["dns_direct", "dns_tunnel"] {
        nft(&format!("add set inet {table} {name} {{ type ipv4_addr . ipv4_addr; flags timeout; size 65536; }}"));
    }
    let config = RoutingConfig {
        direct_domains: vec!["d.test".into()],
        tunnel_domains: vec!["t.test".into()],
        ..Default::default()
    };
    let p = Policy::new(config.clone(), "test", None).unwrap();
    let c = Ipv4Addr::LOCALHOST;
    let a = Ipv4Addr::new(192, 0, 2, 1);
    let b = Ipv4Addr::new(192, 0, 2, 2);
    p.observe(c.into(), "d.test", &[(a, 30), (b, 30)]).unwrap();
    p.observe(c.into(), "d.test", &[(a, 60), (b, 60)]).unwrap();
    assert!(p.direct_hint(c, a));
    assert!(!p.direct_hint(b, a));
    // A duplicate with EXCL rejects the NEW operation after DESTROY.
    // The following reload must still see the previous elements and TTL.
    let err = netlink::commit(&table, "dns_direct", c, &[(a, 1000), (a, 1000)]).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
    burst(&p, c);
    let p = Policy::new(config, "test", None).unwrap();
    assert!(p.direct_hint(c, a));
    assert!(p
        .hints
        .read()
        .unwrap()
        .live((c, a, true), Instant::now() + Duration::from_secs(31)));
    assert!(p.direct_hint(c, Ipv4Addr::from(0x0a000f9fu32)));
    p.observe(c.into(), "t.test", &[(a, 60)]).unwrap();
    assert!(!p.direct_hint(c, a));
    nft(&format!("delete set inet {table} dns_tunnel"));
    let err = p.observe(c.into(), "t.test", &[(b, 60)]).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    assert!(p.direct_hint(c, b));
    nft(&format!("delete table inet {table}"));
}

#[test]
fn bounded_expiry_and_renewal() {
    let now = Instant::now();
    let mut h = Hints::default();
    let c = Ipv4Addr::LOCALHOST;
    let a = Ipv4Addr::from(0);
    let end = now + Duration::from_secs(30);
    for i in 0..hints::LIMIT {
        h.insert((c, Ipv4Addr::from(i as u32), true), end, true)
            .unwrap();
    }
    assert!(h.prepare(c, false, &[(a, 1)], now).is_err());
    assert!(h.prepare(c, true, &[(a, 29)], now).unwrap().is_empty());
    assert_eq!(
        h.prepare(c, true, &[(a, 31), (a, 0), (a, 50)], now)
            .unwrap(),
        [(a, 50000)]
    );
    for i in 1..1000 {
        h.insert((c, a, true), end + Duration::from_secs(i), true)
            .unwrap();
    }
    assert_eq!(h.index_len(), hints::LIMIT);
    assert_eq!(h.prepare(c, false, &[(a, 0)], end).unwrap(), [(a, 1000)]);
    assert_eq!(h.index_len(), 1);
    assert!(h.live((c, a, true), end));
}

#[test]
fn malformed_or_wrong_ack() {
    let mut packet = [0u8; 36];
    packet[..4].copy_from_slice(&36u32.to_ne_bytes());
    packet[4..6].copy_from_slice(&2u16.to_ne_bytes());
    packet[8..12].copy_from_slice(&2u32.to_ne_bytes());
    packet[28..32].copy_from_slice(&2u32.to_ne_bytes());
    netlink::ack(&packet, 2).unwrap();
    assert!(netlink::ack(&packet, 3).is_err());
    assert!(netlink::ack(&packet[..35], 2).is_err());
    packet[16..20].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
    assert_eq!(
        netlink::ack(&packet, 2).unwrap_err().raw_os_error(),
        Some(libc::EPERM)
    );
}

fn cpu_ns() -> u128 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as u128 * 1_000_000_000 + t.tv_nsec as u128
}
fn burst(p: &Policy, c: Ipv4Addr) {
    for ttl in [120, 30] {
        let mut latencies = Vec::with_capacity(500);
        let cpu = cpu_ns();
        for i in 0..500 {
            let records: Vec<_> = (0..8)
                .map(|j| (Ipv4Addr::from(0x0a000000 + i * 8 + j), ttl))
                .collect();
            let start = Instant::now();
            p.observe(c.into(), "d.test", &records).unwrap();
            latencies.push(start.elapsed().as_nanos());
        }
        let elapsed = cpu_ns() - cpu;
        latencies.sort_unstable();
        eprintln!(
            "ttl={ttl} n=500 cpu_ns={elapsed} p50_ns={} p95_ns={}",
            latencies[249], latencies[474]
        );
    }
}
