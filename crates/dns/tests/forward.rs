use perekat_dns::{DnsConfig, DnsForwarder, DnsPolicy, DnsView, DnsViewStats};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}
fn fake() -> (UdpSocket, TcpListener) {
    let udp = UdpSocket::bind(local()).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let tcp = TcpListener::bind(udp.local_addr().unwrap()).unwrap();
    tcp.set_nonblocking(true).unwrap();
    (udp, tcp)
}
fn accept(l: &TcpListener) -> TcpStream {
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        match l.accept() {
            Ok((s, a)) => {
                assert!(a.ip().is_loopback());
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                return s;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(2))
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
}
fn config(a: SocketAddr) -> DnsConfig {
    serde_json::from_value(
        serde_json::json!({"upstream":a,"listen":"127.0.0.1:0","source_ip":"127.0.0.1",
        "timeout_ms":900,"max_in_flight":4,"cache_ttl_secs":0}),
    )
    .unwrap()
}
fn question(id: u16, edns: Option<u16>) -> Vec<u8> {
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q[..2].copy_from_slice(&id.to_be_bytes());
    q.extend_from_slice(b"\x03WwW\x04Test\x00\x00\x10\x00\x01");
    if let Some(limit) = edns {
        q[11] = 1;
        q.extend_from_slice(&[0, 0, 41]);
        q.extend_from_slice(&limit.to_be_bytes());
        q.extend_from_slice(&[0, 0, 0x80, 0, 0, 0]);
    }
    q
}
const QUESTION_END: usize = 26;
fn reply(query: &[u8], tc: bool, text: usize, marker: u8) -> Vec<u8> {
    let mut b = query[..QUESTION_END].to_vec();
    b[2] = if tc { 0x83 } else { 0x81 };
    b[3] = 0x80;
    b[11] = 0;
    if !tc {
        b[7] = 1;
        b.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 30]);
        let mut body = Vec::new();
        let mut n = text;
        while n > 0 {
            let l = n.min(200);
            body.push(l as u8);
            body.resize(body.len() + l, marker);
            n -= l;
        }
        b.extend_from_slice(&(body.len() as u16).to_be_bytes());
        b.extend(body);
    }
    b
}
fn udp_client(f: &DnsForwarder) -> UdpSocket {
    let s = UdpSocket::bind(local()).unwrap();
    s.connect(f.local_addr()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s
}
fn recv(s: &UdpSocket) -> Vec<u8> {
    let mut b = vec![0; 65535];
    let n = s.recv(&mut b).unwrap();
    b.truncate(n);
    b
}
fn read_frame(s: &mut TcpStream) -> Vec<u8> {
    let mut h = [0; 2];
    s.read_exact(&mut h).unwrap();
    let mut v = vec![0; u16::from_be_bytes(h) as usize];
    s.read_exact(&mut v).unwrap();
    v
}
fn write_frame(s: &mut TcpStream, b: &[u8]) {
    s.write_all(&(b.len() as u16).to_be_bytes()).unwrap();
    s.write_all(b).unwrap();
}

#[test]
fn udp_checks_source_id_question_and_case_then_restores_client_id() {
    let (up, _) = fake();
    let mut f = DnsForwarder::start(&config(up.local_addr().unwrap())).unwrap();
    let client = udp_client(&f);
    let q = question(0xcafe, None);
    client.send(&q).unwrap();
    let mut tmp = [0; 2048];
    let (n, src) = up.recv_from(&mut tmp).unwrap();
    assert!(src.ip().is_loopback());
    let got = &tmp[..n];
    assert_eq!(got[2..], q[2..]);
    let rogue = UdpSocket::bind(local()).unwrap();
    rogue.send_to(&reply(got, false, 5, b'X'), src).unwrap();
    let mut wrong = reply(got, false, 5, b'Y');
    wrong[0] ^= 1;
    up.send_to(&wrong, src).unwrap();
    let mut wrong = reply(got, false, 5, b'Z');
    wrong[13] = b'X';
    up.send_to(&wrong, src).unwrap();
    let mut valid = reply(got, false, 5, b'A');
    valid[13] = b'w';
    up.send_to(&valid, src).unwrap();
    valid[..2].copy_from_slice(&q[..2]);
    assert_eq!(recv(&client), valid);
    f.close().unwrap();
    f.close().unwrap();
}

#[test]
fn udp_tc_retries_tcp_and_honours_client_edns_limit() {
    for limit in [None, Some(1232)] {
        let (up, l) = fake();
        let mut f = DnsForwarder::start(&config(up.local_addr().unwrap())).unwrap();
        let client = udp_client(&f);
        let q = question(0xbeef, limit);
        let t = thread::spawn(move || {
            let mut b = [0; 4096];
            let (n, src) = up.recv_from(&mut b).unwrap();
            up.send_to(&reply(&b[..n], true, 0, 0), src).unwrap();
            let mut c = accept(&l);
            let original = read_frame(&mut c);
            assert_eq!(original, b[..n]);
            let large = reply(&original, false, 730, b'A');
            write_frame(&mut c, &large);
            if limit.is_none() {
                let mut c = accept(&l);
                let q = read_frame(&mut c);
                write_frame(&mut c, &reply(&q, false, 730, b'A'));
            }
        });
        client.send(&q).unwrap();
        let data = recv(&client);
        assert_eq!(data[..2], q[..2]);
        if limit.is_some() {
            assert_eq!(data, reply(&q, false, 730, b'A'))
        } else {
            assert!(data.len() <= 512);
            assert_ne!(data[2] & 2, 0);
            assert_eq!(data[7], 0);
            assert_eq!(&data[12..], &q[12..]);
            let mut c = TcpStream::connect(f.local_addr()).unwrap();
            write_frame(&mut c, &q);
            assert_eq!(read_frame(&mut c), reply(&q, false, 730, b'A'));
        }
        t.join().unwrap();
        let stats = f.stats().primary;
        assert_eq!(stats.queries, if limit.is_some() { 1 } else { 2 });
        assert_eq!(stats.tcp_retries, 1);
        assert_eq!(stats.upstream_errors, 0);
        f.close().unwrap();
    }
}

#[test]
fn failed_tcp_retry_counts_one_upstream_error_and_preserves_tc() {
    let (up, listener) = fake();
    let f = DnsForwarder::start(&config(up.local_addr().unwrap())).unwrap();
    let client = udp_client(&f);
    client.send(&question(1, None)).unwrap();
    let mut b = [0; 2048];
    let (n, src) = up.recv_from(&mut b).unwrap();
    up.send_to(&reply(&b[..n], true, 0, 0), src).unwrap();
    let mut tcp = accept(&listener);
    assert_eq!(read_frame(&mut tcp), b[..n]);
    drop(tcp);
    assert_ne!(recv(&client)[2] & 2, 0);
    assert_eq!(
        f.stats().primary,
        DnsViewStats {
            queries: 1,
            upstream_queries: 1,
            tcp_retries: 1,
            upstream_errors: 1,
            ..Default::default()
        }
    );
}

#[test]
fn framed_tcp_accepts_sequential_requests_and_a_large_answer() {
    let (up, l) = fake();
    let mut f = DnsForwarder::start(&config(up.local_addr().unwrap())).unwrap();
    let serv = thread::spawn(move || {
        for _ in 0..2 {
            let mut c = accept(&l);
            let q = read_frame(&mut c);
            let a = reply(&q, false, 9000, b'B');
            let h = (a.len() as u16).to_be_bytes();
            c.write_all(&h[..1]).unwrap();
            c.write_all(&h[1..]).unwrap();
            c.write_all(&a[..77]).unwrap();
            c.write_all(&a[77..]).unwrap();
        }
    });
    let mut c = TcpStream::connect(f.local_addr()).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let a = question(19, None);
    let b = question(20, None);
    write_frame(&mut c, &a);
    write_frame(&mut c, &b);
    assert_eq!(read_frame(&mut c), reply(&a, false, 9000, b'B'));
    assert_eq!(read_frame(&mut c), reply(&b, false, 9000, b'B'));
    serv.join().unwrap();
    f.close().unwrap();
}

#[test]
fn denied_client_never_reaches_upstream_and_unknown_configuration_is_refused() {
    let (up, _) = fake();
    let mut cfg = config(up.local_addr().unwrap());
    cfg.trusted_clients = vec!["192.0.2.0/24".into()];
    let mut f = DnsForwarder::start(&cfg).unwrap();
    let c = udp_client(&f);
    c.set_read_timeout(Some(Duration::from_millis(90))).unwrap();
    c.send(&question(1, None)).unwrap();
    assert!(c.recv(&mut [0; 512]).is_err());
    let mut tcp = TcpStream::connect(f.local_addr()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    match tcp.read(&mut [0; 2]) {
        Ok(0) => {}
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
        r => panic!("denied TCP result: {r:?}"),
    }
    up.set_nonblocking(true).unwrap();
    assert_eq!(
        up.recv_from(&mut [0; 2048]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    f.close().unwrap();
    let defaults: DnsConfig = serde_json::from_str(r#"{"upstream":"127.0.0.1:5300"}"#).unwrap();
    assert_eq!(defaults.listen, "127.0.0.1:5353".parse().unwrap());
    assert!(defaults.validate().is_ok());
    assert!(serde_json::from_str::<DnsConfig>(
        r#"{"upstream":"127.0.0.1:53","trust_everyone":true}"#
    )
    .is_err());
}

#[test]
fn worker_limit_deadline_and_shutdown_remain_bounded() {
    let (up, _) = fake();
    let mut cfg = config(up.local_addr().unwrap());
    cfg.max_in_flight = 1;
    cfg.timeout_ms = 250;
    let mut f = DnsForwarder::start(&cfg).unwrap();
    let c = udp_client(&f);
    c.send(&question(7, None)).unwrap();
    let mut b = [0; 2048];
    up.recv_from(&mut b).unwrap(); // first query owns the only slot
    c.send(&question(8, None)).unwrap();
    up.set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    assert!(up.recv_from(&mut b).is_err());
    let fail = recv(&c);
    assert_eq!(&fail[..2], &[0, 7]);
    assert_eq!(fail[3] & 15, 2);
    let mut tcp = TcpStream::connect(f.local_addr()).unwrap();
    tcp.write_all(&[0]).unwrap();
    let before = Instant::now();
    f.close().unwrap();
    assert!(before.elapsed() < Duration::from_millis(500));
}

#[test]
fn malformed_unsupported_requests_are_local_errors() {
    let (up, _) = fake();
    let mut f = DnsForwarder::start(&config(up.local_addr().unwrap())).unwrap();
    let c = udp_client(&f);
    let mut q = question(1, None);
    q[12] = 0xc0;
    q[13] = 0x0c;
    c.send(&q).unwrap();
    assert_eq!(recv(&c)[3] & 15, 1);
    let mut q = question(2, None);
    q[22] = 0;
    q[23] = 252;
    c.send(&q).unwrap();
    assert_eq!(recv(&c)[3] & 15, 5);
    up.set_nonblocking(true).unwrap();
    assert_eq!(
        up.recv_from(&mut [0; 100]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(f.stats().primary.queries, 0);
    f.close().unwrap();
}

#[test]
fn large_udp_reply_preserves_extended_rcode_in_truncated_edns_answer() {
    let (up, _) = fake();
    let mut f = DnsForwarder::start(&config(up.local_addr().unwrap())).unwrap();
    let c = udp_client(&f);
    let q = question(123, Some(512));
    c.send(&q).unwrap();
    let mut b = [0; 2048];
    let (n, src) = up.recv_from(&mut b).unwrap();
    let mut a = reply(&b[..n], false, 730, b'A');
    a[11] = 1;
    a.extend_from_slice(&[0, 0, 41, 2, 0, 1, 0, 0x80, 0, 0, 0]); // extended RCODE 1, DO
    up.send_to(&a, src).unwrap();
    let tc = recv(&c);
    assert_eq!(tc[..2], q[..2]);
    assert_ne!(tc[2] & 2, 0);
    assert_eq!(tc[11], 1);
    assert_eq!(&tc[QUESTION_END..], &[0, 0, 41, 2, 0, 1, 0, 0x80, 0, 0, 0]);
    f.close().unwrap();
}

#[test]
fn cache_serves_repeat_queries_within_ttl_and_rewrites_txid() {
    let (up, _) = fake();
    let mut cfg = config(up.local_addr().unwrap());
    cfg.cache_ttl_secs = 60;
    let mut f = DnsForwarder::start(&cfg).unwrap();
    let c = udp_client(&f);
    let q1 = question(0x1111, None);
    c.send(&q1).unwrap();
    let mut b = [0; 2048];
    let (n, src) = up.recv_from(&mut b).unwrap();
    let ans = reply(&b[..n], false, 8, b'C');
    up.send_to(&ans, src).unwrap();
    let r1 = recv(&c);
    assert_eq!(&r1[..2], &[0x11, 0x11]);

    // Second query with a different TXID must be served from cache without touching upstream.
    up.set_nonblocking(true).unwrap();
    let q2 = question(0x2222, None);
    c.send(&q2).unwrap();
    let r2 = recv(&c);
    assert_eq!(&r2[..2], &[0x22, 0x22]);
    assert_eq!(&r2[2..], &r1[2..]);
    assert_eq!(
        up.recv_from(&mut b).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        serde_json::to_value(f.stats()).unwrap(),
        serde_json::json!({
            "primary": {
                "queries": 2, "cache_hits": 1, "upstream_errors": 0,
                "stale_replies": 0, "tcp_retries": 0, "upstream_queries": 1, "coalesced": 0
            },
            "secondary": null, "udp_overflow": 0, "tcp_overflow": 0
        })
    );
    f.close().unwrap();
}

#[test]
fn cache_isolates_dns_flags_and_edns_contexts() {
    let (up, _) = fake();
    let mut cfg = config(up.local_addr().unwrap());
    cfg.cache_ttl_secs = 60;
    let f = DnsForwarder::start(&cfg).unwrap();
    let c = udp_client(&f);
    let plain = question(1, None);
    let mut lower_case = plain.clone();
    lower_case[13..16].make_ascii_lowercase();
    let mut no_rd = plain.clone();
    no_rd[2] &= !1;
    let mut checking_disabled = plain.clone();
    checking_disabled[3] |= 0x10;
    let mut authenticated_data = plain.clone();
    authenticated_data[3] |= 0x20;
    let edns_do = question(2, Some(1232));
    let mut edns = edns_do.clone();
    edns[QUESTION_END + 7] = 0;
    let variants = [
        plain,
        lower_case,
        no_rd,
        checking_disabled,
        authenticated_data,
        edns,
        edns_do,
        question(3, Some(4096)),
    ];
    let mut b = [0; 2048];
    for (i, q) in variants.iter().enumerate() {
        c.send(q).unwrap();
        let (n, src) = up
            .recv_from(&mut b)
            .expect("a new query variant needs its own answer");
        assert_eq!(&b[2..n], &q[2..]);
        up.send_to(&reply(&b[..n], false, 8, i as u8), src).unwrap();
        assert_eq!(recv(&c), reply(q, false, 8, i as u8));
    }
    let expected_hits = variants.len() as u64;
    for (i, mut q) in variants.into_iter().enumerate() {
        q[0] = 0x77;
        c.send(&q).unwrap();
        assert_eq!(recv(&c), reply(&q, false, 8, i as u8));
    }
    assert_eq!(f.stats().primary.cache_hits, expected_hits);
}

#[test]
fn edns_options_do_not_enter_the_shared_cache() {
    let (up, _) = fake();
    let mut cfg = config(up.local_addr().unwrap());
    cfg.cache_ttl_secs = 60;
    let f = DnsForwarder::start(&cfg).unwrap();
    let c = udp_client(&f);
    let plain = question(1, Some(1232));
    let mut cookie = plain.clone();
    cookie[QUESTION_END + 10] = 12;
    cookie.extend_from_slice(&[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    let mut b = [0; 2048];
    for (i, q) in [&cookie, &cookie, &plain, &plain, &cookie]
        .into_iter()
        .enumerate()
    {
        c.send(q).unwrap();
        let (n, src) = up
            .recv_from(&mut b)
            .expect("EDNS options must bypass the shared cache");
        let mut answer = reply(&b[..n], false, 8, i as u8);
        if i == 2 {
            // Even an ordinary request can receive response-specific EDNS metadata.
            answer[11] = 1;
            answer.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 15, 0, 2, 0, 3]);
        }
        up.send_to(&answer, src).unwrap();
        answer[..2].copy_from_slice(&q[..2]);
        assert_eq!(recv(&c), answer);
    }
    c.send(&plain).unwrap();
    assert_eq!(recv(&c), reply(&plain, false, 8, 3));
    assert_eq!(f.stats().primary.cache_hits, 1);
}

#[test]
fn stale_replies_require_a_matching_dnssec_context() {
    let (up, _) = fake();
    let mut cfg = config(up.local_addr().unwrap());
    cfg.cache_ttl_secs = 1;
    cfg.timeout_ms = 120;
    let f = DnsForwarder::start(&cfg).unwrap();
    let c = udp_client(&f);
    let mut plain = question(1, Some(1232));
    plain[QUESTION_END + 7] = 0;
    c.send(&plain).unwrap();
    let mut b = [0; 2048];
    let (n, src) = up.recv_from(&mut b).unwrap();
    up.send_to(&reply(&b[..n], false, 8, b'A'), src).unwrap();
    assert_eq!(recv(&c)[7], 1);
    thread::sleep(Duration::from_millis(1100));
    c.send(&question(2, Some(1232))).unwrap();
    let missing = recv(&c);
    assert_eq!(
        missing[3] & 15,
        2,
        "DO query must not receive the stale non-DO answer"
    );
    assert_eq!(missing[7], 0);
    plain[1] = 3;
    c.send(&plain).unwrap();
    let stale = recv(&c);
    assert_eq!(stale[..2], [0, 3]);
    assert_eq!(stale[7], 1);
    assert_eq!(f.stats().primary.stale_replies, 1);
    assert_eq!(f.stats().primary.upstream_errors, 2);
}

#[test]
fn stats_follow_the_selected_view_and_exclude_local_policy_replies() {
    struct Policy;
    impl DnsPolicy for Policy {
        fn select(&self, _: IpAddr, name: &str, _: u16) -> DnsView {
            match name {
                "www.test" => DnsView::Primary,
                "alt.test" => DnsView::Secondary,
                _ => DnsView::NoData,
            }
        }
    }
    let (primary, _) = fake();
    let (secondary, _) = fake();
    let cfg = config(primary.local_addr().unwrap());
    let mut alt = config(secondary.local_addr().unwrap());
    alt.cache_ttl_secs = 60;
    let f = DnsForwarder::start_with_policy(&cfg, Some(&alt), Arc::new(Policy)).unwrap();
    let c = udp_client(&f);
    let mut q = question(1, None);
    for (name, up) in [(b"www", &primary), (b"alt", &secondary)] {
        q[13..16].copy_from_slice(name);
        c.send(&q).unwrap();
        let mut b = [0; 2048];
        let (n, src) = up.recv_from(&mut b).unwrap();
        up.send_to(&reply(&b[..n], false, 8, b'A'), src).unwrap();
        assert_eq!(recv(&c)[7], 1);
    }
    c.send(&q).unwrap();
    assert_eq!(recv(&c)[7], 1);
    q[13..16].copy_from_slice(b"off");
    c.send(&q).unwrap();
    assert_eq!(recv(&c)[7], 0);

    let stats = f.stats();
    assert_eq!(stats.primary.queries, 1);
    assert_eq!(stats.primary.cache_hits, 0);
    let secondary = stats.secondary.unwrap();
    assert_eq!(secondary.queries, 2);
    assert_eq!(secondary.cache_hits, 1);
}

#[test]
fn cache_serves_stale_when_upstream_refresh_fails() {
    let (up, _) = fake();
    let mut cfg = config(up.local_addr().unwrap());
    cfg.cache_ttl_secs = 1;
    cfg.timeout_ms = 120;
    let mut f = DnsForwarder::start(&cfg).unwrap();
    let c = udp_client(&f);

    let q1 = question(0x3333, None);
    c.send(&q1).unwrap();
    let mut b = [0; 2048];
    let (n, src) = up.recv_from(&mut b).unwrap();
    let ans = reply(&b[..n], false, 8, b'S');
    up.send_to(&ans, src).unwrap();
    let r1 = recv(&c);
    assert_eq!(&r1[..2], &[0x33, 0x33]);
    assert_eq!(r1[3] & 15, 0);

    // Wait past the 1s cache TTL, then leave upstream silent so refresh times out.
    thread::sleep(Duration::from_millis(1100));
    let q2 = question(0x4444, None);
    c.send(&q2).unwrap();
    let r2 = recv(&c);
    assert_eq!(&r2[..2], &[0x44, 0x44]);
    assert_eq!(r2[3] & 15, 0, "stale cache entry should prevent SERVFAIL");
    assert_eq!(r2[7], 1, "stale answer RR must be preserved");
    // Answer RR TTL (at QUESTION_END + 6..10) must be clamped to <= 15s.
    let stale_ttl = u32::from_be_bytes([
        r2[QUESTION_END + 6],
        r2[QUESTION_END + 7],
        r2[QUESTION_END + 8],
        r2[QUESTION_END + 9],
    ]);
    assert_eq!(stale_ttl, 15);
    assert_eq!(
        f.stats().primary,
        DnsViewStats {
            queries: 2,
            upstream_queries: 2,
            upstream_errors: 1,
            stale_replies: 1,
            ..Default::default()
        }
    );
    f.close().unwrap();
}

#[test]
fn nxdomain_zero_ttl_and_empty_nodata_evict_stale_cache_while_servfail_keeps_it() {
    for mode in ["nxdomain", "zero_ttl", "empty_nodata", "servfail"] {
        let (up, _) = fake();
        let mut cfg = config(up.local_addr().unwrap());
        cfg.cache_ttl_secs = 1;
        cfg.timeout_ms = 120;
        let mut f = DnsForwarder::start(&cfg).unwrap();
        let c = udp_client(&f);
        let mut b = [0; 2048];

        // 1. Seed a positive cached reply.
        c.send(&question(0x1001, None)).unwrap();
        let (n, src) = up.recv_from(&mut b).unwrap();
        up.send_to(&reply(&b[..n], false, 8, b'V'), src).unwrap();
        assert_eq!(recv(&c)[3] & 15, 0);

        // 2. Expire positive TTL, then return the tested upstream reply.
        thread::sleep(Duration::from_millis(1100));
        c.send(&question(0x1002, None)).unwrap();
        let (n, src) = up.recv_from(&mut b).unwrap();
        let mut second = match mode {
            "nxdomain" => {
                let mut r = b[..QUESTION_END].to_vec();
                r[2] = 0x81;
                r[3] = 0x83; // NXDOMAIN
                r[11] = 0;
                r
            }
            "zero_ttl" => {
                let mut r = reply(&b[..n], false, 8, b'Z');
                r[QUESTION_END + 6..QUESTION_END + 10].copy_from_slice(&0u32.to_be_bytes());
                r
            }
            "empty_nodata" => {
                let mut r = b[..QUESTION_END].to_vec();
                r[2] = 0x81;
                r[3] = 0x80; // NOERROR with 0 RRs
                r[11] = 0;
                r
            }
            "servfail" => {
                let mut r = b[..QUESTION_END].to_vec();
                r[2] = 0x81;
                r[3] = 0x82; // SERVFAIL
                r[11] = 0;
                r
            }
            _ => unreachable!(),
        };
        let expected_second_rcode = second[3] & 15;
        up.send_to(&std::mem::take(&mut second), src).unwrap();
        assert_eq!(recv(&c)[3] & 15, expected_second_rcode);
        assert_eq!(f.stats().primary.upstream_errors, 0);

        // 3. Upstream now goes silent (timeout). Authoritative negative/zero-TTL must NOT
        // revive the old cached record, whereas transient SERVFAIL keeps stale fallback.
        c.send(&question(0x1003, None)).unwrap();
        let r3 = recv(&c);
        if mode == "servfail" {
            assert_eq!(
                r3[3] & 15,
                0,
                "transient SERVFAIL must preserve stale cache"
            );
            assert_eq!(r3[7], 1);
        } else {
            assert_eq!(
                r3[3] & 15,
                2,
                "mode {mode} must evict stale record instead of reviving it on later outage"
            );
            assert_eq!(r3[7], 0);
        }
        f.close().unwrap();
    }
}

#[test]
fn reset_tcp_client_does_not_terminate_dns_listener() {
    let (up, _) = fake();
    let mut f = DnsForwarder::start(&config(up.local_addr().unwrap())).unwrap();

    // Force immediate RST bursts on the TCP DNS port.
    for _ in 0..8 {
        if let Ok(sock) = TcpStream::connect(f.local_addr()) {
            let s = socket2::SockRef::from(&sock);
            let _ = s.set_linger(Some(Duration::ZERO));
            drop(sock);
        }
    }
    thread::sleep(Duration::from_millis(30));

    let c = udp_client(&f);
    c.send(&question(0x7777, None)).unwrap();
    let mut b = [0; 2048];
    let (n, src) = up.recv_from(&mut b).unwrap();
    up.send_to(&reply(&b[..n], false, 6, b'K'), src).unwrap();
    let r = recv(&c);
    assert_eq!(&r[..2], &[0x77, 0x77]);
    assert_eq!(r[3] & 15, 0);
    f.close().unwrap();
}
