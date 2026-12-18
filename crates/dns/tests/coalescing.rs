//! Hold each upstream response until the other clients have joined. A warm
//! cache hit after the first response cannot make these tests pass.
use perekat_dns::{DnsConfig, DnsForwarder};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(2);
const QUESTION: &[u8] = b"\x03www\x04test\x00\x00\x01\x00\x01";

fn socket(octet: u8) -> UdpSocket {
    let s = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0)).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s
}

fn config(up: &UdpSocket, slots: usize) -> DnsConfig {
    serde_json::from_value(serde_json::json!({
        "listen": "127.0.0.1:0", "upstream": up.local_addr().unwrap(),
        "max_in_flight": slots, "timeout_ms": 3000, "cache_ttl_secs": 60,
    }))
    .unwrap()
}

fn query(id: u16) -> Vec<u8> {
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q[..2].copy_from_slice(&id.to_be_bytes());
    q.extend_from_slice(QUESTION);
    q
}

fn answer(q: &[u8], marker: u8) -> Vec<u8> {
    let mut a = q[..12 + QUESTION.len()].to_vec();
    a[2] |= 0x80;
    a[3] |= 0x80;
    a[7] = 1;
    a[11] = 0;
    a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, marker]);
    a
}

fn send(f: &DnsForwarder, octet: u8, q: &[u8]) -> UdpSocket {
    let client = socket(octet);
    client.connect(f.local_addr()).unwrap();
    client.send(q).unwrap();
    client
}

fn receive(s: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut data = [0; 2048];
    let (n, src) = s.recv_from(&mut data).unwrap();
    (data[..n].to_vec(), src)
}

fn no_more_packets(s: &UdpSocket) {
    s.set_nonblocking(true).unwrap();
    assert_eq!(
        s.recv_from(&mut [0; 2048])
            .expect_err("unexpected extra datagram")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

fn wait_for_queries(f: &DnsForwarder, expected: u64) {
    let until = Instant::now() + WAIT;
    loop {
        let stats = f.stats();
        if stats.primary.queries + stats.secondary.map_or(0, |v| v.queries) == expected {
            return;
        }
        assert!(
            Instant::now() < until,
            "expected {expected} admitted queries, got {stats:?}"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn duplicates_leave_a_worker_free_for_an_unrelated_name() {
    let up = socket(1);
    let f = DnsForwarder::start(&config(&up, 2)).unwrap();
    let first = send(&f, 1, &query(1));
    let (slow, src) = receive(&up);
    let clients: Vec<_> = (2..=6).map(|id| (id, send(&f, 1, &query(id)))).collect();
    let mut other = query(7);
    other[13..16].copy_from_slice(b"api");
    let fast = send(&f, 1, &other);
    let (request, peer) = receive(&up);
    assert_eq!(
        &request[2..],
        &other[2..],
        "a duplicate occupied the spare worker"
    );
    up.send_to(&answer(&request, 8), peer).unwrap();
    assert_eq!(receive(&fast).0, answer(&other, 8));
    wait_for_queries(&f, 7);
    up.send_to(&answer(&slow, 9), src).unwrap();
    assert_eq!(receive(&first).0, answer(&query(1), 9));
    for (id, client) in clients {
        assert_eq!(receive(&client).0, answer(&query(id), 9));
        no_more_packets(&client);
    }
    no_more_packets(&up);
    let stats = serde_json::to_value(f.stats().primary).unwrap();
    assert_eq!(stats["queries"], 7);
    assert_eq!(stats["upstream_queries"], 2);
    assert_eq!(stats["coalesced"], 5);
    assert_eq!(stats["cache_hits"], 0);
}

// Linux routes the entire 127/8 block to loopback without adding aliases.
#[cfg(target_os = "linux")]
#[test]
fn same_question_uses_separate_views_and_per_recipient_policy() {
    use perekat_dns::{DnsPolicy, DnsView};
    use std::{
        net::IpAddr,
        sync::{mpsc, Arc, Mutex},
    };

    struct Policy {
        observed: Mutex<Vec<(IpAddr, Ipv4Addr)>>,
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl DnsPolicy for Policy {
        fn select(&self, client: IpAddr, name: &str, qtype: u16) -> DnsView {
            assert_eq!((name, qtype), ("www.test", 1));
            if client <= IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)) {
                DnsView::Primary
            } else {
                DnsView::Secondary
            }
        }

        fn observe(
            &self,
            client: IpAddr,
            name: &str,
            records: &[(Ipv4Addr, u32)],
        ) -> io::Result<()> {
            assert_eq!(name, "www.test");
            assert_eq!(records.len(), 1);
            if client == Ipv4Addr::new(127, 0, 0, 2) {
                self.entered.send(()).unwrap();
                self.release.lock().unwrap().recv_timeout(WAIT).unwrap();
            }
            self.observed.lock().unwrap().push((client, records[0].0));
            // Reject the primary leader and the secondary follower.
            if client == Ipv4Addr::LOCALHOST || client == Ipv4Addr::new(127, 0, 0, 4) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
    }
    let primary = socket(1);
    let secondary = socket(1);
    let (entered, waiting) = mpsc::channel();
    let (resume, release) = mpsc::channel();
    let policy = Arc::new(Policy {
        observed: Mutex::default(),
        entered,
        release: Mutex::new(release),
    });
    let f = DnsForwarder::start_with_policy(
        &config(&primary, 4),
        Some(&config(&secondary, 4)),
        policy.clone(),
    )
    .unwrap();
    let a = send(&f, 1, &query(11));
    let (q1, addr1) = receive(&primary);
    let b = send(&f, 2, &query(12));
    let c = send(&f, 3, &query(13));
    let (q2, addr2) = receive(&secondary);
    let d = send(&f, 4, &query(14));
    wait_for_queries(&f, 4);
    no_more_packets(&primary);
    no_more_packets(&secondary);
    primary.send_to(&answer(&q1, 21), addr1).unwrap();
    secondary.send_to(&answer(&q2, 22), addr2).unwrap();
    // The follower cannot receive an A record while its route update is pending.
    waiting.recv_timeout(WAIT).unwrap();
    no_more_packets(&b);
    b.set_nonblocking(false).unwrap();
    resume.send(()).unwrap();
    for (client, id, marker, denied) in [
        (a, 11, 21, true),
        (b, 12, 21, false),
        (c, 13, 22, false),
        (d, 14, 22, true),
    ] {
        let reply = receive(&client).0;
        let expected = (
            client.local_addr().unwrap().ip(),
            Ipv4Addr::new(192, 0, 2, marker),
        );
        assert!(policy.observed.lock().unwrap().contains(&expected));
        assert_eq!(reply[..2], query(id)[..2]);
        if denied {
            assert_eq!(reply[3] & 15, 2);
            assert_eq!(&reply[6..8], &[0, 0]);
        } else {
            assert_eq!(reply, answer(&query(id), marker));
        }
    }
    assert_eq!(policy.observed.lock().unwrap().len(), 4);
    let stats = f.stats();
    for view in [stats.primary, stats.secondary.unwrap()] {
        assert_eq!(view.queries, 2);
        assert_eq!(serde_json::to_value(view).unwrap()["coalesced"], 1);
    }
}

#[test]
fn overlapping_nonidentical_or_uncacheable_queries_get_independent_answers() {
    let plain = query(1);
    let mut cd = query(2);
    cd[3] |= 0x10;
    let mut mixed_case = query(3);
    mixed_case[13] = b'W';
    let mut edns = query(4);
    edns[11] = 1;
    edns.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let mut dnssec = edns.clone();
    dnssec[1] = 5;
    let end = dnssec.len();
    dnssec[end - 4] = 0x80;
    let mut cookie = edns.clone();
    cookie[1] = 6;
    cookie[end - 1] = 12;
    cookie.extend_from_slice(&[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    let mut repeat_cookie = cookie.clone();
    repeat_cookie[1] = 7;
    for (ttl, requests) in [
        (
            60,
            vec![plain, cd, mixed_case, edns, dnssec, cookie, repeat_cookie],
        ),
        (0, vec![query(1), query(2)]),
    ] {
        let up = socket(1);
        let mut cfg = config(&up, requests.len());
        cfg.cache_ttl_secs = ttl;
        let f = DnsForwarder::start(&cfg).unwrap();
        let mut pending = Vec::new();
        for request in requests {
            let client = send(&f, 1, &request);
            let (q, addr) = receive(&up);
            assert_eq!(&q[2..], &request[2..]);
            pending.push((client, request, q, addr));
        }
        for (client, request, q, addr) in pending.into_iter().rev() {
            let marker = request[1];
            up.send_to(&answer(&q, marker), addr).unwrap();
            assert_eq!(receive(&client).0, answer(&request, marker));
        }
    }
}

#[test]
fn clients_can_join_during_a_single_tcp_retry_after_udp_truncation() {
    let up = socket(1);
    let listener = TcpListener::bind(up.local_addr().unwrap()).unwrap();
    listener.set_nonblocking(true).unwrap();
    let f = DnsForwarder::start(&config(&up, 3)).unwrap();
    let first = send(&f, 1, &query(101));
    let (q, peer) = receive(&up);
    let mut truncated = q.clone();
    truncated[2] |= 0x82;
    up.send_to(&truncated, peer).unwrap();
    let until = Instant::now() + WAIT;
    let mut tcp = loop {
        match listener.accept() {
            Ok((tcp, _)) => break tcp,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("missing TCP retry: {e}"),
        }
    };
    tcp.set_nonblocking(false).unwrap();
    tcp.set_read_timeout(Some(WAIT)).unwrap();
    let mut len = [0; 2];
    tcp.read_exact(&mut len).unwrap();
    let mut frame = vec![0; usize::from(u16::from_be_bytes(len))];
    tcp.read_exact(&mut frame).unwrap();
    assert_eq!(frame, q);
    let second = send(&f, 1, &query(102));
    let third = send(&f, 1, &query(103));
    wait_for_queries(&f, 3);
    no_more_packets(&up);
    let full = answer(&frame, 37);
    tcp.write_all(&(full.len() as u16).to_be_bytes()).unwrap();
    tcp.write_all(&full).unwrap();
    for (client, id) in [(first, 101), (second, 102), (third, 103)] {
        assert_eq!(receive(&client).0, answer(&query(id), 37));
    }
    assert_eq!(f.stats().primary.tcp_retries, 1);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn closing_a_stalled_group_does_not_wait_for_the_upstream_deadline() {
    let up = socket(1);
    let mut cfg = config(&up, 4);
    cfg.timeout_ms = 5000;
    let mut f = DnsForwarder::start(&cfg).unwrap();
    let clients: Vec<_> = (0..4).map(|id| send(&f, 1, &query(id))).collect();
    receive(&up);
    wait_for_queries(&f, 4);
    let start = Instant::now();
    f.close().unwrap();
    assert!(start.elapsed() < Duration::from_millis(500));
    no_more_packets(&up);
    for client in clients {
        no_more_packets(&client);
    }
}

#[test]
fn an_upstream_option_is_never_replayed_to_another_client() {
    let up = socket(1);
    let f = DnsForwarder::start(&config(&up, 1)).unwrap();
    let first = send(&f, 1, &query(11));
    let (a, src) = receive(&up);
    let second = send(&f, 1, &query(12));
    wait_for_queries(&f, 2);
    let mut response = answer(&a, 11);
    response[11] = 1;
    response.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 15, 0, 2, 0, 3]);
    up.send_to(&response, src).unwrap();
    response[..2].copy_from_slice(&11_u16.to_be_bytes());
    assert_eq!(receive(&first).0, response);
    let (b, src) = receive(&up);
    up.send_to(&answer(&b, 12), src).unwrap();
    assert_eq!(receive(&second).0, answer(&query(12), 12));
    assert_eq!(f.stats().primary.upstream_queries, 2);
    assert_eq!(f.stats().primary.queries, 2);
}

#[test]
fn a_slow_route_update_does_not_start_more_callbacks_after_the_deadline() {
    use perekat_dns::{DnsPolicy, DnsView};
    use std::net::IpAddr;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct Slow(AtomicUsize);
    impl DnsPolicy for Slow {
        fn select(&self, _: IpAddr, _: &str, _: u16) -> DnsView {
            DnsView::Primary
        }
        fn observe(&self, _: IpAddr, _: &str, _: &[(Ipv4Addr, u32)]) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(350));
            Ok(())
        }
    }
    let up = socket(1);
    let mut cfg = config(&up, 1);
    cfg.timeout_ms = 250;
    let policy = Arc::new(Slow(AtomicUsize::new(0)));
    let f = DnsForwarder::start_with_policy(&cfg, None, policy.clone()).unwrap();
    let first = send(&f, 1, &query(1));
    let (a, src) = receive(&up);
    let followers: Vec<_> = (2..=6).map(|id| send(&f, 1, &query(id))).collect();
    wait_for_queries(&f, 6);
    up.send_to(&answer(&a, 11), src).unwrap();
    assert_eq!(receive(&first).0, answer(&query(1), 11));
    for (i, client) in followers.iter().enumerate() {
        let reply = receive(client).0;
        assert_eq!(reply[..2], ((i + 2) as u16).to_be_bytes());
        assert_eq!(reply[3] & 15, 2);
        assert_eq!(reply[6..8], [0, 0]);
    }
    assert_eq!(policy.0.load(Ordering::Relaxed), 1);
}

#[test]
fn full_group_is_bounded_and_identical_retries_need_one_response() {
    let up = socket(1);
    let f = DnsForwarder::start(&config(&up, 1)).unwrap();
    let client = send(&f, 1, &query(0));
    let (first, addr) = receive(&up);
    // Same port and ID retransmitted, then 63 further independent IDs.
    for id in 0..64 {
        client.send(&query(id)).unwrap();
    }
    wait_for_queries(&f, 65);
    client.send(&query(64)).unwrap();
    let end = Instant::now() + WAIT;
    while f.stats().udp_overflow == 0 {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(2));
    }
    up.send_to(&answer(&first, 9), addr).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let response = receive(&client).0;
        let id = u16::from_be_bytes([response[0], response[1]]);
        assert!(id < 64 && seen.insert(id));
        assert_eq!(response, answer(&query(id), 9));
    }
    assert_eq!(f.stats().primary.coalesced, 64);
    assert_eq!(f.stats().primary.upstream_queries, 1);
    assert_eq!(f.stats().udp_overflow, 1);
    no_more_packets(&client);
    no_more_packets(&up);
}

#[test]
fn a_shared_timeout_serves_each_stale_reply_and_allows_the_next_refresh() {
    let up = socket(1);
    let mut cfg = config(&up, 2);
    cfg.cache_ttl_secs = 1;
    cfg.timeout_ms = 250;
    let f = DnsForwarder::start(&cfg).unwrap();
    let first = send(&f, 1, &query(1));
    let (original, addr) = receive(&up);
    up.send_to(&answer(&original, 19), addr).unwrap();
    receive(&first);
    thread::sleep(Duration::from_millis(1050));
    let clients: Vec<_> = (2..=6).map(|id| send(&f, 1, &query(id))).collect();
    receive(&up);
    wait_for_queries(&f, 6);
    for (i, c) in clients.iter().enumerate() {
        let mut expected = answer(&query(i as u16 + 2), 19);
        let ttl = 12 + QUESTION.len() + 6;
        expected[ttl..ttl + 4].copy_from_slice(&15u32.to_be_bytes());
        assert_eq!(receive(c).0, expected);
    }
    let stats = f.stats().primary;
    assert_eq!(stats.upstream_errors, 1);
    assert_eq!(stats.coalesced, 4);
    assert_eq!(stats.stale_replies, 5);
    let retry = send(&f, 1, &query(7));
    let (new, addr) = receive(&up);
    up.send_to(&answer(&new, 23), addr).unwrap();
    assert_eq!(receive(&retry).0, answer(&query(7), 23));
    assert_eq!(f.stats().primary.upstream_queries, 3);
    no_more_packets(&up);
}

#[test]
fn reload_drains_old_batches_and_replaces_secondary() {
    use perekat_dns::{DnsPolicy, DnsView};
    use std::{
        net::IpAddr,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
    };
    struct Switch(AtomicBool);
    impl DnsPolicy for Switch {
        fn select(&self, _: IpAddr, _: &str, _: u16) -> DnsView {
            if self.0.load(Ordering::Acquire) {
                DnsView::Secondary
            } else {
                DnsView::Primary
            }
        }
        fn observe(&self, _: IpAddr, _: &str, _: &[(Ipv4Addr, u32)]) -> io::Result<()> {
            Ok(())
        }
    }
    let primary = socket(1);
    let first = socket(1);
    let second = socket(1);
    let policy = Arc::new(Switch(AtomicBool::new(true)));
    let cfg = config(&primary, 4);
    let f =
        DnsForwarder::start_with_policy(&cfg, Some(&config(&first, 4)), policy.clone()).unwrap();
    let client = send(&f, 1, &query(1));
    let (slow, peer) = receive(&first);
    let live = f.live();
    let next = config(&second, 4);
    let updated = cfg.clone();
    let join = thread::spawn(move || live.replace(&updated, Some(&next), || Ok(())));
    thread::sleep(Duration::from_millis(25));
    assert!(!join.is_finished());
    first.send_to(&answer(&slow, 1), peer).unwrap();
    assert_eq!(receive(&client).0, answer(&query(1), 1));
    join.join().unwrap().unwrap();
    for (up, marker) in [(&second, 2), (&primary, 3)] {
        if marker == 3 {
            f.live()
                .replace(&cfg, None, || {
                    policy.0.store(false, Ordering::Release);
                    Ok(())
                })
                .unwrap();
        }
        let clients = (1..=12)
            .map(|id| (id, send(&f, 1, &query(id))))
            .collect::<Vec<_>>();
        let (q, src) = receive(up);
        wait_for_queries(&f, 12);
        up.send_to(&answer(&q, marker), src).unwrap();
        for (id, s) in clients {
            assert_eq!(receive(&s).0, answer(&query(id), marker));
        }
        for _ in 0..2 {
            assert_eq!(
                receive(&send(&f, 1, &query(42))).0,
                answer(&query(42), marker)
            );
        }
        no_more_packets(up);
    }
    let mut looping = cfg.clone();
    looping.upstream = f.local_addr();
    assert!(f.live().replace(&cfg, Some(&looping), || panic!()).is_err());
    assert!(f
        .live()
        .replace(&cfg, None, || Err(io::Error::other("rollback")))
        .is_err());
    assert_eq!(receive(&send(&f, 1, &query(42))).0, answer(&query(42), 3));
}

#[test]
fn unshareable_edns_waiters_fan_out_across_idle_workers_within_deadline() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let up = Arc::new(socket(1));
    let mut cfg = config(&up, 8);
    cfg.timeout_ms = 440;
    let f = DnsForwarder::start(&cfg).unwrap();

    let stop_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_parallel = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(AtomicUsize::new(0));
    let up_clone = up.clone();
    let stop_clone = stop_up.clone();
    let in_flight_c = in_flight.clone();
    let max_parallel_c = max_parallel.clone();
    let seen_c = seen.clone();

    up.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let responder = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut children = Vec::new();
        while !stop_clone.load(Ordering::Acquire) {
            let Ok((n, src)) = up_clone.recv_from(&mut buf) else {
                continue;
            };
            let req = buf[..n].to_vec();
            let count = seen_c.fetch_add(1, Ordering::AcqRel) + 1;
            let cur = in_flight_c.fetch_add(1, Ordering::AcqRel) + 1;
            max_parallel_c.fetch_max(cur, Ordering::AcqRel);
            let sock = up_clone.clone();
            let in_flight_t = in_flight_c.clone();
            children.push(thread::spawn(move || {
                thread::sleep(Duration::from_millis(120));
                let mut resp = answer(&req, count as u8);
                if count == 1 {
                    // Add an EDNS option on the first reply so waiters must get private replies.
                    resp[11] = 1;
                    resp.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 15, 0, 2, 0, 3]);
                }
                let _ = sock.send_to(&resp, src);
                in_flight_t.fetch_sub(1, Ordering::AcqRel);
            }));
        }
        for c in children {
            let _ = c.join();
        }
    });

    let clients: Vec<_> = (1..=6u16).map(|id| (id, send(&f, 1, &query(id)))).collect();
    for (id, client) in clients {
        let reply = receive(&client).0;
        assert_eq!(reply[..2], id.to_be_bytes(), "mismatched txid for client {id}");
        assert_eq!(
            reply[3] & 15,
            0,
            "client {id} got error rcode {} instead of NOERROR",
            reply[3] & 15
        );
        assert_eq!(reply[7], 1, "client {id} missing A answer");
    }
    stop_up.store(true, Ordering::Release);
    responder.join().unwrap();
    assert_eq!(seen.load(Ordering::Acquire), 6);
    assert!(
        max_parallel.load(Ordering::Acquire) >= 2,
        "waiters did not fan out across free workers (max_parallel={})",
        max_parallel.load(Ordering::Acquire)
    );
}

#[test]
fn shared_answer_checks_policy_once_per_ip_and_rechecks_next_group() {
    use perekat_dns::{DnsPolicy, DnsView};
    use std::net::IpAddr;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct DelayPolicy(AtomicUsize);
    impl DnsPolicy for DelayPolicy {
        fn select(&self, _: IpAddr, _: &str, _: u16) -> DnsView {
            DnsView::Primary
        }
        fn observe(&self, _: IpAddr, _: &str, _: &[(Ipv4Addr, u32)]) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::AcqRel);
            thread::sleep(Duration::from_millis(50));
            Ok(())
        }
    }

    let up = socket(1);
    let mut cfg = config(&up, 4);
    cfg.timeout_ms = 300;
    let policy = Arc::new(DelayPolicy(AtomicUsize::new(0)));
    let f = DnsForwarder::start_with_policy(&cfg, None, policy.clone()).unwrap();

    // Ten coalesced queries from the same client IP on different ports & IDs.
    let first = send(&f, 1, &query(1));
    let (a, src) = receive(&up);
    let rest: Vec<_> = (2..=10u16).map(|id| (id, send(&f, 1, &query(id)))).collect();
    wait_for_queries(&f, 10);
    up.send_to(&answer(&a, 44), src).unwrap();
    assert_eq!(receive(&first).0, answer(&query(1), 44));
    for (id, client) in rest {
        assert_eq!(receive(&client).0, answer(&query(id), 44));
    }
    assert_eq!(policy.0.load(Ordering::Acquire), 1);

    // A separate group for another question must repeat the policy check.
    let mut q2 = query(21);
    q2[13..16].copy_from_slice(b"api");
    let c2 = send(&f, 1, &q2);
    let (b, src2) = receive(&up);
    up.send_to(&answer(&b, 45), src2).unwrap();
    let r2 = receive(&c2).0;
    assert_eq!(r2[..2], 21u16.to_be_bytes());
    assert_eq!(r2[3] & 15, 0);
    assert_eq!(policy.0.load(Ordering::Acquire), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn shared_policy_dedup_isolates_distinct_client_ips() {
    use perekat_dns::{DnsPolicy, DnsView};
    use std::net::IpAddr;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct PerIpPolicy(AtomicUsize);
    impl DnsPolicy for PerIpPolicy {
        fn select(&self, _: IpAddr, _: &str, _: u16) -> DnsView {
            DnsView::Primary
        }
        fn observe(&self, client: IpAddr, _: &str, _: &[(Ipv4Addr, u32)]) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::AcqRel);
            if client == IpAddr::V4(Ipv4Addr::LOCALHOST) {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }
    }

    let up = socket(1);
    let cfg = config(&up, 4);
    let policy = Arc::new(PerIpPolicy(AtomicUsize::new(0)));
    let f = DnsForwarder::start_with_policy(&cfg, None, policy.clone()).unwrap();

    let first = send(&f, 1, &query(1));
    let (a, src) = receive(&up);
    let denied = [send(&f, 1, &query(2)), send(&f, 1, &query(3))];
    let allowed = [
        (4u16, send(&f, 2, &query(4))),
        (5u16, send(&f, 2, &query(5))),
        (6u16, send(&f, 2, &query(6))),
    ];
    wait_for_queries(&f, 6);
    up.send_to(&answer(&a, 77), src).unwrap();
    for c in std::iter::once(first).chain(denied) {
        let r = receive(&c).0;
        assert_eq!(r[3] & 15, 2, "denied IP must get SERVFAIL");
    }
    for (id, c) in allowed {
        assert_eq!(receive(&c).0, answer(&query(id), 77));
    }
    // Exactly one policy check per distinct IP.
    assert_eq!(policy.0.load(Ordering::Acquire), 2);
}

#[test]
fn stale_replies_are_not_counted_when_policy_denies_delivery() {
    use perekat_dns::{DnsPolicy, DnsView};
    use std::net::IpAddr;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    struct DenyAfterWarm(AtomicBool);
    impl DnsPolicy for DenyAfterWarm {
        fn select(&self, _: IpAddr, _: &str, _: u16) -> DnsView {
            DnsView::Primary
        }
        fn observe(&self, client: IpAddr, _: &str, _: &[(Ipv4Addr, u32)]) -> io::Result<()> {
            if self.0.load(Ordering::Acquire) && client == IpAddr::V4(Ipv4Addr::LOCALHOST) {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }
    }

    let up = socket(1);
    let mut cfg = config(&up, 2);
    cfg.cache_ttl_secs = 1;
    cfg.timeout_ms = 200;
    let policy = Arc::new(DenyAfterWarm(AtomicBool::new(false)));
    let f = DnsForwarder::start_with_policy(&cfg, None, policy.clone()).unwrap();

    let warm = send(&f, 1, &query(1));
    let (orig, addr) = receive(&up);
    up.send_to(&answer(&orig, 51), addr).unwrap();
    assert_eq!(receive(&warm).0, answer(&query(1), 51));

    thread::sleep(Duration::from_millis(1050));
    policy.0.store(true, Ordering::Release);

    let denied_client = send(&f, 1, &query(2));
    receive(&up);
    let reply = receive(&denied_client).0;
    assert_eq!(reply[3] & 15, 2);
    assert_eq!(f.stats().primary.stale_replies, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn stale_replies_counts_only_approved_recipient_in_shared_group() {
    use perekat_dns::{DnsPolicy, DnsView};
    use std::net::IpAddr;
    use std::sync::Arc;

    struct DenySecondIp;
    impl DnsPolicy for DenySecondIp {
        fn select(&self, _: IpAddr, _: &str, _: u16) -> DnsView {
            DnsView::Primary
        }
        fn observe(&self, client: IpAddr, _: &str, _: &[(Ipv4Addr, u32)]) -> io::Result<()> {
            if client == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)) {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }
    }

    let up = socket(1);
    let mut cfg = config(&up, 2);
    cfg.cache_ttl_secs = 1;
    cfg.timeout_ms = 200;
    let f = DnsForwarder::start_with_policy(&cfg, None, Arc::new(DenySecondIp)).unwrap();

    let warm = send(&f, 1, &query(1));
    let (orig, addr) = receive(&up);
    up.send_to(&answer(&orig, 61), addr).unwrap();
    assert_eq!(receive(&warm).0, answer(&query(1), 61));

    thread::sleep(Duration::from_millis(1050));
    let ok_client = send(&f, 1, &query(2));
    receive(&up);
    let denied_client = send(&f, 2, &query(3));
    wait_for_queries(&f, 3);

    let r_ok = receive(&ok_client).0;
    assert_eq!(r_ok[3] & 15, 0);
    assert_eq!(r_ok[7], 1);
    let r_denied = receive(&denied_client).0;
    assert_eq!(r_denied[3] & 15, 2);
    assert_eq!(f.stats().primary.stale_replies, 1);
}
