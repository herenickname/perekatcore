use perekat_tls_carrier::{Carrier, Config, Fingerprint, Mode, RingEndpoint};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::{
    cell::RefCell,
    collections::VecDeque,
    fs::{self, DirBuilder, File},
    io::{self, BufReader, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
static SERIAL: AtomicUsize = AtomicUsize::new(0);
struct Pki(PathBuf);
impl Drop for Pki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn openssl(d: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(d)
        .args(args)
        .output()
        .expect("openssl test helper");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
impl Pki {
    fn new() -> Self {
        let id = SERIAL.fetch_add(1, Ordering::Relaxed);
        let p = Self(std::env::temp_dir().join(
            format!("rt-tls-test-{}-{}-{}",std::process::id(),id,
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()),
        ));
        DirBuilder::new().mode(0o700).create(&p.0).unwrap();
        fs::write(p.0.join("cert.cnf"),"[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n[server]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:peer.invalid\n[client]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n").unwrap();
        for ca in ["ca", "unknown"] {
            openssl(
                &p.0,
                &[
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-sha256",
                    "-days",
                    "2",
                    "-subj",
                    &format!("/CN={ca}"),
                    "-config",
                    "cert.cnf",
                    "-extensions",
                    "ca",
                    "-keyout",
                    &format!("{ca}.key"),
                    "-out",
                    &format!("{ca}.pem"),
                ],
            );
        }
        for (i, (name, ca, usage)) in [
            ("server", "ca", "server"),
            ("client", "ca", "client"),
            ("sibling", "ca", "client"),
            ("foreign", "unknown", "client"),
        ]
        .into_iter()
        .enumerate()
        {
            openssl(
                &p.0,
                &[
                    "req",
                    "-new",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-subj",
                    &format!("/CN={name}"),
                    "-keyout",
                    &format!("{name}.key"),
                    "-out",
                    &format!("{name}.csr"),
                ],
            );
            openssl(
                &p.0,
                &[
                    "x509",
                    "-req",
                    "-sha256",
                    "-in",
                    &format!("{name}.csr"),
                    "-CA",
                    &format!("{ca}.pem"),
                    "-CAkey",
                    &format!("{ca}.key"),
                    "-set_serial",
                    &(i + 3).to_string(),
                    "-days",
                    "2",
                    "-extfile",
                    "cert.cnf",
                    "-extensions",
                    usage,
                    "-out",
                    &format!("{name}.pem"),
                ],
            );
        }
        p
    }
    fn cfg(&self, mode: Mode, bind: u16) -> Config {
        let who = if matches!(mode, Mode::Dial { .. }) {
            "client"
        } else {
            "server"
        };
        Config {
            mode,
            bind: (LOCAL, bind).into(),
            interface: None,
            ca_file: self.0.join("ca.pem"),
            cert_file: self.0.join(format!("{who}.pem")),
            key_file: self.0.join(format!("{who}.key")),
            peer_cert_sha256: None,
            alpn: None,
            fingerprint: Fingerprint::Firefox,
            syn_hedge: false,
            max_record: 1500,
        }
    }
    fn server(&self, port: u16) -> Config {
        self.cfg(
            Mode::Listen {
                peer_ip: Some(LOCAL.into()),
            },
            port,
        )
    }
    fn client(&self, endpoint: SocketAddr) -> Config {
        self.cfg(
            Mode::Dial {
                peer: endpoint,
                server_name: "peer.invalid".into(),
            },
            0,
        )
    }
    fn leaf_pin(&self, who: &str) -> [u8; 32] {
        let mut r = BufReader::new(File::open(self.0.join(format!("{who}.pem"))).unwrap());
        let der = rustls_pemfile::certs(&mut r).next().unwrap().unwrap();
        ring::digest::digest(&ring::digest::SHA256, der.as_ref())
            .as_ref()
            .try_into()
            .unwrap()
    }
    fn stream(
        &self,
        server: SocketAddr,
        client_auth: bool,
    ) -> StreamOwned<ClientConnection, TcpStream> {
        let mut ca = RootCertStore::empty();
        for v in rustls_pemfile::certs(&mut BufReader::new(
            File::open(self.0.join("ca.pem")).unwrap(),
        )) {
            ca.add(v.unwrap()).unwrap();
        }
        let b =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(ca);
        let mut cfg = if client_auth {
            let chain = rustls_pemfile::certs(&mut BufReader::new(
                File::open(self.0.join("client.pem")).unwrap(),
            ))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
            let key = rustls_pemfile::private_key(&mut BufReader::new(
                File::open(self.0.join("client.key")).unwrap(),
            ))
            .unwrap()
            .unwrap();
            b.with_client_auth_cert(chain, key).unwrap()
        } else {
            b.with_no_client_auth()
        };
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(server).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        StreamOwned::new(
            ClientConnection::new(Arc::new(cfg), "peer.invalid".try_into().unwrap()).unwrap(),
            tcp,
        )
    }
}
struct Node {
    c: Carrier,
    ring: RingEndpoint,
    rx: RefCell<VecDeque<(u64, Vec<u8>)>>,
}
impl Node {
    fn send_gen(&self, gen: u64, data: &[u8]) -> io::Result<()> {
        self.ring.send(gen, data)
    }
    fn recv_frame(&self, timeout: Duration) -> (u64, Vec<u8>) {
        let end = Instant::now() + timeout;
        loop {
            if let Some(frame) = self.rx.borrow_mut().pop_front() {
                return frame;
            }
            let mut batch = Vec::new();
            self.ring.pop_batch(&mut batch, 32);
            if !batch.is_empty() {
                let mut rx = self.rx.borrow_mut();
                for f in batch {
                    let data = f.data.clone();
                    self.ring.recycle(f.data);
                    rx.push_back((f.generation, data));
                }
                continue;
            }
            assert!(Instant::now() < end, "timed out waiting for ring frame");
            thread::sleep(Duration::from_millis(2));
        }
    }
}
fn node(cfg: Config) -> Node {
    let (c, ring) = Carrier::start_ring(cfg).unwrap();
    Node {
        c,
        ring,
        rx: RefCell::new(VecDeque::new()),
    }
}
fn wait(f: impl FnMut() -> bool) {
    wait_for(Duration::from_secs(4), f);
}
fn wait_for(d: Duration, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + d;
    while !f() {
        assert!(Instant::now() < end, "timed out");
        thread::sleep(Duration::from_millis(5));
    }
}
fn roundtrip(a: &Node, b: &Node, data: &[u8]) {
    a.c.send_ring(a.c.link_state().1, None, data).unwrap();
    let (rx_gen, payload) = b.recv_frame(Duration::from_secs(2));
    assert_eq!(rx_gen, b.c.link_state().1);
    assert_eq!(payload, data);
}
fn ready(s: &mut StreamOwned<ClientConnection, TcpStream>) {
    let mut preface = [1; 2];
    s.read_exact(&mut preface).unwrap();
    assert_eq!(preface, [0, 0]);
    s.write_all(&[0, 0]).unwrap();
    s.flush().unwrap();
}
#[test]
fn mutual_tls_preserves_boundaries_and_rejects_old_generation_and_oversize() {
    let p = Pki::new();
    let mut s = p.server(0);
    s.peer_cert_sha256 = Some(p.leaf_pin("client"));
    let b = node(s);
    let mut c = p.client(b.c.local_addr());
    c.peer_cert_sha256 = Some(p.leaf_pin("server"));
    let a = node(c);
    wait(|| a.c.link_state() == (true, 1) && b.c.link_state() == (true, 1));
    a.send_gen(0, b"stale").unwrap();
    a.send_gen(1, &vec![4; 1501]).unwrap();
    wait(|| a.c.status().dropped_generation >= 1 && a.c.status().dropped_oversize >= 1);
    roundtrip(&a, &b, &[0x19]);
    roundtrip(
        &b,
        &a,
        &(0..1500).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
    );
    wait(|| a.c.status().tx_records == 1 && a.c.status().rx_records == 1);
    assert_eq!(b.c.status().rx_bytes, 1);
    assert_eq!(a.c.status().rx_bytes, 1500);
    assert_eq!(a.c.status().wan_peer, Some(b.c.local_addr()));
}
#[test]
fn reconnect_cannot_forward_late_previous_generation_or_offline_records() {
    let p = Pki::new();
    let mut server = node(p.server(0));
    let port = server.c.local_addr().port();
    let client = node(p.client(server.c.local_addr()));
    wait(|| client.c.link_state().0 && server.c.link_state().0);
    let old = client.c.link_state().1;
    roundtrip(&client, &server, b"before");
    server.c.shutdown().unwrap();
    wait(|| !client.c.link_state().0);
    client.send_gen(old, b"offline").unwrap();
    wait(|| client.c.status().dropped_offline > 0);
    let second = node(p.server(port));
    wait(|| second.c.link_state().0 && client.c.link_state() == (true, old + 1));
    client.send_gen(old, b"delayed old send").unwrap();
    wait(|| client.c.status().dropped_generation > 0);
    roundtrip(&client, &second, b"fresh");
    roundtrip(&second, &client, b"reverse");
    assert_eq!(second.c.status().rx_records, 1);
}
#[test]
fn untrusted_ca_wrong_server_name_wrong_client_certificate_and_pin_fail_closed() {
    let p = Pki::new();
    for case in [
        "ca",
        "name",
        "foreign-client",
        "pin",
        "server-eku-as-client",
    ] {
        let mut listen = p.server(0);
        if case == "pin" {
            listen.peer_cert_sha256 = Some([1; 32]);
        }
        let b = node(listen);
        let mut cfg = p.client(b.c.local_addr());
        match case {
            "ca" => cfg.ca_file = p.0.join("unknown.pem"),
            "name" => {
                if let Mode::Dial { server_name, .. } = &mut cfg.mode {
                    *server_name = "other.invalid".into()
                }
            }
            "foreign-client" => {
                cfg.cert_file = p.0.join("foreign.pem");
                cfg.key_file = p.0.join("foreign.key");
            }
            "server-eku-as-client" => {
                cfg.cert_file = p.0.join("server.pem");
                cfg.key_file = p.0.join("server.key");
            }
            _ => {}
        }
        let a = node(cfg);
        a.send_gen(1, b"untrusted").unwrap();
        wait(|| a.c.status().auth_failures + b.c.status().auth_failures > 0);
        assert_eq!(a.c.link_state(), (false, 0), "{case}");
        assert_eq!(b.c.link_state(), (false, 0), "{case}");
        assert_eq!(b.c.status().rx_records, 0);
    }
    let b = node(p.server(0));
    let mut raw = p.stream(b.c.local_addr(), false);
    let mut bytes = [0; 2];
    assert!(raw.read_exact(&mut bytes).is_err());
    wait(|| b.c.status().auth_failures > 0);
    assert_eq!(b.c.link_state(), (false, 0));
}
#[test]
fn receive_silent_listener_expires_despite_writes_then_requires_the_pinned_leaf() {
    let p = Pki::new();
    let mut cfg = p.server(0);
    cfg.peer_cert_sha256 = Some(p.leaf_pin("client"));
    let server = node(cfg);
    let mut old = p.stream(server.c.local_addr(), true);
    ready(&mut old);
    wait(|| server.c.link_state() == (true, 1));

    // A leaf from the same CA with the correct EKU still fails the deployment pin.
    let mut wrong_cfg = p.client(server.c.local_addr());
    wrong_cfg.cert_file = p.0.join("sibling.pem");
    wrong_cfg.key_file = p.0.join("sibling.key");
    let wrong = node(wrong_cfg);
    wait(|| wrong.c.status().connect_attempts > 0);
    old.write_all(&[0, 1, 0x5a]).unwrap();
    old.flush().unwrap();
    assert_eq!(server.recv_frame(Duration::from_secs(2)), (1, vec![0x5a]));
    assert_eq!(server.c.link_state(), (true, 1));
    assert!(!wrong.c.link_state().0);

    // Keep consuming server records without emitting further carrier records.
    let end = Instant::now() + Duration::from_secs(11);
    let mut received = 0;
    while server.c.link_state().0 && Instant::now() < end {
        server.send_gen(1, &[0x34]).unwrap();
        let mut data = [0; 3];
        if old.read_exact(&mut data).is_err() {
            break;
        }
        assert_eq!(data, [0, 1, 0x34]);
        received += 1;
        thread::sleep(Duration::from_millis(30));
    }
    assert!(received >= 10);
    wait(|| server.c.status().rx_idle_disconnects == 1);
    wait(|| server.c.status().auth_failures > 0);
    assert_eq!(server.c.link_state(), (false, 1));
    assert_eq!(server.c.status().rx_records, 1);
    assert!(!wrong.c.link_state().0);
    drop(wrong);

    let replacement = node(p.client(server.c.local_addr()));
    wait(|| server.c.link_state() == (true, 2) && replacement.c.link_state().0);
    roundtrip(&replacement, &server, b"direct replacement");
    roundtrip(&server, &replacement, b"reply");
}

#[test]
fn rejects_unlisted_network_peer_before_handshake() {
    let p = Pki::new();
    let mut listen = p.server(0);
    listen.mode = Mode::Listen {
        peer_ip: Some(Ipv4Addr::new(127, 0, 0, 2).into()),
    };
    let b = node(listen);
    let a = node(p.client(b.c.local_addr()));
    wait(|| b.c.status().rejected_peer_ip > 0);
    assert_eq!(b.c.link_state(), (false, 0));
    assert_eq!(a.c.link_state(), (false, 0));
}
#[test]
fn tcp_framing_partial_close_invalid_lengths_and_coalesced_records() {
    let p = Pki::new();
    let b = node(p.server(0));
    for bytes in [&[0, 5, 1, 2][..], &[0][..], &[0, 0][..], &[0xff, 0xff][..]] {
        let mut s = p.stream(b.c.local_addr(), true);
        ready(&mut s);
        wait(|| b.c.link_state().0);
        s.write_all(bytes).unwrap();
        s.flush().unwrap();
        let _ = s.sock.shutdown(Shutdown::Both);
        drop(s);
        wait(|| !b.c.link_state().0);
        assert_eq!(b.c.status().rx_records, 0);
    }
    let mut s = p.stream(b.c.local_addr(), true);
    ready(&mut s);
    wait(|| b.c.link_state().0);
    let gen = b.c.link_state().1;
    s.write_all(&[0]).unwrap();
    s.flush().unwrap();
    thread::sleep(Duration::from_millis(5));
    s.write_all(&[3, 1, 2, 3, 0, 2, 4, 5]).unwrap();
    s.flush().unwrap();
    for expected in [&[1, 2, 3][..], &[4, 5][..]] {
        let (rx_gen, payload) = b.recv_frame(Duration::from_secs(2));
        assert_eq!(rx_gen, gen);
        assert_eq!(payload, expected);
    }
}
#[test]
fn stalled_handshake_and_partial_frame_have_deadlines_and_shutdown_interrupts_wait() {
    let p = Pki::new();
    let mut b = node(p.server(0));
    let mut raw = p.stream(b.c.local_addr(), true);
    ready(&mut raw);
    wait(|| b.c.link_state().0);
    raw.write_all(&[0, 30, 7]).unwrap();
    raw.flush().unwrap();
    wait_for(Duration::from_secs(7), || !b.c.link_state().0);
    assert_eq!(b.c.status().rx_records, 0);
    let _silent = TcpStream::connect(b.c.local_addr()).unwrap();
    let start = Instant::now();
    b.c.shutdown().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    b.c.shutdown().unwrap();
}
#[test]
fn syn_hedge_stops_at_tcp_even_if_tls_stalls() {
    let p = Pki::new();
    let listener = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut cfg = p.client(listener.local_addr().unwrap());
    cfg.syn_hedge = true;
    let client = node(cfg);
    let mut connection = None;
    wait(|| {
        connection = listener.accept().ok();
        connection.is_some()
    });
    let (mut tcp, _) = connection.unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut first = [0];
    tcp.read_exact(&mut first).unwrap();
    assert_eq!(first, [0x16]); // TLS handshake record; deliberately withhold the reply.
    thread::sleep(Duration::from_millis(400));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let status = client.c.status();
    assert_eq!(status.connect_attempts, 1);
    assert_eq!(status.slow_connects, 0);
    assert_eq!(status.syn_hedges, 0);
    assert_eq!(status.connect_timeouts, 0);
}

#[test]
fn rejects_out_of_range_limits_and_invalid_alpn_or_non_loopback_bind() {
    let p = Pki::new();
    let mut cfg = p.server(0);
    cfg.max_record = 65500;
    assert!(cfg.validate().is_err());
    cfg.max_record = 1500;
    cfg.alpn = Some(vec![]);
    assert!(cfg.validate().is_err());
    cfg.alpn = None;
    cfg.bind = ([192, 0, 2, 1], 0).into();
    assert!(cfg.validate().is_err());
    let mut listener = p.server(0);
    listener.syn_hedge = true;
    assert!(listener.validate().is_err());
    let mut client = p.client((LOCAL, 443).into());
    client.syn_hedge = true;
    client.bind.set_port(12345);
    assert!(client.validate().is_err());
}

#[test]
fn silent_unauthenticated_stream_expires_then_the_listener_accepts_a_real_peer() {
    let p = Pki::new();
    let b = node(p.server(0));
    let _silent = TcpStream::connect(b.c.local_addr()).unwrap();
    wait_for(Duration::from_secs(7), || b.c.status().auth_failures > 0);
    assert_eq!(b.c.link_state(), (false, 0));
    let a = node(p.client(b.c.local_addr()));
    wait(|| a.c.link_state().0 && b.c.link_state().0);
    roundtrip(&a, &b, b"after silent handshake");
}
#[test]
fn nonreading_authenticated_peer_backpressures_and_shutdown_remains_bounded() {
    let p = Pki::new();
    let mut b = node(p.server(0));
    let mut raw = p.stream(b.c.local_addr(), true);
    socket2::SockRef::from(&raw.sock)
        .set_recv_buffer_size(4096)
        .unwrap();
    ready(&mut raw);
    wait(|| b.c.link_state().0);
    let gen = b.c.link_state().1;
    let payload = [0x58u8; 1500];
    let until = Instant::now() + Duration::from_secs(5);
    let mut backpressured = false;
    while Instant::now() < until {
        match b.send_gen(gen, &payload) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                backpressured = true;
                break;
            }
            Err(e) => panic!("unexpected ring error: {e}"),
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        backpressured,
        "bounded ring did not backpressure nonreading peer"
    );
    let t = Instant::now();
    b.c.shutdown().unwrap();
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[test]
fn many_datagrams_keep_boundaries_and_flush_the_last_short_record() {
    let pki = Pki::new();
    let b = node(pki.server(0));
    let a = node(pki.client(b.c.local_addr()));
    wait(|| a.c.link_state().0 && b.c.link_state().0);
    let outgoing = a.c.link_state().1;
    let incoming = b.c.link_state().1;
    let payloads: Vec<Vec<u8>> = (0..32)
        .map(|i| {
            let len = if i == 31 { 1 } else { 101 + i * 8 };
            vec![i as u8; len]
        })
        .collect();
    for data in &payloads {
        a.send_gen(outgoing, data).unwrap();
    }
    for wanted in &payloads {
        let (rx_gen, payload) = b.recv_frame(Duration::from_secs(2));
        assert_eq!(rx_gen, incoming);
        assert_eq!(&payload, wanted);
    }
    wait(|| a.c.status().tx_records == 32);
    let status = a.c.status();
    assert_eq!(
        status.tx_bytes,
        payloads.iter().map(|v| v.len() as u64).sum::<u64>()
    );
    assert!(status.tx_batches > 0 && status.tx_batches <= 32);
    assert_eq!(status.dropped_backpressure, 0);
}

#[test]
fn pooled_ring_carrier_multiplexes_streams_and_survives_single_drop() {
    let p = Pki::new();
    let (srv, srv_ring) = Carrier::start_ring_pooled(p.server(0), 2).unwrap();
    let (cli, cli_ring) = Carrier::start_ring_pooled(p.client(srv.local_addr()), 2).unwrap();
    wait(|| cli.link_state() == (true, 1) && srv.link_state() == (true, 1));
    let mut expected = Vec::new();
    for i in 0..16u64 {
        let msg = format!("pooled-msg-{i}").into_bytes();
        expected.push(msg.clone());
        cli.send_ring(1, Some(i), &msg).unwrap();
    }
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while got.len() < expected.len() && Instant::now() < deadline {
        let mut batch = Vec::new();
        srv_ring.pop_batch(&mut batch, 32);
        for f in batch {
            got.push(f.data);
        }
        if got.len() < expected.len() {
            thread::sleep(Duration::from_millis(5));
        }
    }
    got.sort();
    expected.sort();
    assert_eq!(got, expected);

    srv.send_ring(1, Some(3), b"server-reply").unwrap();
    let mut reply_batch = Vec::new();
    wait(|| {
        cli_ring.pop_batch(&mut reply_batch, 8);
        !reply_batch.is_empty()
    });
    assert_eq!(reply_batch[0].data, b"server-reply");

    drop(cli);
    drop(srv);

    // Server pool with 2 sockets stays online at generation 1 when one of two client sockets drops.
    let (srv2, srv2_ring) = Carrier::start_ring_pooled(p.server(0), 2).unwrap();
    let dial_ring_stream = |addr: SocketAddr| {
        let mut ca = RootCertStore::empty();
        for v in rustls_pemfile::certs(&mut BufReader::new(File::open(p.0.join("ca.pem")).unwrap()))
        {
            ca.add(v.unwrap()).unwrap();
        }
        let chain = rustls_pemfile::certs(&mut BufReader::new(
            File::open(p.0.join("client.pem")).unwrap(),
        ))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
        let key = rustls_pemfile::private_key(&mut BufReader::new(
            File::open(p.0.join("client.key")).unwrap(),
        ))
        .unwrap()
        .unwrap();
        let mut cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(ca)
                .with_client_auth_cert(chain, key)
                .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut s = StreamOwned::new(
            ClientConnection::new(Arc::new(cfg), "peer.invalid".try_into().unwrap()).unwrap(),
            tcp,
        );
        ready(&mut s);
        s
    };
    let mut r1 = dial_ring_stream(srv2.local_addr());
    let r2 = dial_ring_stream(srv2.local_addr());
    wait(|| srv2.link_state() == (true, 1));
    // Close second TLS stream abruptly while first remains active.
    let _ = r2.sock.shutdown(Shutdown::Both);
    drop(r2);
    r1.write_all(&[0, 5, b'a', b'l', b'i', b'v', b'e']).unwrap();
    r1.flush().unwrap();
    let mut b = Vec::new();
    wait(|| {
        srv2_ring.pop_batch(&mut b, 8);
        !b.is_empty()
    });
    assert_eq!(b[0].data, b"alive");
    assert_eq!(srv2.link_state(), (true, 1));
    srv2.send_ring(1, None, b"pong").unwrap();
    let mut out = [0u8; 6];
    r1.read_exact(&mut out).unwrap();
    assert_eq!(&out, &[0, 4, b'p', b'o', b'n', b'g']);
    assert_eq!(srv2.link_state(), (true, 1));
}

#[test]
fn ring_defaults_negotiate_h2_and_reject_mismatched_alpn() {
    let p = Pki::new();
    let (srv, _srv_ring) = Carrier::start_ring(p.server(0)).unwrap();
    let (cli, _cli_ring) = Carrier::start_ring(p.client(srv.local_addr())).unwrap();
    wait(|| cli.link_state() == (true, 1) && srv.link_state() == (true, 1));
    assert_eq!(cli.status().negotiated_alpn.as_deref(), Some("h2"));
    assert_eq!(srv.status().negotiated_alpn.as_deref(), Some("h2"));
    drop(cli);

    let mut bad_cfg = p.client(srv.local_addr());
    bad_cfg.alpn = Some(vec![b"perekat-tls/2".to_vec()]);
    let (bad_cli, _bad_ring) = Carrier::start_ring(bad_cfg).unwrap();
    wait(|| bad_cli.status().auth_failures > 0);
    assert!(!bad_cli.link_state().0);
}

#[test]
fn firefox_fingerprint_emits_authentic_wire_client_hello() {
    let p = Pki::new();
    let probe = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let addr = probe.local_addr().unwrap();
    let mut ccfg = p.client(addr);
    ccfg.fingerprint = Fingerprint::Firefox;
    let (_cli, _ring) = Carrier::start_ring(ccfg).unwrap();
    let (mut sock, _) = probe.accept().unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut hdr = [0u8; 5];
    sock.read_exact(&mut hdr).unwrap();
    assert_eq!(&hdr[0..3], &[0x16, 0x03, 0x01]);
    let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    let mut hs = vec![0u8; rec_len];
    sock.read_exact(&mut hs).unwrap();
    assert_eq!(hs[0], 0x01);
    let body = &hs[4..];
    assert_eq!(&body[0..2], &[0x03, 0x03]);
    assert_eq!(body[34], 32);
    let cs_len = usize::from(u16::from_be_bytes([body[67], body[68]]));
    assert_eq!(cs_len, 34);
    let mut off = 69 + cs_len + 2;
    let ext_len = usize::from(u16::from_be_bytes([body[off], body[off + 1]]));
    off += 2;
    assert_eq!(off + ext_len, body.len());
    let mut ext_ids = Vec::new();
    let mut ech_len = None;
    let mut rsl = None;
    while off < body.len() {
        let id = u16::from_be_bytes([body[off], body[off + 1]]);
        let len = usize::from(u16::from_be_bytes([body[off + 2], body[off + 3]]));
        if id == 0x001c {
            rsl = Some(u16::from_be_bytes([body[off + 4], body[off + 5]]));
        }
        if id == 0xfe0d {
            ech_len = Some(len);
        }
        ext_ids.push(id);
        off += 4 + len;
    }
    assert_eq!(
        ext_ids,
        vec![
            0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0022, 0x0033, 0x002b,
            0x000d, 0x002d, 0x001c, 0xfe0d
        ]
    );
    assert_eq!(rsl, Some(0x4001));
    assert_eq!(ech_len, Some(1 + 2 + 2 + 1 + 2 + 32 + 2 + 239));
}

#[test]
fn pooled_server_accept_loop_survives_aborted_scanner_connections() {
    let p = Pki::new();
    let (srv, srv_ring) = Carrier::start_with_identity(p.server(0), 2, None).unwrap();
    let addr = srv.local_addr();

    // Blast immediate RST connections against the pooled listener.
    for _ in 0..12 {
        if let Ok(sock) = TcpStream::connect(addr) {
            let s = socket2::SockRef::from(&sock);
            let _ = s.set_linger(Some(Duration::ZERO));
            drop(sock);
        }
    }
    thread::sleep(Duration::from_millis(30));

    let (cli, _cli_ring) = Carrier::start_with_identity(p.client(addr), 2, None).unwrap();
    wait(|| cli.link_state().0 && srv.link_state().0);
    let gen = cli.link_state().1;
    cli.send_ring(gen, Some(1), b"still-alive").unwrap();
    let mut rx = Vec::new();
    wait(|| {
        srv_ring.pop_batch(&mut rx, 8);
        !rx.is_empty()
    });
    assert_eq!(rx[0].data, b"still-alive");
}

#[cfg(target_os = "linux")]
#[path = "carrier/adaptive.rs"]
mod adaptive;
