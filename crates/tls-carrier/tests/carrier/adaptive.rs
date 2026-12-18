use super::*;

// The nonblocking carrier may contend with the worker checking for idle
// sockets. Retry only unaccepted writes, with a fixed deadline per frame.
fn submit(mut send: impl FnMut() -> io::Result<()>) {
    wait_for(Duration::from_millis(250), || match send() {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
        Err(e) => panic!("carrier send failed: {e}"),
    });
}

fn online(c: &Carrier) -> usize {
    c.status().sockets.iter().filter(|s| s.online).count()
}

fn grow(client: &Carrier, server: &Carrier, rx: &RingEndpoint) {
    let generation = client.link_state().1;
    let previous = client.status().sockets[1].tx_bytes;
    let end = Instant::now() + Duration::from_secs(6);
    let mut frames = Vec::new();
    let mut sent = 0u32;
    let mut received = 0u32;
    while online(client) < 2 {
        assert!(
            Instant::now() < end,
            "growth timed out: {:?}",
            client.status()
        );
        for _ in 0..12 {
            let mut packet = [0; 1200];
            packet[..4].copy_from_slice(&sent.to_be_bytes());
            submit(|| client.send_ring(generation, Some(1), &packet));
            sent += 1;
        }
        rx.pop_batch(&mut frames, 256);
        for f in frames.drain(..) {
            assert_eq!(f.data[..4], received.to_be_bytes());
            received += 1;
        }
        thread::sleep(Duration::from_millis(8));
    }
    wait(|| online(server) == 2);
    submit(|| client.send_ring(generation, Some(1), b"same flow"));
    wait(|| {
        rx.pop_batch(&mut frames, 256);
        frames.drain(..).any(|f| {
            if f.data == b"same flow" {
                assert_eq!(sent, received);
                true
            } else {
                assert_eq!(f.data[..4], received.to_be_bytes());
                received += 1;
                false
            }
        })
    });
    assert_eq!(client.status().sockets[1].tx_bytes, previous);
}

#[test]
fn dynamic_pool_drains_busy_slot_recovers_and_grows_again() {
    let p = Pki::new();
    let (mut server, rx) = Carrier::start_ring_pooled(p.server(0), 2).unwrap();
    let addr = server.local_addr();
    let mut cfg = p.client(addr);
    cfg.syn_hedge = true;
    cfg.peer_cert_sha256 = Some(p.leaf_pin("server"));
    let (client, replies) = Carrier::start_pool(cfg, 2, Some(1), None).unwrap();
    wait(|| online(&client) == 1);
    assert!(client.status().sockets[1].sleeping);
    assert_eq!(client.status().connect_attempts, 1);
    grow(&client, &server, &rx);
    let mut frames = Vec::new();
    let start = Instant::now();
    loop {
        submit(|| client.send_ring(1, Some(3), b"busy"));
        wait(|| {
            rx.pop_batch(&mut frames, 4);
            frames.pop().is_some_and(|f| f.data == b"busy")
        });
        if client.status().sockets[1].draining {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(9));
        thread::sleep(Duration::from_millis(100));
    }
    for _ in 0..12 {
        submit(|| client.send_probe(1, 0, b"keepalive"));
        let before = client.status().sockets[1].tx_bytes;
        submit(|| client.send_ring(1, Some(3), b"busy"));
        wait(|| client.status().sockets[1].tx_bytes > before);
        assert_eq!(online(&client), 2);
        thread::sleep(Duration::from_millis(100));
    }
    let end = Instant::now() + Duration::from_secs(4);
    while !client.status().sockets[1].sleeping {
        assert!(Instant::now() < end);
        submit(|| client.send_probe(1, 1, b"keepalive"));
        submit(|| server.send_probe(1, 1, b"probe"));
        wait(|| {
            replies.pop_batch(&mut frames, 4);
            frames.pop().is_some()
        });
        client.received_probe();
        thread::sleep(Duration::from_millis(100));
    }
    wait(|| online(&server) == 1);
    assert_eq!(client.link_state(), (true, 1));
    assert!(!client.take_repair_request());
    let status = client.status();
    assert_eq!(status.io_disconnects + status.tx_abandoned, 0);
    assert!(!status.sockets[1].stalled());
    server.shutdown().unwrap();
    wait(|| !client.link_state().0);
    let (server, rx) = Carrier::start_ring_pooled(p.server(addr.port()), 2).unwrap();
    wait(|| client.link_state() == (true, 2));
    grow(&client, &server, &rx);
}
