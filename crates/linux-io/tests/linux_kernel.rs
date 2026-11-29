#![cfg(target_os = "linux")]

use perekat_linux_io::{wait_readable, BoundUdp, Tun, TunConfig, UdpConfig};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::process::Command;
use std::time::Duration;

fn ip(args: &[&str]) -> String {
    let r = Command::new("ip").args(args).output().unwrap();
    assert!(
        r.status.success(),
        "{:?}: {}",
        args,
        String::from_utf8_lossy(&r.stderr)
    );
    String::from_utf8(r.stdout).unwrap()
}
fn packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let size = 28 + payload.len();
    let mut data = vec![0; size];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    data[6] = 0x40;
    data[8] = 64;
    data[9] = 17;
    data[12..16].copy_from_slice(&src.octets());
    data[16..20].copy_from_slice(&dst.octets());
    let mut sum = data[..20]
        .chunks_exact(2)
        .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    data[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    data[20..22].copy_from_slice(&sport.to_be_bytes());
    data[22..24].copy_from_slice(&dport.to_be_bytes());
    data[24..26].copy_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    data[28..].copy_from_slice(payload);
    data
}

#[test]
fn standalone_udp_and_poll() -> io::Result<()> {
    let cfg = UdpConfig {
        local: "127.0.0.1:0".parse().unwrap(),
        ifindex: None,
        recv_buffer: 65536,
        send_buffer: 65536,
    };
    let dst = BoundUdp::bind(&cfg)?;
    assert!(dst.buffers().recv_buffer >= 65536 && dst.buffers().send_buffer >= 65536);
    // Verify real socket options independently from the constructor.
    let mut value = 0i32;
    let mut n = std::mem::size_of::<i32>() as libc::socklen_t;
    assert_eq!(
        unsafe {
            libc::getsockopt(
                dst.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                (&mut value as *mut i32).cast(),
                &mut n,
            )
        },
        0
    );
    assert_eq!(value, libc::IP_PMTUDISC_DO);
    let mut ready = [true];
    wait_readable(&[dst.as_fd()], &mut ready, Duration::ZERO)?;
    assert!(!ready[0]);
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.send_to(b"real UDP", dst.local_addr()?)?;
    wait_readable(&[dst.as_fd()], &mut ready, Duration::from_secs(1))?;
    assert!(ready[0]);
    let mut b = [0; 16];
    let (got, _) = dst.socket().recv_from(&mut b)?;
    assert_eq!(&b[..got], b"real UDP");
    assert_eq!(
        dst.socket().recv_from(&mut b).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn isolated_tun_ownership_route_mtu_and_packets() -> io::Result<()> {
    exercise_tun(false)
}
#[test]
fn isolated_tun_gso_udp_ownership_mtu_and_vectored_injection() -> io::Result<()> {
    exercise_tun(true)
}
fn exercise_tun(gso: bool) -> io::Result<()> {
    let Some(parent) = std::env::var_os("PEREKAT_TEST_PARENT_NET") else {
        return Ok(());
    };
    let parent = parent.to_str().unwrap().parse::<u64>().unwrap();
    assert_ne!(
        std::fs::metadata("/proc/thread-self/ns/net")?.ino(),
        parent,
        "test requires fresh network namespace"
    );
    assert!(ip(&["-o", "route", "show", "default"]).is_empty());
    let cfg = TunConfig {
        name: "rsiot0".into(),
        local: "198.18.61.1".parse().unwrap(),
        peer: "198.18.61.2".parse().unwrap(),
        mtu: 1440,
    };
    let mut tun = Tun::create_with_gso(&cfg, gso)?;
    assert!(ip(&["route", "get", "198.18.61.2"]).contains("dev rsiot0"));
    assert!(ip(&["-o", "route", "show", "default"]).is_empty());
    assert!(ip(&["-o", "-4", "addr", "show", "dev", &cfg.name]).contains("198.18.61.1/32"));
    let duplicate = TunConfig {
        name: cfg.name.clone(),
        local: "198.18.62.1".parse().unwrap(),
        peer: "198.18.62.2".parse().unwrap(),
        mtu: 1450,
    };
    assert!(Tun::create(&duplicate).is_err());
    let conflict = TunConfig {
        name: "rsiot1".into(),
        local: "198.18.62.1".parse().unwrap(),
        peer: cfg.peer,
        mtu: 1450,
    };
    assert!(Tun::create(&conflict).is_err());
    assert!(!ip(&["-o", "link", "show"]).contains("rsiot1"));
    let bound = BoundUdp::bind(&UdpConfig {
        local: SocketAddr::from((cfg.local, 0)),
        ifindex: Some(tun.ifindex()),
        recv_buffer: 0,
        send_buffer: 0,
    })?;
    assert!(BoundUdp::bind(&UdpConfig {
        local: "127.0.0.1:0".parse().unwrap(),
        ifindex: Some(tun.ifindex()),
        recv_buffer: 0,
        send_buffer: 0
    })
    .is_err());
    tun.set_mtu(1280)?;
    assert_eq!(tun.mtu(), 1280);
    assert!(ip(&["-o", "link", "show", "dev", &cfg.name]).contains("mtu 1280"));
    assert_eq!(
        tun.read_packet(&mut [0; 250]).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    bound.socket().send_to(b"outbound", (cfg.peer, 42731))?;
    let mut ready = [false];
    wait_readable(&[tun.as_fd()], &mut ready, Duration::from_secs(1))?;
    assert!(ready[0]);
    let mut frame = [0u8; 1500];
    let used = tun.read_packet(&mut frame)?;
    assert_eq!(&frame[28..used], b"outbound");
    if gso {
        let state = tun.gso_stats().expect("active offload counters");
        assert_eq!(
            (
                state.records,
                state.ordinary,
                state.segments,
                state.rejected
            ),
            (1 + state.ignored_ipv6, 1, 0, 0)
        );
        assert!(state.read_calls >= 1);
        assert!(!tun.gso_pending());
        let mut sum = Vec::new();
        sum.extend_from_slice(&frame[12..20]);
        sum.extend_from_slice(&[0, 17]);
        sum.extend_from_slice(&((used - 20) as u16).to_be_bytes());
        sum.extend_from_slice(&frame[20..used]);
        let n = sum.chunks(2).fold(0u32, |s, p| {
            let v = s + u32::from(u16::from_be_bytes([p[0], *p.get(1).unwrap_or(&0)]));
            (v & 0xffff) + (v >> 16)
        });
        assert_eq!(n, 65535, "complete UDP checksum from the real TUN");
    }
    let out = packet(
        cfg.peer,
        cfg.local,
        42731,
        bound.local_addr()?.port(),
        b"inbound",
    );
    tun.write_packet(&out)?;
    let mut truncated = out.clone();
    truncated.pop();
    assert!(tun.write_packet(&truncated).is_err());
    wait_readable(&[bound.as_fd()], &mut ready, Duration::from_secs(1))?;
    assert!(ready[0]);
    let (used, from) = bound.socket().recv_from(&mut frame)?;
    assert_eq!(&frame[..used], b"inbound");
    assert_eq!(from.ip(), cfg.peer);
    let inbound_payload = vec![0x6d; 1396];
    let oversized = packet(
        cfg.peer,
        cfg.local,
        42731,
        bound.local_addr()?.port(),
        &inbound_payload,
    );
    assert!(oversized.len() > usize::from(tun.mtu()));
    tun.write_packet(&oversized)?;
    wait_readable(&[bound.as_fd()], &mut ready, Duration::from_secs(1))?;
    assert!(ready[0]);
    let (n, _) = bound.socket().recv_from(&mut frame)?;
    assert_eq!(&frame[..n], inbound_payload);
    drop(bound);
    drop(tun);
    assert!(ip(&["-o", "-4", "route", "show", "exact", "198.18.61.2/32"]).is_empty());
    assert!(!ip(&["-o", "link", "show"]).contains("rsiot0"));
    Ok(())
}

#[test]
fn private_link_events_use_real_interface_ids() -> io::Result<()> {
    use perekat_linux_io::{local_ifindex, LinkMonitor};
    let Some(parent) = std::env::var_os("PEREKAT_TEST_PARENT_NET") else {
        return Ok(());
    };
    assert_ne!(
        std::fs::metadata("/proc/thread-self/ns/net")?.ino(),
        parent.to_str().unwrap().parse::<u64>().unwrap()
    );
    let mut monitor = LinkMonitor::new()?;
    ip(&[
        "link", "add", "rslma", "type", "veth", "peer", "name", "rslmb",
    ]);
    ip(&["addr", "add", "198.18.66.1/30", "dev", "rslma"]);
    ip(&["link", "set", "rslma", "up"]);
    ip(&["link", "set", "rslmb", "up"]);
    let a = local_ifindex("198.18.66.1".parse().unwrap())?.unwrap();
    let mut events = Vec::new();
    monitor.drain(|i, up| events.push((i, up)))?;
    assert!(events.contains(&(a, true)), "{events:?}");
    ip(&["link", "set", "rslmb", "down"]);
    let mut ready = [false];
    wait_readable(&[monitor.as_fd()], &mut ready, Duration::from_secs(1))?;
    assert!(ready[0]);
    events.clear();
    monitor.drain(|i, up| events.push((i, up)))?;
    assert!(
        events.contains(&(a, false)),
        "peer carrier DOWN must invalidate local a: {events:?}"
    );
    ip(&["link", "set", "rslmb", "up"]);
    events.clear();
    monitor.drain(|i, up| events.push((i, up)))?;
    assert!(events.contains(&(a, true)));
    ip(&["link", "del", "rslma"]);
    events.clear();
    monitor.drain(|i, up| events.push((i, up)))?;
    assert!(events.contains(&(a, false)));
    assert_eq!(local_ifindex("198.18.66.1".parse().unwrap())?, None);
    Ok(())
}

#[test]
fn dscp_is_per_datagram_on_ipv4_and_ipv6() -> io::Result<()> {
    use perekat_linux_io::send_with_dscp;
    use std::mem::{self, size_of};
    for (listen, level, receive_option, mark_option) in [
        (
            "127.0.0.1:0",
            libc::IPPROTO_IP,
            libc::IP_RECVTOS,
            libc::IP_TOS,
        ),
        (
            "[::1]:0",
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVTCLASS,
            libc::IPV6_TCLASS,
        ),
    ] {
        let sender = UdpSocket::bind(listen)?;
        let receiver = UdpSocket::bind(listen)?;
        let dst = receiver.local_addr()?;
        receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
        let enabled = 1i32;
        let base = 0x22i32; // DSCP 8 and ECN ECT(0).
                            // SAFETY: both options accept a Linux int.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    receiver.as_raw_fd(),
                    level,
                    receive_option,
                    (&enabled as *const i32).cast(),
                    size_of::<i32>() as _,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    sender.as_raw_fd(),
                    level,
                    mark_option,
                    (&base as *const i32).cast(),
                    size_of::<i32>() as _,
                )
            },
            0
        );
        assert_eq!(
            send_with_dscp(&sender, b"x", dst, 64).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        send_with_dscp(&sender, b"a", dst, 46)?;
        sender.send_to(b"b", dst)?;
        send_with_dscp(&sender, b"c", dst, 32)?;
        sender.send_to(b"d", dst)?;
        for (data, tos) in [
            (b'a', (46 << 2) | 2),
            (b'b', base),
            (b'c', (32 << 2) | 2),
            (b'd', base),
        ] {
            let mut byte = 0u8;
            let mut iov = libc::iovec {
                iov_base: (&mut byte as *mut u8).cast(),
                iov_len: 1,
            };
            let mut ancillary = [0usize; 16];
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ancillary.as_mut_ptr().cast();
            msg.msg_controllen = size_of::<[usize; 16]>();
            // SAFETY: msg owns live, correctly sized buffers and ancillary
            // iteration is bounded by the size returned by the kernel.
            let mut actual = None;
            unsafe {
                assert_eq!(libc::recvmsg(receiver.as_raw_fd(), &mut msg, 0), 1);
                assert_eq!(msg.msg_flags & libc::MSG_CTRUNC, 0);
                let mut header = libc::CMSG_FIRSTHDR(&msg);
                while !header.is_null() {
                    if (*header).cmsg_level == level && (*header).cmsg_type == mark_option {
                        let ptr = libc::CMSG_DATA(header);
                        actual = Some(if dst.is_ipv4() {
                            assert!((*header).cmsg_len >= libc::CMSG_LEN(1) as usize);
                            i32::from(*ptr)
                        } else {
                            assert!(
                                (*header).cmsg_len
                                    >= libc::CMSG_LEN(size_of::<i32>() as u32) as usize
                            );
                            ptr.cast::<i32>().read_unaligned()
                        });
                    }
                    header = libc::CMSG_NXTHDR(&msg, header);
                }
            }
            assert_eq!((byte, actual), (data, Some(tos)));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn gro_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    id: u16,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    fn check(x: &[u8]) -> u16 {
        let mut s = 0u32;
        for v in x.chunks(2) {
            s += u32::from(u16::from_be_bytes([v[0], *v.get(1).unwrap_or(&0)]));
            s = (s & 65535) + (s >> 16);
        }
        !(s as u16)
    }
    let n = 40 + payload.len();
    let mut p = vec![0; n];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = flags;
    p[34..36].copy_from_slice(&32768u16.to_be_bytes());
    p[40..].copy_from_slice(payload);
    let c = check(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    let mut ps = p[12..20].to_vec();
    ps.extend_from_slice(&[0, 6]);
    ps.extend_from_slice(&((n - 20) as u16).to_be_bytes());
    ps.extend_from_slice(&p[20..]);
    let c = check(&ps);
    p[36..38].copy_from_slice(&c.to_be_bytes());
    p
}

#[test]
fn isolated_gro_tcp_socket_and_forwarding_witness() -> io::Result<()> {
    use perekat_linux_io::{GroStage, TunGro};
    use std::{io::Read, net::TcpListener, time::Instant};
    let Some(parent) = std::env::var_os("PEREKAT_TEST_PARENT_NET") else {
        return Ok(());
    };
    assert_ne!(
        std::fs::metadata("/proc/thread-self/ns/net")?.ino(),
        parent.to_str().unwrap().parse::<u64>().unwrap()
    );
    assert!(ip(&["-o", "route", "show", "default"]).is_empty());
    let cfg = TunConfig {
        name: "r90tun".into(),
        local: "198.18.86.1".parse().unwrap(),
        peer: "198.18.86.2".parse().unwrap(),
        mtu: 1000,
    };
    let tun = Tun::create_with_gso(&cfg, true)?;
    let listener = TcpListener::bind((cfg.local, 0))?;
    let listen = listener.local_addr()?.port();
    let src_port = 39001;
    let begin = 4_000u32;
    tun.write_packet(&gro_tcp(
        cfg.peer,
        cfg.local,
        src_port,
        listen,
        begin,
        0,
        1,
        0x02,
        &[],
    ))?;
    let until = Instant::now() + Duration::from_secs(2);
    let mut frame = [0; 1500];
    let peer_next = loop {
        if Instant::now() >= until {
            return Err(io::Error::new(ErrorKind::TimedOut, "local TCP SYN-ACK"));
        }
        let mut ready = [false];
        wait_readable(&[tun.as_fd()], &mut ready, Duration::from_millis(50))?;
        if !ready[0] {
            continue;
        }
        match tun.read_packet(&mut frame) {
            Ok(n) if n >= 40 && frame[9] == 6 && frame[33] & 0x12 == 0x12 => {
                break u32::from_be_bytes(frame[24..28].try_into().unwrap()).wrapping_add(1)
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    };
    tun.write_packet(&gro_tcp(
        cfg.peer,
        cfg.local,
        src_port,
        listen,
        begin + 1,
        peer_next,
        2,
        0x10,
        &[],
    ))?;
    listener.set_nonblocking(true)?;
    let (mut socket, _) = loop {
        match listener.accept() {
            Ok(v) => break v,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(e) => return Err(e),
        }
    };
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut gro = TunGro::default();
    let mut original = Vec::new();
    for (i, n) in [740, 740, 197].into_iter().enumerate() {
        let body: Vec<_> = (0..n).map(|x| ((x + i * 39) % 251) as u8).collect();
        let p = gro_tcp(
            cfg.peer,
            cfg.local,
            src_port,
            listen,
            begin + 1 + original.len() as u32,
            peer_next,
            3 + i as u16,
            if i == 2 { 0x18 } else { 0x10 },
            &body,
        );
        assert_eq!(gro.push(&p), GroStage::Added);
        original.extend_from_slice(&body);
    }
    assert!(tun.write_gro(&gro)?);
    let mut received = vec![0; original.len()];
    socket.read_exact(&mut received)?;
    assert_eq!(received, original);
    println!(
        "kernel TCP socket delivered {} exact application bytes from one VNET aggregate",
        received.len()
    );
    if let Some(expected_path) = std::env::var_os("PEREKAT_GRO_EXPECTED") {
        use std::io::Write;
        let mut expected = std::fs::File::create(expected_path)?;
        gro.clear();
        let dst = "198.18.87.2".parse().unwrap();
        let mut seq = 98765;
        for (i, n) in [512, 512, 137].into_iter().enumerate() {
            let body: Vec<_> = (0..n).map(|j| ((37 * j + 11 * i) % 251) as u8).collect();
            let p = gro_tcp(
                cfg.peer,
                dst,
                39007,
                39008,
                seq,
                555,
                0x8f7a + i as u16,
                if i == 2 { 0x19 } else { 0x10 },
                &body,
            );
            seq += n as u32;
            assert_eq!(gro.push(&p), GroStage::Added);
            expected.write_all(&(p.len() as u16).to_be_bytes())?;
            expected.write_all(&p)?;
        }
        expected.sync_all()?;
        assert!(tun.write_gro(&gro)?);
    }
    Ok(())
}

#[test]
fn private_bridge_preserves_effective_receive_budget() -> io::Result<()> {
    let cap = std::fs::read_to_string("/proc/sys/net/core/rmem_max")?
        .trim().parse::<usize>().map_err(io::Error::other)?;
    let requested = cap.saturating_add(65536).min(16 * 1024 * 1024);
    let options = UdpConfig {
        local: (Ipv4Addr::LOCALHOST, 0).into(),
        ifindex: None,
        recv_buffer: requested,
        send_buffer: 0,
    };
    let ordinary = BoundUdp::bind(&options)?;
    let bridge = BoundUdp::bind_loopback_bridge(&options)?;
    let actual = bridge.buffers().recv_buffer;
    assert!(actual >= ordinary.buffers().recv_buffer);
    assert!(actual <= requested * 2);
    eprintln!("receive buffer request={requested} ordinary={} bridge={actual}", ordinary.buffers().recv_buffer);
    let invalid = UdpConfig { local: (Ipv4Addr::UNSPECIFIED, 0).into(), ..options };
    assert!(matches!(BoundUdp::bind_loopback_bridge(&invalid), Err(e) if e.kind() == ErrorKind::InvalidInput));
    Ok(())
}
