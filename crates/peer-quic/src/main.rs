//! Opt-in Linux IPv4-over-QUIC v1 DATAGRAM peer.
use bytes::Bytes;
use perekat_peer_quic::{client_endpoint, server_endpoint, Identity};
use quinn::{Connection, Endpoint};
use perekat_gateway::{Gateway, GatewayConfig};
use perekat_linux_io::{Tun, TunConfig, MAX_PACKET_SIZE};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    task::JoinSet,
    time::{self, MissedTickBehavior},
};

const ALPN: &[u8] = b"h3";
const INITIAL_TUN_MTU: u16 = 1152;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Role {
    Client,
    Server,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TunAddresses {
    name: String,
    local: Ipv4Addr,
    peer: Ipv4Addr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    role: Role,
    bind: SocketAddr,
    peer: Option<SocketAddr>,
    server_name: Option<String>,
    identity: Identity,
    outer_mtu: u16,
    tun: TunAddresses,
    gateway: Option<GatewayConfig>,
    stats_file: Option<PathBuf>,
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_string())
}

impl Config {
    fn validate(&self) -> io::Result<()> {
        if self.bind.ip().is_unspecified()
            || self.bind.ip().is_multicast()
            || self.bind.port() == 0 && self.role == Role::Server
        {
            return Err(invalid(
                "use an explicitly assigned unicast outer address and server port",
            ));
        }
        if self.tun.local == self.tun.peer
            || [self.tun.local, self.tun.peer].iter().any(|a| {
                a.is_unspecified() || a.is_multicast() || a.is_loopback() || a.is_broadcast()
            })
        {
            return Err(invalid("distinct unicast tunnel addresses required"));
        }
        match self.role {
            Role::Client
                if !self.peer.is_some_and(|p| {
                    p.is_ipv4() == self.bind.is_ipv4()
                        && p.port() != 0
                        && !p.ip().is_unspecified()
                        && !p.ip().is_multicast()
                }) || self.server_name.as_deref().is_none_or(str::is_empty) =>
            {
                return Err(invalid(
                    "client requires peer and authenticated server_name",
                ))
            }
            Role::Server if self.peer.is_some() || self.server_name.is_some() => {
                return Err(invalid("peer address and server_name are client settings"))
            }
            _ => {}
        }
        if let Some(g) = &self.gateway {
            if matches!(g, GatewayConfig::Client { .. }) != (self.role == Role::Client) {
                return Err(invalid("gateway role mismatch"));
            }
            g.validate(&self.tun.name, self.tun.local, self.tun.peer)?;
        }
        if self.stats_file.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(invalid("stats_file must be absolute"));
        }
        Ok(())
    }

    fn allows(&self, bytes: &[u8], incoming: bool, peer: IpAddr) -> bool {
        if bytes.len() < 20
            || bytes[0] != 0x45
            || u16::from_be_bytes([bytes[2], bytes[3]]) as usize != bytes.len()
        {
            return false;
        }
        let a = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        let b = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
        let (src, dst) = if incoming { (b, a) } else { (a, b) };
        if src == self.tun.local && dst == self.tun.peer {
            return true;
        }
        let Some(gw) = &self.gateway else {
            return false;
        };
        let service = match self.role {
            Role::Client if src == self.tun.local => dst,
            Role::Server if dst == self.tun.peer => src,
            _ => return false,
        };
        let [first, second, _, _] = service.octets();
        let restricted = service.is_private()
            || service.is_loopback()
            || service.is_link_local()
            || !(1..224).contains(&first)
            || (first == 100 && (64..128).contains(&second))
            || (first == 198 && matches!(second, 18 | 19));
        !restricted
            && service != self.tun.local
            && service != self.tun.peer
            && self.bind.ip() != service
            && peer != service
            && !matches!(gw,GatewayConfig::Server{egress_source_ip,..} if *egress_source_ip==service)
    }
}

#[derive(Default, Serialize)]
struct Counts {
    sessions: u64,
    handshake_errors: u64,
    tx_accepted: u64,
    tx_bytes: u64,
    rx_delivered: u64,
    rx_bytes: u64,
    policy_drops: u64,
    too_large: u64,
    no_connection: u64,
    tun_backpressure: u64,
}

fn report(
    cfg: &Config,
    counts: &Counts,
    tun: &Tun,
    conn: Option<&Connection>,
    error: Option<&str>,
) -> io::Result<()> {
    let Some(path) = &cfg.stats_file else {
        return Ok(());
    };
    let active = conn.map(|c| {
        let stats = c.stats();
        let handshake = c
            .handshake_data()
            .and_then(|h| h.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
        let alpn = handshake
            .as_ref()
            .and_then(|h| h.protocol.as_deref())
            .and_then(|value| std::str::from_utf8(value).ok());
        let sni = handshake.as_ref().and_then(|h| h.server_name.as_deref());
        serde_json::json!({
            "remote": c.remote_address(),
            "stable_id": c.stable_id(),
            "permitted_version": 1,
            "negotiated_alpn": alpn,
            "server_observed_name": sni,
            "current_udp_payload_mtu": stats.path.current_mtu,
            "max_datagram": c.max_datagram_size(),
            "pmtu_probes_sent": stats.path.sent_plpmtud_probes,
            "pmtu_probes_lost": stats.path.lost_plpmtud_probes,
            "rtt_us": stats.path.rtt.as_micros(),
            "udp_tx_bytes": stats.udp_tx.bytes,
            "udp_rx_bytes": stats.udp_rx.bytes,
            "datagram_frames_tx": stats.frame_tx.datagram,
            "datagram_frames_rx": stats.frame_rx.datagram
        })
    });
    let view = serde_json::json!({
        "connection": active, "tun_mtu": tun.mtu(), "counts": counts, "last_error": error
    });
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        f.write_all(&serde_json::to_vec(&view)?)?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

async fn next(cfg: &Config, ep: &Endpoint) -> io::Result<Connection> {
    if cfg.role == Role::Client {
        let connecting = ep
            .connect(cfg.peer.unwrap(), cfg.server_name.as_deref().unwrap())
            .map_err(invalid)?;
        return connecting.await.map_err(io::Error::other);
    }
    let mut handshakes = JoinSet::new();
    loop {
        tokio::select! {
            incoming = ep.accept() => {
                let incoming = incoming.ok_or_else(|| io::Error::other("endpoint closed"))?;
                if handshakes.len() >= 8 {
                    incoming.refuse();
                } else {
                    handshakes.spawn(async move { incoming.await });
                }
            }
            Some(result) = handshakes.join_next(), if !handshakes.is_empty() => {
                match result {
                    Ok(Ok(connection)) => return Ok(connection),
                    Ok(Err(error)) if handshakes.is_empty() => return Err(io::Error::other(error)),
                    Err(error) if handshakes.is_empty() => return Err(io::Error::other(error)),
                    // A bad attempt must not cancel other peer handshakes already in progress.
                    _ => {}
                }
            }
        }
    }
}

async fn wait_peer(
    cfg: &Config,
    ep: &Endpoint,
    tun: &AsyncFd<Tun>,
    counts: &mut Counts,
    packet: &mut [u8],
) -> io::Result<Connection> {
    let connecting = next(cfg, ep);
    tokio::pin!(connecting);
    loop {
        tokio::select! {
            result = &mut connecting => return result,
            ready = tun.readable() => {
                let mut ready = ready?;
                if let Ok(result) = ready.try_io(|t| t.get_ref().read_packet(packet)) {
                    result?;
                    counts.no_connection += 1;
                }
            }
        }
    }
}

fn sync_mtu(tun: &mut Tun, conn: &Connection) -> io::Result<usize> {
    let ceiling = conn
        .max_datagram_size()
        .ok_or_else(|| invalid("peer did not negotiate usable DATAGRAM frames"))?;
    let mtu = u16::try_from(ceiling).map_err(invalid)?;
    if mtu < 68 {
        return Err(invalid("QUIC DATAGRAM capacity below IPv4 minimum"));
    }
    if tun.mtu() != mtu {
        tun.set_mtu(mtu)?;
    }
    Ok(ceiling)
}

async fn relay(
    cfg: &Config,
    tun: &mut AsyncFd<Tun>,
    conn: &Connection,
    counts: &mut Counts,
    packet: &mut [u8],
) -> io::Result<()> {
    sync_mtu(tun.get_mut(), conn)?;
    let mut tick = time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            ready = tun.readable() => {
                let mut ready = ready?;
                let Ok(result) = ready.try_io(|t| t.get_ref().read_packet(packet)) else {
                    continue;
                };
                let size = result?;
                if !cfg.allows(&packet[..size], false, conn.remote_address().ip()) {
                    counts.policy_drops += 1;
                    continue;
                }
                match conn.send_datagram(Bytes::copy_from_slice(&packet[..size])) {
                    Ok(()) => {
                        counts.tx_accepted += 1;
                        counts.tx_bytes += size as u64;
                    }
                    Err(quinn::SendDatagramError::TooLarge) => counts.too_large += 1,
                    Err(error) => return Err(io::Error::other(error)),
                }
            }
            received = conn.read_datagram() => {
                let bytes = received.map_err(io::Error::other)?;
                if !cfg.allows(&bytes, true, conn.remote_address().ip()) {
                    counts.policy_drops += 1;
                    continue;
                }
                match tun.get_ref().write_packet_status(&bytes) {
                    Ok(true) => {
                        counts.rx_delivered += 1;
                        counts.rx_bytes += bytes.len() as u64;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => counts.tun_backpressure += 1,
                    Ok(false) => counts.tun_backpressure += 1,
                    Err(error) => return Err(error),
                }
            }
            _ = tick.tick() => {
                sync_mtu(tun.get_mut(), conn)?;
                report(cfg, counts, tun.get_ref(), Some(conn), None)?;
            }
        }
    }
}

async fn serve(cfg: &Config, ep: &Endpoint, tun: &mut AsyncFd<Tun>) -> io::Result<()> {
    let mut counts = Counts::default();
    let mut packet = vec![0u8; MAX_PACKET_SIZE];
    report(cfg, &counts, tun.get_ref(), None, None)?;
    loop {
        match wait_peer(cfg, ep, tun, &mut counts, &mut packet).await {
            Ok(c) => {
                counts.sessions += 1;
                let result = relay(cfg, tun, &c, &mut counts, &mut packet).await;
                c.close(0u8.into(), b"peer link closed");
                let error = result.err().map(|e| e.to_string());
                report(cfg, &counts, tun.get_ref(), None, error.as_deref())?;
            }
            Err(e) => {
                counts.handshake_errors += 1;
                report(cfg, &counts, tun.get_ref(), None, Some(&e.to_string()))?;
            }
        }
        tun.get_mut().set_mtu(INITIAL_TUN_MTU)?;
        if cfg.role == Role::Client {
            time::sleep(Duration::from_millis(250)).await;
        }
    }
}

async fn run(path: &Path) -> io::Result<()> {
    let cfg: Config = serde_json::from_slice(&fs::read(path)?)?;
    cfg.validate()?;
    let ep = match cfg.role {
        Role::Client => client_endpoint(cfg.bind, &cfg.identity, ALPN, cfg.outer_mtu)?,
        Role::Server => server_endpoint(cfg.bind, &cfg.identity, ALPN, cfg.outer_mtu)?,
    };
    let tun = Tun::create(&TunConfig {
        name: cfg.tun.name.clone(),
        local: cfg.tun.local,
        peer: cfg.tun.peer,
        mtu: INITIAL_TUN_MTU,
    })?;
    // Tun owns an O_NONBLOCK file; MTU changes keep the same file descriptor.
    let mut tun = unsafe { AsyncFd::register(tun) }?;
    let mut gateway = cfg
        .gateway
        .as_ref()
        .map(|g| {
            Gateway::apply_on_link(
                g,
                &cfg.tun.name,
                tun.get_ref().ifindex(),
                cfg.tun.local,
                cfg.tun.peer,
            )
        })
        .transpose()?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = tokio::select! {r=serve(&cfg,&ep,&mut tun)=>r,_=term.recv()=>Ok(()),_=tokio::signal::ctrl_c()=>Ok(())};
    ep.close(0u8.into(), b"shutdown");
    if let Some(g) = gateway.as_mut() {
        g.close()?;
    }
    result
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .ok_or_else(|| invalid("usage: perekat-peer-ip CONFIG.json"))?;
    if args.next().is_some() {
        return Err(invalid("usage: perekat-peer-ip CONFIG.json"));
    }
    run(Path::new(&path)).await
}
