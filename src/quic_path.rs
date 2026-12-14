//! Standard QUIC v1 DATAGRAM carrier (single-crypto) backed by an in-process RingBridge.
use crate::config::{NetworkPath, Role};
use bytes::Bytes;
use perekat_linux_io::ring_bridge::{DEFAULT_MAX_BYTES, DEFAULT_RING_CAPACITY};
use perekat_linux_io::{
    resolve_bound_ifindex, BoundUdp, PeerRingEndpoint, RingBridge, RingEndpoint, RingFrame,
    UdpConfig, WakerSignal,
};
use perekat_peer_quic::{
    client_configuration_with_cc_alpns,
    quinn::{self, Connection, Endpoint, EndpointConfig},
    server_configuration_with_cc_alpns, CongestionControl, Identity,
};
use serde::Serialize;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::{
    sync::{oneshot, Notify},
    time,
};

const DEFAULT_ALPNS: &[&[u8]] = &[b"h3"];
const DATAGRAM_RECEIVE_BUFFER: usize = 4 * 1024 * 1024;
const DATAGRAM_SEND_BUFFER: usize = 2 * 1024 * 1024;
const RECEIVE_CAP: usize = 9216;
const HANDSHAKE: Duration = Duration::from_secs(3);
const RETRY: Duration = Duration::from_millis(250);
const RECOVERY_RETRY: Duration = Duration::from_millis(75);
const TELEMETRY: Duration = Duration::from_millis(25);

struct NotifyWaker(Notify);

impl NotifyWaker {
    fn new() -> Self {
        Self(Notify::new())
    }
}

impl WakerSignal for NotifyWaker {
    fn wake(&self) {
        self.0.notify_one();
    }
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, detail)
}

enum Mode {
    Dial { peer: SocketAddr, name: String },
    Listen { peer_ip: Option<IpAddr> },
}

enum Configuration {
    Client(EndpointConfig, quinn::ClientConfig),
    Server(EndpointConfig, quinn::ServerConfig),
}

fn parse_cc(raw: Option<&str>) -> io::Result<CongestionControl> {
    match raw {
        None | Some("bbr") => Ok(CongestionControl::Bbr),
        Some("cubic") => Ok(CongestionControl::Cubic),
        Some(_) => Err(invalid("quic.congestion_control must be bbr or cubic")),
    }
}

fn settings(
    path: &NetworkPath,
    role: Role,
    embedded: Option<&perekat_peer_tls::EmbeddedIdentity>,
) -> io::Result<(Configuration, Mode)> {
    let cfg = path
        .quic
        .as_ref()
        .ok_or_else(|| invalid("missing QUIC credentials"))?;
    let cc = parse_cc(cfg.congestion_control.as_deref())?;
    let alpns: Vec<Vec<u8>> = match &cfg.alpn {
        Some(list) => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
        None => DEFAULT_ALPNS.iter().map(|a| a.to_vec()).collect(),
    };
    let files = Identity {
        ca_file: cfg.ca_file.clone(),
        cert_file: cfg.cert_file.clone(),
        key_file: cfg.key_file.clone(),
        peer_cert_file: cfg.peer_cert_file.clone(),
    };
    let identity: &dyn perekat_peer_tls::PeerCredentials = match embedded {
        Some(identity) => identity,
        None => &files,
    };
    match role {
        Role::Client => {
            let name = cfg
                .server_name
                .clone()
                .ok_or_else(|| invalid("missing QUIC SNI"))?;
            perekat_peer_quic::validate_server_name(&name)?;
            let (endpoint, client) = client_configuration_with_cc_alpns(
                path.local,
                identity,
                &alpns,
                path.outer_mtu,
                DATAGRAM_RECEIVE_BUFFER,
                DATAGRAM_SEND_BUFFER,
                cc,
            )?;
            let peer = path.peer.ok_or_else(|| invalid("missing QUIC peer"))?;
            Ok((
                Configuration::Client(endpoint, client),
                Mode::Dial { peer, name },
            ))
        }
        Role::Server => {
            let (endpoint, mut server) = server_configuration_with_cc_alpns(
                path.local,
                identity,
                &alpns,
                path.outer_mtu,
                DATAGRAM_RECEIVE_BUFFER,
                DATAGRAM_SEND_BUFFER,
                cc,
            )?;
            server.migration(false);
            Ok((
                Configuration::Server(endpoint, server),
                Mode::Listen {
                    peer_ip: path.peer.map(|peer| peer.ip()),
                },
            ))
        }
    }
}

pub fn validate(
    path: &NetworkPath,
    role: Role,
    embedded: Option<&perekat_peer_tls::EmbeddedIdentity>,
) -> io::Result<()> {
    settings(path, role, embedded).map(|_| ())
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    pub online: bool,
    pub generation: u64,
    pub wan_peer: Option<SocketAddr>,
    #[serde(skip)]
    peer_since: Option<std::time::Instant>,
    pub server_name: Option<String>,
    pub negotiated_alpn: Option<String>,
    pub max_datagram: Option<usize>,
    pub udp_payload_mtu: u16,
    pub rtt_us: u64,
    pub congestion_window: u64,
    pub lost_packets: u64,
    pub sent_packets: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_bytes: u64,
    pub datagram_frames_tx: u64,
    pub datagram_frames_rx: u64,
    pub tx_records: u64,
    pub rx_records: u64,
    pub dropped_generation: u64,
    pub dropped_oversize: u64,
    pub dropped_local: u64,
    pub handshakes_failed: u64,
}

#[derive(Default)]
struct Shared {
    state: AtomicU64,
    recovering: AtomicBool,
    recovery_changed: Notify,
    max_datagram: AtomicUsize,
    queued_bytes: AtomicUsize,
    status: Mutex<Status>,
}

impl Shared {
    fn note_space(&self, available: usize) {
        self.queued_bytes.store(
            DATAGRAM_SEND_BUFFER.saturating_sub(available),
            Ordering::Relaxed,
        );
    }

    fn state(&self) -> (bool, u64) {
        let flag = self.state.load(Ordering::Acquire);
        (flag & 1 != 0, flag >> 1)
    }

    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn refresh(&self, connection: &Connection, counts: &Counts) {
        // Also notice a queue that drained while the producer was idle.
        self.note_space(connection.datagram_send_buffer_space());
        let max_datagram = connection.max_datagram_size();
        self.max_datagram
            .store(max_datagram.unwrap_or(0), Ordering::Release);
        let stats = connection.stats();
        let mut status = self.status();
        if status.wan_peer != Some(connection.remote_address()) {
            status.peer_since = Some(std::time::Instant::now());
            status.wan_peer = Some(connection.remote_address());
        }
        status.max_datagram = max_datagram;
        status.udp_payload_mtu = stats.path.current_mtu;
        status.rtt_us = stats.path.rtt.as_micros() as u64;
        status.congestion_window = stats.path.cwnd;
        status.lost_packets = stats.path.lost_packets;
        status.sent_packets = stats.path.sent_packets;
        status.udp_tx_bytes = stats.udp_tx.bytes;
        status.udp_rx_bytes = stats.udp_rx.bytes;
        status.datagram_frames_tx = stats.frame_tx.datagram;
        status.datagram_frames_rx = stats.frame_rx.datagram;
        status.tx_records = counts.tx_records;
        status.rx_records = counts.rx_records;
        status.dropped_generation = counts.dropped_generation;
        status.dropped_oversize = counts.dropped_oversize;
        status.dropped_local = counts.dropped_local;
    }
}

pub struct QuicLink {
    local: SocketAddr,
    shared: Arc<Shared>,
    pub observed: (bool, u64),
    stop: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl QuicLink {
    pub fn start(
        path: &NetworkPath,
        role: Role,
        embedded: Option<&perekat_peer_tls::EmbeddedIdentity>,
    ) -> io::Result<(Self, RingEndpoint)> {
        let (config, mode) = settings(path, role, embedded)?;
        let assigned = resolve_bound_ifindex(path.local.ip(), path.ifindex)?;
        let wan = BoundUdp::bind(&UdpConfig {
            local: path.local,
            ifindex: Some(assigned),
            recv_buffer: 8 << 20,
            send_buffer: 8 << 20,
        })?;
        let local = wan.local_addr()?;
        let wake = Arc::new(NotifyWaker::new());
        let (engine_ring, peer_ring) =
            RingBridge::new(DEFAULT_RING_CAPACITY, DEFAULT_MAX_BYTES, wake.clone())?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let endpoint = {
            let _guard = runtime.enter();
            let tokio = Arc::new(quinn::TokioRuntime);
            let socket = wan.into_socket();
            match config {
                Configuration::Client(endpoint, client) => {
                    let mut endpoint = Endpoint::new(endpoint, None, socket, tokio)?;
                    endpoint.set_default_client_config(client);
                    endpoint
                }
                Configuration::Server(endpoint, server) => {
                    Endpoint::new(endpoint, Some(server), socket, tokio)?
                }
            }
        };

        let shared = Arc::new(Shared::default());
        let (stop, cancelled) = oneshot::channel();
        let worker = {
            let shared = Arc::clone(&shared);
            thread::Builder::new()
                .name("perekat-quic".into())
                .spawn(move || {
                    runtime.block_on(async {
                        tokio::select! {
                            _ = cancelled => {},
                            _ = run(endpoint, peer_ring, wake, mode, &shared) => {},
                        }
                    });
                })?
        };
        Ok((
            Self {
                local,
                shared,
                observed: (false, 0),
                stop: Some(stop),
                worker: Some(worker),
            },
            engine_ring,
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn link_state(&self) -> (bool, u64) {
        self.shared.state()
    }

    pub fn set_recovering(&self, active: bool) {
        if self.shared.recovering.swap(active, Ordering::AcqRel) != active {
            self.shared.recovery_changed.notify_one();
        }
    }

    pub fn authenticated_peer(&self) -> Option<(std::time::Instant, SocketAddr)> {
        let s = self.shared.status();
        if s.online {
            Some((s.peer_since?, s.wan_peer?))
        } else {
            None
        }
    }
    pub fn status(&self) -> Status {
        self.shared.status().clone()
    }

    /// Full-size frame equivalents already accepted into Quinn's queue.
    /// The bridge alone can look empty while an idle standby warms up.
    pub fn queued_frames(&self) -> usize {
        let mtu = self.shared.max_datagram.load(Ordering::Acquire);
        self.shared
            .queued_bytes
            .load(Ordering::Relaxed)
            .div_ceil(mtu.max(1))
    }

    /// Express the live Quinn single-crypto datagram limit in virtual outer L3 units.
    pub fn outer_limit(&self, path_overhead: u16) -> Option<u16> {
        let status = self.shared.status();
        if !status.online {
            return None;
        }
        let datagram = u16::try_from(status.max_datagram?).ok()?;
        let outer_udp_headers = if self.local.is_ipv4() { 28 } else { 48 };
        let from_ip_mtu = status.udp_payload_mtu.checked_add(outer_udp_headers)?;
        let from_frame = datagram.checked_add(path_overhead)?;
        Some(from_ip_mtu.min(from_frame))
    }

    pub fn send(&self, ring: &RingEndpoint, data: &[u8]) -> io::Result<()> {
        let state = self.link_state();
        if !state.0 || state != self.observed {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let limit = self.shared.max_datagram.load(Ordering::Acquire);
        if limit != 0 && data.len() > limit {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        ring.send(state.1, data)
    }

    pub fn matches_generation(&self, generation: u64) -> bool {
        let state = self.link_state();
        state.0 && state == self.observed && generation == state.1
    }
}

impl Drop for QuicLink {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn recovery_timeout(rtt_us: u64) -> Duration {
    if rtt_us == 0 {
        return HANDSHAKE;
    }
    (Duration::from_micros(rtt_us).saturating_mul(2) + Duration::from_millis(40))
        .clamp(Duration::from_millis(250), HANDSHAKE)
}

async fn connect(endpoint: &Endpoint, mode: &Mode, timeout: Duration) -> Option<Connection> {
    let connecting = match mode {
        Mode::Dial { peer, name } => endpoint.connect(*peer, name).ok()?,
        Mode::Listen { peer_ip } => loop {
            let incoming = endpoint.accept().await?;
            if peer_ip.is_some_and(|ip| ip != incoming.remote_address().ip()) {
                incoming.ignore();
                continue;
            }
            break incoming.accept().ok()?;
        },
    };
    time::timeout(timeout, connecting).await.ok()?.ok()
}

// Keep forwarding on the original connection until an authenticated
// replacement supports DATAGRAM. Attempt at most one handshake at a time,
// only while the engine reports a sustained, tunnel-wide loss of proofs.
async fn replacement(endpoint: &Endpoint, mode: &Mode, shared: &Shared) -> Connection {
    time::sleep(Duration::from_millis(1500)).await;
    loop {
        while !shared.recovering.load(Ordering::Acquire) {
            shared.recovery_changed.notified().await;
        }
        // A probe on the old connection may return during the handshake.
        // Cancel only a passive wait for a new client, never a handshake
        // already in progress on which the other peer may have switched.
        let next = match mode {
            Mode::Dial { .. } => {
                let timeout = recovery_timeout(shared.status().rtt_us);
                connect(endpoint, mode, timeout).await
            }
            Mode::Listen { peer_ip } => {
                let incoming = tokio::select! {
                    biased;
                    _ = shared.recovery_changed.notified() => continue,
                    incoming = endpoint.accept() => incoming,
                };
                let Some(incoming) = incoming else {
                    return std::future::pending().await;
                };
                if peer_ip.is_some_and(|ip| ip != incoming.remote_address().ip()) {
                    incoming.ignore();
                    continue;
                }
                match incoming.accept() {
                    Ok(connecting) => time::timeout(HANDSHAKE, connecting)
                        .await
                        .ok()
                        .and_then(Result::ok),
                    Err(_) => None,
                }
            }
        };
        if let Some(conn) = next {
            if conn.max_datagram_size().is_some() {
                return conn;
            }
            conn.close(1u32.into(), b"DATAGRAM support required");
        }
        shared.status().handshakes_failed += 1;
        time::sleep(RECOVERY_RETRY).await;
    }
}

async fn run(
    endpoint: Endpoint,
    bridge: PeerRingEndpoint,
    wake: Arc<NotifyWaker>,
    mode: Mode,
    shared: &Shared,
) {
    let mut generation = 0;
    let mut counts = Counts::default();
    let mut next = None;
    loop {
        bridge.discard_except_generation(None);
        let recovery = matches!(mode, Mode::Dial { .. })
            && generation != 0
            && shared.recovering.load(Ordering::Acquire);
        let timeout = if recovery {
            recovery_timeout(shared.status().rtt_us)
        } else {
            HANDSHAKE
        };
        let established = match next.take() {
            Some(conn) => Some(conn),
            None => connect(&endpoint, &mode, timeout).await,
        };
        let Some(connection) = established else {
            shared.status().handshakes_failed += 1;
            time::sleep(if recovery { RECOVERY_RETRY } else { RETRY }).await;
            continue;
        };
        if connection.max_datagram_size().is_none() {
            connection.close(1u32.into(), b"DATAGRAM support required");
            shared.status().handshakes_failed += 1;
            time::sleep(RETRY).await;
            continue;
        }
        generation += 1;
        {
            let handshake = connection
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
            let mut status = shared.status();
            status.online = true;
            status.generation = generation;
            status.wan_peer = Some(connection.remote_address());
            status.peer_since = Some(std::time::Instant::now());
            status.server_name = handshake.as_ref().and_then(|data| data.server_name.clone());
            status.negotiated_alpn = handshake
                .as_ref()
                .and_then(|data| data.protocol.as_deref())
                .and_then(|alpn| std::str::from_utf8(alpn).ok())
                .map(str::to_owned);
        }
        shared.refresh(&connection, &counts);
        shared.state.store((generation << 1) | 1, Ordering::Release);
        bridge.notify_engine();
        tokio::select! {
            biased;
            candidate = replacement(&endpoint, &mode, shared) => {
                next = Some(candidate);
                // Allow the peer to finish its half of the new handshake
                // before closing the old connection. No frames from this
                // generation can re-enter the bridge during this grace.
                let old = connection.clone();
                tokio::spawn(async move {
                    time::sleep(Duration::from_secs(1)).await;
                    old.close(0u32.into(), b"replaced");
                });
            }
            _ = forward(&connection, &bridge, &wake, shared, generation, &mut counts) => {}
        }
        shared.state.store(generation << 1, Ordering::Release);
        shared.max_datagram.store(0, Ordering::Release);
        shared.queued_bytes.store(0, Ordering::Relaxed);
        {
            let mut status = shared.status();
            status.online = false;
            status.negotiated_alpn = None;
        }
        bridge.discard_except_generation(None);
        if next.is_none() {
            time::sleep(if shared.recovering.load(Ordering::Acquire) {
                RECOVERY_RETRY
            } else {
                RETRY
            })
            .await;
        }
    }
}

#[derive(Default)]
struct Counts {
    tx_records: u64,
    rx_records: u64,
    dropped_generation: u64,
    dropped_oversize: u64,
    dropped_local: u64,
}

async fn next_tx_frame(
    bridge: &PeerRingEndpoint,
    wake: &NotifyWaker,
    batch: &mut Vec<RingFrame>,
    cursor: &mut usize,
) -> RingFrame {
    loop {
        if *cursor < batch.len() {
            let f = std::mem::replace(
                &mut batch[*cursor],
                RingFrame {
                    generation: 0,
                    data: Vec::new(),
                },
            );
            *cursor += 1;
            return f;
        }
        batch.clear();
        *cursor = 0;
        let n = bridge.pop_batch(batch, 64);
        if n == 0 {
            wake.0.notified().await;
            let _ = bridge.pop_batch(batch, 64);
        }
    }
}

async fn forward(
    connection: &Connection,
    bridge: &PeerRingEndpoint,
    wake: &NotifyWaker,
    shared: &Shared,
    generation: u64,
    counts: &mut Counts,
) {
    let mut tx_batch: Vec<RingFrame> = Vec::with_capacity(64);
    let mut tx_cursor: usize = 0;
    let mut pending: Option<Bytes> = None;
    let mut telemetry = time::interval(TELEMETRY);
    telemetry.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        // Drain any immediately queued tx frames synchronously into Quinn before sleeping
        // whenever send credit allows.
        while pending.is_none() {
            if tx_cursor >= tx_batch.len() {
                tx_batch.clear();
                tx_cursor = 0;
                if bridge.pop_batch(&mut tx_batch, 64) == 0 {
                    break;
                }
            }
            let frame = std::mem::replace(
                &mut tx_batch[tx_cursor],
                RingFrame {
                    generation: 0,
                    data: Vec::new(),
                },
            );
            tx_cursor += 1;
            if frame.generation != generation {
                counts.dropped_generation += 1;
                bridge.recycle(frame.data);
                continue;
            }
            if frame.data.is_empty() {
                bridge.recycle(frame.data);
                continue;
            }
            let payload = Bytes::copy_from_slice(&frame.data);
            bridge.recycle(frame.data);
            let space = connection.datagram_send_buffer_space();
            if tx_cursor == tx_batch.len() || space < payload.len() {
                shared.note_space(space.saturating_sub(payload.len()));
            }
            if space >= payload.len() {
                match connection.send_datagram(payload) {
                    Ok(()) => counts.tx_records += 1,
                    Err(quinn::SendDatagramError::TooLarge) => {
                        counts.dropped_oversize += 1;
                    }
                    Err(_) => return,
                }
            } else {
                pending = Some(payload);
            }
        }

        tokio::select! {
            frame = next_tx_frame(bridge, wake, &mut tx_batch, &mut tx_cursor), if pending.is_none() => {
                if frame.generation != generation {
                    counts.dropped_generation += 1;
                    bridge.recycle(frame.data);
                } else if !frame.data.is_empty() {
                    let payload = Bytes::copy_from_slice(&frame.data);
                    bridge.recycle(frame.data);
                    let space = connection.datagram_send_buffer_space();
                    shared.note_space(space.saturating_sub(payload.len()));
                    if space >= payload.len() {
                        match connection.send_datagram(payload) {
                            Ok(()) => counts.tx_records += 1,
                            Err(quinn::SendDatagramError::TooLarge) => {
                                counts.dropped_oversize += 1;
                            }
                            Err(_) => break,
                        }
                    } else {
                        pending = Some(payload);
                    }
                } else {
                    bridge.recycle(frame.data);
                }
            }
            result = connection.send_datagram_wait(pending.clone().unwrap_or_default()), if pending.is_some() => {
                pending = None;
                match result {
                    Ok(()) => counts.tx_records += 1,
                    Err(quinn::SendDatagramError::TooLarge) => counts.dropped_oversize += 1,
                    Err(_) => break,
                }
            }
            received = connection.read_datagram() => {
                let Ok(packet) = received else { break };
                if packet.is_empty() || packet.len() > RECEIVE_CAP {
                    counts.dropped_oversize += 1;
                    continue;
                }
                if bridge.send(generation, &packet).is_ok() {
                    counts.rx_records += 1;
                } else {
                    counts.dropped_local += 1;
                }
            }
            _ = telemetry.tick() => shared.refresh(connection, counts),
        }
    }
    shared.refresh(connection, counts);
}

#[test]
fn fast_handshake_limit_tracks_rtt_and_preserves_the_unknown_case() {
    assert_eq!(recovery_timeout(0), HANDSHAKE);
    assert_eq!(recovery_timeout(30_000), Duration::from_millis(250));
    assert!(recovery_timeout(300_000) > Duration::from_millis(600));
    assert_eq!(recovery_timeout(5_000_000), HANDSHAKE);
}
