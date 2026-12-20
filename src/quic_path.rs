//! Standard QUIC v1 DATAGRAM carrier (single-crypto) backed by an in-process RingBridge,
//! with demand-driven, self-quieting make-before-break ECMP port rotation.
use crate::config::{NetworkPath, Role};
use crate::quic_ecmp::{
    build_probe_datagram, parse_probe_datagram, ChallengerDecision, CtrlFrame, CtrlKind,
    LossWindow, RotationPolicy, CTRL_FRAME_LEN, PROBE_BURST_COUNT, PROBE_BURST_SPACING,
    PROBE_COLLECT_GRACE, SECONDARY_SLOT_BIT,
};
use bytes::Bytes;
use perekat_linux_io::ring_bridge::{DEFAULT_MAX_BYTES, DEFAULT_RING_CAPACITY};
use perekat_linux_io::{
    resolve_bound_ifindex, BoundUdp, PeerRingEndpoint, RingBridge, RingEndpoint, RingFrame,
    UdpConfig, WakerSignal,
};
use perekat_peer_quic::{
    client_configuration_with_cc_alpns, endpoint_config,
    quinn::{self, Connection, Endpoint, EndpointConfig, RecvStream, SendStream},
    server_configuration_with_cc_alpns, CongestionControl, Identity,
};
use serde::Serialize;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot, Notify},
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
const CTRL_TELEMETRY_INTERVAL: Duration = Duration::from_millis(500);
const DRAIN_GRACE: Duration = Duration::from_millis(1500);
const MAX_SERVER_INCOMING_TASKS: usize = 4;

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

#[derive(Clone)]
struct ClientDialFactory {
    bind_ip: IpAddr,
    ifindex: u32,
    outer_mtu: u16,
    can_rotate: bool,
    client_config: quinn::ClientConfig,
}

impl ClientDialFactory {
    fn bind_fresh_endpoint(&self) -> io::Result<(Endpoint, u16)> {
        let bind_addr = SocketAddr::new(self.bind_ip, 0);
        let wan = BoundUdp::bind(&UdpConfig {
            local: bind_addr,
            ifindex: Some(self.ifindex),
            recv_buffer: 8 << 20,
            send_buffer: 8 << 20,
        })?;
        let port = wan.local_addr()?.port();
        let ep_cfg = endpoint_config(bind_addr, self.outer_mtu)?;
        let mut endpoint = Endpoint::new(
            ep_cfg,
            None,
            wan.into_socket(),
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(self.client_config.clone());
        Ok((endpoint, port))
    }
}

enum Mode {
    Dial {
        peer: SocketAddr,
        name: String,
        factory: ClientDialFactory,
    },
    Listen {
        peer_ip: Option<IpAddr>,
    },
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
) -> io::Result<(Configuration, Option<(SocketAddr, String)>, Option<IpAddr>)> {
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
                Some((peer, name)),
                None,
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
                None,
                path.peer.map(|peer| peer.ip()),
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
    pub local_port: u16,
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
    pub tx_loss_per_mille: u16,
    pub peer_tx_loss_per_mille: u16,
    pub ecmp_rotations: u64,
    pub ecmp_probes: u64,
    pub secondary_online: bool,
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
    secondary_online: AtomicBool,
    local_tx_loss_pm: AtomicU16,
    effective_loss_pm: AtomicU16,
    #[cfg(test)]
    test_injected_loss_pm: AtomicU16,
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

    #[allow(clippy::too_many_arguments)]
    fn refresh(
        &self,
        connection: &Connection,
        local_port: u16,
        counts: &Counts,
        tx_loss_pm: u16,
        peer_loss_pm: u16,
        secondary_online: bool,
    ) {
        // Also notice a queue that drained while the producer was idle.
        self.note_space(connection.datagram_send_buffer_space());
        let max_datagram = connection.max_datagram_size();
        self.max_datagram
            .store(max_datagram.unwrap_or(0), Ordering::Release);
        self.secondary_online
            .store(secondary_online, Ordering::Release);
        self.local_tx_loss_pm.store(tx_loss_pm, Ordering::Release);
        self.effective_loss_pm
            .store(tx_loss_pm.max(peer_loss_pm), Ordering::Release);
        let stats = connection.stats();
        let mut status = self.status();
        if status.wan_peer != Some(connection.remote_address()) {
            status.peer_since = Some(std::time::Instant::now());
            status.wan_peer = Some(connection.remote_address());
        }
        status.local_port = local_port;
        status.max_datagram = max_datagram;
        status.udp_payload_mtu = stats.path.current_mtu;
        status.rtt_us = stats.path.rtt.as_micros() as u64;
        status.congestion_window = stats.path.cwnd;
        status.lost_packets = stats.path.lost_packets;
        status.sent_packets = stats.path.sent_packets;
        status.tx_loss_per_mille = tx_loss_pm;
        status.peer_tx_loss_per_mille = peer_loss_pm;
        status.ecmp_rotations = counts.ecmp_rotations;
        status.ecmp_probes = counts.ecmp_probes;
        status.secondary_online = secondary_online;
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
        let (config, dial_info, peer_ip) = settings(path, role, embedded)?;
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
        let (endpoint, mode) = {
            let _guard = runtime.enter();
            let tokio = Arc::new(quinn::TokioRuntime);
            let socket = wan.into_socket();
            match config {
                Configuration::Client(endpoint_cfg, client_cfg) => {
                    let (peer, name) = dial_info.expect("client mode has peer/SNI");
                    let factory = ClientDialFactory {
                        bind_ip: path.local.ip(),
                        ifindex: assigned,
                        outer_mtu: path.outer_mtu,
                        can_rotate: path.local.port() == 0,
                        client_config: client_cfg.clone(),
                    };
                    let mut endpoint = Endpoint::new(endpoint_cfg, None, socket, tokio)?;
                    endpoint.set_default_client_config(client_cfg);
                    (
                        endpoint,
                        Mode::Dial {
                            peer,
                            name,
                            factory,
                        },
                    )
                }
                Configuration::Server(endpoint_cfg, server_cfg) => (
                    Endpoint::new(endpoint_cfg, Some(server_cfg), socket, tokio)?,
                    Mode::Listen { peer_ip },
                ),
            }
        };

        let shared = Arc::new(Shared::default());
        let (stop, cancelled) = oneshot::channel();
        let initial_port = local.port();
        let worker = {
            let shared = Arc::clone(&shared);
            thread::Builder::new()
                .name("perekat-quic".into())
                .spawn(move || {
                    runtime.block_on(async {
                        tokio::select! {
                            _ = cancelled => {},
                            _ = run(endpoint, initial_port, peer_ring, wake, mode, &shared) => {},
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

    /// Rolling local outbound TX loss on the active QUIC connection (per-mille).
    pub fn local_tx_loss_per_mille(&self) -> u16 {
        self.shared.local_tx_loss_pm.load(Ordering::Acquire)
    }

    /// Maximum of local TX loss and peer-reported TX loss (per-mille, 0..=1000).
    pub fn effective_loss_per_mille(&self) -> u16 {
        self.shared.effective_loss_pm.load(Ordering::Acquire)
    }

    /// True while a warm secondary QUIC connection on an alternate local port
    /// is online and available for cross-port hedging.
    pub fn has_secondary(&self) -> bool {
        self.shared.secondary_online.load(Ordering::Acquire)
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

    /// Send a hedged copy over the warm secondary QUIC slot (different local UDP
    /// port) without disturbing the primary slot.
    pub fn send_secondary(&self, ring: &RingEndpoint, data: &[u8]) -> io::Result<()> {
        let state = self.link_state();
        if !state.0 || state != self.observed || !self.has_secondary() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let limit = self.shared.max_datagram.load(Ordering::Acquire);
        if limit != 0 && data.len() > limit {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        ring.send(state.1 | SECONDARY_SLOT_BIT, data)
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

#[derive(Default)]
struct Counts {
    tx_records: u64,
    rx_records: u64,
    dropped_generation: u64,
    dropped_oversize: u64,
    dropped_local: u64,
    ecmp_rotations: u64,
    ecmp_probes: u64,
}

struct LiveSlot {
    id: u64,
    conn: Connection,
    /// Owned client endpoint for rotated ephemeral-port slots (dropped after drain).
    endpoint: Option<Endpoint>,
    local_port: u16,
    ctrl_tx: Option<mpsc::Sender<CtrlFrame>>,
    loss_win: LossWindow,
}

impl LiveSlot {
    fn new(
        id: u64,
        conn: Connection,
        endpoint: Option<Endpoint>,
        local_port: u16,
        ctrl_tx: Option<mpsc::Sender<CtrlFrame>>,
    ) -> Self {
        let stats = conn.stats();
        Self {
            id,
            conn,
            endpoint,
            local_port,
            ctrl_tx,
            loss_win: LossWindow::new(
                Instant::now(),
                stats.path.sent_packets,
                stats.path.lost_packets,
            ),
        }
    }
}

struct ChallengerResult {
    conn: Connection,
    endpoint: Endpoint,
    local_port: u16,
    ctrl_send: SendStream,
    ctrl_recv: RecvStream,
    chal_loss_pm: u16,
    chal_rtt_us: u64,
}

enum SlotEvent {
    PeerV1 {
        slot_id: u64,
        peer_loss_pm: u16,
    },
    PeerTelemetry {
        slot_id: u64,
        peer_loss_pm: u16,
    },
    ServerPromote {
        conn: Connection,
        ctrl_send: SendStream,
        ctrl_recv: RecvStream,
        first_dgram: Option<Bytes>,
        is_ecmp: bool,
    },
    ServerStandby {
        conn: Connection,
        ctrl_send: SendStream,
        ctrl_recv: RecvStream,
    },
    ChallengerEvaluated(ChallengerResult),
    ChallengerFailed,
}

async fn write_ctrl_frame(send: &mut SendStream, frame: CtrlFrame) -> io::Result<()> {
    send.write_all(&frame.encode())
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

async fn read_ctrl_frame(recv: &mut RecvStream) -> Option<CtrlFrame> {
    let mut buf = [0u8; CTRL_FRAME_LEN];
    recv.read_exact(&mut buf).await.ok()?;
    CtrlFrame::decode(&buf)
}

fn spawn_ctrl_io(
    slot_id: u64,
    mut send: SendStream,
    mut recv: RecvStream,
    events: mpsc::Sender<SlotEvent>,
) -> mpsc::Sender<CtrlFrame> {
    let (tx, mut rx) = mpsc::channel::<CtrlFrame>(16);
    tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if write_ctrl_frame(&mut send, frame).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(frame) = read_ctrl_frame(&mut recv).await {
            match frame.kind {
                CtrlKind::Hello => {
                    let _ = events
                        .send(SlotEvent::PeerV1 {
                            slot_id,
                            peer_loss_pm: frame.a,
                        })
                        .await;
                }
                CtrlKind::Telemetry => {
                    let _ = events
                        .send(SlotEvent::PeerTelemetry {
                            slot_id,
                            peer_loss_pm: frame.a,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });
    tx
}

/// Spawn a client-side control acceptor for the primary connection (accepts the
/// server-opened `PKQ1` bidi stream if the server supports it).
fn spawn_client_primary_ctrl(
    slot_id: u64,
    conn: Connection,
    events: mpsc::Sender<SlotEvent>,
) -> mpsc::Sender<CtrlFrame> {
    let (tx, mut rx) = mpsc::channel::<CtrlFrame>(16);
    tokio::spawn(async move {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            return;
        };
        let tx_task = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if write_ctrl_frame(&mut send, frame).await.is_err() {
                    break;
                }
            }
        });
        while let Some(frame) = read_ctrl_frame(&mut recv).await {
            match frame.kind {
                CtrlKind::Hello => {
                    let _ = events
                        .send(SlotEvent::PeerV1 {
                            slot_id,
                            peer_loss_pm: frame.a,
                        })
                        .await;
                }
                CtrlKind::Telemetry => {
                    let _ = events
                        .send(SlotEvent::PeerTelemetry {
                            slot_id,
                            peer_loss_pm: frame.a,
                        })
                        .await;
                }
                _ => {}
            }
        }
        tx_task.abort();
    });
    tx
}

/// Spawn a server-side `PKQ1` bidi stream initiator on the initial primary slot.
fn spawn_server_primary_ctrl(
    slot_id: u64,
    conn: Connection,
    events: mpsc::Sender<SlotEvent>,
) -> mpsc::Sender<CtrlFrame> {
    let (tx, mut rx) = mpsc::channel::<CtrlFrame>(16);
    tokio::spawn(async move {
        let Ok((mut send, mut recv)) = conn.open_bi().await else {
            return;
        };
        let rtt_us = conn
            .stats()
            .path
            .rtt
            .as_micros()
            .min(u128::from(u32::MAX)) as u32;
        if write_ctrl_frame(&mut send, CtrlFrame::hello(0, rtt_us))
            .await
            .is_err()
        {
            return;
        }
        let tx_task = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if write_ctrl_frame(&mut send, frame).await.is_err() {
                    break;
                }
            }
        });
        while let Some(frame) = read_ctrl_frame(&mut recv).await {
            if frame.kind == CtrlKind::Telemetry {
                let _ = events
                    .send(SlotEvent::PeerTelemetry {
                        slot_id,
                        peer_loss_pm: frame.a,
                    })
                    .await;
            }
        }
        tx_task.abort();
    });
    tx
}

fn spawn_drain_slot(slot: LiveSlot, drain_tx: mpsc::Sender<Bytes>) {
    tokio::spawn(async move {
        let _ep = slot.endpoint;
        let conn = slot.conn;
        let deadline = time::Instant::now() + DRAIN_GRACE;
        loop {
            match time::timeout_at(deadline, conn.read_datagram()).await {
                Ok(Ok(pkt)) => {
                    if !pkt.is_empty()
                        && pkt.len() <= RECEIVE_CAP
                        && parse_probe_datagram(&pkt).is_none()
                    {
                        let _ = drain_tx.try_send(pkt);
                    }
                }
                _ => break,
            }
        }
        conn.close(0u32.into(), b"rotated");
    });
}

fn recovery_timeout(rtt_us: u64) -> Duration {
    if rtt_us == 0 {
        return HANDSHAKE;
    }
    (Duration::from_micros(rtt_us).saturating_mul(2) + Duration::from_millis(40))
        .clamp(Duration::from_millis(250), HANDSHAKE)
}

async fn connect_initial(
    endpoint: &Endpoint,
    mode: &Mode,
    timeout: Duration,
    fallback_port: u16,
    reuse_initial: bool,
) -> Option<(Connection, Option<Endpoint>, u16)> {
    match mode {
        Mode::Dial {
            peer,
            name,
            factory,
        } => {
            if factory.can_rotate && !reuse_initial {
                let (fresh_ep, port) = factory.bind_fresh_endpoint().ok()?;
                let connecting = fresh_ep.connect(*peer, name).ok()?;
                let conn = time::timeout(timeout, connecting).await.ok()?.ok()?;
                Some((conn, Some(fresh_ep), port))
            } else {
                let connecting = endpoint.connect(*peer, name).ok()?;
                let conn = time::timeout(timeout, connecting).await.ok()?.ok()?;
                Some((conn, None, fallback_port))
            }
        }
        Mode::Listen { peer_ip } => loop {
            let incoming = endpoint.accept().await?;
            if peer_ip.is_some_and(|ip| ip != incoming.remote_address().ip()) {
                incoming.ignore();
                continue;
            }
            let connecting = incoming.accept().ok()?;
            if let Ok(Ok(conn)) = time::timeout(timeout, connecting).await {
                return Some((conn, None, fallback_port));
            }
        },
    }
}

/// Client-side background challenger task: binds a fresh ephemeral local UDP port,
/// completes full QUIC Initial + SNI + ALPN handshake, runs a bounded 500ms server→client
/// datagram loss probe, and hands the live challenger back for atomic decision.
async fn evaluate_challenger_task(
    peer: SocketAddr,
    name: String,
    factory: ClientDialFactory,
    events: mpsc::Sender<SlotEvent>,
) {
    let Ok((fresh_ep, local_port)) = factory.bind_fresh_endpoint() else {
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    };
    let Ok(connecting) = fresh_ep.connect(peer, &name) else {
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    };
    let Ok(Ok(conn)) = time::timeout(HANDSHAKE, connecting).await else {
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    };
    if conn.max_datagram_size().is_none() {
        conn.close(1u32.into(), b"DATAGRAM support required");
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    }

    let Ok(Ok((mut send, mut recv))) =
        time::timeout(Duration::from_secs(2), conn.accept_bi()).await
    else {
        conn.close(0u32.into(), b"no ctrl stream");
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    };
    // Expect server's initial Hello.
    let Some(hello) = time::timeout(Duration::from_secs(2), read_ctrl_frame(&mut recv))
        .await
        .ok()
        .flatten()
    else {
        conn.close(0u32.into(), b"no hello");
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    };
    if hello.kind != CtrlKind::Hello {
        conn.close(0u32.into(), b"bad hello");
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    }

    if write_ctrl_frame(&mut send, CtrlFrame::probe_req(PROBE_BURST_COUNT))
        .await
        .is_err()
    {
        conn.close(0u32.into(), b"probe req failed");
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    }

    // Count incoming internal `\x00PKP` datagrams until `ProbeDone` + short collect grace.
    let mut rx_seen = 0u16;
    let mut server_sent = PROBE_BURST_COUNT;
    let mut server_rtt_us = conn.stats().path.rtt.as_micros() as u64;
    let deadline = time::Instant::now() + Duration::from_secs(3);
    let mut done_received = false;
    let mut grace_deadline = deadline;

    loop {
        let stop_at = if done_received {
            grace_deadline.min(deadline)
        } else {
            deadline
        };
        tokio::select! {
            biased;
            _ = time::sleep_until(stop_at) => break,
            ctrl = read_ctrl_frame(&mut recv), if !done_received => {
                match ctrl {
                    Some(f) if f.kind == CtrlKind::ProbeDone => {
                        server_sent = f.a.max(1);
                        if f.c != 0 {
                            server_rtt_us = u64::from(f.c);
                        }
                        done_received = true;
                        grace_deadline = time::Instant::now() + PROBE_COLLECT_GRACE;
                    }
                    Some(_) => {}
                    None => {
                        conn.close(0u32.into(), b"ctrl closed");
                        let _ = events.send(SlotEvent::ChallengerFailed).await;
                        return;
                    }
                }
            }
            dgram = conn.read_datagram() => {
                match dgram {
                    Ok(pkt) => {
                        if parse_probe_datagram(&pkt).is_some() {
                            rx_seen = rx_seen.saturating_add(1);
                            if done_received && rx_seen >= server_sent {
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        let _ = events.send(SlotEvent::ChallengerFailed).await;
                        return;
                    }
                }
            }
        }
    }

    if !done_received {
        conn.close(0u32.into(), b"probe timeout");
        let _ = events.send(SlotEvent::ChallengerFailed).await;
        return;
    }

    let delivered = rx_seen.min(server_sent);
    let lost = server_sent.saturating_sub(delivered);
    let chal_loss_pm = ((u32::from(lost) * 1000) / u32::from(server_sent)).min(1000) as u16;
    let local_rtt = conn.stats().path.rtt.as_micros() as u64;
    let chal_rtt_us = match (local_rtt, server_rtt_us) {
        (0, s) => s,
        (l, 0) => l,
        (l, s) => l.min(s),
    };

    let _ = events
        .send(SlotEvent::ChallengerEvaluated(ChallengerResult {
            conn,
            endpoint: fresh_ep,
            local_port,
            ctrl_send: send,
            ctrl_recv: recv,
            chal_loss_pm,
            chal_rtt_us,
        }))
        .await;
}

/// Client-side blackout recovery task (preserving original behavior when tunnel-wide
/// reachability is lost, now using a fresh ephemeral port when rotation is allowed).
async fn client_recovery_replacement(
    endpoint: &Endpoint,
    mode: &Mode,
    shared: &Shared,
    fallback_port: u16,
) -> (Connection, Option<Endpoint>, u16) {
    let Mode::Dial { .. } = mode else {
        return std::future::pending().await;
    };
    time::sleep(Duration::from_millis(1500)).await;
    loop {
        while !shared.recovering.load(Ordering::Acquire) {
            shared.recovery_changed.notified().await;
        }
        let timeout = recovery_timeout(shared.status().rtt_us);
        if let Some((conn, ep, port)) =
            connect_initial(endpoint, mode, timeout, fallback_port, false).await
        {
            if conn.max_datagram_size().is_some() {
                return (conn, ep, port);
            }
            conn.close(1u32.into(), b"DATAGRAM support required");
        }
        shared.status().handshakes_failed += 1;
        time::sleep(RECOVERY_RETRY).await;
    }
}

async fn run(
    endpoint: Endpoint,
    initial_port: u16,
    bridge: PeerRingEndpoint,
    wake: Arc<NotifyWaker>,
    mode: Mode,
    shared: &Shared,
) {
    let mut generation = 0u64;
    let mut next_slot_id = 1u64;
    let mut counts = Counts::default();
    let mut next: Option<(Connection, Option<Endpoint>, u16)> = None;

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
            Some(c) => Some(c),
            None => connect_initial(&endpoint, &mode, timeout, initial_port, generation == 0).await,
        };
        let Some((connection, owned_ep, local_port)) = established else {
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
            status.local_port = local_port;
            status.wan_peer = Some(connection.remote_address());
            status.peer_since = Some(std::time::Instant::now());
            status.server_name = handshake.as_ref().and_then(|data| data.server_name.clone());
            status.negotiated_alpn = handshake
                .as_ref()
                .and_then(|data| data.protocol.as_deref())
                .and_then(|alpn| std::str::from_utf8(alpn).ok())
                .map(str::to_owned);
        }

        let (slot_event_tx, slot_event_rx) = mpsc::channel::<SlotEvent>(16);
        let slot_id = next_slot_id;
        next_slot_id += 1;
        let ctrl_tx = match &mode {
            Mode::Dial { .. } => {
                Some(spawn_client_primary_ctrl(slot_id, connection.clone(), slot_event_tx.clone()))
            }
            Mode::Listen { .. } => {
                Some(spawn_server_primary_ctrl(slot_id, connection.clone(), slot_event_tx.clone()))
            }
        };
        let primary = LiveSlot::new(slot_id, connection, owned_ep, local_port, ctrl_tx);
        shared.refresh(&primary.conn, primary.local_port, &counts, 0, 0, false);
        shared.state.store((generation << 1) | 1, Ordering::Release);
        bridge.notify_engine();

        let replaced = forward_multi(
            &endpoint,
            initial_port,
            &mode,
            primary,
            &bridge,
            &wake,
            shared,
            generation,
            &mut next_slot_id,
            &mut counts,
            slot_event_tx,
            slot_event_rx,
        )
        .await;

        if let Some((cand, cand_ep, cand_port)) = replaced {
            next = Some((cand, cand_ep, cand_port));
        }

        shared.state.store(generation << 1, Ordering::Release);
        shared.max_datagram.store(0, Ordering::Release);
        shared.queued_bytes.store(0, Ordering::Relaxed);
        shared.secondary_online.store(false, Ordering::Release);
        shared.local_tx_loss_pm.store(0, Ordering::Release);
        shared.effective_loss_pm.store(0, Ordering::Release);
        {
            let mut status = shared.status();
            status.online = false;
            status.secondary_online = false;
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

#[allow(clippy::too_many_arguments)]
async fn forward_multi(
    endpoint: &Endpoint,
    fallback_port: u16,
    mode: &Mode,
    mut primary: LiveSlot,
    bridge: &PeerRingEndpoint,
    wake: &NotifyWaker,
    shared: &Shared,
    generation: u64,
    next_slot_id: &mut u64,
    counts: &mut Counts,
    slot_event_tx: mpsc::Sender<SlotEvent>,
    mut slot_event_rx: mpsc::Receiver<SlotEvent>,
) -> Option<(Connection, Option<Endpoint>, u16)> {
    let mut secondary: Option<LiveSlot> = None;
    let (drain_tx, mut drain_rx) = mpsc::channel::<Bytes>(64);
    let mut tx_batch: Vec<RingFrame> = Vec::with_capacity(64);
    let mut tx_cursor: usize = 0;
    let mut pending: Option<Bytes> = None;
    let mut telemetry = time::interval(TELEMETRY);
    telemetry.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

    let mut peer_v1 = false;
    let mut peer_tx_loss_pm = 0u16;
    let mut last_ctrl_sent = Instant::now();
    let mut rotation = RotationPolicy::default();
    let mut challenger_in_flight = false;
    let active_incoming = Arc::new(AtomicUsize::new(0));
    let is_server = matches!(mode, Mode::Listen { .. });
    let server_peer_ip = match mode {
        Mode::Listen { peer_ip } => *peer_ip,
        Mode::Dial { .. } => None,
    };

    let recovery_fut = client_recovery_replacement(endpoint, mode, shared, fallback_port);
    tokio::pin!(recovery_fut);

    let mut legacy_replacement: Option<(Connection, Option<Endpoint>, u16)> = None;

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
            let use_secondary = (frame.generation & SECONDARY_SLOT_BIT) != 0;
            let raw_gen = frame.generation & !SECONDARY_SLOT_BIT;
            if raw_gen != generation {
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

            if use_secondary {
                if let Some(sec) = &secondary {
                    if sec.conn.datagram_send_buffer_space() >= payload.len() {
                        match sec.conn.send_datagram(payload) {
                            Ok(()) => counts.tx_records += 1,
                            Err(quinn::SendDatagramError::TooLarge) => {
                                counts.dropped_oversize += 1;
                            }
                            Err(_) => {}
                        }
                    }
                }
                continue;
            }

            let space = primary.conn.datagram_send_buffer_space();
            if tx_cursor == tx_batch.len() || space < payload.len() {
                shared.note_space(space.saturating_sub(payload.len()));
            }
            if space >= payload.len() {
                match primary.conn.send_datagram(payload) {
                    Ok(()) => counts.tx_records += 1,
                    Err(quinn::SendDatagramError::TooLarge) => {
                        counts.dropped_oversize += 1;
                        shared.max_datagram.store(
                            primary.conn.max_datagram_size().unwrap_or(0),
                            Ordering::Release,
                        );
                    }
                    Err(_) => {
                        if let Some(sec) = secondary.take() {
                            primary = sec;
                            peer_tx_loss_pm = 0;
                            shared.secondary_online.store(false, Ordering::Release);
                            counts.ecmp_rotations += 1;
                            continue;
                        }
                        break;
                    }
                }
            } else {
                pending = Some(payload);
            }
        }

        let has_sec = secondary.is_some();
        tokio::select! {
            biased;
            cand = &mut recovery_fut, if !is_server => {
                // Allow the peer to finish its half of the new handshake before closing old.
                spawn_drain_slot(primary, drain_tx.clone());
                if let Some(sec) = secondary.take() {
                    spawn_drain_slot(sec, drain_tx.clone());
                }
                legacy_replacement = Some(cand);
                return legacy_replacement;
            }
            incoming = endpoint.accept(), if is_server => {
                let Some(incoming) = incoming else { break };
                if server_peer_ip.is_some_and(|ip| ip != incoming.remote_address().ip()) {
                    incoming.ignore();
                    continue;
                }
                if active_incoming.load(Ordering::Acquire) >= MAX_SERVER_INCOMING_TASKS {
                    incoming.ignore();
                    continue;
                }
                let Ok(connecting) = incoming.accept() else {
                    continue;
                };
                let ev = slot_event_tx.clone();
                let counter = Arc::clone(&active_incoming);
                counter.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        _ = ev.closed() => {}
                        accepted = time::timeout(HANDSHAKE, connecting) => {
                            if let Ok(Ok(conn)) = accepted {
                                handle_server_secondary_incoming(conn, ev).await;
                            }
                        }
                    }
                    counter.fetch_sub(1, Ordering::AcqRel);
                });
            }
            ev = slot_event_rx.recv() => {
                let Some(ev) = ev else { break };
                match ev {
                    SlotEvent::PeerV1 { slot_id, peer_loss_pm } => {
                        if slot_id == primary.id {
                            peer_v1 = true;
                            peer_tx_loss_pm = peer_loss_pm;
                        }
                    }
                    SlotEvent::PeerTelemetry { slot_id, peer_loss_pm } => {
                        if slot_id == primary.id {
                            peer_v1 = true;
                            peer_tx_loss_pm = peer_loss_pm;
                        }
                    }
                    SlotEvent::ServerPromote {
                        conn,
                        ctrl_send,
                        ctrl_recv,
                        first_dgram,
                        is_ecmp,
                    } => {
                        let new_id = *next_slot_id;
                        *next_slot_id += 1;
                        let ctrl_tx =
                            spawn_ctrl_io(new_id, ctrl_send, ctrl_recv, slot_event_tx.clone());
                        let new_slot =
                            LiveSlot::new(new_id, conn, None, fallback_port, Some(ctrl_tx));
                        let old = std::mem::replace(&mut primary, new_slot);
                        spawn_drain_slot(old, drain_tx.clone());
                        if !is_ecmp {
                            if let Some(old_sec) = secondary.take() {
                                spawn_drain_slot(old_sec, drain_tx.clone());
                                shared.secondary_online.store(false, Ordering::Release);
                            }
                        }
                        peer_tx_loss_pm = 0;
                        pending = None;
                        if is_ecmp {
                            counts.ecmp_rotations += 1;
                        }
                        if let Some(packet) = first_dgram {
                            if !packet.is_empty() && packet.len() <= RECEIVE_CAP {
                                if bridge.send(generation, &packet).is_ok() {
                                    counts.rx_records += 1;
                                } else {
                                    counts.dropped_local += 1;
                                }
                            }
                        }
                        shared.refresh(
                            &primary.conn,
                            primary.local_port,
                            counts,
                            0,
                            0,
                            secondary.is_some(),
                        );
                    }
                    SlotEvent::ServerStandby { conn, ctrl_send, ctrl_recv } => {
                        let new_id = *next_slot_id;
                        *next_slot_id += 1;
                        let ctrl_tx = spawn_ctrl_io(new_id, ctrl_send, ctrl_recv, slot_event_tx.clone());
                        let new_sec = LiveSlot::new(new_id, conn, None, fallback_port, Some(ctrl_tx));
                        if let Some(old_sec) = secondary.replace(new_sec) {
                            spawn_drain_slot(old_sec, drain_tx.clone());
                        }
                        shared.secondary_online.store(true, Ordering::Release);
                    }
                    SlotEvent::ChallengerFailed => {
                        challenger_in_flight = false;
                        rotation.on_challenger_failed(Instant::now());
                    }
                    SlotEvent::ChallengerEvaluated(mut res) => {
                        challenger_in_flight = false;
                        let now = Instant::now();
                        #[cfg(test)]
                        let injected = shared.test_injected_loss_pm.load(Ordering::Acquire);
                        #[cfg(not(test))]
                        let injected = 0u16;
                        let active_loss = primary
                            .loss_win
                            .loss_pm()
                            .max(peer_tx_loss_pm)
                            .max(injected);
                        let active_rtt = primary.conn.stats().path.rtt.as_micros() as u64;
                        match rotation.evaluate_challenger(
                            active_loss,
                            active_rtt,
                            res.chal_loss_pm,
                            res.chal_rtt_us,
                            secondary.is_some(),
                            now,
                        ) {
                            ChallengerDecision::Promote { drop_secondary } => {
                                let promoted = write_ctrl_frame(&mut res.ctrl_send, CtrlFrame::promote())
                                    .await
                                    .is_ok()
                                    && time::timeout(
                                        Duration::from_millis(600),
                                        read_ctrl_frame(&mut res.ctrl_recv),
                                    )
                                    .await
                                    .ok()
                                    .flatten()
                                    .is_some_and(|f| f.kind == CtrlKind::PromoteAck);
                                if promoted {
                                    let new_id = *next_slot_id;
                                    *next_slot_id += 1;
                                    let ctrl_tx = spawn_ctrl_io(
                                        new_id,
                                        res.ctrl_send,
                                        res.ctrl_recv,
                                        slot_event_tx.clone(),
                                    );
                                    let new_slot = LiveSlot::new(
                                        new_id,
                                        res.conn,
                                        Some(res.endpoint),
                                        res.local_port,
                                        Some(ctrl_tx),
                                    );
                                    let old = std::mem::replace(&mut primary, new_slot);
                                    spawn_drain_slot(old, drain_tx.clone());
                                    if drop_secondary {
                                        if let Some(old_sec) = secondary.take() {
                                            spawn_drain_slot(old_sec, drain_tx.clone());
                                        }
                                    }
                                    peer_tx_loss_pm = res.chal_loss_pm;
                                    pending = None;
                                    counts.ecmp_rotations += 1;
                                    shared.refresh(
                                        &primary.conn,
                                        primary.local_port,
                                        counts,
                                        0,
                                        peer_tx_loss_pm,
                                        secondary.is_some(),
                                    );
                                } else {
                                    res.conn.close(0u32.into(), b"promote failed");
                                    rotation.on_challenger_failed(now);
                                }
                            }
                            ChallengerDecision::KeepAsSecondary => {
                                if write_ctrl_frame(&mut res.ctrl_send, CtrlFrame::standby())
                                    .await
                                    .is_ok()
                                {
                                    let new_id = *next_slot_id;
                                    *next_slot_id += 1;
                                    let ctrl_tx = spawn_ctrl_io(
                                        new_id,
                                        res.ctrl_send,
                                        res.ctrl_recv,
                                        slot_event_tx.clone(),
                                    );
                                    let sec = LiveSlot::new(
                                        new_id,
                                        res.conn,
                                        Some(res.endpoint),
                                        res.local_port,
                                        Some(ctrl_tx),
                                    );
                                    if let Some(old_sec) = secondary.replace(sec) {
                                        spawn_drain_slot(old_sec, drain_tx.clone());
                                    }
                                    shared.secondary_online.store(true, Ordering::Release);
                                } else {
                                    res.conn.close(0u32.into(), b"standby failed");
                                }
                            }
                            ChallengerDecision::Discard => {
                                res.conn.close(0u32.into(), b"discard");
                            }
                        }
                    }
                }
            }
            frame = next_tx_frame(bridge, wake, &mut tx_batch, &mut tx_cursor), if pending.is_none() => {
                let use_secondary = (frame.generation & SECONDARY_SLOT_BIT) != 0;
                let raw_gen = frame.generation & !SECONDARY_SLOT_BIT;
                if raw_gen != generation {
                    counts.dropped_generation += 1;
                    bridge.recycle(frame.data);
                } else if !frame.data.is_empty() {
                    let payload = Bytes::copy_from_slice(&frame.data);
                    bridge.recycle(frame.data);
                    if use_secondary {
                        if let Some(sec) = &secondary {
                            if sec.conn.datagram_send_buffer_space() >= payload.len() {
                                match sec.conn.send_datagram(payload) {
                                    Ok(()) => counts.tx_records += 1,
                                    Err(quinn::SendDatagramError::TooLarge) => {
                                        counts.dropped_oversize += 1;
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                    } else {
                        let space = primary.conn.datagram_send_buffer_space();
                        shared.note_space(space.saturating_sub(payload.len()));
                        if space >= payload.len() {
                            match primary.conn.send_datagram(payload) {
                                Ok(()) => counts.tx_records += 1,
                                Err(quinn::SendDatagramError::TooLarge) => {
                                    counts.dropped_oversize += 1;
                                    shared.max_datagram.store(
                                        primary.conn.max_datagram_size().unwrap_or(0),
                                        Ordering::Release,
                                    );
                                }
                                Err(_) => {
                                    if let Some(sec) = secondary.take() {
                                        primary = sec;
                                        peer_tx_loss_pm = 0;
                                        shared.secondary_online.store(false, Ordering::Release);
                                        counts.ecmp_rotations += 1;
                                    } else {
                                        break;
                                    }
                                }
                            }
                        } else {
                            pending = Some(payload);
                        }
                    }
                } else {
                    bridge.recycle(frame.data);
                }
            }
            result = primary.conn.send_datagram_wait(pending.clone().unwrap_or_default()), if pending.is_some() => {
                pending = None;
                match result {
                    Ok(()) => counts.tx_records += 1,
                    Err(quinn::SendDatagramError::TooLarge) => {
                        counts.dropped_oversize += 1;
                        shared.max_datagram.store(
                            primary.conn.max_datagram_size().unwrap_or(0),
                            Ordering::Release,
                        );
                    }
                    Err(_) => {
                        if let Some(sec) = secondary.take() {
                            primary = sec;
                            peer_tx_loss_pm = 0;
                            shared.secondary_online.store(false, Ordering::Release);
                            counts.ecmp_rotations += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            received = primary.conn.read_datagram() => {
                match received {
                    Ok(packet) => {
                        if parse_probe_datagram(&packet).is_some() {
                            continue;
                        }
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
                    Err(_) => {
                        if let Some(sec) = secondary.take() {
                            primary = sec;
                            pending = None;
                            peer_tx_loss_pm = 0;
                            shared.secondary_online.store(false, Ordering::Release);
                            counts.ecmp_rotations += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            received = async {
                match &secondary {
                    Some(sec) => sec.conn.read_datagram().await,
                    None => std::future::pending().await,
                }
            }, if has_sec => {
                match received {
                    Ok(packet) => {
                        if parse_probe_datagram(&packet).is_some() {
                            continue;
                        }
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
                    Err(_) => {
                        secondary = None;
                        shared.secondary_online.store(false, Ordering::Release);
                    }
                }
            }
            Some(packet) = drain_rx.recv() => {
                if bridge.send(generation, &packet).is_ok() {
                    counts.rx_records += 1;
                } else {
                    counts.dropped_local += 1;
                }
            }
            _ = telemetry.tick() => {
                let now = Instant::now();
                let stats = primary.conn.stats();
                primary.loss_win.update(now, stats.path.sent_packets, stats.path.lost_packets);
                let local_loss_pm = primary.loss_win.loss_pm();
                if now.saturating_duration_since(last_ctrl_sent) >= CTRL_TELEMETRY_INTERVAL {
                    last_ctrl_sent = now;
                    if let Some(ctrl_tx) = &primary.ctrl_tx {
                        let rtt_us = stats.path.rtt.as_micros().min(u128::from(u32::MAX)) as u32;
                        let _ = ctrl_tx.try_send(CtrlFrame::telemetry(
                            local_loss_pm,
                            rtt_us,
                            primary.loss_win.last_delta_sent(),
                        ));
                    }
                }

                if let Mode::Dial { peer, name, factory } = mode {
                    if peer_v1 && factory.can_rotate && !challenger_in_flight {
                        #[cfg(test)]
                        let injected = shared.test_injected_loss_pm.load(Ordering::Acquire);
                        #[cfg(not(test))]
                        let injected = 0u16;
                        let eff_loss = local_loss_pm.max(peer_tx_loss_pm).max(injected);
                        let (start_challenger, retire_sec) =
                            rotation.observe(eff_loss, secondary.is_some(), now);
                        if retire_sec {
                            if let Some(old_sec) = secondary.take() {
                                spawn_drain_slot(old_sec, drain_tx.clone());
                                shared.secondary_online.store(false, Ordering::Release);
                            }
                        } else if start_challenger {
                            challenger_in_flight = true;
                            counts.ecmp_probes += 1;
                            tokio::spawn(evaluate_challenger_task(
                                *peer,
                                name.clone(),
                                factory.clone(),
                                slot_event_tx.clone(),
                            ));
                        }
                    }
                }

                shared.refresh(
                    &primary.conn,
                    primary.local_port,
                    counts,
                    local_loss_pm,
                    peer_tx_loss_pm,
                    secondary.is_some(),
                );
            }
        }
    }

    shared.refresh(
        &primary.conn,
        primary.local_port,
        counts,
        primary.loss_win.loss_pm(),
        peer_tx_loss_pm,
        false,
    );
    if let Some(sec) = secondary.take() {
        sec.conn.close(0u32.into(), b"closed");
    }
    legacy_replacement
}

async fn handle_server_secondary_incoming(
    conn: Connection,
    events: mpsc::Sender<SlotEvent>,
) {
    if conn.max_datagram_size().is_none() {
        conn.close(1u32.into(), b"DATAGRAM support required");
        return;
    }
    let opened = tokio::select! {
        biased;
        _ = events.closed() => {
            conn.close(0u32.into(), b"server reset");
            return;
        }
        res = time::timeout(Duration::from_secs(2), conn.open_bi()) => res,
    };
    let Ok(Ok((mut send, mut recv))) = opened else {
        conn.close(0u32.into(), b"ctrl timeout");
        return;
    };
    let rtt_us = conn
        .stats()
        .path
        .rtt
        .as_micros()
        .min(u128::from(u32::MAX)) as u32;
    if write_ctrl_frame(&mut send, CtrlFrame::hello(0, rtt_us))
        .await
        .is_err()
    {
        conn.close(0u32.into(), b"hello failed");
        return;
    }

    let mut probed = false;
    loop {
        let cmd = tokio::select! {
            biased;
            _ = events.closed() => {
                conn.close(0u32.into(), b"server reset");
                return;
            }
            frame = time::timeout(Duration::from_secs(4), read_ctrl_frame(&mut recv)) => {
                match frame {
                    Ok(Some(f)) => f,
                    _ => {
                        conn.close(0u32.into(), b"challenger idle");
                        return;
                    }
                }
            }
            dgram = conn.read_datagram(), if !probed => {
                match dgram {
                    Ok(pkt) if parse_probe_datagram(&pkt).is_none() => {
                        // A live non-probe datagram on an un-probed authenticated QUIC
                        // connection is a fresh client primary reconnect (never a challenger).
                        if let Err(mpsc::error::SendError(SlotEvent::ServerPromote { conn, .. })) = events
                            .send(SlotEvent::ServerPromote {
                                conn,
                                ctrl_send: send,
                                ctrl_recv: recv,
                                first_dgram: Some(pkt),
                                is_ecmp: false,
                            })
                            .await
                        {
                            conn.close(0u32.into(), b"server reset");
                        }
                        return;
                    }
                    Ok(_) => continue,
                    Err(_) => return,
                }
            }
        };

        match cmd.kind {
            CtrlKind::ProbeReq if !probed => {
                probed = true;
                let count = cmd.a.clamp(4, 32);
                let max_dgram = conn.max_datagram_size().unwrap_or(1100);
                let before_lost = conn.stats().path.lost_packets;
                let mut sent = 0u16;
                for seq in 0..count {
                    if events.is_closed() {
                        conn.close(0u32.into(), b"server reset");
                        return;
                    }
                    let pkt = build_probe_datagram(seq, count, max_dgram);
                    if conn.send_datagram(Bytes::from(pkt)).is_ok() {
                        sent += 1;
                    }
                    time::sleep(PROBE_BURST_SPACING).await;
                }
                let stats = conn.stats();
                let lost_delta = stats
                    .path
                    .lost_packets
                    .saturating_sub(before_lost)
                    .min(u64::from(u16::MAX)) as u16;
                let rtt_us = stats.path.rtt.as_micros().min(u128::from(u32::MAX)) as u32;
                if write_ctrl_frame(&mut send, CtrlFrame::probe_done(sent, lost_delta, rtt_us))
                    .await
                    .is_err()
                {
                    conn.close(0u32.into(), b"probe done failed");
                    return;
                }
            }
            CtrlKind::Telemetry if !probed => {
                // Un-probed Telemetry means the client already considers this slot primary.
                if let Err(mpsc::error::SendError(SlotEvent::ServerPromote { conn, .. })) = events
                    .send(SlotEvent::ServerPromote {
                        conn,
                        ctrl_send: send,
                        ctrl_recv: recv,
                        first_dgram: None,
                        is_ecmp: false,
                    })
                    .await
                {
                    conn.close(0u32.into(), b"server reset");
                }
                return;
            }
            CtrlKind::Promote if probed => {
                let _ = write_ctrl_frame(&mut send, CtrlFrame::promote_ack()).await;
                if let Err(mpsc::error::SendError(SlotEvent::ServerPromote { conn, .. })) = events
                    .send(SlotEvent::ServerPromote {
                        conn,
                        ctrl_send: send,
                        ctrl_recv: recv,
                        first_dgram: None,
                        is_ecmp: true,
                    })
                    .await
                {
                    conn.close(0u32.into(), b"server reset");
                }
                return;
            }
            CtrlKind::Standby if probed => {
                if let Err(mpsc::error::SendError(SlotEvent::ServerStandby { conn, .. })) = events
                    .send(SlotEvent::ServerStandby {
                        conn,
                        ctrl_send: send,
                        ctrl_recv: recv,
                    })
                    .await
                {
                    conn.close(0u32.into(), b"server reset");
                }
                return;
            }
            _ => {
                conn.close(0u32.into(), b"unexpected ctrl");
                return;
            }
        }
    }
}

#[test]
fn fast_handshake_limit_tracks_rtt_and_preserves_the_unknown_case() {
    assert_eq!(recovery_timeout(0), HANDSHAKE);
    assert_eq!(recovery_timeout(30_000), Duration::from_millis(250));
    assert!(recovery_timeout(300_000) > Duration::from_millis(600));
    assert_eq!(recovery_timeout(5_000_000), HANDSHAKE);
}

#[cfg(test)]
mod loopback_tests {
    use super::*;
    use crate::config::{NetworkPath, QuicPath, Transport};
    use perekat_peer_tls::EmbeddedIdentity;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose,
    };

    fn test_identities() -> (EmbeddedIdentity, EmbeddedIdentity) {
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Perekat Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca.pem();

        let make = |name: &str, eku: ExtendedKeyUsagePurpose| {
            let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
            p.distinguished_name = DistinguishedName::new();
            p.distinguished_name.push(DnType::CommonName, name);
            p.extended_key_usages = vec![eku];
            let k = KeyPair::generate().unwrap();
            (p.signed_by(&k, &ca, &ca_key).unwrap().pem(), k.serialize_pem())
        };
        let (srv_cert, srv_key) = make("test.perekat.internal", ExtendedKeyUsagePurpose::ServerAuth);
        let (cli_cert, cli_key) =
            make("client.perekat.internal", ExtendedKeyUsagePurpose::ClientAuth);
        (
            EmbeddedIdentity {
                ca: ca_pem.clone(),
                certificate: cli_cert.clone(),
                private_key: cli_key,
                peer_certificate: srv_cert.clone(),
            },
            EmbeddedIdentity {
                ca: ca_pem,
                certificate: srv_cert,
                private_key: srv_key,
                peer_certificate: cli_cert,
            },
        )
    }

    fn loopback_path(local: SocketAddr, peer: Option<SocketAddr>, sni: Option<&str>) -> NetworkPath {
        NetworkPath {
            wan_cost_ms: None,
            name: "quic443".into(),
            gre_autopeer: false,
            gre_key_file: None,
            transport: Transport::Quic,
            tls: None,
            quic: Some(QuicPath {
                ca_file: Default::default(),
                cert_file: Default::default(),
                key_file: Default::default(),
                peer_cert_file: Default::default(),
                server_name: sni.map(str::to_owned),
                congestion_control: Some("bbr".into()),
                alpn: Some(vec!["h3".into()]),
            }),
            local,
            peer,
            interface: None,
            ifindex: None,
            outer_mtu: 1500,
        }
    }

    #[test]
    fn make_before_break_ecmp_rotation_preserves_generation_and_switches_port() {
        let (cli_id, srv_id) = test_identities();
        let srv_path = loopback_path("127.0.0.1:0".parse().unwrap(), None, None);
        let (mut srv, srv_ring) = QuicLink::start(&srv_path, Role::Server, Some(&srv_id)).unwrap();
        let srv_addr = srv.local_addr();

        let cli_path = loopback_path(
            "127.0.0.1:0".parse().unwrap(),
            Some(srv_addr),
            Some("test.perekat.internal"),
        );
        let (mut cli, cli_ring) = QuicLink::start(&cli_path, Role::Client, Some(&cli_id)).unwrap();

        // Wait for both sides to become online.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            cli.observed = cli.link_state();
            srv.observed = srv.link_state();
            if cli.observed.0 && srv.observed.0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(cli.observed.0 && srv.observed.0, "QUIC pair did not come online");
        let gen_before_cli = cli.observed.1;
        let gen_before_srv = srv.observed.1;
        let port_before = cli.status().local_port;
        assert_ne!(port_before, 0);

        // Exchange an initial datagram before rotation.
        cli.send(&cli_ring, b"before-rotation").unwrap();
        let mut rx = Vec::new();
        let rx_deadline = Instant::now() + Duration::from_secs(2);
        while rx.is_empty() && Instant::now() < rx_deadline {
            srv_ring.pop_batch(&mut rx, 8);
            if rx.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(rx.len(), 1);
        assert_eq!(rx[0].data.as_slice(), b"before-rotation");

        // Inject 18% loss on client primary -> triggers challenger dial + 25-dgram PKQ1
        // probe + atomic make-before-break promotion onto a brand-new ephemeral port!
        cli.shared.test_injected_loss_pm.store(180, Ordering::Release);
        let rot_deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < rot_deadline {
            if cli.status().ecmp_rotations >= 1 && srv.status().ecmp_rotations >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        cli.shared.test_injected_loss_pm.store(0, Ordering::Release);

        let cli_st = cli.status();
        let srv_st = srv.status();
        assert!(
            cli_st.ecmp_rotations >= 1,
            "client did not promote challenger: {cli_st:?}"
        );
        assert!(
            srv_st.ecmp_rotations >= 1,
            "server did not promote challenger: {srv_st:?}"
        );
        assert_ne!(
            cli_st.local_port, port_before,
            "promoted client must use a new ephemeral local UDP port"
        );
        // Zero-drop invariant: generation did NOT bump on either side!
        assert_eq!(cli.link_state(), (true, gen_before_cli));
        assert_eq!(srv.link_state(), (true, gen_before_srv));

        // Verify live bidirectional datagram delivery over the newly rotated port.
        cli.send(&cli_ring, b"after-rotation-c2s").unwrap();
        srv.send(&srv_ring, b"after-rotation-s2c").unwrap();

        let mut srv_got = Vec::new();
        let mut cli_got = Vec::new();
        let after_deadline = Instant::now() + Duration::from_secs(2);
        while (srv_got.is_empty() || cli_got.is_empty()) && Instant::now() < after_deadline {
            if srv_got.is_empty() {
                srv_ring.pop_batch(&mut srv_got, 8);
            }
            if cli_got.is_empty() {
                cli_ring.pop_batch(&mut cli_got, 8);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(srv_got.len(), 1);
        assert_eq!(srv_got[0].data.as_slice(), b"after-rotation-c2s");
        assert_eq!(cli_got.len(), 1);
        assert_eq!(cli_got[0].data.as_slice(), b"after-rotation-s2c");
    }

    #[test]
    fn server_promotes_fresh_client_primary_without_recovering_flag() {
        let (cli_id, srv_id) = test_identities();
        let srv_path = loopback_path("127.0.0.1:0".parse().unwrap(), None, None);
        let (mut srv, srv_ring) = QuicLink::start(&srv_path, Role::Server, Some(&srv_id)).unwrap();
        let srv_addr = srv.local_addr();

        let cli_path = loopback_path(
            "127.0.0.1:0".parse().unwrap(),
            Some(srv_addr),
            Some("test.perekat.internal"),
        );
        // Client 1 establishes primary on the server.
        let (mut cli1, _cli1_ring) =
            QuicLink::start(&cli_path, Role::Client, Some(&cli_id)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            cli1.observed = cli1.link_state();
            srv.observed = srv.link_state();
            if cli1.observed.0 && srv.observed.0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(cli1.observed.0 && srv.observed.0);
        // Keep cli1 alive so server's primary is still open and server.recovering == false,
        // then start a fresh Client 2 (simulating client primary reconnect / recovery replacement).
        let (mut cli2, cli2_ring) =
            QuicLink::start(&cli_path, Role::Client, Some(&cli_id)).unwrap();
        let deadline2 = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline2 {
            cli2.observed = cli2.link_state();
            if cli2.observed.0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(cli2.observed.0, "second client did not come online");

        // Send a live datagram from cli2; server must promote cli2 immediately even with
        // recovering == false and deliver both the first datagram and a reply back to cli2.
        cli2.send(&cli2_ring, b"fresh-primary-hello").unwrap();
        let mut srv_got = Vec::new();
        let rx_deadline = Instant::now() + Duration::from_secs(3);
        while srv_got.is_empty() && Instant::now() < rx_deadline {
            srv_ring.pop_batch(&mut srv_got, 8);
            if srv_got.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(srv_got.len(), 1, "server dropped first datagram from fresh primary");
        assert_eq!(srv_got[0].data.as_slice(), b"fresh-primary-hello");

        srv.observed = srv.link_state();
        assert!(srv.observed.0);
        srv.send(&srv_ring, b"server-reply-to-fresh").unwrap();
        let mut cli2_got = Vec::new();
        let reply_deadline = Instant::now() + Duration::from_secs(3);
        while cli2_got.is_empty() && Instant::now() < reply_deadline {
            cli2_ring.pop_batch(&mut cli2_got, 8);
            if cli2_got.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(cli2_got.len(), 1, "fresh primary did not receive server reply");
        assert_eq!(cli2_got[0].data.as_slice(), b"server-reply-to-fresh");
        assert_eq!(
            srv.status().ecmp_rotations,
            0,
            "fresh primary reconnect must not be counted as an ECMP rotation"
        );
    }
}
