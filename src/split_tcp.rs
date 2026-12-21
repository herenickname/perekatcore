//! Unified Multipath Split-TCP server/client termination worker.
//! Terminates client LAN TCP connections (via netfilter redirect + SO_ORIGINAL_DST)
//! on the gateway, multiplexes ordered stream bytes natively across all healthy
//! Perekat transports (GRE, UDP/443 QUIC, TCP/443 mTLS) with userspace BBR-lite
//! and SACK recovery, and terminates egress TCP cleanly on the server gateway.
mod buffer;

use crate::bittorrent::{tcp_prefix, Detection, TCP_PREFIX_LIMIT};
use crate::config::{Config, Role, SplitTcpConfig, MAX_RECORD_MTU};
use crate::stream_cc::PathCc;
use crate::stream_wire::{
    decode, encode_ack, encode_data, encode_fin, encode_open, encode_open_ok, encode_reset,
    encode_session_reset, encode_session_reset_ack, SackBlock, StreamFrame, MAX_SACKS, MP_DATA_HDR,
};
use bytes::Bytes;
use perekat_gateway::GatewayConfig;
use perekat_linux_io::resolve_named_ifindex;
use perekat_linux_io::ring_bridge::{PeerRingEndpoint, RingBridge, RingEndpoint, WakerSignal};
use perekat_path_policy::MAX_PATHS;
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio::task::LocalSet;

const RING_CAPACITY: usize = 2048;
const RING_MAX_BYTES: usize = 16 * 1024 * 1024;
const OPEN_RETRY_INTERVAL: Duration = Duration::from_millis(120);
const FAST_OPEN_ATTEMPTS: u8 = 8;
const OPEN_BACKOFF: Duration = Duration::from_millis(400);
const ACK_DELAY: Duration = Duration::from_millis(4);
const BACKUP_ACK_IDLE: Duration = Duration::from_millis(40);
const BACKUP_ACK_BYTES: u64 = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const OPENING_TIMEOUT: Duration = Duration::from_secs(12);
const CLOSED_STREAM_SLOTS: usize = 4096;
const UNKNOWN_RESET_SLOTS: usize = 1024;
const UNKNOWN_RESET_COOLDOWN: Duration = Duration::from_millis(100);
const MAX_CHUNK_RTO: Duration = Duration::from_secs(4);
const MAX_CHUNK_RETRANSMITS: u8 = 12;
const RTO_PROBE_LIMIT: usize = 2;
const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
const FIN_FAST_RETRIES: u8 = 20;
const FIN_BACKOFF: Duration = Duration::from_millis(300);
const IDLE_STREAM_TIMEOUT: Duration = Duration::from_secs(600);
const SESSION_RESET_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const MAX_SESSION_RESET_RETRIES: u8 = 16;
const TELEMETRY_INTERVAL: Duration = Duration::from_millis(100);
const TCP_READ_CHUNK: usize = 64 * 1024;
const PRECONNECT_WINDOW: u32 = 16 * 1024;
const WINDOW_PROBE_INITIAL: Duration = Duration::from_millis(200);
const WINDOW_PROBE_MAX: Duration = Duration::from_millis(500);
const RX_ACTIVE_WINDOW: Duration = Duration::from_secs(2);

#[cfg(target_os = "linux")]
const SO_ORIGINAL_DST: libc::c_int = 80;
#[cfg(target_os = "linux")]
const TCP_INFO: libc::c_int = 11;
#[cfg(target_os = "linux")]
const TCP_QUICKACK: libc::c_int = 12;
#[cfg(target_os = "linux")]
const TCP_CONGESTION: libc::c_int = 13;
#[cfg(target_os = "linux")]
const TCP_NOTSENT_LOWAT: libc::c_int = 25;
#[cfg(target_os = "linux")]
const SO_BINDTOIFINDEX: libc::c_int = 62;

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

#[derive(Default)]
struct PathSlotAtomic {
    /// 0 = down/unroutable, 1 = degraded fallback, 2 = healthy
    state: AtomicU8,
    payload_mtu: AtomicU16,
    srtt_us: AtomicU32,
    latency_cost_us: AtomicU32,
    tx_depth: AtomicU32,
    local_ipv4: AtomicU32,
    is_stream: AtomicBool,
}

#[derive(Clone, Copy)]
pub struct PathSnapshot {
    pub state: u8,
    pub payload_mtu: u16,
    pub srtt_us: u32,
    /// Path-policy RTT, jitter and recent loss cost, in microseconds.
    pub latency_cost_us: u32,
    pub tx_depth: u32,
    pub is_stream: bool,
}

pub struct SharedPathTable {
    pub qos: Vec<Arc<crate::qos::Gate>>,
    paths: [PathSlotAtomic; MAX_PATHS],
    count: AtomicU8,
    primary_id: AtomicU8,
    realtime_id: AtomicU8,
    wan: bool,
    realtime_ports: Vec<u16>,
    session_reset_epoch: AtomicU64,
    pool_repairs: AtomicU8,
    pub scheduler_update: AtomicU8,
}

impl SharedPathTable {
    pub fn new(count: usize) -> Self {
        let count = count.min(MAX_PATHS) as u8;
        Self {
            qos: Vec::new(),
            paths: std::array::from_fn(|_| PathSlotAtomic::default()),
            count: AtomicU8::new(count),
            primary_id: AtomicU8::new(0),
            realtime_id: AtomicU8::new(u8::MAX),
            wan: false,
            realtime_ports: Vec::new(),
            session_reset_epoch: AtomicU64::new(0),
            pool_repairs: AtomicU8::new(0),
            scheduler_update: AtomicU8::new(0),
        }
    }

    pub fn configure_classes(&mut self, wan: bool, ports: &[u16]) {
        self.wan = wan;
        self.realtime_ports = ports.to_vec();
    }

    fn realtime(&self, dst: Option<(Ipv4Addr, u16)>) -> bool {
        dst.is_some_and(|(_, port)| self.realtime_ports.contains(&port))
    }

    pub fn set_realtime(&self, id: Option<u8>) {
        self.realtime_id
            .store(id.unwrap_or(u8::MAX), Ordering::Release);
    }

    fn wan_path(&self, dst: Option<(Ipv4Addr, u16)>) -> Option<u8> {
        if !self.wan {
            return None;
        }
        let path = if self.realtime(dst) {
            &self.realtime_id
        } else {
            &self.primary_id
        };
        Some(path.load(Ordering::Acquire))
    }

    pub fn bump_session_reset_epoch(&self) {
        self.session_reset_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub fn request_pool_repair(&self, idx: usize) {
        if idx < MAX_PATHS {
            self.pool_repairs.fetch_or(1 << idx, Ordering::Release);
        }
    }

    // The first activation already bumps the reset counter. It does not
    // change the peer, so preserve the original ring tags until failover.
    pub(crate) fn peer_epoch(&self) -> u64 {
        self.session_reset_epoch().saturating_sub(1)
    }

    fn session_reset_epoch(&self) -> u64 {
        self.session_reset_epoch.load(Ordering::Acquire)
    }

    pub fn update(&self, idx: usize, snap: PathSnapshot) {
        if idx >= MAX_PATHS {
            return;
        }
        let slot = &self.paths[idx];
        slot.state.store(snap.state, Ordering::Release);
        slot.payload_mtu.store(snap.payload_mtu, Ordering::Release);
        slot.srtt_us.store(snap.srtt_us, Ordering::Release);
        slot.latency_cost_us
            .store(snap.latency_cost_us, Ordering::Release);
        slot.tx_depth.store(snap.tx_depth, Ordering::Release);
        slot.is_stream.store(snap.is_stream, Ordering::Release);
    }

    pub fn set_summary(&self, primary_id: Option<u8>) {
        if let Some(id) = primary_id {
            self.primary_id.store(id, Ordering::Release);
        }
    }

    pub fn set_local_ip(&self, idx: usize, ip: std::net::IpAddr) {
        if idx >= MAX_PATHS {
            return;
        }
        let raw = match ip {
            std::net::IpAddr::V4(v4) => u32::from(v4),
            std::net::IpAddr::V6(_) => 0,
        };
        self.paths[idx].local_ipv4.store(raw, Ordering::Release);
    }

    fn has_local_ipv4(&self, ip: Ipv4Addr) -> bool {
        let raw = u32::from(ip);
        raw != 0
            && (0..self.count())
                .any(|idx| self.paths[idx].local_ipv4.load(Ordering::Acquire) == raw)
    }

    fn count(&self) -> usize {
        usize::from(self.count.load(Ordering::Acquire)).min(MAX_PATHS)
    }

    fn snapshot(&self, idx: usize) -> PathSnapshot {
        let slot = &self.paths[idx];
        PathSnapshot {
            state: slot.state.load(Ordering::Acquire),
            payload_mtu: slot.payload_mtu.load(Ordering::Acquire),
            srtt_us: slot.srtt_us.load(Ordering::Acquire),
            latency_cost_us: slot.latency_cost_us.load(Ordering::Acquire),
            tx_depth: slot.tx_depth.load(Ordering::Acquire),
            is_stream: slot.is_stream.load(Ordering::Acquire),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct OriginTcpInfoStats {
    pub sampled_sockets: u64,
    pub max_cwnd: u32,
    pub avg_rtt_us: u64,
    pub total_retrans: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SplitTcpStats {
    pub enabled: bool,
    pub active_streams: usize,
    pub total_streams: u64,
    pub bittorrent_streams: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub chunks_tx: u64,
    pub chunks_rx: u64,
    pub retransmits: u64,
    pub backup_acks: u64,
    pub path_migrations: u64,
    pub window_probes: u64,
    pub window_resumes: u64,
    pub blocked_streams: usize,
    pub buffered_bytes: usize,
    pub peak_buffered_bytes: usize,
    pub buffer_limit_bytes: usize,
    pub buffer_pressure_events: u64,
    pub per_path_tx_bytes: [u64; MAX_PATHS],
    pub origin_tcp_info: OriginTcpInfoStats,
}

struct Counters {
    total_streams: u64,
    bittorrent_streams: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    chunks_tx: u64,
    chunks_rx: u64,
    retransmits: u64,
    backup_acks: u64,
    path_migrations: u64,
    window_probes: u64,
    window_resumes: u64,
    per_path_tx_bytes: [u64; MAX_PATHS],
    origin_samples: u64,
    origin_max_cwnd: u32,
    origin_rtt_sum_us: u64,
    origin_total_retrans: u64,
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            total_streams: 0,
            bittorrent_streams: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            chunks_tx: 0,
            chunks_rx: 0,
            retransmits: 0,
            backup_acks: 0,
            path_migrations: 0,
            window_probes: 0,
            window_resumes: 0,
            per_path_tx_bytes: [0; MAX_PATHS],
            origin_samples: 0,
            origin_max_cwnd: 0,
            origin_rtt_sum_us: 0,
            origin_total_retrans: 0,
        }
    }
}

pub struct SplitTcpWorker {
    stats: Arc<Mutex<SplitTcpStats>>,
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl SplitTcpWorker {
    pub fn start(
        cfg: &Config,
        split_cfg: &SplitTcpConfig,
        shared_paths: Arc<SharedPathTable>,
        routing: Option<Arc<crate::routing::Policy>>,
    ) -> io::Result<(Self, RingEndpoint)> {
        let wake = Arc::new(NotifyWaker::new());
        let (engine_ring, peer_ring) =
            RingBridge::new(RING_CAPACITY, RING_MAX_BYTES, wake.clone())?;
        let stats = Arc::new(Mutex::new(SplitTcpStats {
            enabled: true,
            ..Default::default()
        }));

        let listener_opt = if cfg.role == Role::Client {
            let addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), split_cfg.listen_port);
            let sock = std::net::TcpListener::bind(addr)?;
            sock.set_nonblocking(true)?;
            Some(sock)
        } else {
            None
        };

        let egress_info = match &cfg.gateway {
            Some(GatewayConfig::Server {
                egress_interface,
                egress_source_ip,
                ..
            }) => {
                let idx =
                    resolve_named_ifindex(egress_interface, Some((*egress_source_ip).into()))?;
                Some((egress_interface.clone(), *egress_source_ip, idx))
            }
            _ => None,
        };

        for (i, p) in cfg.paths.iter().enumerate() {
            shared_paths.set_local_ip(i, p.local.ip());
        }

        let (stop, cancelled) = oneshot::channel();
        let routing = routing
            .map(|policy| Ok::<_, io::Error>((policy, crate::proxy::Egress::new(cfg)?)))
            .transpose()?;
        let cfg_clone = clone_runtime_config(cfg, Some(shared_paths.clone()));
        let split_clone = split_cfg.clone();
        let paths_clone = shared_paths.clone();
        let stats_clone = stats.clone();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        let join = thread::Builder::new()
            .name("perekat-split-tcp".into())
            .spawn(move || {
                let local = LocalSet::new();
                runtime.block_on(local.run_until(async move {
                    run_local(
                        cfg_clone,
                        split_clone,
                        listener_opt,
                        routing,
                        egress_info,
                        peer_ring,
                        wake,
                        paths_clone,
                        stats_clone,
                        cancelled,
                    )
                    .await;
                }));
            })?;

        Ok((
            Self {
                stats,
                stop: Some(stop),
                join: Some(join),
            },
            engine_ring,
        ))
    }

    pub fn stats(&self) -> SplitTcpStats {
        self.stats.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Drop for SplitTcpWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn clone_runtime_config(cfg: &Config, live_paths: Option<Arc<SharedPathTable>>) -> RuntimeAcl {
    let mut path_ips = Vec::new();
    for p in &cfg.paths {
        if live_paths.is_none() {
            if let std::net::IpAddr::V4(ip) = p.local.ip() {
                path_ips.push(ip);
            }
        }
        if let Some(peer) = p.peer {
            if let std::net::IpAddr::V4(ip) = peer.ip() {
                path_ips.push(ip);
            }
        }
    }
    if let Some(b) = &cfg.failover {
        for peer in &b.peers {
            if let std::net::IpAddr::V4(ip) = peer.ip() {
                path_ips.push(ip);
            }
        }
    }
    RuntimeAcl {
        role: cfg.role,
        tun_local: cfg.tun.local,
        tun_peer: cfg.tun.peer,
        gateway: cfg.gateway.clone(),
        path_ips,
        live_paths,
    }
}

#[derive(Clone)]
struct RuntimeAcl {
    role: Role,
    tun_local: Ipv4Addr,
    tun_peer: Ipv4Addr,
    gateway: Option<GatewayConfig>,
    path_ips: Vec<Ipv4Addr>,
    live_paths: Option<Arc<SharedPathTable>>,
}

impl RuntimeAcl {
    fn bittorrent_interface(&self) -> Option<&str> {
        self.gateway
            .as_ref()?
            .bittorrent()
            .map(|config| config.interface.as_str())
    }

    fn allowed_service_ip(&self, service: Ipv4Addr) -> bool {
        if let Some(GatewayConfig::Server {
            egress_source_ip, ..
        }) = &self.gateway
        {
            if *egress_source_ip == service {
                return false;
            }
        }
        let o = service.octets();
        if service.is_private()
            || service.is_loopback()
            || service.is_link_local()
            || o[0] == 0
            || o[0] >= 224
            || o[0] == 100 && (64..128).contains(&o[1])
            || o[0] == 198 && (o[1] == 18 || o[1] == 19)
            || service == self.tun_local
            || service == self.tun_peer
        {
            return false;
        }
        !self.path_ips.contains(&service)
            && !self
                .live_paths
                .as_ref()
                .is_some_and(|t| t.has_local_ipv4(service))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SchedulerMode {
    Auto,
    Stripe,
    PerFlow,
}

impl SchedulerMode {
    fn parse(s: &str) -> Self {
        match s {
            "stripe" => Self::Stripe,
            "per_flow" => Self::PerFlow,
            _ => Self::Auto,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamState {
    Opening,
    // The client has a small initial window while we classify and dial.
    AwaitingOrigin,
    Established,
    Reset,
}

struct SentChunk {
    offset: u64,
    end: u64,
    tx_seq: u32,
    path_id: u8,
    data: Bytes,
    is_fin: bool,
    sent_at: Instant,
    retransmits: u8,
    sacked: bool,
    avoid_path: bool,
    inflight: Option<(u8, usize)>,
}

struct WindowProbe {
    next: Instant,
    interval: Duration,
    sent: bool,
}

#[derive(Clone, Copy)]
struct ClosedStream {
    id: u32,
    at: Instant,
    reset: bool,
    received_fin: Option<u64>,
}

#[derive(Clone, Copy)]
struct UnknownResetRecord {
    id: u32,
    at: Instant,
    attempts: u8,
}

struct StreamEntry {
    id: u32,
    tcp: Option<Rc<TcpStream>>,
    state: StreamState,
    dst: Option<(Ipv4Addr, u16)>,
    preferred_path: Option<u8>,
    init_rwnd: u32,
    open_attempts: u8,
    next_open_retry: Instant,
    created_at: Instant,
    last_activity: Instant,
    pending_tx: Vec<u8>,
    pending_tx_off: usize,
    tx_next_offset: u64,
    tx_fin_queued: bool,
    tx_fin_sent: bool,
    tx_fin_acked: bool,
    fin_retries: u8,
    fin_next_retry: Option<Instant>,
    peer_cum_offset: u64,
    peer_wl_cum: u64,
    peer_wl_sacked: u64,
    peer_rwnd: u32,
    last_acked_byte: u8,
    window_probe: Option<WindowProbe>,
    last_advertised_rwnd: u32,
    window_open_retries: u8,
    unacked: BTreeMap<u64, SentChunk>,
    tx_seq_index: BTreeMap<(u8, u32), u64>,
    largest_acked_tx_seq: [u32; MAX_PATHS],
    largest_acked_sent_at: [Option<Instant>; MAX_PATHS],
    last_tcp_retrans: u32,
    reorder: BTreeMap<u64, Bytes>,
    rx_next_offset: u64,
    rx_ready: VecDeque<Bytes>,
    rx_ready_off: usize,
    rx_buffered_bytes: usize,
    rx_prefix_seen: bool,
    rx_fin_offset: Option<u64>,
    rx_fin_delivered: bool,
    unacked_rx_pkts: u32,
    rx_delivered_since_ack: u32,
    last_rx_at: Option<Instant>,
    last_rx_path: u8,
    last_rx_tx_seq: u32,
    last_ack_at: Instant,
    backup_ack: Option<(Instant, u8)>,
    backup_offset: u64,
    ack_due: bool,
    tx_space_notify: Rc<Notify>,
    rx_write_notify: Rc<Notify>,
    reset_notify: Rc<Notify>,
}

impl StreamEntry {
    fn can_retry_open(&self, now: Instant) -> bool {
        // Leave the origin its full dial budget inside our opening deadline.
        self.state == StreamState::Opening
            && now.saturating_duration_since(self.created_at) < OPENING_TIMEOUT - CONNECT_TIMEOUT
    }

    fn new(
        id: u32,
        tcp: Option<Rc<TcpStream>>,
        state: StreamState,
        dst: Option<(Ipv4Addr, u16)>,
        init_rwnd: u32,
        peer_rwnd: u32,
        now: Instant,
    ) -> Self {
        Self {
            id,
            tcp,
            state,
            dst,
            preferred_path: None,
            init_rwnd,
            open_attempts: 0,
            next_open_retry: now,
            created_at: now,
            last_activity: now,
            pending_tx: Vec::new(),
            pending_tx_off: 0,
            tx_next_offset: 0,
            tx_fin_queued: false,
            tx_fin_sent: false,
            tx_fin_acked: false,
            fin_retries: 0,
            fin_next_retry: None,
            peer_cum_offset: 0,
            peer_wl_cum: 0,
            peer_wl_sacked: 0,
            peer_rwnd,
            last_acked_byte: 0,
            window_probe: None,
            last_advertised_rwnd: init_rwnd,
            window_open_retries: 0,
            unacked: BTreeMap::new(),
            tx_seq_index: BTreeMap::new(),
            largest_acked_tx_seq: [0; MAX_PATHS],
            largest_acked_sent_at: [None; MAX_PATHS],
            last_tcp_retrans: 0,
            reorder: BTreeMap::new(),
            rx_next_offset: 0,
            rx_ready: VecDeque::new(),
            rx_ready_off: 0,
            rx_buffered_bytes: 0,
            rx_prefix_seen: false,
            rx_fin_offset: None,
            rx_fin_delivered: false,
            unacked_rx_pkts: 0,
            rx_delivered_since_ack: 0,
            last_rx_at: None,
            last_rx_path: 0,
            last_rx_tx_seq: 0,
            last_ack_at: now,
            backup_ack: None,
            backup_offset: 0,
            ack_due: false,
            tx_space_notify: Rc::new(Notify::new()),
            rx_write_notify: Rc::new(Notify::new()),
            reset_notify: Rc::new(Notify::new()),
        }
    }

    fn record_acked_meta(&mut self, path_id: u8, tx_seq: u32, sent_at: Instant) {
        let pid = usize::from(path_id);
        if pid >= MAX_PATHS {
            return;
        }
        let prev = self.largest_acked_tx_seq[pid];
        if prev == 0 || tx_seq.wrapping_sub(prev) < 0x8000_0000 {
            self.largest_acked_tx_seq[pid] = tx_seq;
        }
        if self.largest_acked_sent_at[pid].is_none_or(|p| sent_at > p) {
            self.largest_acked_sent_at[pid] = Some(sent_at);
        }
    }

    fn pending_tx_len(&self) -> usize {
        self.pending_tx.len().saturating_sub(self.pending_tx_off)
    }

    fn compact_pending_tx(&mut self) {
        if self.pending_tx_off == 0 {
            return;
        }
        if self.pending_tx_off >= self.pending_tx.len() {
            self.pending_tx.clear();
            self.pending_tx_off = 0;
        } else if self.pending_tx_off >= 256 * 1024 {
            let rem = self.pending_tx.len() - self.pending_tx_off;
            self.pending_tx.copy_within(self.pending_tx_off.., 0);
            self.pending_tx.truncate(rem);
            self.pending_tx_off = 0;
        }
        if self.pending_tx.capacity() > 4 * 1024 * 1024 && self.pending_tx.len() <= 1024 * 1024 {
            self.pending_tx.shrink_to(2 * 1024 * 1024);
        }
    }

    fn inflight_tx_len(&self) -> u64 {
        self.tx_next_offset.saturating_sub(self.peer_cum_offset)
    }

    fn needs_tx_send(&self) -> bool {
        self.state == StreamState::Established
            && (self.pending_tx_len() > 0 || (self.tx_fin_queued && !self.tx_fin_sent))
    }

    fn needs_window_probe(&self) -> bool {
        self.state == StreamState::Established
            && self.peer_rwnd == 0
            && self.tx_next_offset != 0
            && (self.pending_tx_len() > 0 || !self.unacked.is_empty())
    }

    fn is_rx_active(&self, now: Instant) -> bool {
        self.state != StreamState::Reset
            && self.rx_fin_offset.is_none()
            && (self.rx_buffered_bytes > 0
                || !self.reorder.is_empty()
                || self.unacked_rx_pkts > 0
                || self.ack_due
                || self
                    .last_rx_at
                    .is_some_and(|at| now.saturating_duration_since(at) < RX_ACTIVE_WINDOW)
                || (self.rx_next_offset == 0
                    && now.saturating_duration_since(self.created_at) < RX_ACTIVE_WINDOW))
    }

    fn is_done(&self) -> bool {
        self.state == StreamState::Reset
            || (self.tx_fin_sent
                && self.tx_fin_acked
                && self.unacked.is_empty()
                && self.rx_fin_delivered)
    }
}

struct MuxCore {
    acl: RuntimeAcl,
    split_cfg: SplitTcpConfig,
    scheduler: SchedulerMode,
    egress_source: Option<(Ipv4Addr, u32)>,
    bridge: PeerRingEndpoint,
    shared_paths: Arc<SharedPathTable>,
    ccs: [PathCc; MAX_PATHS],
    next_tx_seq: u32,
    next_stream_id: u32,
    stripe_rr: usize,
    pool: buffer::Pool,
    read_scratch: Vec<u8>,
    observed_reset_epoch: u64,
    pool_cut: [Option<Instant>; MAX_PATHS],
    local_boot_epoch: u64,
    peer_boot_epoch: Option<u64>,
    session_reset_acked: bool,
    session_reset_retries: u8,
    next_session_reset_at: Instant,
    streams: HashMap<u32, Rc<RefCell<StreamEntry>>>,
    closed: Vec<Option<ClosedStream>>,
    unknown_resets: Vec<Option<UnknownResetRecord>>,
    tx_queue: VecDeque<u32>,
    ctrl_out: VecDeque<(u8, Vec<u8>)>,
    tx_wake: Rc<Notify>,
    stats_out: Arc<Mutex<SplitTcpStats>>,
    counters: Counters,
}

impl MuxCore {
    fn reset_all_streams(&mut self) {
        self.closed.clear();
        self.unknown_resets.clear();
        self.ctrl_out.clear();
        let entries: Vec<Rc<RefCell<StreamEntry>>> = self.streams.drain().map(|(_, v)| v).collect();
        self.tx_queue.clear();
        for rc in entries {
            let mut st = rc.borrow_mut();
            st.state = StreamState::Reset;
            for c in st.unacked.values_mut() {
                if let Some((pid, bytes)) = c.inflight.take() {
                    self.ccs[usize::from(pid)].release_inflight(bytes);
                }
                self.pool.release(c.data.len(), 0);
            }
            st.unacked.clear();
            self.pool.release(st.pending_tx_len(), st.rx_buffered_bytes);
            st.pending_tx.clear();
            st.pending_tx_off = 0;
            st.rx_ready.clear();
            st.rx_ready_off = 0;
            st.reorder.clear();
            st.rx_buffered_bytes = 0;
            st.tcp.take();
            st.tx_space_notify.notify_one();
            st.rx_write_notify.notify_one();
            st.reset_notify.notify_waiters();
        }
    }

    fn abort_and_remove_stream(&mut self, stream_id: u32) {
        if let Some(rc) = self.streams.remove(&stream_id) {
            let mut st = rc.borrow_mut();
            st.state = StreamState::Reset;
            for c in st.unacked.values_mut() {
                if let Some((pid, bytes)) = c.inflight.take() {
                    self.ccs[usize::from(pid)].release_inflight(bytes);
                }
                self.pool.release(c.data.len(), 0);
            }
            st.unacked.clear();
            self.pool.release(st.pending_tx_len(), st.rx_buffered_bytes);
            st.pending_tx.clear();
            st.pending_tx_off = 0;
            st.rx_ready.clear();
            st.rx_ready_off = 0;
            st.reorder.clear();
            st.rx_buffered_bytes = 0;
            st.tcp.take();
            st.tx_space_notify.notify_one();
            st.rx_write_notify.notify_one();
            st.reset_notify.notify_waiters();
        }
    }

    fn sync_session_epoch(&mut self, now: Instant) {
        let current = self.shared_paths.session_reset_epoch();
        if current != self.observed_reset_epoch {
            self.observed_reset_epoch = current;
            self.reset_all_streams();
            if self.acl.role == Role::Client {
                if current > 1 {
                    self.local_boot_epoch = self.local_boot_epoch.wrapping_add(1).max(1);
                    self.ccs = std::array::from_fn(|_| PathCc::new());
                    self.pool_cut = [None; MAX_PATHS];
                }
                self.session_reset_acked = false;
                self.session_reset_retries = 0;
                self.next_session_reset_at = now;
            }
        }
    }

    fn queue_ctrl(&mut self, path_id: u8, bytes: Vec<u8>) {
        self.ctrl_out.push_back((path_id, bytes));
        self.tx_wake.notify_one();
    }

    fn send_open_ok(&mut self, stream_id: u32, rwnd: u32) {
        let mut buf = [0u8; 16];
        if let Some(n) = encode_open_ok(&mut buf, stream_id, rwnd) {
            self.queue_ctrl(self.best_control_path(), buf[..n].to_vec());
        }
    }

    fn best_control_path(&self) -> u8 {
        let count = self.shared_paths.count();
        let primary = self.shared_paths.primary_id.load(Ordering::Acquire);
        if usize::from(primary) < count
            && self.shared_paths.snapshot(usize::from(primary)).state == 2
        {
            return primary;
        }
        let mut best: Option<((u8, bool, u32, u32), u8)> = None;
        for id in 0..count {
            let s = self.shared_paths.snapshot(id);
            if s.state == 0 {
                continue;
            }
            let key = (
                if s.state == 2 { 0 } else { 1 },
                s.is_stream,
                s.tx_depth / 16,
                s.srtt_us,
            );
            if best.is_none_or(|(b, _)| key < b) {
                best = Some((key, id as u8));
            }
        }
        best.map_or(primary.min(count.saturating_sub(1) as u8), |(_, id)| id)
    }

    fn best_control_path_with_hint(&self, attempt: u8) -> u8 {
        let primary = self.best_control_path();
        if attempt == 0 {
            return primary;
        }
        let count = self.shared_paths.count();
        let mut healthy = [0u8; MAX_PATHS];
        let mut n = 0usize;
        for id in 0..count {
            if self.shared_paths.snapshot(id).state == 2 {
                healthy[n] = id as u8;
                n += 1;
            }
        }
        if n <= 1 {
            return primary;
        }
        let start = healthy[..n]
            .iter()
            .position(|&id| id == primary)
            .unwrap_or(0);
        healthy[(start + usize::from(attempt)) % n]
    }

    fn maybe_send_unknown_reset(&mut self, stream_id: u32, reason: u8, now: Instant) {
        if self.ctrl_out.len() >= 1024 {
            return;
        }
        if self.unknown_resets.is_empty() {
            self.unknown_resets.resize(UNKNOWN_RESET_SLOTS, None);
        }
        let slot = &mut self.unknown_resets[stream_id as usize % UNKNOWN_RESET_SLOTS];
        let attempts = match *slot {
            Some(prev) if prev.id == stream_id => {
                if now.saturating_duration_since(prev.at) < UNKNOWN_RESET_COOLDOWN {
                    return;
                }
                prev.attempts.saturating_add(1)
            }
            _ => 0,
        };
        *slot = Some(UnknownResetRecord {
            id: stream_id,
            at: now,
            attempts,
        });
        let mut buf = [0u8; 16];
        if let Some(n) = encode_reset(&mut buf, stream_id, reason) {
            let path = self.best_control_path_with_hint(attempts);
            self.queue_ctrl(path, buf[..n].to_vec());
        }
    }

    fn alloc_tx_seq(&mut self) -> u32 {
        self.next_tx_seq = self.next_tx_seq.wrapping_add(1).max(1);
        self.next_tx_seq
    }

    fn alloc_stream_id(&mut self) -> u32 {
        loop {
            self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);
            if !self.streams.contains_key(&self.next_stream_id) {
                return self.next_stream_id;
            }
        }
    }

    fn send_frame(&mut self, path_id: u8, bytes: &[u8]) -> bool {
        // The low byte selects the path. Queued frames from an old
        // session must never be sealed for the next VPS.
        let tag = (self.observed_reset_epoch.saturating_sub(1) << 8) | u64::from(path_id);
        if self.bridge.send(tag, bytes).is_ok() {
            if usize::from(path_id) < MAX_PATHS {
                self.counters.per_path_tx_bytes[usize::from(path_id)] += bytes.len() as u64;
            }
            true
        } else {
            false
        }
    }

    fn pick_data_path(
        &mut self,
        preferred: &mut Option<u8>,
        payload_need: usize,
        avoid_path: Option<u8>,
        is_retx: bool,
        now: Instant,
    ) -> Option<(u8, usize)> {
        self.pick_class_path(preferred, payload_need, avoid_path, is_retx, now, None)
    }

    fn pick_class_path(
        &mut self,
        preferred: &mut Option<u8>,
        payload_need: usize,
        avoid_path: Option<u8>,
        is_retx: bool,
        now: Instant,
        wan: Option<u8>,
    ) -> Option<(u8, usize)> {
        let count = self.shared_paths.count();
        let min_chunk = payload_need.min(64).max(1);
        let auto = self.scheduler == SchedulerMode::Auto;
        let has_healthy_dgram = !auto
            && (0..count).any(|i| {
                avoid_path != Some(i as u8) && {
                    let s = self.shared_paths.snapshot(i);
                    s.state == 2 && !s.is_stream && usize::from(s.payload_mtu) >= min_chunk
                }
            });

        let cc_ready = |ccs: &mut [PathCc; MAX_PATHS], id: usize, snap: PathSnapshot| -> bool {
            if snap.is_stream {
                let ready =
                    is_retx || (snap.tx_depth < 128 && ccs[id].inflight_bytes() < 8 * 1024 * 1024);
                if !auto || !ready {
                    return ready;
                }
            }
            let est = payload_need.min(usize::from(snap.payload_mtu)) + MP_DATA_HDR;
            if is_retx {
                ccs[id].can_send_retx(est, now)
            } else {
                ccs[id].can_send(est, now)
            }
        };

        if let Some(path) = wan.filter(|&id| Some(id) != avoid_path && usize::from(id) < count) {
            let id = usize::from(path);
            let snap = self.shared_paths.snapshot(id);
            if snap.state == 2 && usize::from(snap.payload_mtu) >= min_chunk {
                // A full congestion window is backpressure, not a WAN failure.
                if snap.tx_depth >= 192 || !cc_ready(&mut self.ccs, id, snap) {
                    return None;
                }
                *preferred = Some(path);
                return Some((path, usize::from(snap.payload_mtu)));
            }
        }
        if self.scheduler == SchedulerMode::PerFlow && avoid_path.is_none() {
            if let Some(pref_id) = *preferred {
                let pid = usize::from(pref_id);
                if pid < count {
                    let snap = self.shared_paths.snapshot(pid);
                    let keep_stream_ok = !(has_healthy_dgram && snap.is_stream);
                    if snap.state == 2
                        && keep_stream_ok
                        && usize::from(snap.payload_mtu) >= min_chunk
                        && snap.tx_depth < 192
                    {
                        if cc_ready(&mut self.ccs, pid, snap) {
                            return Some((pref_id, usize::from(snap.payload_mtu)));
                        }
                        return None;
                    }
                }
            }
        }

        let mut best_rank: Option<((u8, u64, usize, u32, u32), u8, usize)> = None;
        let mut best_ready = false;
        let mut eligible_list = [0u8; MAX_PATHS];
        let mut eligible_n = 0usize;

        for id in 0..count {
            let snap = self.shared_paths.snapshot(id);
            if snap.state == 0 || usize::from(snap.payload_mtu) < min_chunk || snap.tx_depth >= 192
            {
                continue;
            }
            // A full congestion window on a working path is not a reason to
            // schedule new bytes on a path that has lost its delivery proofs.
            if snap.state == 1 && self.any_healthy_path() {
                continue;
            }
            if avoid_path == Some(id as u8) {
                continue;
            }
            if has_healthy_dgram && snap.is_stream {
                continue;
            }
            let ready = cc_ready(&mut self.ccs, id, snap);
            if !ready {
                let est = payload_need.min(usize::from(snap.payload_mtu)) + MP_DATA_HDR;
                // A short pacer wait is cheaper than reordering a stream across carriers.
                // A full window or backed-up carrier must yield to a ready alternative.
                let can_wait = auto
                    && !is_retx
                    && *preferred == Some(id as u8)
                    && snap.state == 2
                    && snap.tx_depth < 128
                    && self.ccs[id].inflight_bytes() + est <= self.ccs[id].cwnd_bytes()
                    && self.ccs[id].next_send_delay(est, now) <= Duration::from_millis(2);
                if !can_wait {
                    continue;
                }
            }
            eligible_list[eligible_n] = id as u8;
            eligible_n += 1;

            let rank = match self.scheduler {
                SchedulerMode::Auto => {
                    let queued = u64::from(snap.tx_depth) * u64::from(snap.payload_mtu);
                    // For a timeout or path cut the receiver is already blocked.
                    // Prefer a lightly queued reliable repair on close scores.
                    // Fresh data still pays the outer TCP head-of-line penalty.
                    let repair = is_retx && avoid_path.is_some();
                    let ordered = (snap.srtt_us / 2).min(25_000);
                    let latency = u64::from(match (snap.is_stream, repair) {
                        (true, false) => snap.latency_cost_us.saturating_add(ordered),
                        (true, true) if snap.tx_depth < 32 => snap
                            .latency_cost_us
                            .saturating_sub((snap.srtt_us / 8).min(ordered)),
                        _ => snap.latency_cost_us,
                    });
                    let cost = self.ccs[id].delivery_cost_us(latency, queued, now);
                    // Keep affinity for close scores, but reconsider even a reachable path.
                    let cost = if !repair && *preferred == Some(id as u8) {
                        cost - cost / 8
                    } else {
                        cost
                    };
                    (u8::from(snap.state != 2), cost, 0, 0, snap.srtt_us)
                }
                SchedulerMode::PerFlow => (
                    if snap.state == 2 { 0 } else { 1 },
                    u64::from(snap.is_stream),
                    self.ccs[id].inflight_bytes() / 131_072,
                    snap.tx_depth / 12,
                    snap.srtt_us,
                ),
                SchedulerMode::Stripe => (
                    if snap.state == 2 { 0 } else { 1 },
                    u64::from(snap.is_stream),
                    self.ccs[id].inflight_bytes() / usize::from(snap.payload_mtu.max(512)),
                    snap.tx_depth / 4,
                    snap.srtt_us,
                ),
            };
            if best_rank.is_none_or(|(b, _, _)| rank < b) {
                best_rank = Some((rank, id as u8, usize::from(snap.payload_mtu)));
                best_ready = ready;
            }
        }

        if let Some((_, chosen, mtu)) = best_rank {
            if !best_ready {
                return None;
            }
            if self.scheduler == SchedulerMode::Stripe && eligible_n > 1 {
                // Break ties in round-robin across equally uncrowded eligible healthy paths.
                let healthy: Vec<(u8, u16)> = eligible_list[..eligible_n]
                    .iter()
                    .copied()
                    .filter_map(|id| {
                        let s = self.shared_paths.snapshot(usize::from(id));
                        (s.state == 2).then_some((id, s.payload_mtu))
                    })
                    .collect();
                if healthy.len() > 1 {
                    let chosen_s = self.shared_paths.snapshot(usize::from(chosen));
                    if chosen_s.state == 2 {
                        let idx = self.stripe_rr % healthy.len();
                        self.stripe_rr = self.stripe_rr.wrapping_add(1);
                        let (rr_id, rr_mtu) = healthy[idx];
                        *preferred = Some(rr_id);
                        return Some((rr_id, usize::from(rr_mtu)));
                    }
                }
            }
            *preferred = Some(chosen);
            return Some((chosen, mtu));
        }

        // If `avoid_path` excluded the only remaining working path, retry without exclusion.
        if avoid_path.is_some() {
            return self.pick_data_path(preferred, payload_need, None, is_retx, now);
        }
        None
    }

    fn flush_ctrl(&mut self) {
        let mut guard = self.ctrl_out.len();
        while guard > 0 {
            guard -= 1;
            let Some((hint_path, bytes)) = self.ctrl_out.pop_front() else {
                break;
            };
            let path = if self.shared_paths.snapshot(usize::from(hint_path)).state == 2 {
                hint_path
            } else {
                self.best_control_path()
            };
            if !self.send_frame(path, &bytes) {
                self.ctrl_out.push_front((path, bytes));
                break;
            }
        }
    }

    fn next_rto_for_path(&self, path_id: u8) -> Duration {
        let snap = self.shared_paths.snapshot(usize::from(path_id));
        let srtt = self.ccs[usize::from(path_id)]
            .srtt()
            .max(Duration::from_micros(u64::from(snap.srtt_us.max(10_000))));
        if snap.is_stream {
            (srtt.saturating_mul(6)).max(Duration::from_millis(400))
        } else {
            (srtt.saturating_mul(2) + Duration::from_millis(35))
                .clamp(Duration::from_millis(80), Duration::from_millis(450))
        }
    }

    fn chunk_rto(&self, path_id: u8, retransmits: u8) -> Duration {
        let base = self.next_rto_for_path(path_id);
        if retransmits == 0 {
            return base;
        }
        base.saturating_mul(1u32 << retransmits.min(6))
            .min(MAX_CHUNK_RTO)
    }

    fn any_healthy_path(&self) -> bool {
        let n = self.shared_paths.count();
        (0..n).any(|i| self.shared_paths.snapshot(i).state == 2)
    }

    fn any_routable_path(&self) -> bool {
        let n = self.shared_paths.count();
        (0..n).any(|i| self.shared_paths.snapshot(i).state >= 1)
    }

    fn drive_retransmissions(&mut self, now: Instant) {
        let has_state2 = self.any_healthy_path();
        let has_routable = self.any_routable_path();
        if !has_routable {
            return;
        }
        // A TLS member can stop delivering without changing the pool's
        // generation. Repair outstanding offsets once, without resetting
        // the stream or waiting for the ordinary path RTO.
        if self.shared_paths.pool_repairs.load(Ordering::Acquire) != 0 {
            let mask = self.shared_paths.pool_repairs.swap(0, Ordering::AcqRel);
            for (id, cut) in self.pool_cut.iter_mut().enumerate() {
                if mask & (1 << id) != 0 {
                    *cut = Some(now);
                }
            }
        }
        if self.acl.role == Role::Client
            && !self.session_reset_acked
            && self.session_reset_retries < MAX_SESSION_RESET_RETRIES
            && now >= self.next_session_reset_at
        {
            let mut reset_buf = [0u8; 16];
            if let Some(n) = encode_session_reset(&mut reset_buf, self.local_boot_epoch) {
                let p = self.best_control_path();
                if self.send_frame(p, &reset_buf[..n]) {
                    self.session_reset_retries = self.session_reset_retries.saturating_add(1);
                    self.next_session_reset_at = now + SESSION_RESET_RETRY_INTERVAL;
                }
            }
        }
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        let mut wire_buf = [0u8; MAX_RECORD_MTU as usize];
        let mut retx_more_any = false;
        for id in ids {
            let Some(entry_rc) = self.streams.get(&id).cloned() else {
                continue;
            };
            let mut to_retransmit = VecDeque::new();
            let mut rto_exhausted = false;
            let head_stalled;
            {
                let mut st = entry_rc.borrow_mut();
                if st.state == StreamState::Opening {
                    if self.acl.role == Role::Client
                        && now >= st.next_open_retry
                        && st.can_retry_open(now)
                    {
                        if let Some((ip, port)) = st.dst {
                            if let Some(n) =
                                encode_open(&mut wire_buf, st.id, ip, port, st.init_rwnd)
                            {
                                let p = self.best_control_path();
                                if self.send_frame(p, &wire_buf[..n]) {
                                    st.open_attempts += 1;
                                    st.next_open_retry = now
                                        + if st.open_attempts < FAST_OPEN_ATTEMPTS {
                                            OPEN_RETRY_INTERVAL
                                        } else {
                                            OPEN_BACKOFF
                                        };
                                }
                            }
                        }
                    }
                    continue;
                }
                if st.state != StreamState::Established {
                    continue;
                }
                if st.needs_window_probe() {
                    // Release cwnd for any flight stranded past RTO while the
                    // window remains closed, without disturbing fresh sends.
                    for chunk in st.unacked.values_mut() {
                        if chunk.inflight.is_some()
                            && now.saturating_duration_since(chunk.sent_at)
                                >= self.next_rto_for_path(chunk.path_id)
                        {
                            if let Some((pid, bytes)) = chunk.inflight.take() {
                                self.ccs[usize::from(pid)].release_inflight(bytes);
                            }
                            chunk.avoid_path = false;
                        }
                    }
                    // Pending bytes may have been sent against a larger
                    // window. Wait for credit rather than repeatedly charging
                    // the path for data the receiver cannot currently store.
                    self.probe_window(&mut st, now);
                    continue;
                }
                if let Some(fin_due) = st.fin_next_retry {
                    if now >= fin_due && st.tx_fin_sent && !st.tx_fin_acked && st.unacked.is_empty()
                    {
                        // Ring admission is not proof of delivery. Keep
                        // retrying until a peer ACK or the half-close timeout.
                        if let Some(n) = encode_fin(&mut wire_buf, st.id, st.tx_next_offset) {
                            let p = self.best_control_path();
                            if self.send_frame(p, &wire_buf[..n]) {
                                st.fin_retries = st.fin_retries.saturating_add(1);
                                let wait = if st.fin_retries < FIN_FAST_RETRIES {
                                    Duration::from_millis(80)
                                } else {
                                    FIN_BACKOFF
                                };
                                st.fin_next_retry = Some(now + wait);
                            }
                        }
                    }
                }

                // RFC 9002 O(N) loss detection per path + path-cut/RTO checks.
                let seq_gt = |a: u32, b: u32| a != b && a.wrapping_sub(b) < 0x8000_0000;
                let mut top3: [[Option<u32>; 3]; MAX_PATHS] = [[None; 3]; MAX_PATHS];
                for chunk in st.unacked.values().filter(|c| c.sacked) {
                    let pid = usize::from(chunk.path_id);
                    if pid >= MAX_PATHS {
                        continue;
                    }
                    let s = chunk.tx_seq;
                    let t = &mut top3[pid];
                    if t[0].is_none_or(|x| seq_gt(s, x)) {
                        t[2] = t[1];
                        t[1] = t[0];
                        t[0] = Some(s);
                    } else if t[0] != Some(s) && t[1].is_none_or(|x| seq_gt(s, x)) {
                        t[2] = t[1];
                        t[1] = Some(s);
                    } else if t[0] != Some(s)
                        && t[1] != Some(s)
                        && t[2].is_none_or(|x| seq_gt(s, x))
                    {
                        t[2] = Some(s);
                    }
                }
                let st = &mut *st;
                let cumulative = st.peer_cum_offset;
                let right = cumulative + u64::from(st.peer_rwnd);
                let any_sacked = top3.iter().flatten().any(Option::is_some);
                head_stalled = !any_sacked
                    && st
                        .unacked
                        .values()
                        .find(|c| !c.sacked && c.offset < right)
                        .is_some_and(|c| c.retransmits >= 1);
                let mut active_probes = 0usize;
                let mut pure_rto_probes = 0usize;
                for chunk in st.unacked.values_mut() {
                    if chunk.sacked {
                        continue;
                    }
                    if chunk.offset >= right {
                        // A smaller advertised window can strand a flight.
                        // Retain the data, but do not spend the path's cwnd
                        // indefinitely on another stream's blocked socket.
                        if chunk.inflight.is_some()
                            && now.saturating_duration_since(chunk.sent_at)
                                >= self.chunk_rto(chunk.path_id, chunk.retransmits)
                        {
                            if let Some((pid, bytes)) = chunk.inflight.take() {
                                self.ccs[usize::from(pid)].release_inflight(bytes);
                            }
                        }
                        continue;
                    }
                    // A previously blocked chunk or the remaining part of a
                    // repair split across MTUs has no new flight to time out.
                    if chunk.inflight.is_none() {
                        if head_stalled {
                            if active_probes + pure_rto_probes < RTO_PROBE_LIMIT {
                                pure_rto_probes += 1;
                                to_retransmit.push_back((chunk.offset, chunk.avoid_path, false));
                            }
                        } else {
                            to_retransmit.push_back((chunk.offset, chunk.avoid_path, false));
                        }
                        continue;
                    }
                    let pid = usize::from(chunk.path_id);
                    let snap = self.shared_paths.snapshot(pid);
                    let path_cut = snap.state == 0 || (snap.state == 1 && has_state2);
                    let (sack_thresh, time_thresh) = if !snap.is_stream && pid < MAX_PATHS {
                        let st3 = top3[pid][2].is_some_and(|third| seq_gt(third, chunk.tx_seq));
                        let thresh_dur = (self.ccs[pid].srtt() / 2).max(Duration::from_millis(12));
                        let tt = st.largest_acked_sent_at[pid]
                            .is_some_and(|t| t >= chunk.sent_at + thresh_dur);
                        (st3, tt)
                    } else {
                        (false, false)
                    };
                    let rto = self.chunk_rto(chunk.path_id, chunk.retransmits);
                    let age = now.saturating_duration_since(chunk.sent_at);
                    let timed_out = age >= rto;
                    if timed_out && !path_cut && chunk.retransmits >= MAX_CHUNK_RETRANSMITS {
                        rto_exhausted = true;
                        break;
                    }
                    // Give in-flight records on healthy sibling sockets time to
                    // be ACKed. A successful retry updates sent_at past the cut.
                    let pool_loss = snap.is_stream
                        && self.pool_cut[pid].is_some_and(|cut| chunk.sent_at < cut)
                        && age
                            >= Duration::from_micros(2 * u64::from(snap.srtt_us))
                                .max(Duration::from_millis(75));
                    let loss_detected = sack_thresh || time_thresh || timed_out || pool_loss;
                    // A carrier can keep delivering probes while one TLS
                    // record blocks the contiguous prefix. Only repair the
                    // first read chunk, with later selective ACK evidence
                    // on another healthy carrier. Never infer loss from idle.
                    let prefix_gap = snap.is_stream
                        && !loss_detected
                        && !path_cut
                        && chunk.offset < cumulative.saturating_add(TCP_READ_CHUNK as u64)
                        && age
                            >= Duration::from_micros(2 * u64::from(snap.srtt_us))
                                .max(Duration::from_millis(200))
                        && top3.iter().enumerate().any(|(i, seq)| {
                            i != pid
                                && seq[2].is_some_and(|s| seq_gt(s, chunk.tx_seq))
                                && self.shared_paths.snapshot(i).state == 2
                        });
                    if path_cut || loss_detected || prefix_gap {
                        let pure_timeout =
                            timed_out && !path_cut && !sack_thresh && !time_thresh && !pool_loss && !prefix_gap;
                        if head_stalled && pure_timeout {
                            if active_probes + pure_rto_probes >= RTO_PROBE_LIMIT {
                                // Free stranded inflight so other streams on
                                // this path are not blocked while we probe only
                                // the head of this stalled stream.
                                if let Some((lpid, bytes)) = chunk.inflight.take() {
                                    self.ccs[usize::from(lpid)].on_loss(bytes, now);
                                }
                                continue;
                            }
                            pure_rto_probes += 1;
                        }
                        let needs_healthy_alternate =
                            prefix_gap || (snap.state == 1 && !loss_detected);
                        to_retransmit.push_back((
                            chunk.offset,
                            path_cut || timed_out || prefix_gap,
                            needs_healthy_alternate,
                        ));
                    } else if head_stalled {
                        active_probes += 1;
                    }
                }
            }
            if rto_exhausted {
                entry_reset(self, &entry_rc, id);
                continue;
            }

            let mut sent = 0;
            while let Some((off, avoid_old, needs_healthy_alternate)) = to_retransmit.pop_front() {
                if sent == 64 {
                    retx_more_any = true;
                    break;
                }
                let (old_path, payload, is_fin, mut pref, right) = {
                    let st = entry_rc.borrow();
                    let Some(c) = st.unacked.get(&off) else {
                        continue;
                    };
                    (
                        c.path_id,
                        c.data.clone(),
                        c.is_fin,
                        st.preferred_path,
                        st.peer_cum_offset + u64::from(st.peer_rwnd),
                    )
                };
                if off >= right {
                    continue;
                }
                let avoid = avoid_old.then_some(old_path);
                let Some((new_path, mtu)) = self.pick_class_path(
                    &mut pref,
                    payload.len(),
                    avoid,
                    true,
                    now,
                    self.shared_paths.wan_path(entry_rc.borrow().dst),
                ) else {
                    break;
                };
                // A degraded path can still deliver its outstanding copy. Without loss
                // evidence, only move it if we can actually put it on a healthy path.
                if needs_healthy_alternate
                    && (new_path == old_path
                        || self.shared_paths.snapshot(usize::from(new_path)).state != 2)
                {
                    continue;
                }
                // A window can reopen by less than one record. Keep the
                // remaining bytes queued just as for a path MTU reduction.
                let send_slice = &payload[..payload.len().min(mtu).min((right - off) as usize)];
                let seq = self.alloc_tx_seq();
                if let Some(n) = encode_data(
                    &mut wire_buf,
                    id,
                    off,
                    seq,
                    new_path,
                    is_fin && send_slice.len() == payload.len(),
                    send_slice,
                ) {
                    if self.send_frame(new_path, &wire_buf[..n]) {
                        sent += 1;
                        self.counters.retransmits += 1;
                        if new_path != old_path {
                            self.counters.path_migrations += 1;
                        }
                        let mut old_seq_opt = None;
                        let mut parent_retransmits = 0u8;
                        {
                            let mut st = entry_rc.borrow_mut();
                            // A repair may deliberately avoid the best path for fresh data.
                            if self.scheduler != SchedulerMode::Auto {
                                st.preferred_path = Some(new_path);
                            }
                            if let Some(c) = st.unacked.get_mut(&off) {
                                if let Some((pid, bytes)) = c.inflight.take() {
                                    self.ccs[usize::from(pid)].on_loss(bytes, now);
                                }
                                self.ccs[usize::from(new_path)].on_send(n, now);
                                old_seq_opt = Some(c.tx_seq);
                                c.tx_seq = seq;
                                c.path_id = new_path;
                                c.sent_at = now;
                                c.retransmits = c.retransmits.saturating_add(1);
                                parent_retransmits = c.retransmits;
                                c.avoid_path = false;
                                c.inflight = Some((new_path, n));
                            }
                            if let Some(old_seq) = old_seq_opt {
                                st.tx_seq_index.remove(&(old_path, old_seq));
                                st.tx_seq_index.insert((new_path, seq), off);
                            }
                        }
                        if send_slice.len() < payload.len() {
                            // Only keep avoiding the original path when this
                            // retry itself was migrating away from a failed
                            // path, not when a healthy path split a frame due
                            // to a smaller receive window or MTU.
                            let split_off = off + send_slice.len() as u64;
                            let rem = payload.slice(send_slice.len()..);
                            let mut st = entry_rc.borrow_mut();
                            if let Some(c) = st.unacked.get_mut(&off) {
                                c.data = payload.slice(..send_slice.len());
                                c.end = split_off;
                                c.is_fin = false;
                            }
                            st.unacked.insert(
                                split_off,
                                SentChunk {
                                    offset: split_off,
                                    end: split_off + rem.len() as u64,
                                    tx_seq: 0,
                                    path_id: if avoid_old { old_path } else { new_path },
                                    data: rem,
                                    is_fin,
                                    sent_at: now,
                                    retransmits: parent_retransmits,
                                    sacked: false,
                                    avoid_path: avoid_old,
                                    inflight: None,
                                },
                            );
                            // Send the missing suffix before later offsets to
                            // avoid creating a hole per packet on the standby.
                            if split_off < right && !head_stalled {
                                to_retransmit.push_front((split_off, avoid_old, false));
                            }
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        if retx_more_any {
            self.tx_wake.notify_one();
        }
    }

    // Repeat the last acknowledged byte. If the receiver could not even
    // accept the first record, retry its first real byte. Neither case
    // advances the send offset, user byte counters or FIN.
    fn probe_window(&mut self, st: &mut StreamEntry, now: Instant) {
        if !st.needs_window_probe() {
            return;
        }
        let timer = st.window_probe.get_or_insert(WindowProbe {
            next: now + WINDOW_PROBE_INITIAL,
            interval: WINDOW_PROBE_INITIAL,
            sent: false,
        });
        if now < timer.next || !self.any_routable_path() {
            return;
        }
        let path = self.best_control_path();
        let mut frame = [0; MP_DATA_HDR + 1];
        let (offset, byte) = if let Some(offset) = st.peer_cum_offset.checked_sub(1) {
            (offset, st.last_acked_byte)
        } else {
            let Some(first) = st.unacked.get(&0) else {
                return;
            };
            (0, first.data[0])
        };
        let n = encode_data(
            &mut frame,
            st.id,
            offset,
            self.alloc_tx_seq(),
            path,
            false,
            &[byte],
        )
        .expect("an already transmitted byte has a valid offset");
        if self.send_frame(path, &frame[..n]) {
            self.counters.window_probes += 1;
            timer.sent = true;
            timer.interval = (timer.interval * 2).min(WINDOW_PROBE_MAX);
        }
        timer.next = now + timer.interval;
    }

    fn drive_tx(&mut self, now: Instant) {
        let mut wire_buf = [0u8; MAX_RECORD_MTU as usize];
        // A small difference in carrier overhead can otherwise double the
        // number of records needed to move a full window (e.g. GRE to TLS).
        // Only align similar MTUs. A narrow or offline backup must not cap
        // a jumbo link, and a single healthy path still uses its full MTU.
        let common_mtu = (0..self.shared_paths.count())
            .map(|id| self.shared_paths.snapshot(id))
            .filter(|s| s.state == 2 && s.payload_mtu > 0)
            .map(|s| usize::from(s.payload_mtu))
            .min();
        let mut budget = 512usize;
        let mut rounds = self.tx_queue.len();
        while budget > 0 && rounds > 0 {
            rounds -= 1;
            let Some(id) = self.tx_queue.pop_front() else {
                break;
            };
            let Some(entry_rc) = self.streams.get(&id).cloned() else {
                continue;
            };
            let (need, has_data, fin_queued, fin_sent, offset, rwnd_rem, mut pref) = {
                let st = entry_rc.borrow();
                let need = st.pending_tx_len();
                let rem_win = u64::from(st.peer_rwnd).saturating_sub(st.inflight_tx_len()) as usize;
                let max_win = self
                    .split_cfg
                    .max_stream_window_bytes
                    .saturating_sub(st.inflight_tx_len() as usize);
                (
                    st.needs_tx_send(),
                    need,
                    st.tx_fin_queued,
                    st.tx_fin_sent,
                    st.tx_next_offset,
                    rem_win.min(max_win),
                    st.preferred_path,
                )
            };
            if !need {
                continue;
            }
            if has_data == 0 && fin_queued && !fin_sent {
                if let Some(n) = encode_fin(&mut wire_buf, id, offset) {
                    let p = self.best_control_path();
                    if self.send_frame(p, &wire_buf[..n]) {
                        let mut st = entry_rc.borrow_mut();
                        st.tx_fin_sent = true;
                        st.fin_retries = 0;
                        st.fin_next_retry = Some(now + Duration::from_millis(80));
                        st.tx_space_notify.notify_one();
                    } else {
                        self.tx_queue.push_front(id);
                        break;
                    }
                }
                continue;
            }
            if rwnd_rem == 0 {
                self.probe_window(&mut entry_rc.borrow_mut(), now);
                self.tx_queue.push_back(id);
                continue;
            }
            let want = has_data.min(rwnd_rem);
            let Some((path_id, mtu)) = self.pick_class_path(
                &mut pref,
                want,
                None,
                false,
                now,
                self.shared_paths.wan_path(entry_rc.borrow().dst),
            ) else {
                self.tx_queue.push_back(id);
                continue;
            };
            let aligned = common_mtu.filter(|&n| n <= mtu && mtu - n <= 2 * MP_DATA_HDR);
            let chunk_len = want.min(aligned.unwrap_or(mtu));
            // Leave new bytes pending until eligible. Recovery and ACKs bypass pacing.
            if chunk_len != 0
                && !self.shared_paths.qos.is_empty()
                && !self.shared_paths.realtime(entry_rc.borrow().dst)
                && self
                    .shared_paths
                    .qos
                    .get(usize::from(path_id))
                    .is_some_and(|gate| !gate.take(now, chunk_len + MP_DATA_HDR, true))
            {
                self.tx_queue.push_back(id);
                continue;
            }
            let seq = self.alloc_tx_seq();
            // Commit the queue offset and FIN only after ring admission. A
            // blocked ring must leave the entire pending payload in place.
            let (payload, is_fin) = {
                let st = entry_rc.borrow();
                let start = st.pending_tx_off;
                let data = Bytes::copy_from_slice(&st.pending_tx[start..start + chunk_len]);
                let fin = chunk_len == has_data && fin_queued && !fin_sent;
                (data, fin)
            };
            let Some(n) = encode_data(&mut wire_buf, id, offset, seq, path_id, is_fin, &payload)
            else {
                // Refuse an unrepresentable offset instead of silently consuming bytes.
                entry_reset(self, &entry_rc, id);
                continue;
            };
            if !self.send_frame(path_id, &wire_buf[..n]) {
                self.tx_queue.push_front(id);
                break;
            }
            self.ccs[usize::from(path_id)].on_send(n, now);
            self.counters.chunks_tx += 1;
            self.counters.bytes_tx += chunk_len as u64;
            let mut st = entry_rc.borrow_mut();
            st.pending_tx_off += chunk_len;
            st.compact_pending_tx();
            if st.pending_tx_len() < 512 * 1024 {
                st.tx_space_notify.notify_one();
            }
            if is_fin {
                st.tx_fin_sent = true;
                st.fin_retries = 0;
                st.fin_next_retry = Some(now + Duration::from_millis(120));
            }
            st.preferred_path = Some(path_id);
            let end = offset + chunk_len as u64;
            st.tx_next_offset = end;
            // Bytes move from pending to unacked. The total stays constant.
            st.unacked.insert(
                offset,
                SentChunk {
                    offset,
                    end,
                    tx_seq: seq,
                    path_id,
                    data: payload,
                    is_fin,
                    sent_at: now,
                    retransmits: 0,
                    sacked: false,
                    avoid_path: false,
                    inflight: Some((path_id, n)),
                },
            );
            st.tx_seq_index.insert((path_id, seq), offset);
            if st.needs_tx_send() {
                self.tx_queue.push_back(id);
                rounds += 1;
            }
            budget -= 1;
        }
        if budget == 0 && !self.tx_queue.is_empty() {
            self.tx_wake.notify_one();
        }
    }

    fn rx_water_level_for(
        &self,
        skip_id: Option<u32>,
        extra: Option<(usize, usize)>,
        now: Instant,
    ) -> Option<usize> {
        let max_win = self.split_cfg.max_stream_window_bytes;
        let mut active = Vec::new();
        for (&id, rc) in &self.streams {
            if skip_id == Some(id) {
                continue;
            }
            let st = rc.borrow();
            if st.is_rx_active(now) {
                active.push((st.rx_buffered_bytes, st.rx_window_cap(max_win)));
            }
        }
        if let Some(pair) = extra {
            active.push(pair);
        }
        if active.len() <= 1 {
            return None;
        }
        Some(self.pool.rx_water_level(&active))
    }

    fn stream_receive_window(&self, st: &StreamEntry, now: Instant) -> u32 {
        let max_win = self.split_cfg.max_stream_window_bytes;
        let level = self.rx_water_level_for(
            Some(st.id),
            Some((st.rx_buffered_bytes, st.rx_window_cap(max_win))),
            now,
        );
        st.receive_window_with_level(&self.pool, max_win, level)
    }

    fn initial_receive_window(&self, now: Instant) -> u32 {
        let max_win = self.split_cfg.max_stream_window_bytes;
        let level = self.rx_water_level_for(None, Some((0, max_win)), now);
        let credit = match level {
            Some(lvl) => max_win
                .min(lvl.max(MAX_RECORD_MTU as usize))
                .min(self.pool.limit.saturating_sub(self.pool.used()).max(MAX_RECORD_MTU as usize)),
            None => max_win,
        };
        credit.min(u32::MAX as usize) as u32
    }

    // At a two-way cut the last part of a burst can reach the receiver
    // while all its ACKs are already being lost. Echo the cumulative offset
    // once on a healthy sibling after the burst goes quiet. Sequence zero
    // suppresses RTT sampling for this deliberately delayed acknowledgment.
    fn maybe_backup_ack(&mut self, st: &mut StreamEntry, now: Instant) {
        let Some((due, original)) = st.backup_ack else {
            return;
        };
        if now < due {
            return;
        }
        st.backup_ack = None;
        if st.state != StreamState::Established
            || st.rx_fin_offset.is_some()
            || st.unacked_rx_pkts != 0
            || !st.reorder.is_empty()
        {
            return;
        }
        let alternate = (0..self.shared_paths.count())
            .filter(|&i| i != usize::from(original))
            .filter_map(|i| {
                let p = self.shared_paths.snapshot(i);
                (p.state == 2 && p.tx_depth < 32).then_some((p.latency_cost_us, i as u8))
            })
            .min();
        let Some((_, path)) = alternate else { return };
        let mut frame = [0; crate::stream_wire::MP_ACK_BASE_LEN];
        let window = self.stream_receive_window(st, now);
        if let Some(n) = encode_ack(
            &mut frame,
            st.id,
            st.rx_next_offset,
            window,
            st.last_rx_path,
            0,
            0,
            &[],
        ) {
            if self.send_frame(path, &frame[..n]) {
                st.backup_offset = st.rx_next_offset;
                self.counters.backup_acks += 1;
            }
        }
    }

    fn emit_due_acks(&mut self, force_scan: bool, now: Instant) {
        let mut wire_buf = [0u8; 512];
        let max_win = self.split_cfg.max_stream_window_bytes;
        let shared_level = self.rx_water_level_for(None, None, now);
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            let Some(entry_rc) = self.streams.get(&id).cloned() else {
                continue;
            };
            let level = {
                let st = entry_rc.borrow();
                if st.is_rx_active(now) {
                    shared_level
                } else {
                    self.rx_water_level_for(
                        Some(id),
                        Some((st.rx_buffered_bytes, st.rx_window_cap(max_win))),
                        now,
                    )
                }
            };
            let (should_ack, used_open_retry) = {
                let st = entry_rc.borrow();
                let available = st.receive_window_with_level(&self.pool, max_win, level);
                let immediate = st.ack_due
                    || (st.last_advertised_rwnd == 0 && available > 0)
                    || (force_scan
                        && st.unacked_rx_pkts > 0
                        && now.saturating_duration_since(st.last_ack_at) >= ACK_DELAY)
                    || (force_scan
                        && ((st.last_advertised_rwnd < 65_536 && available >= 65_536)
                            || available
                                >= st
                                    .last_advertised_rwnd
                                    .saturating_add(u32::from(MAX_RECORD_MTU)))
                        && now.saturating_duration_since(st.last_ack_at)
                            >= Duration::from_millis(100));
                let open_retry = !immediate
                    && force_scan
                    && st.window_open_retries > 0
                    && available > 0
                    && now.saturating_duration_since(st.last_ack_at) >= Duration::from_millis(120);
                (immediate || open_retry, open_retry)
            };
            if !should_ack {
                if entry_rc.borrow().backup_ack.is_some() {
                    self.maybe_backup_ack(&mut entry_rc.borrow_mut(), now);
                }
                continue;
            }
            let out_path = self.best_control_path();
            let (cum, rwnd, path, seq, delivered, sacks, sack_len) = {
                let mut st = entry_rc.borrow_mut();
                if used_open_retry {
                    st.window_open_retries = st.window_open_retries.saturating_sub(1);
                }
                let mut sacks = [SackBlock {
                    start_rel: 0,
                    len: 0,
                }; MAX_SACKS];
                let mut count = 0usize;
                for (&off, data) in &st.reorder {
                    if off < st.rx_next_offset {
                        continue;
                    }
                    let rel = (off - st.rx_next_offset).min(u64::from(u32::MAX)) as u32;
                    let len = data.len() as u32;
                    if count > 0 {
                        let prev = &mut sacks[count - 1];
                        if prev.start_rel.saturating_add(prev.len) == rel {
                            prev.len = prev.len.saturating_add(len);
                            continue;
                        }
                    }
                    if count >= MAX_SACKS {
                        break;
                    }
                    sacks[count] = SackBlock {
                        start_rel: rel,
                        len,
                    };
                    count += 1;
                }
                let deliv = st.rx_delivered_since_ack;
                if self.shared_paths.count() > 1
                    && deliv > 0
                    && st.rx_next_offset.saturating_sub(st.backup_offset) >= BACKUP_ACK_BYTES
                {
                    st.backup_ack = Some((now + BACKUP_ACK_IDLE, out_path));
                }
                let rwnd = st.receive_window_with_level(&self.pool, max_win, level);
                let cum = if st.rx_fin_offset == Some(st.rx_next_offset) {
                    st.rx_next_offset.saturating_add(1)
                } else {
                    st.rx_next_offset
                };
                st.rx_delivered_since_ack = 0;
                st.unacked_rx_pkts = 0;
                st.ack_due = false;
                st.last_ack_at = now;
                st.last_advertised_rwnd = rwnd;
                (
                    cum,
                    rwnd,
                    st.last_rx_path,
                    st.last_rx_tx_seq,
                    deliv,
                    sacks,
                    count,
                )
            };
            if let Some(n) = encode_ack(
                &mut wire_buf,
                id,
                cum,
                rwnd,
                path,
                seq,
                delivered,
                &sacks[..sack_len],
            ) {
                self.queue_ctrl(out_path, wire_buf[..n].to_vec());
            }
        }
    }

    // Stream IDs increase monotonically within a peer boot. Keep a bounded
    // record of recently closed IDs for the full half-close retention window
    // so a delayed OPEN cannot redial an origin while FIN ACKs remain valid.
    fn closed_stream(&self, id: u32, now: Instant) -> Option<ClosedStream> {
        self.closed
            .get(id as usize % CLOSED_STREAM_SLOTS)
            .copied()
            .flatten()
            .filter(|s| s.id == id && now.saturating_duration_since(s.at) < HALF_CLOSE_TIMEOUT)
    }

    // The local TCP connection may already have closed cleanly when the
    // final ACK was lost. Confirm only a previously delivered EOF with
    // exactly this ID and offset. A reset or a new session invalidates it.
    fn ack_closed_fin(&mut self, id: u32, offset: u64, now: Instant) -> bool {
        let Some(record) = self.closed_stream(id, now) else {
            return false;
        };
        if record.reset || record.received_fin != Some(offset) {
            return false;
        }
        let mut frame = [0; crate::stream_wire::MP_ACK_BASE_LEN];
        if let Some(n) = encode_ack(&mut frame, id, offset.saturating_add(1), 0, 0, 0, 0, &[]) {
            self.queue_ctrl(self.best_control_path(), frame[..n].to_vec());
            return true;
        }
        false
    }

    fn handle_inbound(&mut self, core_rc: &Rc<RefCell<MuxCore>>, raw: &[u8], now: Instant) {
        let Some(frame) = decode(raw) else {
            return;
        };
        match frame {
            StreamFrame::Open {
                stream_id,
                dst_ip,
                dst_port,
                init_rwnd,
            } => {
                if self.acl.role != Role::Server || !self.acl.allowed_service_ip(dst_ip) {
                    let mut buf = [0u8; 16];
                    if let Some(n) = encode_reset(&mut buf, stream_id, 2) {
                        let p = self.best_control_path();
                        self.queue_ctrl(p, buf[..n].to_vec());
                    }
                    return;
                }
                if let Some(closed) = self.closed_stream(stream_id, now) {
                    if closed.reset {
                        let mut buf = [0; 16];
                        if let Some(n) = encode_reset(&mut buf, stream_id, 3) {
                            self.queue_ctrl(self.best_control_path(), buf[..n].to_vec());
                        }
                    }
                    return;
                }
                if let Some(existing) = self.streams.get(&stream_id).cloned() {
                    let (is_live_retry, resend_ok, rwnd) = {
                        let mut st = existing.borrow_mut();
                        if st.state == StreamState::Reset && self.peer_boot_epoch.is_some() {
                            // The reset is already queued. sweep_completed
                            // records this ID after the current receive batch.
                            return;
                        }
                        // Within a negotiated peer boot epoch a live stream ID
                        // cannot be reused. A slow path can deliver an earlier
                        // OPEN even after the retry has completed and carried data.
                        let live = st.dst == Some((dst_ip, dst_port))
                            && st.state != StreamState::Reset
                            && (self.peer_boot_epoch.is_some()
                                || st.state == StreamState::AwaitingOrigin
                                || (st.rx_next_offset == 0
                                    && !st.tx_fin_queued
                                    && !st.rx_fin_delivered
                                    && st.rx_fin_offset.is_none()));
                        if live && st.state == StreamState::AwaitingOrigin {
                            // OPEN_OK may have been lost. Give its replacement
                            // time to reach the client before choosing WAN.
                            st.last_activity = now;
                        }
                        (live, st.state != StreamState::Opening, st.init_rwnd)
                    };
                    if is_live_retry {
                        if resend_ok {
                            self.send_open_ok(stream_id, rwnd);
                        }
                        return;
                    }
                    // A different destination or an unscoped stale ID is a collision.
                    self.abort_and_remove_stream(stream_id);
                }
                let bittorrent_interface = self.acl.bittorrent_interface().map(str::to_owned);
                let (state, rwnd) = if bittorrent_interface.is_some() {
                    let rwnd = PRECONNECT_WINDOW;
                    self.send_open_ok(stream_id, rwnd);
                    (StreamState::AwaitingOrigin, rwnd)
                } else {
                    (StreamState::Opening, self.initial_receive_window(now))
                };
                let entry = Rc::new(RefCell::new(StreamEntry::new(
                    stream_id,
                    None,
                    state,
                    Some((dst_ip, dst_port)),
                    rwnd,
                    init_rwnd,
                    now,
                )));
                self.streams.insert(stream_id, entry.clone());
                self.counters.total_streams += 1;
                let core_c = core_rc.clone();
                tokio::task::spawn_local(async move {
                    server_connect_and_drive(
                        core_c,
                        entry,
                        stream_id,
                        dst_ip,
                        dst_port,
                        bittorrent_interface,
                    )
                    .await;
                });
            }
            StreamFrame::OpenOk {
                stream_id,
                init_rwnd,
            } => {
                if let Some(entry_rc) = self.streams.get(&stream_id).cloned() {
                    let mut st = entry_rc.borrow_mut();
                    if st.state == StreamState::Opening {
                        st.state = StreamState::Established;
                        st.peer_rwnd = init_rwnd;
                        st.last_activity = now;
                        st.tx_space_notify.notify_one();
                        self.tx_wake.notify_one();
                    }
                } else if self.acl.role == Role::Client {
                    self.maybe_send_unknown_reset(stream_id, 3, now);
                }
            }
            StreamFrame::Data {
                stream_id,
                offset,
                tx_seq,
                path_id,
                fin,
                payload,
            } => {
                let Some(entry_rc) = self.streams.get(&stream_id).cloned() else {
                    if fin
                        && self.ack_closed_fin(
                            stream_id,
                            offset.saturating_add(payload.len() as u64),
                            now,
                        )
                    {
                        return;
                    }
                    self.maybe_send_unknown_reset(stream_id, 3, now);
                    return;
                };
                let mut st = entry_rc.borrow_mut();
                if st.state == StreamState::Reset {
                    return;
                }
                let payload_end = offset.saturating_add(payload.len() as u64);
                // A persist probe is a duplicate. It still needs an ACK, but
                // should not keep an abandoned connection alive indefinitely.
                if payload_end > st.rx_next_offset || (fin && st.rx_fin_offset.is_none()) {
                    st.last_activity = now;
                }
                if st.state == StreamState::Opening && self.acl.role == Role::Client {
                    st.state = StreamState::Established;
                    st.tx_space_notify.notify_one();
                    self.tx_wake.notify_one();
                }
                if st.state == StreamState::Established {
                    st.window_open_retries = 0;
                }
                if st.state == StreamState::AwaitingOrigin {
                    if offset == u64::from(st.init_rwnd) && payload.len() == 1 {
                        // The peer still has a one-byte probe in flight.
                        return;
                    }
                    // A frame beyond the negotiated preconnect window is
                    // invalid. Ordinary pool pressure is transient, so it
                    // only narrows the next ACK and never resets the stream.
                    if payload_end > u64::from(st.init_rwnd) {
                        drop(st);
                        entry_reset(self, &entry_rc, stream_id);
                        return;
                    }
                    // Even a refused first frame means the peer supplied a
                    // prefix. Never classify it as a silent, banner-first dial.
                    if !payload.is_empty() && !st.rx_prefix_seen {
                        st.rx_prefix_seen = true;
                        st.rx_write_notify.notify_one();
                    }
                }
                if fin {
                    st.rx_fin_offset = Some(payload_end);
                }
                if !payload.is_empty() {
                    st.last_rx_at = Some(now);
                }
                st.last_rx_path = path_id;
                st.last_rx_tx_seq = tx_seq;
                st.unacked_rx_pkts = st.unacked_rx_pkts.saturating_add(1);

                let added = st.receive_payload(
                    &mut self.pool,
                    self.split_cfg.max_stream_window_bytes,
                    offset,
                    payload,
                );
                if added > 0 {
                    self.counters.chunks_rx += 1;
                    self.counters.bytes_rx += added as u64;
                }
                if st.rx_fin_offset == Some(st.rx_next_offset) {
                    st.rx_write_notify.notify_one();
                }
                if st.unacked_rx_pkts >= 8 || fin {
                    st.ack_due = true;
                }
            }
            StreamFrame::Ack {
                stream_id,
                cum_offset,
                rwnd,
                acked_path_id,
                acked_tx_seq,
                delivered_delta: _,
                sacks,
                sack_count,
            } => {
                let Some(entry_rc) = self.streams.get(&stream_id).cloned() else {
                    return;
                };
                let mut cc_ack_samples: Vec<(u8, usize, Option<Duration>)> = Vec::new();
                {
                    let mut st = entry_rc.borrow_mut();
                    let sacked_bytes: u64 =
                        sacks[..sack_count].iter().map(|sb| u64::from(sb.len)).sum();
                    let sample_off = st.tx_seq_index.get(&(acked_path_id, acked_tx_seq)).copied();
                    // A receiver out of shared space can reject a whole
                    // record, including the first one. This ACK has the same
                    // watermark, but explicitly names a still-outstanding send.
                    if (cum_offset, sacked_bytes) > (st.peer_wl_cum, st.peer_wl_sacked)
                        || ((cum_offset, sacked_bytes) == (st.peer_wl_cum, st.peer_wl_sacked)
                            && (rwnd > st.peer_rwnd
                                || (rwnd < st.peer_rwnd && sample_off.is_some())))
                    {
                        st.peer_rwnd = rwnd;
                        if rwnd > 0 && st.window_probe.take().is_some_and(|p| p.sent) {
                            self.counters.window_resumes += 1;
                        }
                        st.peer_wl_cum = cum_offset;
                        st.peer_wl_sacked = sacked_bytes;
                    }
                    if !st.needs_window_probe() {
                        st.last_activity = now;
                    }
                    let data_cum = cum_offset.min(st.tx_next_offset);
                    if data_cum > st.peer_cum_offset {
                        if let Some((&start, chunk)) = st.unacked.range(..data_cum).next_back() {
                            if let Some(&byte) = chunk.data.get((data_cum - start - 1) as usize) {
                                st.last_acked_byte = byte;
                            }
                        }
                        st.peer_cum_offset = data_cum;
                        st.last_activity = now;
                    }
                    let mut to_remove = Vec::new();
                    for (&off, chunk) in &mut st.unacked {
                        if chunk.end <= cum_offset {
                            if let Some((pid, bytes)) = chunk.inflight.take() {
                                let rtt = if sample_off == Some(off) && chunk.retransmits == 0 {
                                    Some(now.saturating_duration_since(chunk.sent_at))
                                } else {
                                    None
                                };
                                cc_ack_samples.push((pid, bytes, rtt));
                            }
                            to_remove.push(off);
                        } else {
                            break;
                        }
                    }
                    for off in to_remove {
                        if let Some(c) = st.unacked.remove(&off) {
                            st.tx_seq_index.remove(&(c.path_id, c.tx_seq));
                            if c.tx_seq != 0 {
                                st.record_acked_meta(c.path_id, c.tx_seq, c.sent_at);
                            }
                            self.pool.release(c.data.len(), 0);
                        }
                    }
                    // An in-order frame may have only partly fit the receive
                    // budget. Trim the acknowledged prefix before retrying.
                    // When this ACK unambiguously names this chunk's current
                    // transmission, the receiver already discarded the suffix:
                    // release its remaining flight so it retransmits as soon as
                    // the window opens. A late ACK for an older transmission
                    // keeps the fresher flight intact.
                    if st
                        .unacked
                        .first_key_value()
                        .is_some_and(|(&off, _)| off < data_cum)
                    {
                        let (off, mut chunk) = st.unacked.pop_first().unwrap();
                        let n = (data_cum - off) as usize;
                        chunk.data = chunk.data.slice(n..);
                        chunk.offset = data_cum;
                        let exact_send = sample_off == Some(off)
                            && chunk.tx_seq != 0
                            && acked_path_id == chunk.path_id
                            && acked_tx_seq == chunk.tx_seq;
                        if exact_send {
                            if let Some((pid, bytes)) = chunk.inflight.take() {
                                cc_ack_samples.push((pid, n, None));
                                let rem = bytes.saturating_sub(n);
                                if rem > 0 {
                                    self.ccs[usize::from(pid)].release_inflight(rem);
                                }
                            }
                            st.tx_seq_index.remove(&(chunk.path_id, chunk.tx_seq));
                            chunk.avoid_path = false;
                        } else {
                            if let Some((pid, bytes)) = chunk.inflight.as_mut() {
                                *bytes = bytes.saturating_sub(n);
                                cc_ack_samples.push((*pid, n, None));
                            }
                            if chunk.tx_seq != 0 {
                                st.tx_seq_index
                                    .insert((chunk.path_id, chunk.tx_seq), data_cum);
                            }
                        }
                        st.unacked.insert(data_cum, chunk);
                        self.pool.release(n, 0);
                    }
                    let mut sacked_meta: Vec<(u8, u32, Instant)> = Vec::new();
                    for sb in &sacks[..sack_count] {
                        let s_start = cum_offset.saturating_add(u64::from(sb.start_rel));
                        let s_end = s_start.saturating_add(u64::from(sb.len));
                        for (&off, chunk) in st.unacked.range_mut(s_start..s_end) {
                            if chunk.end <= s_end && !chunk.sacked {
                                chunk.sacked = true;
                                if chunk.tx_seq != 0 {
                                    sacked_meta.push((chunk.path_id, chunk.tx_seq, chunk.sent_at));
                                }
                                if let Some((pid, bytes)) = chunk.inflight.take() {
                                    let rtt = if sample_off == Some(off) && chunk.retransmits == 0 {
                                        Some(now.saturating_duration_since(chunk.sent_at))
                                    } else {
                                        None
                                    };
                                    cc_ack_samples.push((pid, bytes, rtt));
                                }
                            }
                        }
                    }
                    for (path_id, tx_seq, sent_at) in sacked_meta {
                        st.record_acked_meta(path_id, tx_seq, sent_at);
                    }
                    // If this ACK explicitly names a still-unacknowledged and
                    // un-SACKed send (not past the SACK block limit), the peer
                    // received and rejected it (e.g. shared buffer exhaustion).
                    // Release only that rejected flight, leaving fresher sends
                    // untouched when a zero window briefly closes and reopens.
                    if let Some(off) = sample_off {
                        let past_sack_cap = sack_count == MAX_SACKS
                            && sacks[MAX_SACKS - 1]
                                .start_rel
                                .checked_add(sacks[MAX_SACKS - 1].len)
                                .is_none_or(|end_rel| {
                                    off >= cum_offset.saturating_add(u64::from(end_rel))
                                });
                        if !past_sack_cap {
                            let mut remove_key = None;
                            if let Some(chunk) = st.unacked.get_mut(&off) {
                                if !chunk.sacked
                                    && chunk.tx_seq != 0
                                    && chunk.path_id == acked_path_id
                                    && chunk.tx_seq == acked_tx_seq
                                {
                                    if let Some((pid, bytes)) = chunk.inflight.take() {
                                        self.ccs[usize::from(pid)].release_inflight(bytes);
                                    }
                                    remove_key = Some((chunk.path_id, chunk.tx_seq));
                                    chunk.avoid_path = false;
                                }
                            }
                            if let Some(key) = remove_key {
                                st.tx_seq_index.remove(&key);
                            }
                        }
                    }
                    if !st.needs_window_probe() {
                        st.window_probe = None;
                    }
                    if st.tx_fin_sent
                        && st.unacked.is_empty()
                        && cum_offset == st.tx_next_offset + 1
                    {
                        st.tx_fin_acked = true;
                        st.fin_next_retry = None;
                    }
                    st.tx_space_notify.notify_one();
                    if st.needs_tx_send() && !self.tx_queue.contains(&stream_id) {
                        self.tx_queue.push_back(stream_id);
                    }
                }
                for (pid, bytes, rtt) in cc_ack_samples {
                    if usize::from(pid) < MAX_PATHS {
                        self.ccs[usize::from(pid)].on_ack(bytes, bytes as u64, rtt, now);
                    }
                }
                self.tx_wake.notify_one();
            }
            StreamFrame::Fin {
                stream_id,
                final_offset,
            } => {
                if let Some(entry_rc) = self.streams.get(&stream_id).cloned() {
                    let mut st = entry_rc.borrow_mut();
                    if st.state == StreamState::Established {
                        st.window_open_retries = 0;
                    }
                    if st.rx_fin_offset.is_none() {
                        st.rx_fin_offset = Some(final_offset);
                        st.last_activity = now;
                    }
                    if st.rx_fin_offset == Some(st.rx_next_offset) {
                        st.rx_write_notify.notify_one();
                    }
                    st.ack_due = true;
                } else {
                    self.ack_closed_fin(stream_id, final_offset, now);
                }
            }
            StreamFrame::SessionReset { epoch } => {
                if self.acl.role == Role::Server {
                    if self.peer_boot_epoch != Some(epoch) {
                        self.reset_all_streams();
                        self.peer_boot_epoch = Some(epoch);
                    }
                    let mut buf = [0u8; 16];
                    if let Some(n) = encode_session_reset_ack(&mut buf, epoch) {
                        let p = self.best_control_path();
                        self.queue_ctrl(p, buf[..n].to_vec());
                    }
                }
            }
            StreamFrame::SessionResetAck { epoch } => {
                if self.acl.role == Role::Client && epoch == self.local_boot_epoch {
                    self.session_reset_acked = true;
                }
            }
            StreamFrame::Reset { stream_id, .. } => {
                if let Some(entry_rc) = self.streams.get(&stream_id).cloned() {
                    {
                        let mut st = entry_rc.borrow_mut();
                        st.state = StreamState::Reset;
                        for c in st.unacked.values_mut() {
                            if let Some((pid, bytes)) = c.inflight.take() {
                                self.ccs[usize::from(pid)].release_inflight(bytes);
                            }
                            self.pool.release(c.data.len(), 0);
                        }
                        st.unacked.clear();
                        st.tx_space_notify.notify_one();
                        st.rx_write_notify.notify_one();
                        st.reset_notify.notify_waiters();
                    }
                }
            }
        }
    }

    fn sample_stream_tcp_info(&mut self, st: &mut StreamEntry) {
        if let Some(tcp) = &st.tcp {
            if let Some((cwnd, rtt_us, retrans)) = query_tcp_info(tcp.as_raw_fd()) {
                self.counters.origin_samples += 1;
                self.counters.origin_max_cwnd = self.counters.origin_max_cwnd.max(cwnd);
                self.counters.origin_rtt_sum_us += u64::from(rtt_us);
                if retrans > st.last_tcp_retrans {
                    self.counters.origin_total_retrans += u64::from(retrans - st.last_tcp_retrans);
                    st.last_tcp_retrans = retrans;
                }
            }
        }
    }

    fn sweep_completed(&mut self, now: Instant) {
        let stale: Vec<u32> = self
            .streams
            .iter()
            .filter_map(|(&id, s)| {
                let st = s.borrow();
                if st.is_done() {
                    return None;
                }
                let opening_expired =
                    matches!(st.state, StreamState::Opening | StreamState::AwaitingOrigin)
                        && now.saturating_duration_since(st.created_at) >= OPENING_TIMEOUT;
                let half_closed = st.tx_fin_queued
                    || st.tx_fin_sent
                    || st.rx_fin_delivered
                    || st.rx_fin_offset.is_some();
                let half_close_expired = half_closed
                    && now.saturating_duration_since(st.last_activity) >= HALF_CLOSE_TIMEOUT;
                let idle_expired =
                    now.saturating_duration_since(st.last_activity) >= IDLE_STREAM_TIMEOUT;
                (opening_expired || half_close_expired || idle_expired).then_some(id)
            })
            .collect();
        for id in stale {
            if let Some(rc) = self.streams.get(&id).cloned() {
                entry_reset(self, &rc, id);
            }
        }
        let done: Vec<u32> = self
            .streams
            .iter()
            .filter_map(|(&id, s)| s.borrow().is_done().then_some(id))
            .collect();
        for id in done {
            if let Some(rc) = self.streams.remove(&id) {
                let mut st = rc.borrow_mut();
                if self.acl.role == Role::Client || self.peer_boot_epoch.is_some() {
                    if self.closed.is_empty() {
                        self.closed.resize(CLOSED_STREAM_SLOTS, None);
                    }
                    self.closed[id as usize % CLOSED_STREAM_SLOTS] = Some(ClosedStream {
                        id,
                        at: now,
                        reset: st.state == StreamState::Reset,
                        received_fin: st
                            .rx_fin_offset
                            .filter(|&offset| st.rx_fin_delivered && offset == st.rx_next_offset),
                    });
                }
                if st.state == StreamState::Reset {
                    if self.unknown_resets.is_empty() {
                        self.unknown_resets.resize(UNKNOWN_RESET_SLOTS, None);
                    }
                    self.unknown_resets[id as usize % UNKNOWN_RESET_SLOTS] =
                        Some(UnknownResetRecord {
                            id,
                            at: now,
                            attempts: 0,
                        });
                }
                self.sample_stream_tcp_info(&mut st);
                for c in st.unacked.values_mut() {
                    if let Some((pid, bytes)) = c.inflight.take() {
                        self.ccs[usize::from(pid)].release_inflight(bytes);
                    }
                    self.pool.release(c.data.len(), 0);
                }
                self.pool.release(st.pending_tx_len(), st.rx_buffered_bytes);
                st.tcp.take();
            }
        }
    }

    fn refresh_stats(&mut self) {
        let mut blocked = 0;
        let now = Instant::now();
        let rcs: Vec<Rc<RefCell<StreamEntry>>> = self.streams.values().cloned().collect();
        for rc in rcs {
            let mut st = rc.borrow_mut();
            // A burst can leave megabytes of unused capacity on a quiet
            // persistent connection. Reclaim it off the packet hot path.
            if st.pending_tx.is_empty()
                && st.pending_tx.capacity() > TCP_READ_CHUNK
                && now.saturating_duration_since(st.last_activity) >= Duration::from_secs(2)
            {
                st.pending_tx = Vec::new();
            }
            blocked += usize::from(st.needs_window_probe());
            self.sample_stream_tcp_info(&mut st);
        }
        let info = OriginTcpInfoStats {
            sampled_sockets: self.counters.origin_samples,
            max_cwnd: self.counters.origin_max_cwnd,
            avg_rtt_us: if self.counters.origin_samples > 0 {
                self.counters.origin_rtt_sum_us / self.counters.origin_samples
            } else {
                0
            },
            total_retrans: self.counters.origin_total_retrans,
        };
        let mut guard = self.stats_out.lock().unwrap_or_else(|e| e.into_inner());
        guard.enabled = true;
        guard.active_streams = self.streams.len();
        guard.total_streams = self.counters.total_streams;
        guard.bittorrent_streams = self.counters.bittorrent_streams;
        guard.bytes_tx = self.counters.bytes_tx;
        guard.bytes_rx = self.counters.bytes_rx;
        guard.chunks_tx = self.counters.chunks_tx;
        guard.chunks_rx = self.counters.chunks_rx;
        guard.retransmits = self.counters.retransmits;
        guard.backup_acks = self.counters.backup_acks;
        guard.path_migrations = self.counters.path_migrations;
        guard.window_probes = self.counters.window_probes;
        guard.window_resumes = self.counters.window_resumes;
        guard.blocked_streams = blocked;
        guard.buffered_bytes = self.pool.used();
        guard.peak_buffered_bytes = self.pool.peak;
        guard.buffer_limit_bytes = self.pool.limit;
        guard.buffer_pressure_events = self.pool.pressure_events;
        guard.per_path_tx_bytes = self.counters.per_path_tx_bytes;
        guard.origin_tcp_info = info;
    }

    fn next_wakeup(&self, now: Instant) -> Duration {
        let mut min_wait = Duration::from_millis(25);
        if !self.any_routable_path() {
            // An expired RTO cannot be served until the runtime reports a
            // usable path. Incoming frames still wake the worker immediately.
            return min_wait;
        }
        for id in &self.tx_queue {
            if let Some(rc) = self.streams.get(id) {
                let st = rc.borrow();
                if st.needs_tx_send()
                    && (u64::from(st.peer_rwnd) > st.inflight_tx_len() || st.pending_tx_len() == 0)
                {
                    min_wait = min_wait.min(Duration::from_millis(1));
                    break;
                }
            }
        }
        for rc in self.streams.values() {
            let st = rc.borrow();
            if self.acl.role == Role::Client && st.can_retry_open(now) {
                min_wait = min_wait.min(st.next_open_retry.saturating_duration_since(now));
            }
            if st.unacked_rx_pkts > 0 {
                let ack_due = st.last_ack_at + ACK_DELAY;
                min_wait = min_wait.min(ack_due.saturating_duration_since(now));
            }
            if let Some((due, _)) = st.backup_ack {
                min_wait = min_wait.min(due.saturating_duration_since(now));
            }
            if let Some(due) = st.fin_next_retry.filter(|_| st.unacked.is_empty()) {
                min_wait = min_wait.min(due.saturating_duration_since(now));
            }
            if st.window_open_retries > 0 && self.stream_receive_window(&st, now) > 0 {
                let retry_due = st.last_ack_at + Duration::from_millis(120);
                min_wait = min_wait.min(retry_due.saturating_duration_since(now));
            }
            if let Some(probe) = &st.window_probe {
                min_wait = min_wait.min(probe.next.saturating_duration_since(now));
            } else if let Some(first) = st.unacked.values().find(|c| !c.sacked) {
                let right = st.peer_cum_offset + u64::from(st.peer_rwnd);
                if first.inflight.is_none() && first.offset < right {
                    min_wait = min_wait.min(Duration::from_millis(1));
                } else {
                    let rto = self.chunk_rto(first.path_id, first.retransmits);
                    let deadline = first.sent_at + rto;
                    min_wait = min_wait.min(deadline.saturating_duration_since(now));
                }
            }
        }
        min_wait.max(Duration::from_micros(200))
    }
}

#[cfg(target_os = "linux")]
fn configure_tcp_fd(fd: std::os::fd::RawFd, cfg: &SplitTcpConfig, origin_cc: bool) {
    unsafe {
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_QUICKACK,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let buf = cfg.socket_buffer_bytes.min(i32::MAX as usize) as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let lowat = cfg.notsent_lowat_bytes.min(i32::MAX as usize) as libc::c_int;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&lowat as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if origin_cc && matches!(cfg.origin_cc.as_str(), "bbr" | "cubic") {
            let cc_bytes = cfg.origin_cc.as_bytes();
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_CONGESTION,
                cc_bytes.as_ptr().cast(),
                cc_bytes.len() as libc::socklen_t,
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn original_dst(fd: std::os::fd::RawFd) -> Option<(Ipv4Addr, u16)> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc == 0 && addr.sin_family as i32 == libc::AF_INET {
        let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
        let port = u16::from_be(addr.sin_port);
        if port != 0 {
            return Some((ip, port));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn query_tcp_info(fd: std::os::fd::RawFd) -> Option<(u32, u32, u32)> {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some((info.tcpi_snd_cwnd, info.tcpi_rtt, info.tcpi_total_retrans))
}

#[cfg(not(target_os = "linux"))]
fn query_tcp_info(_fd: std::os::fd::RawFd) -> Option<(u32, u32, u32)> {
    None
}

async fn run_local(
    acl: RuntimeAcl,
    split_cfg: SplitTcpConfig,
    std_listener: Option<std::net::TcpListener>,
    routing: Option<(Arc<crate::routing::Policy>, crate::proxy::Egress)>,
    egress_info: Option<(String, Ipv4Addr, u32)>,
    bridge: PeerRingEndpoint,
    wake: Arc<NotifyWaker>,
    shared_paths: Arc<SharedPathTable>,
    stats_out: Arc<Mutex<SplitTcpStats>>,
    mut cancelled: oneshot::Receiver<()>,
) {
    let egress_source = egress_info.map(|(_, ip, idx)| (ip, idx));
    let scheduler = SchedulerMode::parse(&split_cfg.scheduler);
    let tx_wake = Rc::new(Notify::new());
    let mut boot_bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut boot_bytes);
    let local_boot_epoch = u64::from_be_bytes(boot_bytes).max(1);
    let init_now = Instant::now();
    let observed_reset_epoch = shared_paths.session_reset_epoch();
    let core = Rc::new(RefCell::new(MuxCore {
        acl,
        scheduler,
        egress_source,
        bridge,
        shared_paths,
        ccs: std::array::from_fn(|_| PathCc::new()),
        next_tx_seq: 1,
        next_stream_id: 0,
        stripe_rr: 0,
        pool: buffer::Pool::new(split_cfg.max_total_memory_bytes),
        read_scratch: vec![0; TCP_READ_CHUNK],
        observed_reset_epoch,
        pool_cut: [None; MAX_PATHS],
        local_boot_epoch,
        peer_boot_epoch: None,
        session_reset_acked: false,
        session_reset_retries: 0,
        next_session_reset_at: init_now,
        streams: HashMap::new(),
        closed: Vec::new(),
        unknown_resets: Vec::new(),
        tx_queue: VecDeque::new(),
        ctrl_out: VecDeque::new(),
        tx_wake: tx_wake.clone(),
        stats_out,
        counters: Counters::default(),
        split_cfg,
    }));

    if let Some(std_l) = std_listener {
        if let Ok(listener) = TcpListener::from_std(std_l) {
            let accept_core = core.clone();
            tokio::task::spawn_local(async move {
                client_accept_loop(accept_core, listener, routing).await;
            });
        }
    }

    let mut rx_batch = Vec::with_capacity(64);
    let mut telemetry = tokio::time::interval(TELEMETRY_INTERVAL);
    telemetry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let sleep_dur = {
            let now = Instant::now();
            let mut c = core.borrow_mut();
            match c.shared_paths.scheduler_update.swap(0, Ordering::Acquire) {
                1 => c.scheduler = SchedulerMode::Auto,
                2 => c.scheduler = SchedulerMode::Stripe,
                3 => c.scheduler = SchedulerMode::PerFlow,
                _ => {}
            }
            c.sync_session_epoch(now);
            loop {
                rx_batch.clear();
                let count = c.bridge.pop_batch(&mut rx_batch, 64);
                if count == 0 {
                    break;
                }
                for frame in rx_batch.drain(..) {
                    if frame.generation >> 8 == c.observed_reset_epoch.saturating_sub(1) {
                        c.handle_inbound(&core, &frame.data, now);
                    }
                    c.bridge.recycle(frame.data);
                }
            }
            c.drive_retransmissions(now);
            c.drive_tx(now);
            c.emit_due_acks(true, now);
            c.flush_ctrl();
            c.sweep_completed(now);
            c.next_wakeup(now)
        };

        tokio::select! {
            _ = &mut cancelled => break,
            _ = wake.0.notified() => {},
            _ = tx_wake.notified() => {},
            _ = telemetry.tick() => {
                core.borrow_mut().refresh_stats();
            }
            _ = tokio::time::sleep(sleep_dur) => {},
        }
    }
    core.borrow_mut().refresh_stats();
}

async fn client_accept_loop(
    core: Rc<RefCell<MuxCore>>,
    listener: TcpListener,
    routing: Option<(Arc<crate::routing::Policy>, crate::proxy::Egress)>,
) {
    let slots = Arc::new(tokio::sync::Semaphore::new(512));
    while let Ok((mut stream, peer)) = listener.accept().await {
        let Some((dst_ip, dst_port)) = original_dst(stream.as_raw_fd()) else {
            continue;
        };
        if !core.borrow().acl.allowed_service_ip(dst_ip) {
            continue;
        }
        let Some((policy, egress)) = routing.as_ref() else {
            open_split(core.clone(), stream, dst_ip, dst_port);
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (core, policy, egress) = (core.clone(), policy.clone(), egress.clone());
        tokio::task::spawn_local(async move {
            let _slot = slot;
            // With device rules, the SYN has already passed through nft.
            // A later DNS grant must not reopen that decision.
            let current = policy.latest().unwrap_or_else(|| policy.clone());
            let hint = current.config.devices.is_empty()
                && matches!(peer.ip(),std::net::IpAddr::V4(client) if policy.direct_hint(client,dst_ip));
            let inspect = current.inspect_tls();
            drop(current);
            if hint
                || (dst_port == 443
                    && inspect
                    && matches!(peer.ip(),std::net::IpAddr::V4(client) if crate::proxy::direct_tls(&stream, &policy,client,dst_ip).await))
            {
                if let Ok(mut out) = egress
                    .connect(true, SocketAddr::new(dst_ip.into(), dst_port))
                    .await
                {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
                }
            } else {
                open_split(core, stream, dst_ip, dst_port);
            }
        });
    }
}
fn open_split(core: Rc<RefCell<MuxCore>>, stream: TcpStream, dst_ip: Ipv4Addr, dst_port: u16) {
    let raw_fd = stream.as_raw_fd();
    let (allowed, split_cfg, stream_id, entry) = {
        let mut c = core.borrow_mut();
        configure_tcp_fd(raw_fd, &c.split_cfg, false);
        let sid = c.alloc_stream_id();
        let tcp_rc = Rc::new(stream);
        let now = Instant::now();
        let rwnd = c.initial_receive_window(now);
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            sid,
            Some(tcp_rc),
            StreamState::Opening,
            Some((dst_ip, dst_port)),
            rwnd,
            rwnd,
            now,
        )));
        c.streams.insert(sid, entry.clone());
        c.counters.total_streams += 1;
        let mut buf = [0u8; 32];
        if let Some(n) = encode_open(&mut buf, sid, dst_ip, dst_port, rwnd) {
            let p = c.best_control_path();
            c.queue_ctrl(p, buf[..n].to_vec());
        }
        entry.borrow_mut().open_attempts = 1;
        entry.borrow_mut().next_open_retry = now + OPEN_RETRY_INTERVAL;
        (true, c.split_cfg.clone(), sid, entry)
    };
    if allowed {
        let core_c = core.clone();
        tokio::task::spawn_local(async move {
            drive_stream_io(core_c, entry, stream_id, split_cfg).await;
        });
    }
}

/// Inspect contiguous data without removing it from the normal stream writer's
/// queue. Only a signature split across mux frames needs a copy.
async fn inspect_torrent(entry: &RefCell<StreamEntry>, silent_wait: Duration) -> io::Result<bool> {
    let notify = entry.borrow().rx_write_notify.clone();
    let mut partial_deadline = None;
    let mut prefix = Vec::new();
    let mut copied_chunks = 0;
    loop {
        let deadline = {
            let st = entry.borrow();
            if st.state == StreamState::Reset {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            if let Some(first) = st.rx_ready.front() {
                let mut detection = tcp_prefix(first);
                if detection == Detection::NeedMore && st.rx_ready.len() > 1 {
                    for chunk in st.rx_ready.range(copied_chunks..) {
                        let n = chunk.len().min(TCP_PREFIX_LIMIT - prefix.len());
                        prefix.extend_from_slice(&chunk[..n]);
                        copied_chunks += 1;
                        if prefix.len() == TCP_PREFIX_LIMIT {
                            break;
                        }
                    }
                    detection = tcp_prefix(&prefix);
                }
                match detection {
                    Detection::BitTorrent => return Ok(true),
                    Detection::Other => return Ok(false),
                    Detection::NeedMore => {}
                }
            }
            let has_prefix = st.rx_prefix_seen
                || st.rx_next_offset != 0
                || !st.reorder.is_empty()
                || st.rx_fin_offset.is_some_and(|offset| offset != 0);
            let deadline = if has_prefix {
                *partial_deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(2))
            } else {
                (st.last_activity + silent_wait).min(st.created_at + OPENING_TIMEOUT)
            };
            if st.rx_fin_offset == Some(st.rx_next_offset) || Instant::now() >= deadline {
                // An entirely silent connection may need a banner from its
                // origin. Never send an incomplete candidate through the WAN.
                return if has_prefix {
                    Err(io::ErrorKind::InvalidData.into())
                } else {
                    Ok(false)
                };
            }
            deadline
        };
        let _ = tokio::time::timeout_at(deadline.into(), notify.notified()).await;
    }
}

async fn server_connect_and_drive(
    core: Rc<RefCell<MuxCore>>,
    entry: Rc<RefCell<StreamEntry>>,
    stream_id: u32,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    bittorrent_interface: Option<String>,
) {
    if entry.borrow().state == StreamState::Reset {
        return;
    }
    let (egress, split_cfg) = {
        let c = core.borrow();
        (c.egress_source, c.split_cfg.clone())
    };
    let reset = entry.borrow().reset_notify.clone();
    let mut is_bittorrent = false;
    let connect = async {
        if bittorrent_interface.is_some() {
            let srtt_us = {
                let c = core.borrow();
                c.shared_paths
                    .snapshot(usize::from(c.best_control_path()))
                    .srtt_us
            };
            // OPEN_OK must reach the client before it can return a prefix.
            let wait = Duration::from_micros(4 * u64::from(srtt_us))
                .clamp(Duration::from_millis(250), Duration::from_secs(2));
            is_bittorrent = inspect_torrent(&entry, wait).await?;
        }
        let sock = TcpSocket::new_v4()?;
        if let Some(interface) = bittorrent_interface.as_deref().filter(|_| is_bittorrent) {
            crate::bittorrent::egress::bind_socket(&sock, interface)?;
        } else if let Some((src_ip, ifindex)) = egress {
            sock.bind(SocketAddr::V4(SocketAddrV4::new(src_ip, 0)))?;
            let raw = sock.as_raw_fd();
            let idx = ifindex as libc::c_int;
            let rc = unsafe {
                libc::setsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    SO_BINDTOIFINDEX,
                    (&idx as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        configure_tcp_fd(sock.as_raw_fd(), &split_cfg, true);
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            sock.connect(SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port))),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "origin connect timed out"))?
    };
    let connected = tokio::select! {
        biased;
        _ = reset.notified() => return,
        result = connect => result,
    };

    match connected {
        Ok(stream) => {
            configure_tcp_fd(stream.as_raw_fd(), &split_cfg, true);
            {
                let mut c = core.borrow_mut();
                let rwnd = {
                    let mut st = entry.borrow_mut();
                    if st.state == StreamState::Reset {
                        return;
                    }
                    if st.state == StreamState::AwaitingOrigin {
                        st.init_rwnd = split_cfg.max_stream_window_bytes as u32;
                        st.ack_due = true;
                        if st.last_advertised_rwnd < 65_536 {
                            st.window_open_retries = 8;
                        }
                    }
                    st.tcp = Some(Rc::new(stream));
                    st.state = StreamState::Established;
                    let now = Instant::now();
                    st.last_activity = now;
                    if bittorrent_interface.is_none() {
                        let rwnd = c.stream_receive_window(&st, now);
                        st.init_rwnd = rwnd;
                        st.last_advertised_rwnd = rwnd;
                    }
                    st.init_rwnd
                };
                if is_bittorrent {
                    c.counters.bittorrent_streams += 1;
                }
                if bittorrent_interface.is_none() {
                    c.send_open_ok(stream_id, rwnd);
                }
                c.tx_wake.notify_one();
            }
            drive_stream_io(core, entry, stream_id, split_cfg).await;
        }
        Err(_) => {
            let mut c = core.borrow_mut();
            {
                let mut st = entry.borrow_mut();
                st.state = StreamState::Reset;
                st.reset_notify.notify_waiters();
            }
            let mut buf = [0u8; 16];
            if let Some(n) = encode_reset(&mut buf, stream_id, 1) {
                let p = c.best_control_path();
                c.queue_ctrl(p, buf[..n].to_vec());
            }
        }
    }
}

async fn drive_stream_io(
    core: Rc<RefCell<MuxCore>>,
    entry: Rc<RefCell<StreamEntry>>,
    stream_id: u32,
    split_cfg: SplitTcpConfig,
) {
    let tcp = {
        let st = entry.borrow();
        let Some(tcp) = st.tcp.clone() else {
            return;
        };
        tcp
    };
    let tx_space_notify = entry.borrow().tx_space_notify.clone();
    let rx_write_notify = entry.borrow().rx_write_notify.clone();
    let reset_notify = entry.borrow().reset_notify.clone();

    let read_entry = entry.clone();
    let read_core = core.clone();
    let read_tcp = tcp.clone();
    let read_reset = reset_notify.clone();
    let reader = async move {
        let available = read_core.borrow().pool.available.clone();
        let window = split_cfg.max_stream_window_bytes;
        loop {
            let must_wait = {
                let st = read_entry.borrow();
                if st.state == StreamState::Reset || st.tx_fin_queued {
                    break;
                }
                read_core.borrow_mut().pool.read_wait(&st, window)
            };
            if let Some(reason) = must_wait {
                tokio::select! {
                    _ = read_reset.notified() => break,
                    _ = tx_space_notify.notified() => {},
                    _ = available.notified(), if reason == buffer::Wait::Pool => {},
                }
                continue;
            }
            tokio::select! {
                biased;
                _ = read_reset.notified() => break,
                res = read_tcp.readable() => {
                    if res.is_err() {
                        break;
                    }
                }
            }
            loop {
                // Other streams can spend the available space during the
                // await. Bound each syscall, including reads within one burst.
                let mut c = read_core.borrow_mut();
                let cap = {
                    let st = read_entry.borrow();
                    if st.state != StreamState::Established || st.tx_fin_queued {
                        break;
                    }
                    c.pool.tx_credit(&st, window)
                };
                if cap == 0 {
                    break;
                }
                match read_tcp.try_read(&mut c.read_scratch[..cap]) {
                    Ok(0) => {
                        let mut st = read_entry.borrow_mut();
                        st.tx_fin_queued = true;
                        st.last_activity = Instant::now();
                        if !c.tx_queue.contains(&stream_id) {
                            c.tx_queue.push_back(stream_id);
                        }
                        c.tx_wake.notify_one();
                        return;
                    }
                    Ok(n) => {
                        let mut st = read_entry.borrow_mut();
                        st.compact_pending_tx();
                        st.pending_tx.extend_from_slice(&c.read_scratch[..n]);
                        st.last_activity = Instant::now();
                        c.pool.charge_tx(n);
                        if !c.tx_queue.contains(&stream_id) {
                            c.tx_queue.push_back(stream_id);
                        }
                        c.tx_wake.notify_one();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        entry_reset(&mut c, &read_entry, stream_id);
                        return;
                    }
                }
            }
        }
    };

    let write_entry = entry.clone();
    let write_core = core.clone();
    let write_tcp = tcp.clone();
    let write_reset = reset_notify;
    let writer = async move {
        loop {
            let (has_ready, fin_ready, was_reset) = {
                let st = write_entry.borrow();
                (
                    !st.rx_ready.is_empty(),
                    st.rx_ready.is_empty()
                        && !st.rx_fin_delivered
                        && st.rx_fin_offset == Some(st.rx_next_offset),
                    st.state == StreamState::Reset,
                )
            };
            if was_reset {
                break;
            }
            if fin_ready {
                unsafe {
                    libc::shutdown(write_tcp.as_raw_fd(), libc::SHUT_WR);
                }
                write_entry.borrow_mut().rx_fin_delivered = true;
                write_core.borrow().tx_wake.notify_one();
                break;
            }
            if !has_ready {
                rx_write_notify.notified().await;
                continue;
            }
            if write_entry.borrow().state == StreamState::Reset {
                break;
            }
            let writable_ok = tokio::select! {
                biased;
                _ = write_reset.notified() => false,
                res = write_tcp.writable() => {
                    if res.is_err() {
                        let mut c = write_core.borrow_mut();
                        entry_reset(&mut c, &write_entry, stream_id);
                        false
                    } else {
                        true
                    }
                }
            };
            if !writable_ok {
                break;
            }
            let mut drained_bytes = 0usize;
            loop {
                let slice = {
                    let st = write_entry.borrow();
                    if st.rx_ready.is_empty() {
                        None
                    } else {
                        Some((st.rx_ready[0].clone(), st.rx_ready_off))
                    }
                };
                let Some((front, off)) = slice else {
                    break;
                };
                match write_tcp.try_write(&front[off..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        drained_bytes += n;
                        let mut c = write_core.borrow_mut();
                        let mut st = write_entry.borrow_mut();
                        st.last_activity = Instant::now();
                        st.rx_buffered_bytes = st.rx_buffered_bytes.saturating_sub(n);
                        c.pool.release(0, n);
                        if off + n >= front.len() {
                            st.rx_ready.pop_front();
                            st.rx_ready_off = 0;
                        } else {
                            st.rx_ready_off = off + n;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        let mut c = write_core.borrow_mut();
                        entry_reset(&mut c, &write_entry, stream_id);
                        return;
                    }
                }
            }
            if drained_bytes > 0 {
                let max_win = split_cfg.max_stream_window_bytes;
                {
                    let c = write_core.borrow();
                    let mut st = write_entry.borrow_mut();
                    let new_rwnd = c.stream_receive_window(&st, Instant::now());
                    if (st.last_advertised_rwnd == 0 && new_rwnd > 0)
                        || (st.last_advertised_rwnd < 65_536 && new_rwnd >= 65_536)
                        || new_rwnd >= st.last_advertised_rwnd.saturating_add(256 * 1024)
                        || st.rx_buffered_bytes <= max_win / 2
                    {
                        st.ack_due = true;
                        drop(st);
                        c.tx_wake.notify_one();
                    }
                }
            }
        }
    };

    tokio::join!(reader, writer);
    core.borrow().tx_wake.notify_one();
}

fn entry_reset(core: &mut MuxCore, entry: &Rc<RefCell<StreamEntry>>, stream_id: u32) {
    let mut st = entry.borrow_mut();
    if st.state == StreamState::Reset {
        return;
    }
    st.state = StreamState::Reset;
    for c in st.unacked.values_mut() {
        if let Some((pid, bytes)) = c.inflight.take() {
            core.ccs[usize::from(pid)].release_inflight(bytes);
        }
        core.pool.release(c.data.len(), 0);
    }
    st.unacked.clear();
    st.tx_space_notify.notify_one();
    st.rx_write_notify.notify_one();
    st.reset_notify.notify_waiters();
    let mut buf = [0u8; 16];
    if let Some(n) = encode_reset(&mut buf, stream_id, 3) {
        let p = core.best_control_path();
        core.queue_ctrl(p, buf[..n].to_vec());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn realtime_class_is_independent_of_wan_selection() {
        let mut table = SharedPathTable::new(2);
        let game = Some((Ipv4Addr::LOCALHOST, 5202));
        let bulk = Some((Ipv4Addr::LOCALHOST, 5201));
        for wan in [false, true] {
            table.configure_classes(wan, &[5202]);
            table.set_summary(Some(0));
            table.set_realtime(Some(1));
            assert!(table.realtime(game));
            assert!(!table.realtime(bulk));
            assert!(!table.realtime(None));
            assert_eq!(table.wan_path(game), wan.then_some(1));
            assert_eq!(table.wan_path(bulk), wan.then_some(0));
        }
    }

    use super::*;

    #[test]
    fn pending_tx_compacts_under_sustained_load() {
        let mut st = StreamEntry::new(
            1,
            None,
            StreamState::Established,
            None,
            1 << 20,
            1 << 20,
            Instant::now(),
        );
        let push = vec![0xABu8; 16 * 1024];
        for _ in 0..1000 {
            st.compact_pending_tx();
            st.pending_tx.extend_from_slice(&push);
            st.pending_tx_off += 15 * 1024 + 512;
            assert!(st.pending_tx_len() > 0);
            st.compact_pending_tx();
            assert!(
                st.pending_tx.len() <= 1024 * 1024,
                "pending_tx grew to {}",
                st.pending_tx.len()
            );
            assert!(
                st.pending_tx.capacity() <= 4 * 1024 * 1024,
                "pending_tx capacity grew to {}",
                st.pending_tx.capacity()
            );
        }
    }

    fn make_test_core(role: Role) -> (Rc<RefCell<MuxCore>>, RingEndpoint) {
        let wake = Arc::new(NotifyWaker::new());
        let (engine_ring, peer_ring) = RingBridge::new(64, 1 << 20, wake).unwrap();
        let shared_paths = Arc::new(SharedPathTable::new(1));
        shared_paths.update(
            0,
            PathSnapshot {
                state: 2,
                payload_mtu: 1400,
                srtt_us: 20_000,
                latency_cost_us: 20_000,
                tx_depth: 0,
                is_stream: false,
            },
        );
        let now = Instant::now();
        let core = Rc::new(RefCell::new(MuxCore {
            acl: RuntimeAcl {
                role,
                tun_local: Ipv4Addr::new(10, 77, 0, 2),
                tun_peer: Ipv4Addr::new(10, 77, 0, 1),
                gateway: None,
                path_ips: Vec::new(),
                live_paths: None,
            },
            split_cfg: SplitTcpConfig::default(),
            scheduler: SchedulerMode::Auto,
            egress_source: None,
            bridge: peer_ring,
            shared_paths,
            ccs: std::array::from_fn(|_| PathCc::new()),
            next_tx_seq: 1,
            next_stream_id: 0,
            stripe_rr: 0,
            pool: buffer::Pool::new(SplitTcpConfig::default().max_total_memory_bytes),
            read_scratch: vec![0; TCP_READ_CHUNK],
            observed_reset_epoch: 0,
            pool_cut: [None; MAX_PATHS],
            local_boot_epoch: 42,
            peer_boot_epoch: None,
            session_reset_acked: false,
            session_reset_retries: 0,
            next_session_reset_at: now,
            streams: HashMap::new(),
            closed: Vec::new(),
            unknown_resets: Vec::new(),
            tx_queue: VecDeque::new(),
            ctrl_out: VecDeque::new(),
            tx_wake: Rc::new(Notify::new()),
            stats_out: Arc::new(Mutex::new(SplitTcpStats::default())),
            counters: Counters::default(),
        }));
        (core, engine_ring)
    }

    #[test]
    fn auto_moves_an_established_flow_to_a_better_ready_path() {
        let (core, _ring) = make_test_core(Role::Server);
        let mut core = core.borrow_mut();
        core.shared_paths = Arc::new(SharedPathTable::new(3));
        let quic = PathSnapshot {
            state: 2,
            payload_mtu: 1400,
            srtt_us: 70_000,
            latency_cost_us: 70_000,
            tx_depth: 0,
            is_stream: false,
        };
        let gre = PathSnapshot {
            srtt_us: 25_000,
            latency_cost_us: 25_000,
            ..quic
        };
        let tls = PathSnapshot {
            srtt_us: 34_000,
            latency_cost_us: 34_000,
            is_stream: true,
            ..quic
        };
        core.shared_paths.update(0, quic);
        core.shared_paths.update(1, tls);
        core.shared_paths.update(2, gre);
        let now = Instant::now();
        let mut preferred = Some(0);
        assert_eq!(
            core.pick_data_path(&mut preferred, 1400, None, false, now),
            Some((2, 1400))
        );

        // GRE remains reachable but has exhausted its send window.
        let window = core.ccs[2].cwnd_bytes();
        core.ccs[2].on_send(window, now);
        assert_eq!(
            core.pick_data_path(&mut preferred, 1400, None, false, now),
            Some((1, 1400))
        );
        // A retransmission must also be able to use TLS while QUIC is online.
        assert_eq!(
            core.pick_data_path(&mut preferred, 1400, Some(2), true, now),
            Some((1, 1400))
        );
        core.ccs[2].release_inflight(window);
        let later = now + Duration::from_secs(1);
        assert_eq!(
            core.pick_data_path(&mut preferred, 1400, None, false, later),
            Some((2, 1400))
        );

        // The socket may still be writable even though health probes report loss.
        core.shared_paths.update(
            2,
            PathSnapshot {
                latency_cost_us: 90_000,
                ..gre
            },
        );
        assert_eq!(
            core.pick_data_path(&mut preferred, 1400, None, false, later),
            Some((1, 1400))
        );
        // Healthy paths take precedence over a cheaper degraded route.
        core.shared_paths
            .update(1, PathSnapshot { state: 1, ..tls });
        assert_eq!(
            core.pick_data_path(&mut preferred, 1400, None, false, later),
            Some((0, 1400))
        );
        core.shared_paths
            .update(0, PathSnapshot { state: 0, ..quic });
        core.shared_paths
            .update(2, PathSnapshot { state: 0, ..gre });
        assert_eq!(
            core.pick_data_path(&mut preferred, 1400, Some(1), true, later),
            Some((1, 1400))
        );
    }

    #[test]
    fn a_delayed_open_in_the_same_epoch_keeps_live_data_and_fin() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let dst = Ipv4Addr::new(192, 0, 2, 80);
        let stream = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::Established,
            Some((dst, 443)),
            4096,
            4096,
            now,
        )));
        let mut c = core.borrow_mut();
        c.peer_boot_epoch = Some(42);
        c.streams.insert(7, stream.clone());
        let mut frame = [0; 32];
        let n = encode_data(&mut frame, 7, 0, 2, 0, true, b"sent once").unwrap();
        c.handle_inbound(&core, &frame[..n], now);
        let n = encode_open(&mut frame, 7, dst, 443, 4096).unwrap();
        c.handle_inbound(&core, &frame[..n], now + Duration::from_secs(2));
        assert!(Rc::ptr_eq(&stream, &c.streams[&7]));
        assert_eq!(stream.borrow().state, StreamState::Established);
        assert_eq!(stream.borrow().rx_fin_offset, Some(9));
        assert_eq!(stream.borrow().rx_ready[0], &b"sent once"[..]);
        assert!(matches!(
            decode(&c.ctrl_out[0].1),
            Some(StreamFrame::OpenOk { stream_id: 7, .. })
        ));
        // A genuine new peer boot still invalidates the old connection.
        let n = encode_session_reset(&mut frame, 43).unwrap();
        c.handle_inbound(&core, &frame[..n], now + Duration::from_secs(3));
        assert_eq!(stream.borrow().state, StreamState::Reset);
        assert!(c.streams.is_empty());
    }

    #[test]
    fn fin_is_pending_until_an_ack_covers_the_exact_end_or_the_stream_times_out() {
        let (core, ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let mut c = core.borrow_mut();
        let mut stream = StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, now);
        stream.tx_next_offset = 12;
        stream.peer_cum_offset = 12;
        stream.tx_fin_queued = true;
        stream.rx_fin_offset = Some(0);
        stream.rx_fin_delivered = true;
        let entry = Rc::new(RefCell::new(stream));
        c.streams.insert(7, entry.clone());
        c.tx_queue.push_back(7);
        c.drive_tx(now);
        for i in 1..=25 {
            let t = now + Duration::from_millis(i * 100);
            c.drive_retransmissions(t);
            c.sweep_completed(t);
        }
        assert!(entry.borrow().fin_retries >= FIN_FAST_RETRIES);
        assert!(!entry.borrow().tx_fin_acked);
        assert!(c.streams.contains_key(&7));
        let mut frames = vec![];
        assert!(ring.pop_batch(&mut frames, 64) > usize::from(FIN_FAST_RETRIES));
        assert!(frames.iter().all(|f| matches!(
            decode(&f.data),
            Some(StreamFrame::Fin {
                stream_id: 7,
                final_offset: 12
            })
        )));
        let mut ack = [0; 64];
        for (i, off) in [12, 14, 13].into_iter().enumerate() {
            let t = now + Duration::from_secs(3 + i as u64);
            let n = encode_ack(&mut ack, 7, off, 0, 0, 0, 0, &[]).unwrap();
            c.handle_inbound(&core, &ack[..n], t);
            c.sweep_completed(t);
            assert_eq!(entry.borrow().tx_fin_acked, off == 13);
            assert_eq!(c.streams.contains_key(&7), off != 13);
        }
    }

    #[test]
    fn a_lost_final_ack_is_repeatable_only_for_the_closed_stream_and_offset() {
        for role in [Role::Client, Role::Server] {
            let (core, _ring) = make_test_core(role);
            let mut c = core.borrow_mut();
            let now = Instant::now();
            c.peer_boot_epoch = Some(11);
            for id in [7, 8] {
                let mut stream =
                    StreamEntry::new(id, None, StreamState::Established, None, 4096, 4096, now);
                stream.tx_fin_sent = true;
                stream.tx_fin_acked = true;
                stream.rx_next_offset = 9;
                stream.rx_fin_offset = Some(9);
                stream.rx_fin_delivered = true;
                if id == 8 {
                    stream.state = StreamState::Reset;
                }
                c.streams.insert(id, Rc::new(RefCell::new(stream)));
            }
            c.sweep_completed(now);
            assert!(c.streams.is_empty());
            let mut frame = [0; 64];
            for (id, offset) in [(7, 8), (8, 9), (7 + CLOSED_STREAM_SLOTS as u32, 9)] {
                let n = encode_fin(&mut frame, id, offset).unwrap();
                c.handle_inbound(&core, &frame[..n], now);
            }
            assert!(c.ctrl_out.is_empty());
            for encoded in [false, true] {
                let n = if encoded {
                    encode_data(&mut frame, 7, 4, 9, 0, true, b"again").unwrap()
                } else {
                    encode_fin(&mut frame, 7, 9).unwrap()
                };
                c.handle_inbound(&core, &frame[..n], now + Duration::from_secs(17));
                let (_, ack) = c.ctrl_out.pop_front().unwrap();
                assert!(matches!(
                    decode(&ack),
                    Some(StreamFrame::Ack {
                        stream_id: 7,
                        cum_offset: 10,
                        delivered_delta: 0,
                        sack_count: 0,
                        ..
                    })
                ));
                c.handle_inbound(&core, &frame[..n], now + HALF_CLOSE_TIMEOUT);
                if encoded {
                    let (_, rst) = c.ctrl_out.pop_front().unwrap();
                    assert!(matches!(
                        decode(&rst),
                        Some(StreamFrame::Reset { stream_id: 7, .. })
                    ));
                } else {
                    assert!(c.ctrl_out.is_empty());
                }
            }
            c.reset_all_streams();
            let n = encode_fin(&mut frame, 7, 9).unwrap();
            c.handle_inbound(&core, &frame[..n], now);
            assert!(c.ctrl_out.is_empty());
        }
    }

    #[test]
    fn late_open_after_close_does_not_dial_again_or_cross_a_peer_restart() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let dst = Ipv4Addr::new(192, 0, 2, 80);
        let mut c = core.borrow_mut();
        c.peer_boot_epoch = Some(42);
        let mut frame = [0; 32];
        for id in [7, 8] {
            let mut stream = StreamEntry::new(
                id,
                None,
                StreamState::Established,
                Some((dst, 443)),
                4096,
                4096,
                now,
            );
            if id == 7 {
                stream.tx_fin_sent = true;
                stream.tx_fin_acked = true;
                stream.rx_fin_delivered = true;
            } else {
                stream.state = StreamState::Reset;
            }
            c.streams.insert(id, Rc::new(RefCell::new(stream)));
            c.sweep_completed(now);
            assert!(c.streams.is_empty());
            let n = encode_open(&mut frame, id, dst, 443, 4096).unwrap();
            c.handle_inbound(&core, &frame[..n], now + Duration::from_secs(2));
            assert!(c.streams.is_empty());
            c.handle_inbound(&core, &frame[..n], now + Duration::from_secs(17));
            assert!(c.streams.is_empty());
            assert!(c.closed_stream(id, now + HALF_CLOSE_TIMEOUT).is_none());
            assert!(c
                .closed_stream(id + CLOSED_STREAM_SLOTS as u32, now)
                .is_none());
        }
        assert_eq!(c.ctrl_out.len(), 2);
        assert!(c
            .ctrl_out
            .iter()
            .all(|(_, f)| matches!(decode(f), Some(StreamFrame::Reset { stream_id: 8, .. }))));
        let n = encode_session_reset(&mut frame, 43).unwrap();
        c.handle_inbound(&core, &frame[..n], now + Duration::from_secs(3));
        assert!(c.closed.is_empty());
        assert_eq!(c.ctrl_out.len(), 1);
        assert_eq!(
            decode(&c.ctrl_out[0].1),
            Some(StreamFrame::SessionResetAck { epoch: 43 })
        );
    }

    #[test]
    fn an_expired_rto_does_not_busy_poll_during_a_complete_outage() {
        let (core, _ring) = make_test_core(Role::Server);
        let mut c = core.borrow_mut();
        let now = Instant::now();
        let path = c.shared_paths.snapshot(0);
        let mut stream = StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, now);
        stream.pending_tx.resize(256, 1);
        c.streams.insert(7, Rc::new(RefCell::new(stream)));
        c.tx_queue.push_back(7);
        c.drive_tx(now);
        c.shared_paths.update(0, PathSnapshot { state: 0, ..path });
        let later = now + Duration::from_secs(1);
        c.drive_retransmissions(later);
        assert_eq!(c.counters.retransmits, 0);
        assert_eq!(c.next_wakeup(later), Duration::from_millis(25));
        c.shared_paths.update(0, path);
        c.drive_retransmissions(later);
        assert_eq!(c.counters.retransmits, 1);
    }

    #[test]
    fn opening_retries_back_off_then_leave_time_to_connect_without_busy_waiting() {
        let (core, ring) = make_test_core(Role::Client);
        let mut c = core.borrow_mut();
        c.session_reset_acked = true;
        let now = Instant::now();
        let mut st = StreamEntry::new(
            7,
            None,
            StreamState::Opening,
            Some((Ipv4Addr::new(192, 0, 2, 1), 443)),
            4096,
            4096,
            now,
        );
        st.open_attempts = FAST_OPEN_ATTEMPTS - 1;
        c.streams.insert(7, Rc::new(RefCell::new(st)));
        c.drive_retransmissions(now);
        c.drive_retransmissions(now + OPEN_RETRY_INTERVAL);
        c.drive_retransmissions(now + OPEN_BACKOFF);
        let deadline = now + OPENING_TIMEOUT - CONNECT_TIMEOUT;
        c.drive_retransmissions(deadline);
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 2);
        assert!(frames
            .iter()
            .all(|f| f.data[0] == crate::stream_wire::MP_OPEN));
        assert_eq!(c.next_wakeup(deadline), Duration::from_millis(25));
    }

    #[test]
    fn a_busy_healthy_path_does_not_spill_data_onto_a_degraded_one() {
        let (core, _ring) = make_test_core(Role::Server);
        let mut c = core.borrow_mut();
        let now = Instant::now();
        let path = c.shared_paths.snapshot(0);
        c.shared_paths = Arc::new(SharedPathTable::new(2));
        c.shared_paths.update(0, PathSnapshot { state: 1, ..path });
        c.shared_paths.update(
            1,
            PathSnapshot {
                payload_mtu: 1200,
                ..path
            },
        );
        let full = c.ccs[1].cwnd_bytes();
        c.ccs[1].on_send(full, now);
        for mode in [
            SchedulerMode::Auto,
            SchedulerMode::Stripe,
            SchedulerMode::PerFlow,
        ] {
            c.scheduler = mode;
            assert_eq!(c.pick_data_path(&mut Some(0), 1400, None, false, now), None);
        }
        c.shared_paths.update(1, PathSnapshot { state: 0, ..path });
        assert_eq!(
            c.pick_data_path(&mut None, 1400, None, false, now),
            Some((0, 1400))
        );
    }

    #[test]
    fn a_quiet_bulk_burst_repeats_only_the_latest_ack_on_a_healthy_sibling() {
        let (core, ring) = make_test_core(Role::Client);
        let mut c = core.borrow_mut();
        let now = Instant::now();
        let path = c.shared_paths.snapshot(0);
        c.shared_paths = Arc::new(SharedPathTable::new(2));
        c.shared_paths.update(0, path);
        c.shared_paths.update(1, path);
        let mut stream = StreamEntry::new(
            7,
            None,
            StreamState::Established,
            None,
            1 << 20,
            1 << 20,
            now,
        );
        stream.rx_next_offset = BACKUP_ACK_BYTES - 1;
        stream.rx_delivered_since_ack = (BACKUP_ACK_BYTES - 1) as u32;
        stream.last_rx_tx_seq = 8;
        stream.ack_due = true;
        let entry = Rc::new(RefCell::new(stream));
        c.streams.insert(7, entry.clone());
        c.emit_due_acks(true, now);
        assert!(entry.borrow().backup_ack.is_none());
        for i in [1, 2] {
            let mut s = entry.borrow_mut();
            s.rx_next_offset += 1;
            s.rx_delivered_since_ack = 1;
            s.ack_due = true;
            drop(s);
            c.emit_due_acks(true, now + Duration::from_millis(i));
        }
        c.flush_ctrl();
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 3);
        assert!(frames.iter().all(|f| f.generation == 0));
        frames.clear();
        let idle = now + Duration::from_millis(2) + BACKUP_ACK_IDLE;
        c.emit_due_acks(true, idle - Duration::from_millis(1));
        assert_eq!(c.counters.backup_acks, 0);
        c.emit_due_acks(true, idle);
        c.emit_due_acks(true, idle + Duration::from_secs(2));
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert_eq!(frames[0].generation, 1);
        assert!(matches!(decode(&frames[0].data), Some(StreamFrame::Ack {
            cum_offset, acked_tx_seq: 0, delivered_delta: 0, sack_count: 0, ..
        }) if cum_offset == BACKUP_ACK_BYTES + 1));
        assert_eq!(c.counters.backup_acks, 1);
        assert_eq!(entry.borrow().last_ack_at, now + Duration::from_millis(2));
        c.shared_paths.update(1, PathSnapshot { state: 1, ..path });
        entry.borrow_mut().backup_ack = Some((idle, 0));
        c.emit_due_acks(true, idle + Duration::from_secs(3));
        assert_eq!(c.counters.backup_acks, 1);
    }

    #[test]
    fn closed_window_releases_flight_and_probes_the_last_acked_byte_only() {
        let (core, ring) = make_test_core(Role::Server);
        let mut c = core.borrow_mut();
        let start = Instant::now();
        let mut stream =
            StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, start);
        stream.pending_tx.extend_from_slice(b"abcdef");
        c.pool.charge_tx(6);
        let entry = Rc::new(RefCell::new(stream));
        c.streams.insert(7, entry.clone());
        c.tx_queue.push_back(7);
        c.drive_tx(start);
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        frames.clear();

        // The peer consumed only a prefix and filled the rest of its budget
        // with unrelated data. We retain only the unacknowledged suffix.
        let mut ack = [0; 64];
        let n = encode_ack(&mut ack, 7, 3, 0, 0, 2, 3, &[]).unwrap();
        let closed = start + Duration::from_millis(30);
        c.handle_inbound(&core, &ack[..n], closed);
        assert_eq!(c.pool.used(), 3);
        assert_eq!(c.ccs[0].inflight_bytes(), 0);
        assert!(entry.borrow().needs_window_probe());
        c.drive_retransmissions(closed);
        c.drive_retransmissions(closed + WINDOW_PROBE_INITIAL);
        assert_eq!(c.counters.retransmits, 0);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert!(matches!(
            decode(&frames.pop().unwrap().data),
            Some(StreamFrame::Data {
                offset: 2,
                payload: b"c",
                fin: false,
                ..
            })
        ));
        let open = closed + Duration::from_millis(250);
        let n = encode_ack(&mut ack, 7, 3, 4096, 0, 3, 0, &[]).unwrap();
        c.handle_inbound(&core, &ack[..n], open);
        c.drive_retransmissions(open);
        assert_eq!(c.counters.window_resumes, 1);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert!(matches!(
            decode(&frames[0].data),
            Some(StreamFrame::Data {
                offset: 3,
                payload: b"def",
                ..
            })
        ));
        let n = encode_ack(&mut ack, 7, 6, 4096, 0, 4, 3, &[]).unwrap();
        c.handle_inbound(&core, &ack[..n], open + ACK_DELAY);
        assert_eq!(c.pool.used(), 0);
        assert_eq!(c.ccs[0].inflight_bytes(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refused_prefix_never_becomes_a_silent_origin_dial() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::AwaitingOrigin,
            None,
            PRECONNECT_WINDOW,
            4096,
            now,
        )));
        {
            let mut c = core.borrow_mut();
            c.pool = buffer::Pool::new(256 * 1024);
            c.pool.charge_rx(224 * 1024);
            c.streams.insert(7, entry.clone());
            let mut frame = [0; 64];
            let n = encode_data(&mut frame, 7, 0, 2, 0, false, b"\x13BitTorrent").unwrap();
            c.handle_inbound(&core, &frame[..n], now);
            assert_eq!(entry.borrow().rx_next_offset, 0);
            assert!(entry.borrow().rx_ready.is_empty());
            assert_eq!(c.counters.bytes_rx, 0);
            assert_eq!(entry.borrow().state, StreamState::AwaitingOrigin);
        }
        assert_eq!(
            inspect_torrent(&entry, Duration::ZERO)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_rejected_first_record_recovers_even_if_the_first_window_update_is_lost() {
        let (core, ring) = make_test_core(Role::Server);
        let mut c = core.borrow_mut();
        let now = Instant::now();
        let mut stream = StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, now);
        stream.pending_tx.extend_from_slice(b"abcdef");
        stream.tx_fin_queued = true;
        c.pool.charge_tx(6);
        let entry = Rc::new(RefCell::new(stream));
        c.streams.insert(7, entry.clone());
        c.tx_queue.push_back(7);
        c.drive_tx(now);
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        frames.clear();
        let mut ack = [0; 64];
        let n = encode_ack(&mut ack, 7, 0, 0, 0, 2, 0, &[]).unwrap();
        c.handle_inbound(&core, &ack[..n], now);
        assert_eq!(entry.borrow().peer_rwnd, 0);
        assert_eq!(c.ccs[0].inflight_bytes(), 0);
        c.drive_retransmissions(now);
        let probe_at = now + WINDOW_PROBE_INITIAL;
        c.drive_retransmissions(probe_at);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert!(matches!(
            decode(&frames.pop().unwrap().data),
            Some(StreamFrame::Data {
                offset: 0,
                payload: b"a",
                fin: false,
                ..
            })
        ));
        // Only two more bytes fit. The FIN must stay on the remaining tail.
        let n = encode_ack(&mut ack, 7, 1, 2, 0, 3, 1, &[]).unwrap();
        c.handle_inbound(&core, &ack[..n], probe_at + ACK_DELAY);
        c.drive_retransmissions(probe_at + ACK_DELAY);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert!(matches!(
            decode(&frames.pop().unwrap().data),
            Some(StreamFrame::Data {
                offset: 1,
                payload: b"bc",
                fin: false,
                ..
            })
        ));
        assert_eq!(c.pool.used(), 5);
        let n = encode_ack(&mut ack, 7, 3, 4096, 0, 4, 2, &[]).unwrap();
        c.handle_inbound(&core, &ack[..n], probe_at + ACK_DELAY * 2);
        c.drive_retransmissions(probe_at + ACK_DELAY * 2);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert!(matches!(
            decode(&frames.pop().unwrap().data),
            Some(StreamFrame::Data {
                offset: 3,
                payload: b"def",
                fin: true,
                ..
            })
        ));
        let n = encode_ack(&mut ack, 7, 7, 4096, 0, 5, 3, &[]).unwrap();
        c.handle_inbound(&core, &ack[..n], probe_at + ACK_DELAY * 3);
        assert_eq!(c.pool.used(), 0);
        assert_eq!(c.ccs[0].inflight_bytes(), 0);
        assert!(entry.borrow().tx_fin_acked);
        assert_eq!(c.counters.bytes_tx, 6);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resetting_a_full_stream_wakes_an_unrelated_reader() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let mut c = core.borrow_mut();
        c.pool = buffer::Pool::new(256 * 1024);
        let mut other =
            StreamEntry::new(8, None, StreamState::Established, None, 262144, 262144, now);
        other.pending_tx.resize(16384, 1);
        c.pool.charge_tx(other.pending_tx.len());
        let mut busy =
            StreamEntry::new(7, None, StreamState::Established, None, 262144, 262144, now);
        busy.pending_tx.resize(180224, 2);
        c.pool.charge_tx(busy.pending_tx.len());
        let entry = Rc::new(RefCell::new(busy));
        c.streams.insert(7, entry.clone());
        // Make sure this exercises the reset of already-sent data.
        c.tx_queue.push_back(7);
        c.drive_tx(now);
        assert!(!entry.borrow().unacked.is_empty());
        assert!(matches!(
            c.pool.read_wait(&other, 262144),
            Some(buffer::Wait::Pool)
        ));
        let signal = c.pool.available.clone();
        let woke = signal.notified();
        entry_reset(&mut c, &entry, 7);
        assert!(c.pool.tx_credit(&other, 262144) > 0);
        c.sweep_completed(now);
        assert_eq!(c.pool.used(), 16384);
        drop(c);
        tokio::time::timeout(Duration::from_secs(1), woke)
            .await
            .unwrap();
    }

    #[test]
    fn lost_window_update_recovers_without_inserting_a_byte() {
        let (sender, tx) = make_test_core(Role::Server);
        let (receiver, rx) = make_test_core(Role::Client);
        let start = Instant::now();
        let mut frames = vec![];
        let entry = |win| {
            Rc::new(RefCell::new(StreamEntry::new(
                7,
                None,
                StreamState::Established,
                None,
                4096,
                win,
                start,
            )))
        };
        let send = entry(3);
        let recv = entry(4096);
        send.borrow_mut().pending_tx.extend_from_slice(b"abcde");
        {
            let mut s = sender.borrow_mut();
            s.streams.insert(7, send.clone());
            s.pool.charge_tx(5);
            s.tx_queue.push_back(7);
            s.drive_tx(start);
        }
        assert_eq!(tx.pop_batch(&mut frames, 4), 1);
        {
            let mut r = receiver.borrow_mut();
            r.streams.insert(7, recv.clone());
            r.split_cfg.max_stream_window_bytes = 3;
            r.handle_inbound(&receiver, &frames.pop().unwrap().data, start);
            r.emit_due_acks(true, start + ACK_DELAY);
            r.flush_ctrl();
        }
        assert_eq!(rx.pop_batch(&mut frames, 4), 1);
        let zero = frames.pop().unwrap();
        let at = start + Duration::from_millis(25);
        sender.borrow_mut().handle_inbound(&sender, &zero.data, at);
        assert_eq!(send.borrow().peer_rwnd, 0);
        assert!(send.borrow().unacked.is_empty());
        // The application drains the receiver. Drop every spontaneous update.
        assert_eq!(recv.borrow_mut().rx_ready.pop_front().unwrap(), &b"abc"[..]);
        recv.borrow_mut().rx_buffered_bytes = 0;
        receiver.borrow_mut().pool.release(0, 3);
        for ms in [0, 50, 100, 150, 200, 201, 202, 205, 225, 300, 450, 600] {
            let now = at + Duration::from_millis(ms);
            let mut s = sender.borrow_mut();
            s.drive_retransmissions(now);
            s.drive_tx(now);
            s.flush_ctrl();
        }
        // First probe is also lost. A second one asks for the current window.
        assert_eq!(tx.pop_batch(&mut frames, 16), 2);
        let probe = frames.pop().unwrap();
        frames.clear();
        assert!(matches!(
            decode(&probe.data),
            Some(StreamFrame::Data {
                offset: 2,
                payload: b"c",
                fin: false,
                ..
            })
        ));
        let now = at + Duration::from_millis(630);
        assert_eq!(send.borrow().tx_next_offset, 3);
        assert_eq!(sender.borrow().ccs[0].inflight_bytes(), 0);
        assert_eq!(sender.borrow().pool.used(), 2);
        {
            let mut r = receiver.borrow_mut();
            r.handle_inbound(&receiver, &probe.data, now);
            r.emit_due_acks(true, now + ACK_DELAY);
            r.flush_ctrl();
            assert!(recv.borrow().rx_ready.is_empty());
            assert_eq!(r.counters.bytes_rx, 3);
        }
        assert_eq!(rx.pop_batch(&mut frames, 4), 1);
        {
            let mut s = sender.borrow_mut();
            s.handle_inbound(&sender, &frames.pop().unwrap().data, now + ACK_DELAY);
            s.drive_tx(now + ACK_DELAY);
            assert_eq!(s.counters.bytes_tx, 5);
            assert_eq!(s.counters.retransmits, 0);
        }
        assert_eq!(tx.pop_batch(&mut frames, 4), 1);
        receiver
            .borrow_mut()
            .handle_inbound(&receiver, &frames[0].data, now + ACK_DELAY);
        assert_eq!(recv.borrow().rx_ready[0], &b"de"[..]);
        assert_eq!(recv.borrow().rx_next_offset, 5);
    }

    #[test]
    fn three_later_sacks_on_a_healthy_alternate_can_unblock_a_tls_prefix() {
        let (core, _ring) = make_test_core(Role::Server);
        let mut c = core.borrow_mut();
        let now = Instant::now();
        // The third datagram must remain inside its own RTO while testing
        // the independent timer on the missing TLS prefix.
        let base = PathSnapshot {
            srtt_us: 150_000,
            latency_cost_us: 150_000,
            ..c.shared_paths.snapshot(0)
        };
        let tls = PathSnapshot {
            is_stream: true,
            srtt_us: 100_000,
            ..base
        };
        c.shared_paths = Arc::new(SharedPathTable::new(2));
        c.shared_paths.update(0, tls);
        let mut stream = StreamEntry::new(7, None, StreamState::Established, None, 8192, 8192, now);
        stream.pending_tx.resize(100, 1);
        let entry = Rc::new(RefCell::new(stream));
        c.streams.insert(7, entry.clone());
        c.tx_queue.push_back(7);
        c.drive_tx(now);
        c.shared_paths.update(0, PathSnapshot { state: 0, ..tls });
        c.shared_paths.update(1, base);
        entry.borrow_mut().pending_tx.resize(3 * 1400, 2);
        c.tx_queue.push_back(7);
        c.drive_tx(now + Duration::from_millis(20));
        c.shared_paths.update(0, tls);
        let mut ack = [0; 64];
        for (t, count) in [(150, 2), (205, 2), (210, 3)] {
            if count == 3 {
                c.shared_paths.update(
                    1,
                    PathSnapshot {
                        tx_depth: 200,
                        ..base
                    },
                );
            }
            let n = encode_ack(
                &mut ack,
                7,
                0,
                8192,
                1,
                0,
                0,
                &[SackBlock {
                    start_rel: 100,
                    len: count * 1400,
                }],
            )
            .unwrap();
            let at = now + Duration::from_millis(t);
            c.handle_inbound(&core, &ack[..n], at);
            c.drive_retransmissions(at);
            assert_eq!(c.counters.retransmits, 0);
        }
        c.shared_paths.update(1, base);
        c.drive_retransmissions(now + Duration::from_millis(215));
        assert_eq!(c.counters.retransmits, 1);
        assert_eq!(entry.borrow().unacked[&0].path_id, 1);
        assert_eq!(entry.borrow().unacked[&0].data.len(), 100);
        assert_eq!(c.ccs[0].inflight_bytes(), 0);
        assert_eq!(c.ccs[1].inflight_bytes(), 100 + MP_DATA_HDR);
    }

    #[test]
    fn jumbo_data_and_fin_survive_full_ring_and_retransmission() {
        let (core, ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let mut c = core.borrow_mut();
        let payload = vec![0x51; MAX_RECORD_MTU as usize - MP_DATA_HDR];
        let slot = PathSnapshot {
            payload_mtu: payload.len() as u16,
            is_stream: true,
            ..c.shared_paths.snapshot(0)
        };
        c.shared_paths.update(0, slot);
        let mut stream = StreamEntry::new(
            7,
            None,
            StreamState::Established,
            None,
            1 << 20,
            1 << 20,
            now,
        );
        stream.pending_tx.extend_from_slice(&payload);
        stream.tx_fin_queued = true;
        let entry = Rc::new(RefCell::new(stream));
        c.streams.insert(7, entry.clone());
        c.tx_queue.push_back(7);
        c.pool.charge_tx(payload.len());
        for _ in 0..64 {
            assert!(c.send_frame(0, &[1]));
        }
        c.drive_tx(now);
        assert_eq!(entry.borrow().tx_next_offset, 0);
        assert!(!entry.borrow().tx_fin_sent);
        assert_eq!(entry.borrow().pending_tx_len(), payload.len());
        assert_eq!(c.pool.used(), payload.len());
        assert_eq!(c.counters.bytes_tx, 0);
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 64), 64);
        frames.clear();
        c.drive_tx(now);
        assert_eq!(entry.borrow().pending_tx_len(), 0);
        assert!(entry.borrow().tx_fin_sent);
        c.drive_retransmissions(now + Duration::from_secs(1));
        assert_eq!(ring.pop_batch(&mut frames, 4), 2);
        for f in frames {
            assert_eq!(f.data.len(), MAX_RECORD_MTU as usize);
            assert!(matches!(decode(&f.data), Some(StreamFrame::Data {
                offset: 0, fin: true, payload: bytes, ..
            }) if bytes == payload));
        }
        assert_eq!(c.counters.bytes_tx, payload.len() as u64);
        assert_eq!(c.counters.retransmits, 1);
        assert_eq!(c.pool.used(), payload.len());
        assert_eq!(c.ccs[0].inflight_bytes(), MAX_RECORD_MTU as usize);
    }

    #[test]
    fn similar_carriers_only_need_one_record_to_repair_a_full_size_chunk() {
        let (core, ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let mut c = core.borrow_mut();
        let path = PathSnapshot {
            payload_mtu: 1440,
            ..c.shared_paths.snapshot(0)
        };
        c.shared_paths = Arc::new(SharedPathTable::new(2));
        c.shared_paths.update(0, path);
        c.shared_paths.update(
            1,
            PathSnapshot {
                payload_mtu: 1424,
                is_stream: true,
                ..path
            },
        );
        let mut stream = StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, now);
        stream.pending_tx.resize(2848, 41);
        c.pool.charge_tx(stream.pending_tx.len());
        c.streams.insert(7, Rc::new(RefCell::new(stream)));
        c.tx_queue.push_back(7);
        c.drive_tx(now);
        c.shared_paths.update(0, PathSnapshot { state: 0, ..path });
        c.drive_retransmissions(now);
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 8), 4);
        assert_eq!(c.counters.retransmits, 2);
        for (frame, (path, offset)) in frames.iter().zip([(0, 0), (0, 1424), (1, 0), (1, 1424)]) {
            assert_eq!(frame.generation, path);
            assert!(matches!(decode(&frame.data), Some(StreamFrame::Data {
                offset: off, payload, ..
            }) if off == offset && payload.len() == 1424));
        }
    }

    #[test]
    fn smaller_standby_sends_the_tail_without_a_fake_timeout() {
        let (core, ring) = make_test_core(Role::Server);
        let mut c = core.borrow_mut();
        let now = Instant::now();
        let fast = c.shared_paths.snapshot(0);
        c.shared_paths = Arc::new(SharedPathTable::new(2));
        c.shared_paths.update(0, fast);
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::Established,
            None,
            4096,
            4096,
            now,
        )));
        entry.borrow_mut().pending_tx.extend_from_slice(&[42; 1400]);
        entry.borrow_mut().tx_fin_queued = true;
        c.streams.insert(7, entry.clone());
        c.pool.charge_tx(1400);
        c.tx_queue.push_back(7);
        c.drive_tx(now);
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        frames.clear();
        c.shared_paths.update(0, PathSnapshot { state: 1, ..fast });
        c.shared_paths.update(
            1,
            PathSnapshot {
                is_stream: true,
                payload_mtu: 1200,
                srtt_us: 250_000,
                ..fast
            },
        );
        for _ in 0..3 {
            c.drive_retransmissions(now);
        }
        assert_eq!(ring.pop_batch(&mut frames, 4), 2);
        for (frame, (expected, len, last)) in
            frames.iter().zip([(0, 1200, false), (1200, 200, true)])
        {
            assert_eq!(frame.generation, 1);
            let Some(StreamFrame::Data {
                offset,
                path_id,
                payload,
                fin,
                ..
            }) = decode(&frame.data)
            else {
                panic!("expected data")
            };
            assert_eq!(
                (offset, path_id, payload.len(), fin),
                (expected, 1, len, last)
            );
        }
        assert_eq!(c.ccs[0].inflight_bytes(), 0);
        assert_eq!(c.ccs[1].inflight_bytes(), 1400 + 2 * MP_DATA_HDR);
        assert_eq!(entry.borrow().tx_seq_index.len(), 2);
        assert_eq!(c.pool.used(), 1400);
    }

    #[test]
    fn tls_member_loss_repairs_old_offsets_once_and_preserves_stream() {
        let (core, _ring) = make_test_core(Role::Server);
        let mut core = core.borrow_mut();
        let now = Instant::now();
        core.shared_paths = Arc::new(SharedPathTable::new(1));
        core.shared_paths.update(
            0,
            PathSnapshot {
                state: 2,
                payload_mtu: 1400,
                srtt_us: 30_000,
                latency_cost_us: 30_000,
                tx_depth: 0,
                is_stream: true,
            },
        );
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::Established,
            None,
            4096,
            4096,
            now,
        )));
        entry.borrow_mut().pending_tx.extend_from_slice(&[42; 256]);
        core.streams.insert(7, entry.clone());
        core.tx_queue.push_back(7);
        core.drive_tx(now);
        core.shared_paths.request_pool_repair(0);
        core.drive_retransmissions(now + Duration::from_millis(20));
        assert_eq!(core.counters.retransmits, 0);
        for t in [100, 150, 200] {
            core.drive_retransmissions(now + Duration::from_millis(t));
        }
        assert_eq!(core.counters.retransmits, 1);
        assert_eq!(entry.borrow().unacked[&0].retransmits, 1);
        assert!(entry.borrow().state == StreamState::Established);
        assert_eq!(core.counters.path_migrations, 0);
    }

    #[test]
    fn degraded_chunk_waits_for_a_usable_alternate_without_resending_in_a_loop() {
        let (core, _ring) = make_test_core(Role::Server);
        let mut core = core.borrow_mut();
        let now = Instant::now();
        core.shared_paths = Arc::new(SharedPathTable::new(2));
        let tls = PathSnapshot {
            state: 2,
            payload_mtu: 1400,
            srtt_us: 34_000,
            latency_cost_us: 34_000,
            tx_depth: 0,
            is_stream: true,
        };
        core.shared_paths.update(0, tls);
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::Established,
            None,
            4096,
            4096,
            now,
        )));
        entry.borrow_mut().pending_tx.extend_from_slice(&[42; 256]);
        core.streams.insert(7, entry.clone());
        core.tx_queue.push_back(7);
        core.drive_tx(now);
        let outstanding = core.ccs[0].inflight_bytes();
        assert!(outstanding >= 256);
        core.shared_paths
            .update(0, PathSnapshot { state: 1, ..tls });
        core.shared_paths.update(
            1,
            PathSnapshot {
                is_stream: false,
                ..tls
            },
        );
        core.ccs[1].on_send(2 * 1024 * 1024, now);
        for _ in 0..3 {
            core.drive_retransmissions(now);
        }
        assert_eq!(core.counters.retransmits, 0);
        assert_eq!(core.ccs[0].inflight_bytes(), outstanding);
        core.drive_retransmissions(now + Duration::from_millis(50));
        assert_eq!(core.counters.path_migrations, 1);
        assert_eq!(core.ccs[0].inflight_bytes(), 0);
        assert_eq!(entry.borrow().unacked[&0].path_id, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bittorrent_open_retry_preserves_reordered_prefix_and_window() {
        LocalSet::new()
            .run_until(async {
                let (core, _ring) = make_test_core(Role::Server);
                core.borrow_mut().acl.gateway = Some(
                    serde_json::from_value(serde_json::json!({
                        "mode": "server", "egress_interface": "eth0", "egress_source_ip": "192.0.2.1",
                        "bittorrent": { "interface": "wg0" }
                    }))
                    .unwrap(),
                );
                let now = Instant::now();
                let mut open = [0; 32];
                let n = encode_open(&mut open, 7, Ipv4Addr::new(192, 0, 2, 2), 50001, 1 << 20).unwrap();
                let open = &open[..n];
                core.borrow_mut().handle_inbound(&core, open, now);
                let entry = core.borrow().streams[&7].clone();
                assert_eq!(entry.borrow().state, StreamState::AwaitingOrigin);
                let (_, ack) = core.borrow_mut().ctrl_out.pop_front().unwrap();
                assert_eq!(
                    decode(&ack),
                    Some(StreamFrame::OpenOk {
                        stream_id: 7,
                        init_rwnd: PRECONNECT_WINDOW
                    })
                );

                let handshake = b"\x13BitTorrent protocol";
                let mut frame = [0; 64];
                for (offset, data) in [(7, &handshake[7..]), (0, &handshake[..7])] {
                    let n = encode_data(&mut frame, 7, offset, 1, 0, false, data).unwrap();
                    core.borrow_mut().handle_inbound(&core, &frame[..n], now);
                }
                core.borrow_mut().handle_inbound(&core, open, now);
                assert!(Rc::ptr_eq(&entry, &core.borrow().streams[&7]));
                assert_eq!(core.borrow().counters.total_streams, 1);
                assert!(inspect_torrent(&entry, Duration::ZERO).await.unwrap());
                assert_eq!(entry.borrow().rx_ready[0].as_ref(), &handshake[..7]);
                assert_eq!(entry.borrow().rx_ready[1].as_ref(), &handshake[7..]);
                assert_eq!(
                    entry.borrow().receive_window(&core.borrow().pool, 1 << 20),
                    PRECONNECT_WINDOW - handshake.len() as u32
                );
                // Cancel before the queued origin task gets a turn.
                core.borrow_mut().abort_and_remove_stream(7);
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bittorrent_prefix_timeout_fin_and_reset() {
        let entry = RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::AwaitingOrigin,
            None,
            PRECONNECT_WINDOW,
            1 << 20,
            Instant::now(),
        ));
        assert!(!inspect_torrent(&entry, Duration::ZERO).await.unwrap());
        {
            let mut st = entry.borrow_mut();
            st.rx_ready.push_back(Bytes::from_static(b"\x13Bit"));
            st.rx_next_offset = 4;
            st.rx_fin_offset = Some(4);
        }
        assert_eq!(
            inspect_torrent(&entry, Duration::ZERO)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        entry.borrow_mut().state = StreamState::Reset;
        assert_eq!(
            inspect_torrent(&entry, Duration::ZERO)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn absent_bittorrent_device_cannot_fall_back_to_reachable_origin() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (core, _ring) = make_test_core(Role::Server);
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::AwaitingOrigin,
            None,
            PRECONNECT_WINDOW,
            1 << 20,
            Instant::now(),
        )));
        entry
            .borrow_mut()
            .rx_ready
            .push_back(Bytes::from_static(b"\x13BitTorrent protocol"));
        entry.borrow_mut().rx_next_offset = 20;
        tokio::time::timeout(
            Duration::from_secs(1),
            server_connect_and_drive(
                core,
                entry.clone(),
                7,
                Ipv4Addr::LOCALHOST,
                port,
                Some("pk-nonexistent".into()),
            ),
        )
        .await
        .expect("failed BitTorrent egress bind must reset the stream immediately");
        assert_eq!(entry.borrow().state, StreamState::Reset);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn session_reset_clears_stale_streams_and_sends_ack() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::Established,
            Some((Ipv4Addr::new(1, 1, 1, 1), 443)),
            1 << 20,
            1 << 20,
            now,
        )));
        core.borrow_mut().streams.insert(7, entry.clone());
        let mut buf = [0u8; 16];
        let n = encode_session_reset(&mut buf, 999).unwrap();
        core.borrow_mut().handle_inbound(&core, &buf[..n], now);
        assert!(core.borrow().streams.is_empty());
        assert_eq!(entry.borrow().state, StreamState::Reset);
        assert_eq!(core.borrow().peer_boot_epoch, Some(999));
        let (_, ack_wire) = core.borrow_mut().ctrl_out.pop_front().expect("ack");
        assert_eq!(
            decode(&ack_wire),
            Some(StreamFrame::SessionResetAck { epoch: 999 })
        );
    }

    #[test]
    fn sweep_reaps_half_closed_and_opening_timeouts() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let half_closed = Rc::new(RefCell::new(StreamEntry::new(
            1,
            None,
            StreamState::Established,
            Some((Ipv4Addr::new(1, 1, 1, 1), 443)),
            1 << 20,
            1 << 20,
            now - HALF_CLOSE_TIMEOUT - Duration::from_secs(1),
        )));
        half_closed.borrow_mut().tx_fin_queued = true;
        let stuck_open = Rc::new(RefCell::new(StreamEntry::new(
            2,
            None,
            StreamState::Opening,
            Some((Ipv4Addr::new(8, 8, 8, 8), 443)),
            1 << 20,
            1 << 20,
            now - OPENING_TIMEOUT - Duration::from_secs(1),
        )));
        let healthy = Rc::new(RefCell::new(StreamEntry::new(
            3,
            None,
            StreamState::Established,
            Some((Ipv4Addr::new(9, 9, 9, 9), 443)),
            1 << 20,
            1 << 20,
            now,
        )));
        {
            let mut c = core.borrow_mut();
            c.streams.insert(1, half_closed.clone());
            c.streams.insert(2, stuck_open.clone());
            c.streams.insert(3, healthy.clone());
            c.sweep_completed(now);
        }
        assert!(!core.borrow().streams.contains_key(&1));
        assert!(!core.borrow().streams.contains_key(&2));
        assert!(core.borrow().streams.contains_key(&3));
        assert_eq!(half_closed.borrow().state, StreamState::Reset);
        assert_eq!(stuck_open.borrow().state, StreamState::Reset);
    }

    #[test]
    fn open_collision_replaces_stale_or_mismatched_stream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = LocalSet::new();
        local.block_on(&rt, async {
            let (core, _ring) = make_test_core(Role::Server);
            let now = Instant::now();
            // Existing stream 5 had data flowing to 1.1.1.1:443
            let old = Rc::new(RefCell::new(StreamEntry::new(
                5,
                None,
                StreamState::Established,
                Some((Ipv4Addr::new(1, 1, 1, 1), 443)),
                1 << 20,
                1 << 20,
                now,
            )));
            old.borrow_mut().rx_next_offset = 100;
            core.borrow_mut().streams.insert(5, old.clone());

            // Incoming Open for stream 5 to 40.114.177.156:443 must reset old & insert new
            let mut buf = [0u8; 32];
            let n =
                encode_open(&mut buf, 5, Ipv4Addr::new(40, 114, 177, 156), 443, 1 << 20).unwrap();
            core.borrow_mut().handle_inbound(&core, &buf[..n], now);
            assert_eq!(old.borrow().state, StreamState::Reset);
            let current = core.borrow().streams.get(&5).cloned().expect("replaced");
            assert_eq!(
                current.borrow().dst,
                Some((Ipv4Addr::new(40, 114, 177, 156), 443))
            );
            assert_eq!(current.borrow().state, StreamState::Opening);
        });
    }

    #[test]
    fn reordered_older_ack_cannot_inflate_peer_rwnd_while_window_open_still_applies() {
        let (core, _ring) = make_test_core(Role::Client);
        let now = Instant::now();
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            9,
            None,
            StreamState::Established,
            Some((Ipv4Addr::new(1, 1, 1, 1), 443)),
            1 << 20,
            PRECONNECT_WINDOW,
            now,
        )));
        entry.borrow_mut().tx_next_offset = PRECONNECT_WINDOW as u64;
        core.borrow_mut().streams.insert(9, entry.clone());

        let mut ack_new = [0u8; 64];
        let n_new = encode_ack(
            &mut ack_new,
            9,
            PRECONNECT_WINDOW as u64,
            0,
            0,
            2,
            8192,
            &[],
        )
        .unwrap();
        core.borrow_mut()
            .handle_inbound(&core, &ack_new[..n_new], now);
        assert_eq!(entry.borrow().peer_cum_offset, PRECONNECT_WINDOW as u64);
        assert_eq!(entry.borrow().peer_rwnd, 0);

        // Stale ACK from slower multipath carrier arrives later with larger rwnd at older cum_offset.
        let mut ack_old = [0u8; 64];
        let n_old = encode_ack(&mut ack_old, 9, 8192, 8192, 1, 1, 8192, &[]).unwrap();
        core.borrow_mut()
            .handle_inbound(&core, &ack_old[..n_old], now + Duration::from_millis(5));
        assert_eq!(entry.borrow().peer_cum_offset, PRECONNECT_WINDOW as u64);
        assert_eq!(
            entry.borrow().peer_rwnd,
            0,
            "reordered older ACK must not reopen window"
        );

        // Same cum_offset window-opening ACK once server connects to origin must open peer_rwnd.
        let mut ack_open = [0u8; 64];
        let n_open = encode_ack(
            &mut ack_open,
            9,
            PRECONNECT_WINDOW as u64,
            1 << 20,
            0,
            2,
            0,
            &[],
        )
        .unwrap();
        core.borrow_mut().handle_inbound(
            &core,
            &ack_open[..n_open],
            now + Duration::from_millis(10),
        );
        assert_eq!(entry.borrow().peer_rwnd, 1 << 20);
    }

    #[test]
    fn open_collision_with_bittorrent_enabled_replaces_established_same_dst_stream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = LocalSet::new();
        local.block_on(&rt, async {
            let (core, _ring) = make_test_core(Role::Server);
            core.borrow_mut().acl.gateway = Some(
                serde_json::from_value(serde_json::json!({
                    "mode": "server", "egress_interface": "eth0", "egress_source_ip": "192.0.2.1",
                    "bittorrent": { "interface": "wg0" }
                }))
                .unwrap(),
            );
            let now = Instant::now();
            let dst = Ipv4Addr::new(198, 51, 100, 10);
            let old = Rc::new(RefCell::new(StreamEntry::new(
                11,
                None,
                StreamState::Established,
                Some((dst, 443)),
                1 << 20,
                1 << 20,
                now,
            )));
            old.borrow_mut().rx_next_offset = 4096;
            core.borrow_mut().streams.insert(11, old.clone());

            let mut open = [0u8; 32];
            let n = encode_open(&mut open, 11, dst, 443, 1 << 20).unwrap();
            core.borrow_mut().handle_inbound(&core, &open[..n], now);
            assert_eq!(old.borrow().state, StreamState::Reset);
            let replaced = core.borrow().streams.get(&11).cloned().expect("replaced");
            assert!(!Rc::ptr_eq(&old, &replaced));
            assert_eq!(replaced.borrow().state, StreamState::AwaitingOrigin);
            core.borrow_mut().abort_and_remove_stream(11);
        });
    }

    #[test]
    fn awaiting_origin_advertises_exact_zero_at_preconnect_limit_and_retries_window_open() {
        let (core, _ring) = make_test_core(Role::Server);
        let max_win = core.borrow().split_cfg.max_stream_window_bytes as u32;
        let now = Instant::now();
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            12,
            None,
            StreamState::AwaitingOrigin,
            Some((Ipv4Addr::new(198, 51, 100, 20), 80)),
            PRECONNECT_WINDOW,
            1 << 20,
            now,
        )));
        entry.borrow_mut().rx_buffered_bytes = PRECONNECT_WINDOW as usize;
        assert_eq!(
            entry
                .borrow()
                .receive_window(&core.borrow().pool, max_win as usize),
            0
        );

        entry.borrow_mut().state = StreamState::Established;
        entry.borrow_mut().last_advertised_rwnd = max_win - PRECONNECT_WINDOW;
        entry.borrow_mut().window_open_retries = 3;
        entry.borrow_mut().last_ack_at = now;
        core.borrow_mut().streams.insert(12, entry.clone());

        core.borrow_mut()
            .emit_due_acks(true, now + Duration::from_millis(125));
        assert_eq!(entry.borrow().window_open_retries, 2);
        let (_, wire) = core
            .borrow_mut()
            .ctrl_out
            .pop_front()
            .expect("window-open ack");
        match decode(&wire) {
            Some(StreamFrame::Ack { rwnd, .. }) => {
                assert_eq!(rwnd, max_win - PRECONNECT_WINDOW);
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn partial_ack_over_tls_requeues_remainder_when_window_opens_without_late_ack_duplication() {
        let (core, ring) = make_test_core(Role::Server);
        let start = Instant::now();
        {
            let mut c = core.borrow_mut();
            let p = c.shared_paths.snapshot(0);
            c.shared_paths
                .update(0, PathSnapshot { is_stream: true, ..p });
            let mut st =
                StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, start);
            st.pending_tx.extend_from_slice(b"abcdef");
            c.pool.charge_tx(6);
            c.streams.insert(7, Rc::new(RefCell::new(st)));
            c.tx_queue.push_back(7);
            c.drive_tx(start);
        }
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        let first_seq = match decode(&frames.pop().unwrap().data) {
            Some(StreamFrame::Data {
                offset: 0,
                tx_seq,
                payload: b"abcdef",
                ..
            }) => tx_seq,
            other => panic!("unexpected initial frame: {other:?}"),
        };

        // Peer accepted 3 of 6 bytes on this exact transmission, with a non-zero rwnd
        // (window expands by 60ms). Remainder must retransmit at 60ms, not wait for 400ms RTO.
        let mut ack = [0u8; 64];
        let t30 = start + Duration::from_millis(30);
        let n = encode_ack(&mut ack, 7, 3, 0, 0, first_seq, 3, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t30);
        assert_eq!(core.borrow().ccs[0].inflight_bytes(), 0);

        let t60 = start + Duration::from_millis(60);
        let n = encode_ack(&mut ack, 7, 3, 4096, 0, first_seq, 0, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t60);
        core.borrow_mut().drive_retransmissions(t60);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert!(matches!(
            decode(&frames.pop().unwrap().data),
            Some(StreamFrame::Data {
                offset: 3,
                payload: b"def",
                ..
            })
        ));

        // Second check: partial ACK with immediate non-zero window AND late-ACK anti-duplication.
        let (core2, ring2) = make_test_core(Role::Server);
        {
            let mut c = core2.borrow_mut();
            let p = c.shared_paths.snapshot(0);
            c.shared_paths
                .update(0, PathSnapshot { is_stream: true, ..p });
            let mut st =
                StreamEntry::new(9, None, StreamState::Established, None, 4096, 4096, start);
            st.pending_tx.extend_from_slice(b"abcdef");
            c.pool.charge_tx(6);
            c.streams.insert(9, Rc::new(RefCell::new(st)));
            c.tx_queue.push_back(9);
            c.drive_tx(start);
        }
        assert_eq!(ring2.pop_batch(&mut frames, 4), 1);
        let old_seq = match decode(&frames.pop().unwrap().data) {
            Some(StreamFrame::Data { tx_seq, .. }) => tx_seq,
            other => panic!("unexpected frame: {other:?}"),
        };
        // Force an RTO retransmission creating a fresher send before the late ACK arrives.
        let t_rto = start + Duration::from_millis(500);
        core2.borrow_mut().drive_retransmissions(t_rto);
        assert_eq!(ring2.pop_batch(&mut frames, 4), 1);
        let fresher_seq = match decode(&frames.pop().unwrap().data) {
            Some(StreamFrame::Data { tx_seq, .. }) => tx_seq,
            other => panic!("unexpected retx frame: {other:?}"),
        };
        assert_ne!(old_seq, fresher_seq);

        // Late partial ACK referencing old_seq arrives 10ms after fresher_seq was sent.
        // It must trim the acked prefix without duplicating the fresher in-flight send.
        let t_late = t_rto + Duration::from_millis(10);
        let n = encode_ack(&mut ack, 9, 3, 4096, 0, old_seq, 3, &[]).unwrap();
        core2.borrow_mut().handle_inbound(&core2, &ack[..n], t_late);
        core2.borrow_mut().drive_retransmissions(t_late);
        assert_eq!(
            ring2.pop_batch(&mut frames, 4),
            0,
            "late ACK must not duplicate fresher send"
        );
    }

    #[test]
    fn window_limited_frame_split_keeps_tail_and_fin_on_healthy_path() {
        let (core, ring) = make_test_core(Role::Server);
        let start = Instant::now();
        {
            let mut c = core.borrow_mut();
            let base = c.shared_paths.snapshot(0);
            c.shared_paths = Arc::new(SharedPathTable::new(2));
            c.shared_paths.update(
                0,
                PathSnapshot {
                    state: 2,
                    latency_cost_us: 10_000,
                    srtt_us: 10_000,
                    ..base
                },
            );
            c.shared_paths.update(
                1,
                PathSnapshot {
                    state: 2,
                    latency_cost_us: 80_000,
                    srtt_us: 80_000,
                    ..base
                },
            );
            let mut st =
                StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, start);
            st.pending_tx.extend_from_slice(b"abcdef");
            st.tx_fin_queued = true;
            c.pool.charge_tx(6);
            c.streams.insert(7, Rc::new(RefCell::new(st)));
            c.tx_queue.push_back(7);
            c.drive_tx(start);
        }
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert_eq!(frames[0].generation, 0);
        let seq1 = match decode(&frames.pop().unwrap().data) {
            Some(StreamFrame::Data { tx_seq, .. }) => tx_seq,
            other => panic!("unexpected frame: {other:?}"),
        };

        // Peer rejects frame (rwnd = 0), then opens window by only 2 bytes so frame splits.
        let mut ack = [0u8; 64];
        let t1 = start + Duration::from_millis(10);
        let n = encode_ack(&mut ack, 7, 0, 0, 0, seq1, 0, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t1);

        let t2 = start + Duration::from_millis(20);
        let n = encode_ack(&mut ack, 7, 0, 2, 0, seq1, 0, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t2);
        core.borrow_mut().drive_retransmissions(t2);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert_eq!(frames[0].generation, 0);
        let seq2 = match decode(&frames.pop().unwrap().data) {
            Some(StreamFrame::Data {
                offset: 0,
                payload: b"ab",
                fin: false,
                tx_seq,
                ..
            }) => tx_seq,
            other => panic!("unexpected split head: {other:?}"),
        };

        // Window expands to full: tail + FIN must stay on healthy fast path 0 with zero migrations.
        let t3 = start + Duration::from_millis(30);
        let n = encode_ack(&mut ack, 7, 2, 4096, 0, seq2, 2, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t3);
        core.borrow_mut().drive_retransmissions(t3);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert_eq!(
            frames[0].generation, 0,
            "tail and FIN must stay on healthy path 0"
        );
        assert!(matches!(
            decode(&frames.pop().unwrap().data),
            Some(StreamFrame::Data {
                offset: 2,
                payload: b"cdef",
                fin: true,
                ..
            })
        ));
        assert_eq!(core.borrow().counters.path_migrations, 0);
    }

    #[test]
    fn closed_stream_blocks_late_open_and_acks_fin_for_same_ttl() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let dst = Ipv4Addr::new(192, 0, 2, 80);
        let mut c = core.borrow_mut();
        c.peer_boot_epoch = Some(99);
        let mut st = StreamEntry::new(
            7,
            None,
            StreamState::Established,
            Some((dst, 443)),
            4096,
            4096,
            now,
        );
        st.tx_fin_sent = true;
        st.tx_fin_acked = true;
        st.rx_next_offset = 10;
        st.rx_fin_offset = Some(10);
        st.rx_fin_delivered = true;
        c.streams.insert(7, Rc::new(RefCell::new(st)));
        c.sweep_completed(now);
        assert!(c.streams.is_empty());

        // At +17s (between OPENING_TIMEOUT=12s and HALF_CLOSE_TIMEOUT=30s):
        // delayed OPEN must NOT reopen a stream, while repeat FIN must still be ACKed.
        let t17 = now + Duration::from_secs(17);
        let mut frame = [0u8; 32];
        let n_open = encode_open(&mut frame, 7, dst, 443, 4096).unwrap();
        c.handle_inbound(&core, &frame[..n_open], t17);
        assert!(c.streams.is_empty(), "delayed OPEN at 17s must be ignored");
        assert!(c.ctrl_out.is_empty());

        let n_fin = encode_fin(&mut frame, 7, 10).unwrap();
        c.handle_inbound(&core, &frame[..n_fin], t17);
        let (_, ack) = c.ctrl_out.pop_front().expect("FIN ACK at 17s");
        assert!(matches!(
            decode(&ack),
            Some(StreamFrame::Ack {
                stream_id: 7,
                cum_offset: 11,
                ..
            })
        ));
    }

    #[test]
    fn two_active_streams_split_shared_pool_without_overcommit_or_idle_starvation() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        {
            let mut c = core.borrow_mut();
            // Pool with ~86,434 bytes of common space (matching 115,244 total).
            c.pool = buffer::Pool::new(115_244);
            c.split_cfg.max_stream_window_bytes = 256 * 1024;
            for id in [1u32, 2] {
                let mut st = StreamEntry::new(
                    id,
                    None,
                    StreamState::Established,
                    None,
                    256 * 1024,
                    256 * 1024,
                    now,
                );
                st.ack_due = true;
                c.streams.insert(id, Rc::new(RefCell::new(st)));
            }
            c.emit_due_acks(false, now);
        }
        let mut advertised = HashMap::new();
        while let Some((_, wire)) = core.borrow_mut().ctrl_out.pop_front() {
            if let Some(StreamFrame::Ack {
                stream_id, rwnd, ..
            }) = decode(&wire)
            {
                advertised.insert(stream_id, rwnd as usize);
            }
        }
        let w1 = advertised[&1];
        let w2 = advertised[&2];
        assert!(w1 > 0 && w2 > 0);
        let common_budget = core.borrow().pool.limit - 2 * (core.borrow().pool.limit / 8);
        assert!(
            w1 + w2 <= common_budget,
            "combined advertised windows ({w1} + {w2}) must not overcommit shared pool ({common_budget})"
        );

        // Stream 1 fills its entire advertised window; Stream 2 must still accept 100% of its window.
        let s1 = core.borrow().streams[&1].clone();
        let s2 = core.borrow().streams[&2].clone();
        let payload1 = vec![0x11u8; w1];
        let payload2 = vec![0x22u8; w2];
        {
            let mut c = core.borrow_mut();
            let max_win = c.split_cfg.max_stream_window_bytes;
            let got1 = s1.borrow_mut().receive_payload(&mut c.pool, max_win, 0, &payload1);
            assert_eq!(got1, w1);
            let got2 = s2.borrow_mut().receive_payload(&mut c.pool, max_win, 0, &payload2);
            assert_eq!(
                got2, w2,
                "second active stream must accept its full advertised window without drops"
            );
            assert!(c.pool.used() <= c.pool.limit);
        }

        // Idle streams must NOT starve a single active stream.
        let (core_idle, _ring_idle) = make_test_core(Role::Server);
        let mut c = core_idle.borrow_mut();
        c.pool = buffer::Pool::new(115_244);
        c.split_cfg.max_stream_window_bytes = 256 * 1024;
        let idle_since = now - RX_ACTIVE_WINDOW - Duration::from_secs(1);
        for id in 10..20u32 {
            let st = StreamEntry::new(
                id,
                None,
                StreamState::Established,
                None,
                256 * 1024,
                256 * 1024,
                idle_since,
            );
            c.streams.insert(id, Rc::new(RefCell::new(st)));
        }
        let mut active = StreamEntry::new(
            1,
            None,
            StreamState::Established,
            None,
            256 * 1024,
            256 * 1024,
            now,
        );
        active.last_rx_at = Some(now);
        let active_rc = Rc::new(RefCell::new(active));
        c.streams.insert(1, active_rc.clone());
        let active_rwnd = c.stream_receive_window(&active_rc.borrow(), now) as usize;
        assert_eq!(
            active_rwnd, common_budget,
            "idle clients must not shrink active stream window"
        );
    }

    #[test]
    fn brief_zero_window_reopen_does_not_retransmit_fresh_inflight_frame() {
        let (core, ring) = make_test_core(Role::Server);
        let start = Instant::now();
        {
            let mut c = core.borrow_mut();
            let p = c.shared_paths.snapshot(0);
            c.shared_paths.update(
                0,
                PathSnapshot {
                    srtt_us: 30_000,
                    ..p
                },
            );
            let mut st =
                StreamEntry::new(7, None, StreamState::Established, None, 4096, 4096, start);
            st.pending_tx.extend_from_slice(&vec![0xAA; 1000]);
            c.pool.charge_tx(1000);
            c.streams.insert(7, Rc::new(RefCell::new(st)));
            c.tx_queue.push_back(7);
            c.drive_tx(start);
        }
        let mut frames = vec![];
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        let seq1 = match decode(&frames.pop().unwrap().data) {
            Some(StreamFrame::Data {
                offset: 0, tx_seq, ..
            }) => tx_seq,
            other => panic!("unexpected frame 1: {other:?}"),
        };

        // At t=28ms, send a second fresh frame (2ms before frame 1's ACK arrives at 30ms RTT).
        let t28 = start + Duration::from_millis(28);
        {
            let mut c = core.borrow_mut();
            {
                let mut st = c.streams[&7].borrow_mut();
                st.pending_tx.extend_from_slice(&vec![0xBB; 1000]);
            }
            c.pool.charge_tx(1000);
            c.tx_queue.push_back(7);
            c.drive_tx(t28);
        }
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        let seq2 = match decode(&frames.pop().unwrap().data) {
            Some(StreamFrame::Data {
                offset: 1000,
                tx_seq,
                ..
            }) => tx_seq,
            other => panic!("unexpected frame 2: {other:?}"),
        };

        // At t=30ms: ACK for frame 1 arrives with rwnd=0 (frame 2 is still fresh in flight).
        let mut ack = [0u8; 64];
        let t30 = start + Duration::from_millis(30);
        let n = encode_ack(&mut ack, 7, 1000, 0, 0, seq1, 1000, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t30);

        // At t=31ms (1ms later): window reopens to 4096. Frame 2 sent 3ms ago must NOT retransmit.
        let t31 = start + Duration::from_millis(31);
        let n = encode_ack(&mut ack, 7, 1000, 4096, 0, seq1, 0, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t31);
        core.borrow_mut().drive_retransmissions(t31);
        assert_eq!(
            ring.pop_batch(&mut frames, 4),
            0,
            "fresh in-flight frame must not be spuriously retransmitted on brief zero-window reopen"
        );
        assert_eq!(core.borrow().counters.retransmits, 0);

        // Contrast: if the peer explicitly rejects frame 2 (acks seq2 at cum=1000, rwnd=0)
        // and then opens the window, frame 2 MUST retransmit immediately.
        let t45 = start + Duration::from_millis(45);
        let n = encode_ack(&mut ack, 7, 1000, 0, 0, seq2, 0, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t45);
        let t46 = start + Duration::from_millis(46);
        let n = encode_ack(&mut ack, 7, 1000, 4096, 0, seq2, 0, &[]).unwrap();
        core.borrow_mut().handle_inbound(&core, &ack[..n], t46);
        core.borrow_mut().drive_retransmissions(t46);
        assert_eq!(ring.pop_batch(&mut frames, 4), 1);
        assert!(matches!(
            decode(&frames.pop().unwrap().data),
            Some(StreamFrame::Data { offset: 1000, .. })
        ));
        assert_eq!(core.borrow().counters.retransmits, 1);
    }

    #[test]
    fn data_for_unknown_or_reset_stream_emits_rate_limited_reset_rotating_paths() {
        let (core, _ring) = make_test_core(Role::Client);
        let now = Instant::now();
        {
            let mut c = core.borrow_mut();
            let base = c.shared_paths.snapshot(0);
            c.shared_paths = Arc::new(SharedPathTable::new(2));
            c.shared_paths.update(0, base);
            c.shared_paths.update(1, base);
            let mut frame = [0u8; 64];
            let n = encode_data(&mut frame, 99, 0, 1, 0, false, b"zombie").unwrap();

            // First unknown DATA emits a Reset on primary path 0.
            c.handle_inbound(&core, &frame[..n], now);
            assert_eq!(c.ctrl_out.len(), 1);
            let (p0, rst0) = c.ctrl_out.pop_front().unwrap();
            assert_eq!(p0, 0);
            assert!(matches!(
                decode(&rst0),
                Some(StreamFrame::Reset { stream_id: 99, .. })
            ));

            // Burst within cooldown is suppressed so ctrl_out cannot flood.
            for ms in [1, 20, 99] {
                c.handle_inbound(&core, &frame[..n], now + Duration::from_millis(ms));
            }
            assert!(c.ctrl_out.is_empty());

            // After cooldown, a follow-up Reset rotates onto alternate healthy path 1.
            c.handle_inbound(&core, &frame[..n], now + UNKNOWN_RESET_COOLDOWN);
            assert_eq!(c.ctrl_out.len(), 1);
            let (p1, rst1) = c.ctrl_out.pop_front().unwrap();
            assert_eq!(p1, 1);
            assert!(matches!(
                decode(&rst1),
                Some(StreamFrame::Reset { stream_id: 99, .. })
            ));

            // Orphan OpenOk on client also emits a Reset to tear down server origin.
            let n_ok = encode_open_ok(&mut frame, 100, 4096).unwrap();
            c.handle_inbound(&core, &frame[..n_ok], now);
            assert_eq!(c.ctrl_out.len(), 1);
            let (_, rst_ok) = c.ctrl_out.pop_front().unwrap();
            assert!(matches!(
                decode(&rst_ok),
                Some(StreamFrame::Reset { stream_id: 100, .. })
            ));
        }
    }

    #[test]
    fn unacked_zombie_stream_backs_off_probes_head_only_and_aborts() {
        let (core, ring) = make_test_core(Role::Server);
        let start = Instant::now();
        {
            let mut c = core.borrow_mut();
            let base = PathSnapshot {
                state: 2,
                payload_mtu: 1400,
                srtt_us: 30_000,
                latency_cost_us: 30_000,
                tx_depth: 0,
                is_stream: false,
            };
            c.shared_paths = Arc::new(SharedPathTable::new(2));
            c.shared_paths.update(0, base);
            c.shared_paths.update(1, base);
            let mut st = StreamEntry::new(
                7,
                None,
                StreamState::Established,
                None,
                1 << 20,
                1 << 20,
                start,
            );
            // Queue 200 chunks (~280 KB) to simulate a full unacked window.
            st.pending_tx.resize(200 * 1400, 0xAB);
            c.pool.charge_tx(st.pending_tx.len());
            c.streams.insert(7, Rc::new(RefCell::new(st)));
            c.tx_queue.push_back(7);
            c.drive_tx(start);
        }
        let mut frames = vec![];
        while ring.pop_batch(&mut frames, 64) > 0 {
            frames.clear();
        }

        // Advance time step by step with zero ACKs from the peer.
        let mut now = start;
        let mut retx_sent = 0usize;
        for _ in 0..2000 {
            let wait = core.borrow().next_wakeup(now).max(Duration::from_millis(25));
            now += wait;
            {
                let mut c = core.borrow_mut();
                c.drive_retransmissions(now);
                c.flush_ctrl();
                c.sweep_completed(now);
            }
            while ring.pop_batch(&mut frames, 64) > 0 {
                for f in frames.drain(..) {
                    if matches!(decode(&f.data), Some(StreamFrame::Data { .. })) {
                        retx_sent += 1;
                    }
                }
            }
            if !core.borrow().streams.contains_key(&7) {
                break;
            }
        }
        let c = core.borrow();
        assert!(
            !c.streams.contains_key(&7),
            "silent unacked stream must abort after MAX_CHUNK_RETRANSMITS (elapsed={:?})",
            now.saturating_duration_since(start)
        );
        assert!(
            now.saturating_duration_since(start) >= Duration::from_secs(20)
                && now.saturating_duration_since(start) <= Duration::from_secs(45),
            "unexpected abort duration: {:?}",
            now.saturating_duration_since(start)
        );
        // Must NOT retransmit the entire 200-chunk window on every RTO.
        // First RTO sends up to 64 chunks, subsequent backed-off rounds probe <= 2 chunks each.
        assert!(
            retx_sent <= 100,
            "zombie stream retransmitted {retx_sent} chunks instead of backing off and probing head"
        );
        assert_eq!(c.pool.used(), 0);
        assert_eq!(c.ccs[0].inflight_bytes(), 0);
        assert_eq!(c.ccs[1].inflight_bytes(), 0);
    }

    #[test]
    fn mtu_split_during_retransmit_inherits_parent_retransmit_count() {
        let (core, _ring) = make_test_core(Role::Server);
        let now = Instant::now();
        let mut c = core.borrow_mut();
        let wide = PathSnapshot {
            state: 2,
            payload_mtu: 1400,
            srtt_us: 30_000,
            latency_cost_us: 30_000,
            tx_depth: 0,
            is_stream: false,
        };
        let narrow = PathSnapshot {
            payload_mtu: 1000,
            ..wide
        };
        c.shared_paths = Arc::new(SharedPathTable::new(2));
        c.shared_paths.update(0, wide);
        let entry = Rc::new(RefCell::new(StreamEntry::new(
            7,
            None,
            StreamState::Established,
            None,
            4096,
            4096,
            now,
        )));
        entry.borrow_mut().pending_tx.resize(1400, 0x42);
        c.pool.charge_tx(1400);
        c.streams.insert(7, entry.clone());
        c.tx_queue.push_back(7);
        c.drive_tx(now);

        c.shared_paths.update(0, PathSnapshot { state: 0, ..wide });
        c.shared_paths.update(1, narrow);
        c.drive_retransmissions(now);
        let st = entry.borrow();
        assert_eq!(st.unacked[&0].retransmits, 1);
        assert!(
            st.unacked[&1000].retransmits >= 1,
            "MTU-split suffix must inherit parent retransmit count, got {}",
            st.unacked[&1000].retransmits
        );
    }
}
