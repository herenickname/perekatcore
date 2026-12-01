//! Unified Multipath Split-TCP server/client termination worker.
//! Terminates client LAN TCP connections (via netfilter redirect + SO_ORIGINAL_DST)
//! on the gateway, multiplexes ordered stream bytes natively across all healthy
//! Perekat transports (GRE, UDP/443 QUIC, TCP/443 mTLS) with userspace BBR-lite
//! and SACK recovery, and terminates egress TCP cleanly on the server gateway.
use crate::config::{Config, Role, SplitTcpConfig};
use crate::stream_cc::PathCc;
use crate::stream_wire::{
    decode, encode_ack, encode_data, encode_fin, encode_open, encode_open_ok, encode_reset,
    encode_session_reset, encode_session_reset_ack, SackBlock, StreamFrame, MAX_SACKS, MP_DATA_HDR,
};
use bytes::Bytes;
use perekat_gateway::GatewayConfig;
use perekat_linux_io::local_ifindex;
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
const MAX_OPEN_RETRIES: u8 = 8;
const ACK_DELAY: Duration = Duration::from_millis(4);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const OPENING_TIMEOUT: Duration = Duration::from_secs(12);
const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_STREAM_TIMEOUT: Duration = Duration::from_secs(600);
const SESSION_RESET_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const MAX_SESSION_RESET_RETRIES: u8 = 16;
const TELEMETRY_INTERVAL: Duration = Duration::from_millis(100);
const TCP_READ_CHUNK: usize = 64 * 1024;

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
    tx_depth: AtomicU32,
    is_stream: AtomicBool,
}

#[derive(Clone, Copy)]
pub struct PathSnapshot {
    pub state: u8,
    pub payload_mtu: u16,
    pub srtt_us: u32,
    pub tx_depth: u32,
    pub is_stream: bool,
}

pub struct SharedPathTable {
    paths: [PathSlotAtomic; MAX_PATHS],
    count: AtomicU8,
    primary_id: AtomicU8,
    session_reset_epoch: AtomicU64,
}

impl SharedPathTable {
    pub fn new(count: usize) -> Self {
        let count = count.min(MAX_PATHS) as u8;
        Self {
            paths: std::array::from_fn(|_| PathSlotAtomic::default()),
            count: AtomicU8::new(count),
            primary_id: AtomicU8::new(0),
            session_reset_epoch: AtomicU64::new(0),
        }
    }

    pub fn bump_session_reset_epoch(&self) {
        self.session_reset_epoch.fetch_add(1, Ordering::AcqRel);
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
        slot.tx_depth.store(snap.tx_depth, Ordering::Release);
        slot.is_stream.store(snap.is_stream, Ordering::Release);
    }

    pub fn set_summary(&self, primary_id: Option<u8>) {
        if let Some(id) = primary_id {
            self.primary_id.store(id, Ordering::Release);
        }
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
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub chunks_tx: u64,
    pub chunks_rx: u64,
    pub retransmits: u64,
    pub path_migrations: u64,
    pub per_path_tx_bytes: [u64; MAX_PATHS],
    pub origin_tcp_info: OriginTcpInfoStats,
}

struct Counters {
    total_streams: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    chunks_tx: u64,
    chunks_rx: u64,
    retransmits: u64,
    path_migrations: u64,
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
            bytes_tx: 0,
            bytes_rx: 0,
            chunks_tx: 0,
            chunks_rx: 0,
            retransmits: 0,
            path_migrations: 0,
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
            }) => {
                let idx = local_ifindex((*egress_source_ip).into())?
                    .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "missing egress ifindex"))?;
                Some((egress_interface.clone(), *egress_source_ip, idx))
            }
            _ => None,
        };

        let (stop, cancelled) = oneshot::channel();
        let routing = routing
            .map(|policy| Ok::<_, io::Error>((policy, crate::proxy::Egress::new(cfg)?)))
            .transpose()?;
        let cfg_clone = clone_runtime_config(cfg);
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

fn clone_runtime_config(cfg: &Config) -> RuntimeAcl {
    RuntimeAcl {
        role: cfg.role,
        tun_local: cfg.tun.local,
        tun_peer: cfg.tun.peer,
        gateway: cfg.gateway.clone(),
        path_ips: cfg
            .paths
            .iter()
            .flat_map(|p| {
                let mut v = Vec::new();
                if let std::net::IpAddr::V4(ip) = p.local.ip() {
                    v.push(ip);
                }
                if let Some(peer) = p.peer {
                    if let std::net::IpAddr::V4(ip) = peer.ip() {
                        v.push(ip);
                    }
                }
                v
            })
            .collect(),
    }
}

#[derive(Clone)]
struct RuntimeAcl {
    role: Role,
    tun_local: Ipv4Addr,
    tun_peer: Ipv4Addr,
    gateway: Option<GatewayConfig>,
    path_ips: Vec<Ipv4Addr>,
}

impl RuntimeAcl {
    fn allowed_service_ip(&self, service: Ipv4Addr) -> bool {
        if let Some(GatewayConfig::Server { egress_source_ip, .. }) = &self.gateway {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Opening,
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
    inflight: Option<(u8, usize)>,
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
    peer_rwnd: u32,
    last_advertised_rwnd: u32,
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
    rx_fin_offset: Option<u64>,
    rx_fin_delivered: bool,
    unacked_rx_pkts: u32,
    rx_delivered_since_ack: u32,
    rx_oob_gap: bool,
    last_rx_path: u8,
    last_rx_tx_seq: u32,
    last_ack_at: Instant,
    ack_due: bool,
    tx_space_notify: Rc<Notify>,
    rx_write_notify: Rc<Notify>,
    reset_notify: Rc<Notify>,
}

impl StreamEntry {
    fn new(id: u32, tcp: Option<Rc<TcpStream>>, state: StreamState, dst: Option<(Ipv4Addr, u16)>, init_rwnd: u32, peer_rwnd: u32, now: Instant) -> Self {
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
            peer_rwnd,
            last_advertised_rwnd: init_rwnd,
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
            rx_fin_offset: None,
            rx_fin_delivered: false,
            unacked_rx_pkts: 0,
            rx_delivered_since_ack: 0,
            rx_oob_gap: false,
            last_rx_path: 0,
            last_rx_tx_seq: 0,
            last_ack_at: now,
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

    fn advertised_rwnd(&self, max_win: usize) -> u32 {
        max_win.saturating_sub(self.rx_buffered_bytes) as u32
    }

    fn needs_tx_send(&self) -> bool {
        self.state == StreamState::Established
            && (self.pending_tx_len() > 0 || (self.tx_fin_queued && !self.tx_fin_sent))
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
    total_buffered_bytes: usize,
    observed_reset_epoch: u64,
    local_boot_epoch: u64,
    peer_boot_epoch: Option<u64>,
    session_reset_acked: bool,
    session_reset_retries: u8,
    next_session_reset_at: Instant,
    streams: HashMap<u32, Rc<RefCell<StreamEntry>>>,
    tx_queue: VecDeque<u32>,
    ctrl_out: VecDeque<(u8, Vec<u8>)>,
    tx_wake: Rc<Notify>,
    stats_out: Arc<Mutex<SplitTcpStats>>,
    counters: Counters,
}

impl MuxCore {
    fn reset_all_streams(&mut self) {
        let was_at_cap = self.total_buffered_bytes >= self.split_cfg.max_total_memory_bytes;
        let entries: Vec<Rc<RefCell<StreamEntry>>> = self.streams.drain().map(|(_, v)| v).collect();
        self.tx_queue.clear();
        for rc in entries {
            let mut st = rc.borrow_mut();
            st.state = StreamState::Reset;
            for c in st.unacked.values_mut() {
                if let Some((pid, bytes)) = c.inflight.take() {
                    self.ccs[usize::from(pid)].release_inflight(bytes);
                }
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(c.data.len());
            }
            st.unacked.clear();
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(st.pending_tx_len() + st.rx_buffered_bytes);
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
        self.notify_tx_space_if_below_cap(was_at_cap);
    }

    fn abort_and_remove_stream(&mut self, stream_id: u32) {
        let was_at_cap = self.total_buffered_bytes >= self.split_cfg.max_total_memory_bytes;
        if let Some(rc) = self.streams.remove(&stream_id) {
            let mut st = rc.borrow_mut();
            st.state = StreamState::Reset;
            for c in st.unacked.values_mut() {
                if let Some((pid, bytes)) = c.inflight.take() {
                    self.ccs[usize::from(pid)].release_inflight(bytes);
                }
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(c.data.len());
            }
            st.unacked.clear();
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(st.pending_tx_len() + st.rx_buffered_bytes);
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
        self.notify_tx_space_if_below_cap(was_at_cap);
    }

    fn sync_session_epoch(&mut self, now: Instant) {
        let current = self.shared_paths.session_reset_epoch();
        if current != self.observed_reset_epoch {
            self.observed_reset_epoch = current;
            self.reset_all_streams();
            if self.acl.role == Role::Client {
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

    fn best_control_path(&self) -> u8 {
        let count = self.shared_paths.count();
        let primary = self.shared_paths.primary_id.load(Ordering::Acquire);
        if usize::from(primary) < count && self.shared_paths.snapshot(usize::from(primary)).state == 2 {
            return primary;
        }
        let mut best: Option<((u8, bool, u32, u32), u8)> = None;
        for id in 0..count {
            let s = self.shared_paths.snapshot(id);
            if s.state == 0 {
                continue;
            }
            let key = (if s.state == 2 { 0 } else { 1 }, s.is_stream, s.tx_depth / 16, s.srtt_us);
            if best.is_none_or(|(b, _)| key < b) {
                best = Some((key, id as u8));
            }
        }
        best.map_or(primary.min(count.saturating_sub(1) as u8), |(_, id)| id)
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

    fn notify_tx_space_if_below_cap(&self, was_at_cap: bool) {
        if was_at_cap && self.total_buffered_bytes < self.split_cfg.max_total_memory_bytes {
            for rc in self.streams.values() {
                rc.borrow().tx_space_notify.notify_one();
            }
        }
    }

    fn send_frame(&mut self, path_id: u8, bytes: &[u8]) -> bool {
        if self.bridge.send(u64::from(path_id), bytes).is_ok() {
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
        let count = self.shared_paths.count();
        let min_chunk = payload_need.min(64).max(1);
        let has_healthy_dgram = (0..count).any(|i| {
            avoid_path != Some(i as u8) && {
                let s = self.shared_paths.snapshot(i);
                s.state == 2 && !s.is_stream && usize::from(s.payload_mtu) >= min_chunk
            }
        });

        let cc_ready = |ccs: &mut [PathCc; MAX_PATHS], id: usize, snap: PathSnapshot| -> bool {
            if snap.is_stream {
                if is_retx {
                    snap.tx_depth < 192
                } else {
                    snap.tx_depth < 128 && ccs[id].inflight_bytes() < 8 * 1024 * 1024
                }
            } else {
                let est = payload_need.min(usize::from(snap.payload_mtu)) + MP_DATA_HDR;
                if is_retx {
                    ccs[id].can_send_retx(est, now)
                } else {
                    ccs[id].can_send(est, now)
                }
            }
        };

        if self.scheduler != SchedulerMode::Stripe && avoid_path.is_none() {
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

        let mut best_rank: Option<((u8, usize, usize, u32, u32), u8, usize)> = None;
        let mut eligible_list = [0u8; MAX_PATHS];
        let mut eligible_n = 0usize;

        for id in 0..count {
            let snap = self.shared_paths.snapshot(id);
            if snap.state == 0 || usize::from(snap.payload_mtu) < min_chunk || snap.tx_depth >= 192 {
                continue;
            }
            if avoid_path == Some(id as u8) {
                continue;
            }
            if has_healthy_dgram && snap.is_stream {
                continue;
            }
            if !cc_ready(&mut self.ccs, id, snap) {
                continue;
            }
            eligible_list[eligible_n] = id as u8;
            eligible_n += 1;

            let rank = match self.scheduler {
                SchedulerMode::Auto | SchedulerMode::PerFlow => (
                    if snap.state == 2 { 0 } else { 1 },
                    usize::from(snap.is_stream),
                    self.ccs[id].inflight_bytes() / 131_072,
                    snap.tx_depth / 12,
                    snap.srtt_us,
                ),
                SchedulerMode::Stripe => (
                    if snap.state == 2 { 0 } else { 1 },
                    usize::from(snap.is_stream),
                    self.ccs[id].inflight_bytes() / usize::from(snap.payload_mtu.max(512)),
                    snap.tx_depth / 4,
                    snap.srtt_us,
                ),
            };
            if best_rank.is_none_or(|(b, _, _)| rank < b) {
                best_rank = Some((rank, id as u8, usize::from(snap.payload_mtu)));
            }
        }

        if let Some((_, chosen, mtu)) = best_rank {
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
        let mut wire_buf = [0u8; 2048];
        let mut retx_more_any = false;
        for id in ids {
            let Some(entry_rc) = self.streams.get(&id).cloned() else {
                continue;
            };
            let mut to_retransmit: Vec<(u64, bool)> = Vec::new();
            {
                let mut st = entry_rc.borrow_mut();
                if st.state == StreamState::Opening {
                    if self.acl.role == Role::Client
                        && now >= st.next_open_retry
                        && st.open_attempts < MAX_OPEN_RETRIES
                    {
                        if let Some((ip, port)) = st.dst {
                            if let Some(n) = encode_open(&mut wire_buf, st.id, ip, port, st.init_rwnd) {
                                let p = self.best_control_path();
                                if self.send_frame(p, &wire_buf[..n]) {
                                    st.open_attempts += 1;
                                    st.next_open_retry = now + OPEN_RETRY_INTERVAL;
                                }
                            }
                        }
                    }
                    continue;
                }
                if st.state != StreamState::Established {
                    continue;
                }
                if let Some(fin_due) = st.fin_next_retry {
                    if now >= fin_due && st.tx_fin_sent && !st.tx_fin_acked && st.unacked.is_empty() {
                        if st.fin_retries >= 20 {
                            st.tx_fin_acked = true;
                            st.fin_next_retry = None;
                        } else if let Some(n) = encode_fin(&mut wire_buf, st.id, st.tx_next_offset) {
                            let p = self.best_control_path();
                            if self.send_frame(p, &wire_buf[..n]) {
                                st.fin_retries = st.fin_retries.saturating_add(1);
                                st.fin_next_retry = Some(now + Duration::from_millis(80));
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
                for chunk in st.unacked.values() {
                    if chunk.sacked {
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
                    let rto = self.next_rto_for_path(chunk.path_id);
                    let timed_out = now.saturating_duration_since(chunk.sent_at) >= rto;
                    if path_cut || sack_thresh || time_thresh || timed_out {
                        to_retransmit.push((chunk.offset, path_cut || timed_out));
                    }
                }
            }

            retx_more_any |= to_retransmit.len() > 64;
            for (off, avoid_old) in to_retransmit.into_iter().take(64) {
                let (old_path, old_inflight, payload, is_fin, mut pref) = {
                    let mut st = entry_rc.borrow_mut();
                    let Some(c) = st.unacked.get_mut(&off) else {
                        continue;
                    };
                    (
                        c.path_id,
                        c.inflight.take(),
                        c.data.clone(),
                        c.is_fin,
                        st.preferred_path,
                    )
                };
                if let Some((pid, bytes)) = old_inflight {
                    self.ccs[usize::from(pid)].on_loss(bytes, now);
                }
                let avoid = avoid_old.then_some(old_path);
                let Some((new_path, mtu)) =
                    self.pick_data_path(&mut pref, payload.len(), avoid, true, now)
                else {
                    break;
                };
                // Only re-send up to `mtu` bytes cleanly; in normal paths MTUs match (~1422..1460).
                let send_slice = &payload[..payload.len().min(mtu)];
                let seq = self.alloc_tx_seq();
                if let Some(n) = encode_data(&mut wire_buf, id, off, seq, new_path, is_fin && send_slice.len() == payload.len(), send_slice) {
                    if self.send_frame(new_path, &wire_buf[..n]) {
                        self.ccs[usize::from(new_path)].on_send(n, now);
                        self.counters.retransmits += 1;
                        if new_path != old_path {
                            self.counters.path_migrations += 1;
                        }
                        let mut old_seq_opt = None;
                        {
                            let mut st = entry_rc.borrow_mut();
                            st.preferred_path = Some(new_path);
                            if let Some(c) = st.unacked.get_mut(&off) {
                                old_seq_opt = Some(c.tx_seq);
                                c.tx_seq = seq;
                                c.path_id = new_path;
                                c.sent_at = now;
                                c.retransmits = c.retransmits.saturating_add(1);
                                c.inflight = Some((new_path, n));
                            }
                            if let Some(old_seq) = old_seq_opt {
                                st.tx_seq_index.remove(&(old_path, old_seq));
                                st.tx_seq_index.insert((new_path, seq), off);
                            }
                        }
                        if send_slice.len() < payload.len() {
                            // Split oversize remainder when shrinking from 1460B -> 1422B QUIC during mid-flight cut!
                            let split_off = off + send_slice.len() as u64;
                            let rem = payload.slice(send_slice.len()..);
                            let rem_seq = self.alloc_tx_seq();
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
                                    tx_seq: rem_seq,
                                    path_id: new_path,
                                    data: rem,
                                    is_fin,
                                    sent_at: now - Duration::from_secs(1),
                                    retransmits: 0,
                                    sacked: false,
                                    inflight: None,
                                },
                            );
                            st.tx_seq_index.insert((new_path, rem_seq), split_off);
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

    fn drive_tx(&mut self, now: Instant) {
        let mut wire_buf = [0u8; 2048];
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
                let max_win = self.split_cfg.max_stream_window_bytes.saturating_sub(st.inflight_tx_len() as usize);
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
                self.tx_queue.push_back(id);
                continue;
            }
            let want = has_data.min(rwnd_rem);
            let Some((path_id, mtu)) = self.pick_data_path(&mut pref, want, None, false, now) else {
                self.tx_queue.push_front(id);
                break;
            };
            let chunk_len = want.min(mtu);
            let seq = self.alloc_tx_seq();
            let (payload, is_fin, new_off) = {
                let mut st = entry_rc.borrow_mut();
                let start = st.pending_tx_off;
                let data = Bytes::copy_from_slice(&st.pending_tx[start..start + chunk_len]);
                st.pending_tx_off += chunk_len;
                let consumed_all = st.pending_tx_off >= st.pending_tx.len();
                st.compact_pending_tx();
                if st.pending_tx_len() < 512 * 1024 {
                    st.tx_space_notify.notify_one();
                }
                let is_fin = consumed_all && st.tx_fin_queued && !st.tx_fin_sent;
                if is_fin {
                    st.tx_fin_sent = true;
                    st.fin_retries = 0;
                    st.fin_next_retry = Some(now + Duration::from_millis(120));
                }
                let off = st.tx_next_offset;
                st.tx_next_offset += chunk_len as u64;
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(chunk_len);
                (data, is_fin, off)
            };
            if let Some(n) = encode_data(&mut wire_buf, id, new_off, seq, path_id, is_fin, &payload) {
                if self.send_frame(path_id, &wire_buf[..n]) {
                    self.ccs[usize::from(path_id)].on_send(n, now);
                    self.counters.chunks_tx += 1;
                    self.counters.bytes_tx += payload.len() as u64;
                    let end = new_off + payload.len() as u64;
                    let mut st = entry_rc.borrow_mut();
                    st.preferred_path = Some(path_id);
                    st.unacked.insert(
                        new_off,
                        SentChunk {
                            offset: new_off,
                            end,
                            tx_seq: seq,
                            path_id,
                            data: payload,
                            is_fin,
                            sent_at: now,
                            retransmits: 0,
                            sacked: false,
                            inflight: Some((path_id, n)),
                        },
                    );
                    st.tx_seq_index.insert((path_id, seq), new_off);
                    self.total_buffered_bytes += end.saturating_sub(new_off) as usize;
                    if st.needs_tx_send() {
                        self.tx_queue.push_back(id);
                        rounds += 1;
                    }
                    budget -= 1;
                } else {
                    // Roll back staged chunk on ring pressure.
                    let mut st = entry_rc.borrow_mut();
                    let rem_tail = st.pending_tx[st.pending_tx_off..].to_vec();
                    st.pending_tx.clear();
                    st.pending_tx_off = 0;
                    st.pending_tx.extend_from_slice(&payload);
                    st.pending_tx.extend_from_slice(&rem_tail);
                    st.tx_next_offset = new_off;
                    if is_fin {
                        st.tx_fin_sent = false;
                    }
                    self.total_buffered_bytes += payload.len();
                    self.tx_queue.push_front(id);
                    break;
                }
            }
        }
        if budget == 0 && !self.tx_queue.is_empty() {
            self.tx_wake.notify_one();
        }
    }

    fn emit_due_acks(&mut self, force_scan: bool, now: Instant) {
        let mut wire_buf = [0u8; 512];
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            let Some(entry_rc) = self.streams.get(&id).cloned() else {
                continue;
            };
            let max_win = self.split_cfg.max_stream_window_bytes;
            let should_ack = {
                let st = entry_rc.borrow();
                st.ack_due
                    || (force_scan
                        && st.unacked_rx_pkts > 0
                        && now.saturating_duration_since(st.last_ack_at) >= ACK_DELAY)
                    || (force_scan
                        && st.last_advertised_rwnd < 65_536
                        && st.advertised_rwnd(max_win) >= 65_536
                        && now.saturating_duration_since(st.last_ack_at) >= Duration::from_millis(100))
            };
            if !should_ack {
                continue;
            }
            let (cum, rwnd, path, seq, delivered, sacks, sack_len) = {
                let mut st = entry_rc.borrow_mut();
                let mut sacks = [SackBlock { start_rel: 0, len: 0 }; MAX_SACKS];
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
                    sacks[count] = SackBlock { start_rel: rel, len };
                    count += 1;
                }
                let deliv = st.rx_delivered_since_ack;
                let rwnd = st.advertised_rwnd(max_win);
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
            if let Some(n) = encode_ack(&mut wire_buf, id, cum, rwnd, path, seq, delivered, &sacks[..sack_len]) {
                let out_path = self.best_control_path();
                self.queue_ctrl(out_path, wire_buf[..n].to_vec());
            }
        }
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
                if let Some(existing) = self.streams.get(&stream_id).cloned() {
                    let (is_live_retry, is_established, rwnd) = {
                        let st = existing.borrow();
                        let live = st.dst == Some((dst_ip, dst_port))
                            && matches!(st.state, StreamState::Opening | StreamState::Established)
                            && st.rx_next_offset == 0
                            && !st.tx_fin_queued
                            && !st.rx_fin_delivered
                            && st.rx_fin_offset.is_none();
                        (live, st.state == StreamState::Established, st.init_rwnd)
                    };
                    if is_live_retry {
                        if is_established {
                            let mut buf = [0u8; 16];
                            if let Some(n) = encode_open_ok(&mut buf, stream_id, rwnd) {
                                let p = self.best_control_path();
                                self.queue_ctrl(p, buf[..n].to_vec());
                            }
                        }
                        return;
                    }
                    // Stale/colliding stream from a restarted peer or half-closed state:
                    // tear it down cleanly before opening the replacement stream.
                    self.abort_and_remove_stream(stream_id);
                }
                let max_win = self.split_cfg.max_stream_window_bytes as u32;
                let entry = Rc::new(RefCell::new(StreamEntry::new(
                    stream_id,
                    None,
                    StreamState::Opening,
                    Some((dst_ip, dst_port)),
                    max_win,
                    init_rwnd,
                    now,
                )));
                self.streams.insert(stream_id, entry.clone());
                self.counters.total_streams += 1;
                let core_c = core_rc.clone();
                let split_cfg = self.split_cfg.clone();
                let egress = self.egress_source;
                tokio::task::spawn_local(async move {
                    server_connect_and_drive(core_c, entry, stream_id, dst_ip, dst_port, egress, split_cfg).await;
                });
            }
            StreamFrame::OpenOk { stream_id, init_rwnd } => {
                if let Some(entry_rc) = self.streams.get(&stream_id).cloned() {
                    let mut st = entry_rc.borrow_mut();
                    if st.state == StreamState::Opening {
                        st.state = StreamState::Established;
                        st.peer_rwnd = init_rwnd;
                        st.last_activity = now;
                        st.tx_space_notify.notify_one();
                        self.tx_wake.notify_one();
                    }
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
                    return;
                };
                let mut st = entry_rc.borrow_mut();
                if st.state == StreamState::Reset {
                    return;
                }
                st.last_activity = now;
                if st.state == StreamState::Opening && self.acl.role == Role::Client {
                    st.state = StreamState::Established;
                    st.tx_space_notify.notify_one();
                    self.tx_wake.notify_one();
                }
                let payload_end = offset.saturating_add(payload.len() as u64);
                if fin {
                    st.rx_fin_offset = Some(payload_end);
                }
                st.last_rx_path = path_id;
                st.last_rx_tx_seq = tx_seq;
                st.unacked_rx_pkts = st.unacked_rx_pkts.saturating_add(1);

                let new_start = offset.max(st.rx_next_offset);
                if payload_end > new_start && payload.len() >= (new_start - offset) as usize {
                    let slice = &payload[(new_start - offset) as usize..];
                    if st.rx_buffered_bytes + slice.len() <= self.split_cfg.max_stream_window_bytes
                        || new_start == st.rx_next_offset
                    {
                        if new_start == st.rx_next_offset {
                            let bytes = Bytes::copy_from_slice(slice);
                            let blen = bytes.len();
                            st.rx_ready.push_back(bytes);
                            st.rx_next_offset += blen as u64;
                            st.rx_buffered_bytes += blen;
                            st.rx_delivered_since_ack = st.rx_delivered_since_ack.saturating_add(blen as u32);
                            self.counters.chunks_rx += 1;
                            self.counters.bytes_rx += blen as u64;
                            self.total_buffered_bytes += blen;

                            // Drain any now-contiguous out-of-order entries.
                            loop {
                                let next_off = st.rx_next_offset;
                                if let Some((&k, _)) = st.reorder.first_key_value() {
                                    if k <= next_off {
                                        let (_, blk) = st.reorder.pop_first().unwrap();
                                        let blk_end = k + blk.len() as u64;
                                        if blk_end > next_off {
                                            let overlap = (next_off - k) as usize;
                                            if overlap > 0 {
                                                st.rx_buffered_bytes =
                                                    st.rx_buffered_bytes.saturating_sub(overlap);
                                                self.total_buffered_bytes =
                                                    self.total_buffered_bytes.saturating_sub(overlap);
                                            }
                                            let tail = blk.slice(overlap..);
                                            let tlen = tail.len();
                                            st.rx_ready.push_back(tail);
                                            st.rx_next_offset += tlen as u64;
                                            st.rx_delivered_since_ack =
                                                st.rx_delivered_since_ack.saturating_add(tlen as u32);
                                        } else {
                                            st.rx_buffered_bytes =
                                                st.rx_buffered_bytes.saturating_sub(blk.len());
                                            self.total_buffered_bytes =
                                                self.total_buffered_bytes.saturating_sub(blk.len());
                                        }
                                        continue;
                                    }
                                }
                                break;
                            }
                            st.rx_write_notify.notify_one();
                        } else if !st.reorder.contains_key(&new_start) {
                            let bytes = Bytes::copy_from_slice(slice);
                            let blen = bytes.len();
                            st.rx_buffered_bytes += blen;
                            self.total_buffered_bytes += blen;
                            self.counters.chunks_rx += 1;
                            self.counters.bytes_rx += blen as u64;
                            st.reorder.insert(new_start, bytes);
                            st.rx_oob_gap = true;
                        }
                    }
                } else if fin && st.rx_fin_offset == Some(st.rx_next_offset) {
                    st.rx_write_notify.notify_one();
                }

                if st.rx_fin_offset == Some(st.rx_next_offset) {
                    st.rx_write_notify.notify_one();
                }
                if st.unacked_rx_pkts >= 8 || st.rx_oob_gap || fin {
                    st.ack_due = true;
                    st.rx_oob_gap = false;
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
                let was_at_cap = self.total_buffered_bytes >= self.split_cfg.max_total_memory_bytes;
                let mut cc_ack_samples: Vec<(u8, usize, Option<Duration>)> = Vec::new();
                {
                    let mut st = entry_rc.borrow_mut();
                    st.peer_rwnd = rwnd;
                    st.last_activity = now;
                    let sample_off = st.tx_seq_index.get(&(acked_path_id, acked_tx_seq)).copied();
                    let data_cum = cum_offset.min(st.tx_next_offset);
                    if data_cum > st.peer_cum_offset {
                        st.peer_cum_offset = data_cum;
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
                            st.record_acked_meta(c.path_id, c.tx_seq, c.sent_at);
                            self.total_buffered_bytes =
                                self.total_buffered_bytes.saturating_sub(c.data.len());
                        }
                    }
                    let mut sacked_meta: Vec<(u8, u32, Instant)> = Vec::new();
                    for sb in &sacks[..sack_count] {
                        let s_start = cum_offset.saturating_add(u64::from(sb.start_rel));
                        let s_end = s_start.saturating_add(u64::from(sb.len));
                        for (&off, chunk) in st.unacked.range_mut(s_start..s_end) {
                            if chunk.end <= s_end && !chunk.sacked {
                                chunk.sacked = true;
                                sacked_meta.push((chunk.path_id, chunk.tx_seq, chunk.sent_at));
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
                    if st.tx_fin_sent && st.unacked.is_empty() && cum_offset > st.tx_next_offset {
                        st.tx_fin_acked = true;
                        st.fin_next_retry = None;
                    }
                    st.tx_space_notify.notify_one();
                    if st.needs_tx_send() && !self.tx_queue.contains(&stream_id) {
                        self.tx_queue.push_back(stream_id);
                    }
                }
                self.notify_tx_space_if_below_cap(was_at_cap);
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
                    st.rx_fin_offset = Some(final_offset);
                    st.last_activity = now;
                    if st.rx_fin_offset == Some(st.rx_next_offset) {
                        st.rx_write_notify.notify_one();
                    }
                    st.ack_due = true;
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
                    let was_at_cap =
                        self.total_buffered_bytes >= self.split_cfg.max_total_memory_bytes;
                    {
                        let mut st = entry_rc.borrow_mut();
                        st.state = StreamState::Reset;
                        for c in st.unacked.values_mut() {
                            if let Some((pid, bytes)) = c.inflight.take() {
                                self.ccs[usize::from(pid)].release_inflight(bytes);
                            }
                            self.total_buffered_bytes =
                                self.total_buffered_bytes.saturating_sub(c.data.len());
                        }
                        st.unacked.clear();
                        st.tx_space_notify.notify_one();
                        st.rx_write_notify.notify_one();
                        st.reset_notify.notify_waiters();
                    }
                    self.notify_tx_space_if_below_cap(was_at_cap);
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
        let was_at_cap = self.total_buffered_bytes >= self.split_cfg.max_total_memory_bytes;
        let stale: Vec<u32> = self
            .streams
            .iter()
            .filter_map(|(&id, s)| {
                let st = s.borrow();
                if st.is_done() {
                    return None;
                }
                let opening_expired = st.state == StreamState::Opening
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
                self.sample_stream_tcp_info(&mut st);
                for c in st.unacked.values_mut() {
                    if let Some((pid, bytes)) = c.inflight.take() {
                        self.ccs[usize::from(pid)].release_inflight(bytes);
                    }
                    self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(c.data.len());
                }
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(st.pending_tx_len() + st.rx_buffered_bytes);
                st.tcp.take();
            }
        }
        self.notify_tx_space_if_below_cap(was_at_cap);
    }

    fn refresh_stats(&mut self) {
        let rcs: Vec<Rc<RefCell<StreamEntry>>> = self.streams.values().cloned().collect();
        for rc in rcs {
            let mut st = rc.borrow_mut();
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
        guard.bytes_tx = self.counters.bytes_tx;
        guard.bytes_rx = self.counters.bytes_rx;
        guard.chunks_tx = self.counters.chunks_tx;
        guard.chunks_rx = self.counters.chunks_rx;
        guard.retransmits = self.counters.retransmits;
        guard.path_migrations = self.counters.path_migrations;
        guard.per_path_tx_bytes = self.counters.per_path_tx_bytes;
        guard.origin_tcp_info = info;
    }

    fn next_wakeup(&self, now: Instant) -> Duration {
        let mut min_wait = Duration::from_millis(25);
        for id in &self.tx_queue {
            if let Some(rc) = self.streams.get(id) {
                let st = rc.borrow();
                if st.needs_tx_send() {
                    min_wait = min_wait.min(Duration::from_millis(1));
                    break;
                }
            }
        }
        for rc in self.streams.values() {
            let st = rc.borrow();
            if self.acl.role == Role::Client && st.state == StreamState::Opening {
                min_wait = min_wait.min(st.next_open_retry.saturating_duration_since(now));
            }
            if st.unacked_rx_pkts > 0 {
                let ack_due = st.last_ack_at + ACK_DELAY;
                min_wait = min_wait.min(ack_due.saturating_duration_since(now));
            }
            if let Some(first) = st.unacked.values().next() {
                let rto = self.next_rto_for_path(first.path_id);
                let deadline = first.sent_at + rto;
                min_wait = min_wait.min(deadline.saturating_duration_since(now));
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
fn original_dst(fd: std::os::fd::RawFd) -> Option<(Ipv4Addr, u16)> {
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
        total_buffered_bytes: 0,
        observed_reset_epoch,
        local_boot_epoch,
        peer_boot_epoch: None,
        session_reset_acked: false,
        session_reset_retries: 0,
        next_session_reset_at: init_now,
        streams: HashMap::new(),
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
            c.sync_session_epoch(now);
            loop {
                rx_batch.clear();
                let count = c.bridge.pop_batch(&mut rx_batch, 64);
                if count == 0 {
                    break;
                }
                for frame in rx_batch.drain(..) {
                    c.handle_inbound(&core, &frame.data, now);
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
            let hint = matches!(peer.ip(),std::net::IpAddr::V4(client) if policy.direct_hint(client,dst_ip));
            if hint
                || (dst_port == 443
                    && !policy.config.direct_domains.is_empty()
                    && crate::proxy::direct_tls(&stream, &policy).await)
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
        let rwnd = c.split_cfg.max_stream_window_bytes as u32;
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

async fn server_connect_and_drive(
    core: Rc<RefCell<MuxCore>>,
    entry: Rc<RefCell<StreamEntry>>,
    stream_id: u32,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    egress: Option<(Ipv4Addr, u32)>,
    split_cfg: SplitTcpConfig,
) {
    let connected = (|| async {
        let sock = TcpSocket::new_v4()?;
        if let Some((src_ip, ifindex)) = egress {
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
    })()
    .await;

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
                    st.tcp = Some(Rc::new(stream));
                    st.state = StreamState::Established;
                    st.last_activity = Instant::now();
                    st.init_rwnd
                };
                let mut buf = [0u8; 16];
                if let Some(n) = encode_open_ok(&mut buf, stream_id, rwnd) {
                    let p = c.best_control_path();
                    c.queue_ctrl(p, buf[..n].to_vec());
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
        let mut scratch = vec![0u8; TCP_READ_CHUNK];
        loop {
            {
                let st = read_entry.borrow();
                if st.state == StreamState::Reset || st.tx_fin_queued {
                    break;
                }
                if st.state == StreamState::Opening
                    || st.pending_tx_len() >= 1024 * 1024
                    || st.inflight_tx_len() as usize >= split_cfg.max_stream_window_bytes
                    || read_core.borrow().total_buffered_bytes >= split_cfg.max_total_memory_bytes
                {
                    drop(st);
                    tx_space_notify.notified().await;
                    continue;
                }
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
                {
                    let st = read_entry.borrow();
                    if st.state == StreamState::Reset
                        || st.tx_fin_queued
                        || st.pending_tx_len() >= 1024 * 1024
                    {
                        break;
                    }
                }
                match read_tcp.try_read(&mut scratch) {
                    Ok(0) => {
                        let mut c = read_core.borrow_mut();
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
                        let mut c = read_core.borrow_mut();
                        let mut st = read_entry.borrow_mut();
                        st.compact_pending_tx();
                        st.pending_tx.extend_from_slice(&scratch[..n]);
                        st.last_activity = Instant::now();
                        c.total_buffered_bytes += n;
                        if !c.tx_queue.contains(&stream_id) {
                            c.tx_queue.push_back(stream_id);
                        }
                        c.tx_wake.notify_one();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        let mut c = read_core.borrow_mut();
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
            let was_at_cap = write_core.borrow().total_buffered_bytes >= split_cfg.max_total_memory_bytes;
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
                        c.total_buffered_bytes = c.total_buffered_bytes.saturating_sub(n);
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
                    let mut st = write_entry.borrow_mut();
                    let new_rwnd = st.advertised_rwnd(max_win);
                    if (st.last_advertised_rwnd < 65_536 && new_rwnd >= 65_536)
                        || new_rwnd >= st.last_advertised_rwnd.saturating_add(256 * 1024)
                        || st.rx_buffered_bytes <= max_win / 2
                    {
                        st.ack_due = true;
                        drop(st);
                        write_core.borrow().tx_wake.notify_one();
                    }
                }
                write_core.borrow().notify_tx_space_if_below_cap(was_at_cap);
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
        core.total_buffered_bytes = core.total_buffered_bytes.saturating_sub(c.data.len());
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
            },
            split_cfg: SplitTcpConfig::default(),
            scheduler: SchedulerMode::MinRtt,
            egress_source: None,
            bridge: peer_ring,
            shared_paths,
            ccs: std::array::from_fn(|_| PathCc::new()),
            next_tx_seq: 1,
            next_stream_id: 0,
            stripe_rr: 0,
            total_buffered_bytes: 0,
            observed_reset_epoch: 0,
            local_boot_epoch: 42,
            peer_boot_epoch: None,
            session_reset_acked: false,
            session_reset_retries: 0,
            next_session_reset_at: now,
            streams: HashMap::new(),
            tx_queue: VecDeque::new(),
            ctrl_out: VecDeque::new(),
            tx_wake: Rc::new(Notify::new()),
            stats_out: Arc::new(Mutex::new(SplitTcpStats::default())),
            counters: Counters::default(),
        }));
        (core, engine_ring)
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
            let n = encode_open(&mut buf, 5, Ipv4Addr::new(40, 114, 177, 156), 443, 1 << 20).unwrap();
            core.borrow_mut().handle_inbound(&core, &buf[..n], now);
            assert_eq!(old.borrow().state, StreamState::Reset);
            let current = core.borrow().streams.get(&5).cloned().expect("replaced");
            assert_eq!(current.borrow().dst, Some((Ipv4Addr::new(40, 114, 177, 156), 443)));
            assert_eq!(current.borrow().state, StreamState::Opening);
        });
    }
}
