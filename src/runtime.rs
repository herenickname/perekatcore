mod failover;
pub(crate) mod reload;
use crate::binding::Binding;
use crate::bittorrent::egress::Worker as BitTorrentWorker;
use crate::config::{Config, NetworkPath, RebindDecision, Role, Transport};
use crate::ecmp::{self, GreLaneController};
use crate::edge6;
use crate::fec::{self, Scope};
use crate::fec_budget::{self, Budget};
use crate::fec_gate::{Flows, SEND_LEASE};
use crate::hedge::{self, HedgeController};
use crate::receipt::Receipts;
use crate::{arq, compact};
use crate::{packet, Result};
use perekat_linux_io::GreSocket;
use perekat_linux_io::{
    ifindex_link_up, interface_ipv4_state, local_ifindex, wait_readable, BatchPacketError,
    BoundUdp, LinkEvent, LinkMonitor, RingEndpoint, RingFrame, SocketBuffers, Tun, TunConfig,
    UdpBatch, UdpConfig, MAX_POLL_FDS, UDP_BATCH_SIZE,
};
use perekat_path_policy::{
    Config as PolicyConfig, Delivery, PathId, PathKey, Policy, Route, TrafficClass,
};
use perekat_secure_link::{
    wire_kind, ClientHandshake, Identity, ServerHandshake, Session, WireKind,
};
use serde::Serialize;
use std::fs;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PROBE: u8 = 1;
const ACK: u8 = 2;
const READY_REQUEST: u8 = 3;
const READY: u8 = 4;
const REKEY: u8 = 5;
const WITHDRAW: u8 = 6;
const ADDRESS_CHALLENGE: u8 = 7;
const ADDRESS_ACK: u8 = 8;
const HEALTH_QUERY: u8 = 10;
const HEALTH_REPLY: u8 = 11;
const CROSS_PROBE_ACK: u8 = 0x71;
const CROSS_HEALTH_REPLY: u8 = 0x72;
const CROSS_PROBE_ACK_LEN: usize = 28;
const CROSS_HEALTH_REPLY_LEN: usize = 17;
const HEALTH_CAPABILITY: &[u8; 4] = b"RH01";
// A distinct slot in the existing padded probe allows both features at once.
const FEC_CAP_OFFSET: usize = ACK_SIZE + 4;
const DUAL_CAP_OFFSET: usize = FEC_CAP_OFFSET + 4 + fec_budget::REPORT_LEN;
const DUAL_CAP: &[u8; 4] = b"FQ01";
const ARQ_CAP_OFFSET: usize = DUAL_CAP_OFFSET + 4;
const ARQ_CAP: &[u8; 4] = b"AR01";
const HYBRID_CAP: &[u8; 4] = b"AH01";
const HYBRID_POS: usize = ARQ_CAP_OFFSET + 4;
const MARKED_ARQ: u8 = 21;

const HEALTH_QUERY_LEN: usize = 20;
const HEALTH_REPLY_LEN: usize = 19;
const HEALTH_INTERVAL: Duration = Duration::from_millis(20);
const HEALTH_ACTIVE_FOR: Duration = Duration::from_millis(500);
const PROBE_HEADER: usize = 19;
const ACK_SIZE: usize = PROBE_HEADER + 8;
const RETRY: Duration = Duration::from_millis(250);
const PROBE_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
struct Incoming {
    pn: u32,
    physical: usize,
}

enum PathIo {
    // Pollable placeholder without an IP socket until the named WAN has a lease.
    Dormant(std::os::unix::net::UnixDatagram),
    Udp(UdpSocket),
    Gre(GreSocket),
    Ring(RingEndpoint),
}

impl AsFd for PathIo {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Dormant(s) => s.as_fd(),
            Self::Udp(s) => s.as_fd(),
            Self::Gre(s) => s.as_fd(),
            Self::Ring(r) => r.as_fd(),
        }
    }
}

impl PathIo {
    fn udp(&self) -> Option<&UdpSocket> {
        match self {
            Self::Udp(s) => Some(s),
            _ => None,
        }
    }
    fn ring(&self) -> Option<&RingEndpoint> {
        match self {
            Self::Ring(r) => Some(r),
            _ => None,
        }
    }
    fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(s) => s.recv_from(buffer),
            Self::Gre(s) => s.receive(buffer),
            Self::Dormant(_) | Self::Ring(_) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }
    fn send_to(
        &self,
        bytes: &[u8],
        peer: SocketAddr,
        dscp: Option<u8>,
        gre_lane: Option<u8>,
    ) -> io::Result<usize> {
        match self {
            Self::Udp(s) => match dscp {
                Some(mark) => perekat_linux_io::send_with_dscp(s, bytes, peer, mark),
                None => s.send_to(bytes, peer),
            },
            Self::Gre(s) => s.send_with_lane(bytes, peer, dscp, gre_lane),
            Self::Dormant(_) | Self::Ring(_) => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        }
    }
    fn send_batch(
        &self,
        records: &[&[u8]],
        peer: SocketAddr,
        gre_lane: Option<u8>,
    ) -> io::Result<usize> {
        match self {
            Self::Udp(s) => perekat_linux_io::send_batch_to(s, records, peer),
            Self::Gre(s) => s.send_batch_with_lane(records, peer, gre_lane),
            Self::Dormant(_) | Self::Ring(_) => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        }
    }
}

enum CarrierLink {
    Tls(crate::tls_path::TlsLink),
    Quic(crate::quic_path::QuicLink),
}

impl CarrierLink {
    fn link_state(&self) -> (bool, u64) {
        match self {
            Self::Tls(link) => link.carrier.link_state(),
            Self::Quic(link) => link.link_state(),
        }
    }

    fn update_generation(&mut self) -> bool {
        let state = self.link_state();
        let old = match self {
            Self::Tls(link) => &mut link.observed,
            Self::Quic(link) => &mut link.observed,
        };
        if *old == state {
            return false;
        }
        *old = state;
        true
    }

    fn send_flow(
        &self,
        ring: &RingEndpoint,
        flow_hash: Option<u64>,
        bytes: &[u8],
    ) -> io::Result<()> {
        match self {
            Self::Tls(link) => link.send_flow(ring, flow_hash, bytes),
            Self::Quic(link) => link.send(ring, bytes),
        }
    }

    fn tx_depth(&self, ring: &RingEndpoint) -> usize {
        match self {
            Self::Tls(link) => link.tx_depth(),
            Self::Quic(_) => ring.tx_depth(),
        }
    }

    fn matches_generation(&self, generation: u64) -> bool {
        match self {
            Self::Tls(link) => link.matches_generation(generation),
            Self::Quic(link) => link.matches_generation(generation),
        }
    }
}

struct PathSocket {
    inner_tx: u64,
    inner_rx: u64,
    // Split-TCP data on the actual transport, including frame headers and retries.
    split_tx_bytes: u64,
    split_rx_bytes: u64,
    rebinds: u64,
    carrier: Option<CarrierLink>,
    socket: PathIo,
    base_overhead: u16,
    overhead: u16,
    gre_lane: Option<GreLaneController>,
    local: SocketAddr,
    binding: Binding,
    recv_buffer: usize,
    send_buffer: usize,
    segment_retry: Option<Instant>,
    padding: crate::probe_repair::Cache,
    compact: compact::Agreement,
    ifindex: Option<u32>,
    link_down: bool,
    receipts: Receipts,
    health_peer: Option<PathKey>,
    health_sends: crate::health_send::HealthSends,
    fec_peer: Option<PathKey>,
    dual_fec_peer: Option<PathKey>,
    arq_peer: Option<PathKey>,
    hybrid_peer: Option<PathKey>,
    hedge_peer: bool,
    quic_rotations_seen: u64,
}

enum Exchange {
    Hello(Box<ClientHandshake>, Vec<u8>),
    Finish(Session, Vec<u8>),
}

struct Attempt {
    exchange: Exchange,
    started: Instant,
    next_send: Instant,
}

#[derive(Default, Serialize)]
struct Counters {
    six_sent: u64,
    six_received: u64,
    six_rejected: u64,
    six_acks_sent: u64,
    six_acks_accepted: u64,
    compact_sent: u64,
    compact_received: u64,
    compact_rejected: u64,
    compact_probe_acks_sent: u64,
    compact_probe_acks_accepted: u64,
    tun_mtu_decreases: u64,
    tun_packets: u64,
    tun_injected: u64,
    inner_bytes_sent: u64,
    inner_bytes_received: u64,
    realtime_sent: u64,
    bulk_sent: u64,
    no_route: u64,
    oversize: u64,
    pmtu_feedback_sent: u64,
    pmtu_feedback_limited: u64,
    pmtu_feedback_errors: u64,
    pmtu_fragmented: u64,
    gateway_syn_mss_clamped: u64,
    bad_inner: u64,
    auth_or_replay_drops: u64,
    rejected_outside_window: u64,
    rejected_duplicate_number: u64,
    rejected_authentication: u64,
    unexpected_peer: u64,
    socket_drops: u64,
    gre_receive_calls: u64,
    gre_received_datagrams: u64,
    gre_batch_calls: u64,
    gre_batched_datagrams: u64,
    udp_receive_calls: u64,
    udp_received_datagrams: u64,
    udp_multi_receive_calls: u64,
    udp_truncated: u64,
    gre_invalid_envelope: u64,
    udp_invalid_source: u64,
    injected_drops: u64,
    probe_replies: u64,
    health_queries_sent: u64,
    health_replies_sent: u64,
    health_replies_matched: u64,
    health_outer_bytes_sent: u64,
    cross_probe_acks_sent: u64,
    cross_probe_acks_matched: u64,
    cross_health_replies_sent: u64,
    cross_health_replies_matched: u64,
    repair_probes_sent: u64,
    repair_embedded_records: u64,
    udp_load_original_bytes: u64,
    udp_load_copy_records: u64,
    udp_load_copy_outer_bytes: u64,
    udp_load_copy_local_busy: u64,
    udp_load_copy_stale: u64,
    udp_load_copy_send_errors: u64,
    repair_padding_used: u64,
    repair_received: u64,
    repair_ack_records_sent: u64,
    repair_ack_extra_wire_bytes: u64,
    repair_ack_delivered: u64,
    repair_replays: u64,
    repair_rejected: u64,
    repair_sink_unaccepted: u64,
    repair_sink_ambiguous: u64,
    protected_lane_tail_groups: u64,
    batch_calls: u64,
    batched_datagrams: u64,
    batch_fallback_datagrams: u64,
    udp_segment_calls: u64,
    udp_segment_records: u64,
    udp_segment_rejected: u64,
    udp_segment_short: u64,
}

fn is_split_data(kind: u8) -> bool {
    matches!(
        kind,
        crate::stream_wire::MP_DATA | crate::stream_wire::MP_DATA_FIN
    )
}

// TUN, parity and Split-TCP records share slots. A partial batch is always
// flushed before returning to poll or sending realtime traffic.
struct TxBatch {
    offload_safe: bool,
    udp_flow: [Option<crate::probe_repair::UdpFlow>; perekat_linux_io::TX_BATCH],
    flow_hash: [Option<u64>; perekat_linux_io::TX_BATCH],
    slots: [Vec<u8>; perekat_linux_io::TX_BATCH],
    lengths: [usize; perekat_linux_io::TX_BATCH],
    compacted: [u8; perekat_linux_io::TX_BATCH],
    parity: [Option<ParityKind>; perekat_linux_io::TX_BATCH],
    arq_data: [bool; perekat_linux_io::TX_BATCH],
    pressure_bits: u32,
    split_data_bits: u32,
    bulk_load: [u16; perekat_linux_io::TX_BATCH],
    replay_flow: [Option<crate::migration::Flow>; perekat_linux_io::TX_BATCH],
    count: usize,
    path: Option<(PathKey, SocketAddr)>,
}
impl TxBatch {
    fn new(max_wire: usize) -> Self {
        Self {
            offload_safe: true,
            udp_flow: [None; perekat_linux_io::TX_BATCH],
            flow_hash: [None; perekat_linux_io::TX_BATCH],
            slots: std::array::from_fn(|_| vec![0; max_wire]),
            lengths: [0; perekat_linux_io::TX_BATCH],
            compacted: [0; perekat_linux_io::TX_BATCH],
            parity: [None; perekat_linux_io::TX_BATCH],
            arq_data: [false; perekat_linux_io::TX_BATCH],
            pressure_bits: 0,
            split_data_bits: 0,
            bulk_load: [0; perekat_linux_io::TX_BATCH],
            replay_flow: [None; perekat_linux_io::TX_BATCH],
            count: 0,
            path: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParityKind {
    P,
    Q,
}
struct ParityBuffers {
    p: Vec<u8>,
    q: Vec<u8>,
}

#[derive(Default, Serialize)]
struct FecStats {
    tx_sack_signals: u64,
    rx_sack_signals: u64,
    groups_sent: u64,
    q_sent: u64,
    q_received: u64,
    q_outer_bytes_sent: u64,
    q_outer_bytes_received: u64,
    multi_delivery_events: u64,
    parity_outer_bytes_sent: u64,
    parity_received: u64,
    parity_outer_bytes_received: u64,
    data_protected: u64,
    data_observed: u64,
    recovered_packets: u64,
    recovered_bytes: u64,
    rejected_recovered_number: u64,
    sampled_groups: u64,
    full_rate_groups: u64,
    marked_received: u64,
}
impl FecStats {
    fn sent(&mut self, kind: ParityKind, outer: usize) {
        match kind {
            ParityKind::P => {
                self.groups_sent += 1;
                self.data_protected += 4;
            }
            ParityKind::Q => {
                self.q_sent += 1;
                self.q_outer_bytes_sent += outer as u64;
            }
        }
        self.parity_outer_bytes_sent += outer as u64;
    }
}
struct FecState {
    tx: fec::Tx,
    rx: fec::Rx,
    tx_flows: Flows,
    rx_flows: Flows,
    budgets: [Budget; perekat_path_policy::MAX_PATHS],
    claimed: Box<[u32; perekat_secure_link::FEC_HISTORY]>,
    stats: FecStats,
}
impl FecState {
    fn new(max_inner: usize) -> Self {
        Self {
            tx: fec::Tx::new(max_inner),
            rx: fec::Rx::new(max_inner),
            tx_flows: Flows::default(),
            rx_flows: Flows::default(),
            budgets: std::array::from_fn(|_| Budget::default()),
            claimed: Box::new([0; perekat_secure_link::FEC_HISTORY]),
            stats: FecStats::default(),
        }
    }
    fn clear(&mut self) {
        self.tx.clear();
        self.rx.clear();
        self.tx_flows.clear();
        self.rx_flows.clear();
        self.claimed.fill(0);
        self.budgets = std::array::from_fn(|_| Budget::default());
    }
}

#[derive(Default, Serialize)]
struct GroStats {
    aggregate_attempts: u64,
    aggregates: u64,
    aggregated_packets: u64,
    aggregated_inner_bytes: u64,
    singleton_writes: u64,
    fallback_groups: u64,
    fallback_packets: u64,
    ambiguous_writes: u64,
    checksum_bypasses: u64,
    scope_drops: u64,
}
#[derive(Default)]
struct InboundGro {
    table: perekat_linux_io::TunGroTable<Scope>,
    stats: GroStats,
}
struct Hybrid {
    tx: fec::Tx,
    rx: fec::Rx,
    scratch: Vec<u8>,
    originals: u64,
    offers: u64,
    rejected: u64,
}
impl Hybrid {
    fn new(limit: usize) -> Self {
        Self {
            tx: fec::Tx::new_arq(limit),
            rx: fec::Rx::new_arq(limit),
            scratch: Vec::new(),
            originals: 0,
            offers: 0,
            rejected: 0,
        }
    }
}
struct ArqState {
    hybrid: Option<Hybrid>,
    tx: arq::Tx,
    rx: arq::Rx,
    originals_sent: u64,
    original_outer_bytes_sent: u64,
    retry_outer_bytes_sent: u64,
    report_outer_bytes_sent: u64,
}
impl ArqState {
    fn new(max_inner: usize, hybrid: bool) -> Self {
        Self {
            hybrid: hybrid.then(|| Hybrid::new(max_inner)),
            tx: arq::Tx::new(max_inner),
            rx: arq::Rx::new(max_inner),
            originals_sent: 0,
            original_outer_bytes_sent: 0,
            retry_outer_bytes_sent: 0,
            report_outer_bytes_sent: 0,
        }
    }
    fn deadline(&self) -> Option<Instant> {
        match (self.tx.deadline(), self.rx.deadline()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}
#[derive(Clone, Copy)]
struct AdmittedTun {
    route: Route,
    length: usize,
}
enum TunRoute {
    Forward(AdmittedTun),
    TooLarge { best: Route, mtu: u16 },
    Unavailable,
}

#[derive(Clone, Copy)]
enum HedgeTarget {
    AlternatePath(usize),
    GreBackupLane(u8),
    QuicSecondary,
}

struct SplitTcpRuntime {
    worker: crate::split_tcp::SplitTcpWorker,
    ring: RingEndpoint,
    nft: crate::split_tcp_nft::SplitTcpNft,
    shared_paths: Arc<crate::split_tcp::SharedPathTable>,
    stats_cached: crate::split_tcp::SplitTcpStats,
}

struct Engine {
    qos: Vec<crate::qos::Controller>,
    standby: Option<failover::Standby>,
    pressure: crate::pressure::Queue,
    hedge: HedgeController,
    hedge_buf: Vec<u8>,
    compact_buf: Vec<u8>,
    gre_plain: Vec<u8>,
    migration: Option<crate::migration::Migration>,
    gro: Option<InboundGro>,
    cfg: Config,
    dashboard: Option<crate::dashboard::Dashboard>,
    stats_writer: Option<crate::stats_writer::StatsWriter>,
    dns: Option<perekat_dns::DnsForwarder>,
    split_tcp: Option<SplitTcpRuntime>,
    bittorrent: Option<BitTorrentWorker>,
    // Drop forwarding state while the owned TUN still exists.
    routing: Option<Arc<crate::routing::Policy>>,
    gateway_repair: Option<crate::gateway_repair::Worker>,
    gateway: Option<perekat_gateway::Gateway>,
    client_gateway: Option<Arc<std::sync::Mutex<perekat_gateway::Gateway>>>,
    tun: Tun,
    links: LinkMonitor,
    sockets: Vec<PathSocket>,
    carrier_ids: Vec<usize>,
    identity: Identity,
    peer_key: [u8; 32],
    responder: Option<ServerHandshake>,
    pending: Option<Attempt>,
    session: Option<Session>,
    prev_session: Option<(Session, Instant)>,
    policy: Policy,
    reachability: crate::reachability::Monitor,
    generation: u64,
    last_key: Instant,
    rekey_requested: bool,
    next_probe: Instant,
    next_stats: Instant,
    next_addr_check: Instant,
    gre_observation: Option<Instant>,
    destination_mtu: Option<crate::destination_mtu::Cache>,
    pmtu_feedback_window: Instant,
    pmtu_feedback_count: u8,
    fast_roaming: bool,
    shared_path: bool,
    health_dscp: Option<u8>,
    next_health: Option<Instant>,
    health_until: Option<Instant>,
    counters: Counters,
    flow_affinity: crate::scheduler::Affinities,
    fec: Option<FecState>,
    arq: Option<Box<ArqState>>,
}

fn open_path_socket(
    cfg: &Config,
    path: &NetworkPath,
    identity: &Identity,
    gre_bindings: Option<
        &mut std::collections::HashSet<(std::net::Ipv4Addr, std::net::Ipv4Addr, u32)>,
    >,
) -> Result<PathSocket> {
    let dormant = path.wan_cost_ms.is_some() && path.ifindex.is_none();
    let physical_ifindex = match path.ifindex {
        None if dormant => None,
        Some(i) => Some(i),
        None => local_ifindex(path.local.ip())?,
    };
    let (carrier, socket, remote, local, buffers) = match path.transport {
        Transport::Udp if dormant => (
            None,
            PathIo::Dormant(std::os::unix::net::UnixDatagram::unbound()?),
            None,
            path.local,
            SocketBuffers {
                recv_buffer: 0,
                send_buffer: 0,
            },
        ),
        Transport::Udp => {
            let udp = BoundUdp::bind(&UdpConfig {
                local: path.local,
                ifindex: path.ifindex,
                recv_buffer: 8 << 20,
                send_buffer: 8 << 20,
            })?;
            let local = udp.local_addr()?;
            let buffers = udp.buffers();
            (
                None,
                PathIo::Udp(udp.into_socket()),
                path.peer,
                local,
                buffers,
            )
        }
        Transport::Tls => {
            let (link, ring) = crate::tls_path::TlsLink::start(
                path,
                cfg.role,
                cfg.overhead(),
                cfg.embedded_tls(),
            )?;
            let local = link.carrier.local_addr();
            let buffers = SocketBuffers {
                recv_buffer: 4 << 20,
                send_buffer: 4 << 20,
            };
            (
                Some(CarrierLink::Tls(link)),
                PathIo::Ring(ring),
                Some(path.peer.unwrap_or(local)),
                local,
                buffers,
            )
        }
        Transport::Quic => {
            let (link, ring) =
                crate::quic_path::QuicLink::start(path, cfg.role, cfg.embedded_tls())?;
            let local = link.local_addr();
            let buffers = SocketBuffers {
                recv_buffer: 8 << 20,
                send_buffer: 8 << 20,
            };
            (
                Some(CarrierLink::Quic(link)),
                PathIo::Ring(ring),
                Some(path.peer.unwrap_or(local)),
                local,
                buffers,
            )
        }
        Transport::Gre => {
            let (SocketAddr::V4(local), std::net::IpAddr::V4(remote)) = (
                path.local,
                path.peer
                    .map(|addr| addr.ip())
                    .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into()),
            ) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "GRE requires a fixed IPv4 pair",
                )
                .into());
            };
            let index =
                physical_ifindex.ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
            if let Some(seen) = gre_bindings {
                if !seen.insert((*local.ip(), remote, index)) {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "duplicate GRE IPv4 pair on resolved interface",
                    )
                    .into());
                }
            }
            let key = cfg.gre_secret(path, identity)?;
            let gre =
                GreSocket::bind_sealed(*local.ip(), remote, index, &key, cfg.role == Role::Client)?;
            let buffers = gre.buffers();
            (None, PathIo::Gre(gre), path.peer, path.local, buffers)
        }
    };
    let base_overhead = path.overhead(cfg.overhead());
    let gre_lane = matches!(socket, PathIo::Gre(_)).then(|| {
        let seed = if cfg.role == Role::Server { 1 } else { 129 };
        GreLaneController::new(seed)
    });
    Ok(PathSocket {
        inner_tx: 0,
        inner_rx: 0,
        split_tx_bytes: 0,
        split_rx_bytes: 0,
        rebinds: 0,
        carrier,
        local,
        segment_retry: None,
        padding: Default::default(),
        compact: Default::default(),
        socket,
        base_overhead,
        overhead: base_overhead,
        gre_lane,
        binding: Binding::new(remote, Instant::now()),
        recv_buffer: buffers.recv_buffer,
        send_buffer: buffers.send_buffer,
        ifindex: physical_ifindex,
        link_down: dormant
            || physical_ifindex
                .is_some_and(|idx| !ifindex_link_up(idx).unwrap_or(path.wan_cost_ms.is_none())),
        receipts: Receipts::default(),
        health_peer: None,
        health_sends: Default::default(),
        fec_peer: None,
        dual_fec_peer: None,
        arq_peer: None,
        hybrid_peer: None,
        hedge_peer: false,
        quic_rotations_seen: 0,
    })
}

fn new_engine(mut cfg: Config, identity: Identity) -> Result<Engine> {
    let standby = failover::Standby::new(&mut cfg, &identity)?;
    let peer_key = cfg.key()?;
    let stats_writer = cfg.stats_file.as_ref().and_then(|path| {
        crate::stats_writer::StatsWriter::start(path.clone(), cfg.stats_inputs())
            .inspect_err(|err| eprintln!("cannot start stats_file worker: {err}"))
            .ok()
    });
    let responder = if cfg.role == Role::Server {
        Some(ServerHandshake::new(&identity, peer_key)?)
    } else {
        None
    };
    let mut sockets = Vec::with_capacity(cfg.paths.len());
    let links = LinkMonitor::new()?;
    let wan = cfg.paths[0].wan_cost_ms.is_some();
    let fast_roaming = !wan && cfg.traffic.roaming_enabled() && cfg.paths.len() > 1;
    let mut policy_config = PolicyConfig::new(cfg.floor_outer_mtu, cfg.overhead());
    policy_config.fast_realtime = fast_roaming;
    let shared_path = fast_roaming && cfg.traffic.shared_path();
    policy_config.shared_fast_path = shared_path;
    let health_dscp = if shared_path {
        None
    } else {
        cfg.traffic.outer_realtime_dscp
    };
    let mut policy = Policy::new(policy_config, 1)?;
    let mut gre_bindings = std::collections::HashSet::new();
    for (i, path) in cfg.paths.iter().enumerate() {
        sockets.push(open_path_socket(
            &cfg,
            path,
            &identity,
            Some(&mut gre_bindings),
        )?);
        if let Some(cost) = path.wan_cost_ms {
            policy.set_wan_cost(i as PathId, cost);
        }
        let delivery = match path.transport {
            Transport::Udp | Transport::Gre | Transport::Quic => Delivery::Datagram,
            Transport::Tls => Delivery::OrderedStream,
        };
        policy.add_path_with_overhead(
            i as PathId,
            path.policy_ceiling(cfg.overhead()),
            delivery,
            path.overhead(cfg.overhead()),
        )?;
    }
    let tun_config = TunConfig {
        name: cfg.tun.name.clone(),
        local: cfg.tun.local,
        peer: cfg.tun.peer,
        mtu: cfg.floor_outer_mtu - cfg.largest_overhead(),
    };
    let tun = if cfg.tun.ipv6.is_none() && cfg.traffic.tun_gso.unwrap_or(true) {
        Tun::create_auto(&tun_config)?
    } else {
        Tun::create(&tun_config)?
    };
    let gro = (cfg.traffic.tun_gro.unwrap_or(true) && tun.gso_enabled()).then(InboundGro::default);
    let mut gateway = cfg
        .gateway
        .as_ref()
        .map(|gw| {
            let forward = "/proc/sys/net/ipv4/ip_forward";
            if cfg.enable_ip_forward && fs::read_to_string(forward)?.trim() != "1" {
                fs::write(forward, "1")?;
            }
            perekat_gateway::Gateway::apply_dual(
                gw,
                tun.name(),
                tun.ifindex(),
                cfg.tun.local,
                cfg.tun.peer,
                crate::routing::kernel_policy(&cfg)?,
                cfg.gateway_repair,
                cfg.tun.ipv6,
                cfg.dashboard_lan,
            )
        })
        .transpose()?;
    let bittorrent = BitTorrentWorker::start(&cfg, None)?;
    let now = Instant::now();
    let fec = cfg.traffic.fec_enabled().then(|| {
        let max_plain = cfg.max_record_plain();
        FecState::new(usize::from(max_plain) + edge6::SAVED)
    });
    let arq = cfg.traffic.arq_enabled().then(|| {
        let max_plain = cfg.max_record_plain();
        Box::new(ArqState::new(
            usize::from(max_plain) + edge6::SAVED,
            cfg.traffic.hybrid_enabled(),
        ))
    });
    let routing = cfg
        .routing
        .clone()
        .map(|mut r| {
            r.dual_stack = cfg.tun.ipv6.is_some();
            let owner = gateway.as_ref().and_then(|gw| gw.dns_owner());
            crate::routing::Policy::new(r, &cfg.tun.name, owner).map(Arc::new)
        })
        .transpose()?;
    let gateway_repair = if cfg.gateway_repair {
        gateway
            .take()
            .map(|gw| crate::gateway_repair::Worker::start(gw, routing.clone()))
            .transpose()?
    } else {
        None
    };
    let qos: Vec<_> = cfg
        .traffic
        .qos
        .map(|settings| {
            cfg.paths
                .iter()
                .map(|_| crate::qos::Controller::new(settings, now))
                .collect()
        })
        .unwrap_or_default();
    let split_tcp = if let Some(st_cfg) = cfg.split_tcp.as_ref().filter(|s| s.enabled) {
        let mut table = crate::split_tcp::SharedPathTable::new(cfg.paths.len());
        table.qos = qos.iter().map(|path| path.gate.clone()).collect();
        if wan || !qos.is_empty() {
            table.configure_classes(wan, &cfg.traffic.realtime_tcp_ports);
        }
        let shared_paths = Arc::new(table);
        let (worker, ring) = crate::split_tcp::SplitTcpWorker::start(
            &cfg,
            st_cfg,
            shared_paths.clone(),
            routing.clone(),
        )?;
        let nft =
            crate::split_tcp_nft::SplitTcpNft::new(&cfg, st_cfg.listen_port, st_cfg.install_nft);
        Some(SplitTcpRuntime {
            worker,
            ring,
            nft,
            shared_paths,
            stats_cached: crate::split_tcp::SplitTcpStats {
                enabled: true,
                ..Default::default()
            },
        })
    } else {
        None
    };
    let cfg_has_routes = routing.is_some();
    Ok(Engine {
        qos,
        standby,
        pressure: Default::default(),
        hedge: HedgeController::default(),
        hedge_buf: vec![0; 1600],
        compact_buf: vec![0; usize::from(cfg.max_record_plain())],
        gre_plain: Vec::new(),
        migration: shared_path.then(crate::migration::Migration::new),
        gro,
        arq,
        fec,
        destination_mtu: cfg
            .traffic
            .destination_mtu
            .then(crate::destination_mtu::Cache::new),
        cfg,
        dashboard: None,
        stats_writer,
        dns: None,
        routing,
        split_tcp,
        bittorrent,
        gateway_repair,
        client_gateway: if cfg_has_routes {
            gateway.take().map(|g| Arc::new(std::sync::Mutex::new(g)))
        } else {
            None
        },
        gateway,
        tun,
        links,
        carrier_ids: sockets
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.carrier.is_some().then_some(i))
            .collect(),
        sockets,
        identity,
        peer_key,
        responder,
        pending: None,
        session: None,
        prev_session: None,
        policy,
        reachability: Default::default(),
        generation: 1,
        last_key: now,
        rekey_requested: false,
        next_probe: now,
        next_stats: now,
        next_addr_check: now + Duration::from_secs(5),
        gre_observation: None,
        pmtu_feedback_window: now,
        pmtu_feedback_count: 0,
        fast_roaming,
        shared_path,
        health_dscp,
        next_health: None,
        health_until: None,
        counters: Counters::default(),
        flow_affinity: Default::default(),
    })
}

impl PathSocket {
    fn has_carrier(&self) -> bool {
        self.carrier.is_some()
    }

    fn noise_overhead(&self) -> usize {
        if self.has_carrier() {
            0
        } else {
            perekat_secure_link::DATA_OVERHEAD
        }
    }

    fn quic_outer_limit(&self) -> Option<u16> {
        match &self.carrier {
            Some(CarrierLink::Quic(link)) => link.outer_limit(self.overhead),
            _ => None,
        }
    }

    fn delivered_inner(&mut self, bytes: usize) {
        self.inner_rx += bytes as u64;
        self.receipts.received_data += bytes as u64;
    }

    fn tx_depth(&self) -> usize {
        if let (Some(carrier), Some(ring)) = (&self.carrier, self.socket.ring()) {
            return carrier.tx_depth(ring);
        }
        0
    }

    fn has_send_room(&self) -> bool {
        if let (Some(carrier), Some(ring)) = (&self.carrier, self.socket.ring()) {
            return carrier.tx_depth(ring) < 256;
        }
        let mut queued: libc::c_int = 0;
        // SAFETY: the fd is live and TIOCOUTQ writes a single native int.
        let ok =
            unsafe { libc::ioctl(self.socket.as_fd().as_raw_fd(), libc::TIOCOUTQ, &mut queued) };
        ok == 0 && queued >= 0 && (queued as usize) <= (self.send_buffer / 4).min(64 * 1024)
    }
    fn active_gre_lane(&self) -> Option<u8> {
        self.gre_lane.as_ref().and_then(GreLaneController::active_lane)
    }
    fn send(&self, bytes: &[u8]) -> io::Result<()> {
        let peer = self.binding.remote().ok_or(io::ErrorKind::NotConnected)?;
        self.send_to_flow(bytes, peer, None)
    }
    fn send_flow(&self, bytes: &[u8], flow_hash: Option<u64>) -> io::Result<()> {
        let peer = self.binding.remote().ok_or(io::ErrorKind::NotConnected)?;
        self.send_to_flow(bytes, peer, flow_hash)
    }
    fn send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<()> {
        self.send_to_flow(bytes, peer, None)
    }
    fn send_to_flow(
        &self,
        bytes: &[u8],
        peer: SocketAddr,
        flow_hash: Option<u64>,
    ) -> io::Result<()> {
        if let Some(carrier) = &self.carrier {
            if self.binding.remote() != Some(peer) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            return carrier.send_flow(
                self.socket.ring().expect("carrier uses ring bridge"),
                flow_hash,
                bytes,
            );
        }
        let n = self.socket.send_to(bytes, peer, None, self.active_gre_lane())?;
        if n != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

impl Engine {
    fn address(&self, inbound: bool) -> compact::Address {
        let client = self.cfg.role == Role::Client;
        compact::Address {
            vip: if client {
                self.cfg.tun.local
            } else {
                self.cfg.tun.peer
            }
            .octets(),
            source: client != inbound,
        }
    }
    fn can_compact(&self, key: PathKey, physical: usize, now: Instant) -> bool {
        let path = &self.sockets[usize::from(key.id)];
        !path.link_down
            && path
                .binding
                .remote()
                .is_some_and(|peer| path.compact.tx(Scope { key, peer }, physical, now))
    }
    fn savings(&self, key: PathKey, physical: usize, now: Instant) -> usize {
        let path = &self.sockets[usize::from(key.id)];
        if !path.link_down
            && path
                .binding
                .remote()
                .is_some_and(|peer| path.compact.tx_six(Scope { key, peer }, physical, now))
        {
            edge6::SAVED
        } else if self.can_compact(key, physical, now) {
            compact::SAVED
        } else {
            0
        }
    }
    fn logical_mtu(&self, r: Route, now: Instant) -> u16 {
        r.inner_mtu + self.savings(r.key, usize::from(r.inner_mtu), now) as u16
    }
    fn needs_compact(&self, id: usize, msg: &[u8], now: Instant) -> Option<usize> {
        if !compact::can_encode(*msg.first()?) {
            return Some(0);
        }
        let route = self
            .policy
            .key(id as PathId)
            .and_then(|key| self.policy.route(key, now))?;
        if route.sufficient(msg.len()) {
            return Some(0);
        }
        if msg.len() > usize::from(self.logical_mtu(route, now)) {
            return None;
        }
        Some(
            if msg.len() > usize::from(route.inner_mtu) + compact::SAVED {
                edge6::SAVED
            } else {
                compact::SAVED
            },
        )
    }
    fn seal_for_path(&mut self, id: usize, data: &[u8], wire: &mut [u8]) -> Option<usize> {
        if self.sockets[id].has_carrier() {
            self.session.as_ref()?;
            if data.len() > wire.len() {
                return None;
            }
            wire[..data.len()].copy_from_slice(data);
            return Some(data.len());
        }
        let result = self.session.as_mut()?.seal(data, wire);
        if result.is_err() {
            self.rekey_requested = true;
        }
        result.ok()
    }
    fn seal_payload(
        &mut self,
        id: usize,
        msg: &[u8],
        wire: &mut [u8],
        now: Instant,
    ) -> Option<usize> {
        if self.sockets[id].has_carrier() {
            return self.seal_for_path(id, msg, wire);
        }
        let saved = self.needs_compact(id, msg, now)?;
        let data = if saved == 0 {
            msg
        } else {
            let address = self.address(false);
            let n = if saved == edge6::SAVED {
                edge6::encode(msg, address, &mut self.compact_buf)
            } else {
                compact::encode(msg, address, &mut self.compact_buf)
            }?;
            &self.compact_buf[..n]
        };
        let result = self.session.as_mut()?.seal(data, wire);
        if result.is_err() {
            self.rekey_requested = true;
        }
        result.ok()
    }
    // outbound_route admitted this exact length at this event-loop instant.
    // The only intervening operation that can change route/grant state is
    // flush_batch; outbound revalidates immediately after every such flush.
    // Mutable tagging before sealing preserves length. Submission still
    // independently checks the current grant/route after a queued prefix.
    fn seal_admitted_tun_data(
        &mut self,
        admission: AdmittedTun,
        msg: &mut [u8],
        wire: &mut [u8],
    ) -> Option<usize> {
        if admission.length != msg.len() {
            return None;
        }
        let id = usize::from(admission.route.key.id);
        if self.sockets[id].has_carrier() {
            return self.seal_for_path(id, msg, wire);
        }
        let result = if msg.len() > usize::from(admission.route.inner_mtu) + compact::SAVED {
            let frame = edge6::InPlace::new(msg, self.address(false))?;
            self.session.as_mut()?.seal(frame.payload(), wire)
        } else if !admission.route.sufficient(msg.len()) {
            let frame = compact::InPlace::new(msg, self.address(false))?;
            self.session.as_mut()?.seal(frame.payload(), wire)
        } else {
            self.session.as_mut()?.seal(msg, wire)
        };
        if result.is_err() {
            self.rekey_requested = true;
        }
        result.ok()
    }
    fn activate(
        &mut self,
        session: Session,
        _id: usize,
        _src: SocketAddr,
        now: Instant,
    ) -> Result<()> {
        let live_rekey = self.session.is_some();
        if self.gro.is_some() {
            self.flush_gro();
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("local session generation exhausted")?;
        if live_rekey {
            // Preserve live paths, bindings, PMTU proofs, Health, and VI06 across key rotation.
            self.prev_session = self.session.take().map(|old| (old, now));
            self.policy
                .advance_generation_preserving_paths(self.generation)?;
            self.pressure
                .reset(self.arq.as_ref().map_or(0, |a| a.original_outer_bytes_sent));
            self.hedge.reset_session();
            if let Some(m) = &mut self.migration {
                m.reset();
            }
            if let Some(a) = &mut self.arq {
                a.tx.clear();
                a.rx.clear();
                if let Some(h) = &mut a.hybrid {
                    h.tx.clear();
                    h.rx.clear();
                }
            }
            if let Some(f) = &mut self.fec {
                f.clear();
            }
            for p in &mut self.sockets {
                p.padding = Default::default();
                p.compact.advance_generation(self.generation);
                p.receipts.advance_generation(self.generation);
                if let Some(k) = &mut p.health_peer {
                    k.generation = self.generation;
                }
                p.fec_peer = None;
                p.dual_fec_peer = None;
                p.arq_peer = None;
                p.hybrid_peer = None;
            }
        } else {
            if let Some(st) = &self.split_tcp {
                st.shared_paths.bump_session_reset_epoch();
            }
            self.policy.set_generation(self.generation)?;
            self.pressure
                .reset(self.arq.as_ref().map_or(0, |a| a.original_outer_bytes_sent));
            self.hedge.reset_session();
            if let Some(m) = &mut self.migration {
                m.reset();
            }
            self.next_health = None;
            self.health_until = None;
            if let Some(a) = &mut self.arq {
                a.tx.clear();
                a.rx.clear();
                if let Some(h) = &mut a.hybrid {
                    h.tx.clear();
                    h.rx.clear();
                }
            }
            if let Some(f) = &mut self.fec {
                f.clear();
            }
            for (i, p) in self.sockets.iter_mut().enumerate() {
                p.padding = Default::default();
                p.compact = Default::default();
                p.health_peer = None;
                p.fec_peer = None;
                p.dual_fec_peer = None;
                p.arq_peer = None;
                p.hybrid_peer = None;
                p.hedge_peer = false;
                p.receipts = Receipts::default();
                p.binding.clear_session();
                if let Some(ctrl) = &mut p.gre_lane {
                    ctrl.clear_all();
                }
                p.overhead = p.base_overhead;
                if let Some(key) = self.policy.key(i as PathId) {
                    let _ = self.policy.set_overhead(key, p.base_overhead);
                }
            }
        }
        self.session = Some(session);
        self.last_key = now;
        self.rekey_requested = false;
        self.next_probe = now;
        self.next_stats = now;
        Ok(())
    }

    fn transmit(&mut self, id: usize, msg: &[u8], wire: &mut [u8], now: Instant) -> bool {
        self.transmit_class(id, msg, wire, now, None)
    }
    fn transmit_class(
        &mut self,
        id: usize,
        msg: &[u8],
        wire: &mut [u8],
        now: Instant,
        dscp: Option<u8>,
    ) -> bool {
        self.transmit_len(id, msg, wire, now, dscp).is_some()
    }
    fn transmit_len(
        &mut self,
        id: usize,
        msg: &[u8],
        wire: &mut [u8],
        now: Instant,
        dscp: Option<u8>,
    ) -> Option<usize> {
        let n = self.seal_payload(id, msg, wire, now)?;
        self.submit_wire(id, msg.len(), wire, n, now, dscp)
    }
    fn send_class_wire(&self, id: usize, wire: &[u8], dscp: Option<u8>) -> io::Result<()> {
        let path = &self.sockets[id];
        if let Some(dscp) = dscp.filter(|_| path.carrier.is_none()) {
            path.binding
                .remote()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
                .and_then(|addr| {
                    let size = path
                        .socket
                        .send_to(wire, addr, Some(dscp), path.active_gre_lane())?;
                    if size != wire.len() {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    Ok(())
                })
        } else {
            path.send(wire)
        }
    }

    fn apply_gre_lane_transition(
        &mut self,
        id: usize,
        transition: ecmp::LaneTransition,
        now: Instant,
    ) -> Result<()> {
        let extra = if transition.new_lane.is_some() {
            perekat_linux_io::GRE_LANE_OVERHEAD as u16
        } else {
            0
        };
        let next_overhead = self.sockets[id].base_overhead + extra;
        if self.sockets[id].overhead != next_overhead {
            self.sockets[id].overhead = next_overhead;
            self.sockets[id].compact = Default::default();
            if let Some(key) = self.policy.key(id as PathId) {
                let _ = self.policy.set_overhead(key, next_overhead);
            }
            self.refresh_mtu(now)?;
        }
        self.next_stats = now;
        Ok(())
    }

    fn gre_lane_tick(&mut self, now: Instant, wire: &mut [u8]) -> Result<()> {
        if self.session.is_none() {
            return Ok(());
        }
        for id in 0..self.sockets.len() {
            if self.sockets[id].gre_lane.is_none()
                || self.sockets[id].link_down
                || self.sockets[id].binding.remote().is_none()
            {
                continue;
            }
            let loss_pm = self
                .policy
                .key(id as PathId)
                .and_then(|k| self.policy.path_stats(k, now))
                .map_or(0, |s| s.loss_per_mille);
            let transition = self.sockets[id]
                .gre_lane
                .as_mut()
                .and_then(|ctrl| ctrl.tick(loss_pm, now));
            if let Some(tr) = transition {
                self.apply_gre_lane_transition(id, tr, now)?;
            }
            if !self.sockets[id]
                .gre_lane
                .as_ref()
                .is_some_and(|ctrl| ctrl.probe_due(now))
            {
                continue;
            }
            let mut salt_bytes = [0u8; 8];
            let _ = getrandom::getrandom(&mut salt_bytes);
            let salt = u64::from_be_bytes(salt_bytes);
            while let Some(probe) = self.sockets[id]
                .gre_lane
                .as_mut()
                .and_then(|ctrl| ctrl.poll_probe(now, salt))
            {
                let Some(peer) = self.sockets[id].binding.remote() else {
                    break;
                };
                if let Some(n) = self.seal_for_path(id, &probe.payload, wire) {
                    let _ = self.sockets[id]
                        .socket
                        .send_to(&wire[..n], peer, self.health_dscp, probe.lane);
                }
            }
        }
        Ok(())
    }
    fn submit_wire_flow(
        &mut self,
        id: usize,
        logical_len: usize,
        wire: &[u8],
        n: usize,
        now: Instant,
        dscp: Option<u8>,
        flow_hash: Option<u64>,
    ) -> Option<usize> {
        let noise = self.sockets[id].noise_overhead();
        let inner = n - noise;
        let sent = if dscp.is_none() && self.sockets[id].carrier.is_some() {
            self.sockets[id].send_flow(&wire[..n], flow_hash)
        } else {
            self.send_class_wire(id, &wire[..n], dscp)
        };
        self.finish_wire(id, logical_len, n, inner, now, sent)
    }

    fn finish_wire(
        &mut self,
        id: usize,
        logical_len: usize,
        n: usize,
        inner: usize,
        now: Instant,
        sent: io::Result<()>,
    ) -> Option<usize> {
        if let Err(e) = sent {
            self.send_error(id, inner, e, now);
            return None;
        }
        if inner < logical_len {
            self.counters.compact_sent += 1;
            if logical_len - inner == edge6::SAVED {
                self.counters.six_sent += 1;
            }
        }
        Some(n)
    }
    fn submit_wire(
        &mut self,
        id: usize,
        logical_len: usize,
        wire: &[u8],
        n: usize,
        now: Instant,
        dscp: Option<u8>,
    ) -> Option<usize> {
        self.submit_wire_flow(id, logical_len, wire, n, now, dscp, None)
    }

    fn send_error(&mut self, id: usize, inner_len: usize, e: io::Error, now: Instant) {
        self.counters.socket_drops += 1;
        if let Some(key) = self.policy.key(id as PathId) {
            match e.raw_os_error() {
                Some(libc::EMSGSIZE) => {
                    let outer = inner_len + usize::from(self.sockets[id].overhead);
                    if let Ok(mut size) = u16::try_from(outer) {
                        if matches!(self.sockets[id].carrier, Some(CarrierLink::Quic(_))) {
                            if let Some(route) = self.policy.route(key, now) {
                                size = size.max(route.outer_l3);
                            }
                        }
                        if self.policy.too_large(key, size, now).is_ok() {
                            let _ = self.refresh_mtu(now);
                        }
                    }
                }
                Some(libc::ENETDOWN | libc::ENETUNREACH | libc::ENODEV | libc::EADDRNOTAVAIL) => {
                    let _ = self.policy.hard_down(key);
                }
                _ => {}
            }
        }
    }

    fn handshake_tick(&mut self, now: Instant, wire: &mut [u8]) -> Result<()> {
        if self.cfg.role != Role::Client {
            return Ok(());
        }
        let need = self.session.as_ref().is_none_or(Session::needs_rekey)
            || self.rekey_requested
            || now.duration_since(self.last_key) >= Duration::from_secs(self.cfg.rekey_seconds);
        if self
            .pending
            .as_ref()
            .is_some_and(|a| now.duration_since(a.started) >= Duration::from_secs(8))
        {
            self.pending = None;
        }
        if need && self.pending.is_none() {
            let (hs, hello) = ClientHandshake::start(&self.identity, self.peer_key)?;
            self.pending = Some(Attempt {
                exchange: Exchange::Hello(Box::new(hs), hello),
                started: now,
                next_send: now,
            });
        }
        let Some(a) = self.pending.as_mut() else {
            return Ok(());
        };
        if now < a.next_send {
            return Ok(());
        }
        a.next_send = now + RETRY;
        for path in &self.sockets {
            match &mut a.exchange {
                Exchange::Hello(_, hello) => {
                    let _ = path.send(hello);
                }
                Exchange::Finish(candidate, finish) => {
                    let _ = path.send(finish);
                    if let Ok(n) = candidate.seal(&[READY_REQUEST], wire) {
                        let _ = path.send(&wire[..n]);
                    }
                }
            }
        }
        Ok(())
    }

    /// Small probes use a separate token ledger. Only the existing full-size
    /// probe exchange can establish a route or raise its confirmed MTU.
    fn health_tick(&mut self, now: Instant, wire: &mut [u8]) -> Result<()> {
        if self.health_until.is_none_or(|until| now >= until) {
            self.next_health = None;
            return Ok(());
        }
        let usable = self
            .sockets
            .iter()
            .filter(|path| {
                !path.link_down
                    && path
                        .health_peer
                        .is_some_and(|key| self.policy.route(key, now).is_some())
            })
            .take(2)
            .count();
        self.next_health = Some(now + HEALTH_INTERVAL);
        if usable < 2 {
            self.next_health = Some(now + PROBE_INTERVAL);
            return Ok(());
        }
        for id in 0..self.sockets.len() {
            let Some(key) = self.sockets[id].health_peer else {
                continue;
            };
            if self.sockets[id].link_down || self.policy.route(key, now).is_none() {
                continue;
            }
            let mut msg = [0; HEALTH_QUERY_LEN];
            msg[0] = HEALTH_QUERY;
            getrandom::getrandom(&mut msg[4..]).map_err(|e| io::Error::other(e.to_string()))?;
            let Some(peer) = self.sockets[id].binding.remote() else {
                continue;
            };
            let scope = Scope { key, peer };
            let Some(n) = self.seal_payload(id, &msg, wire, now) else {
                continue;
            };
            // Inspect only the result of the actual dedicated, nonce-bearing
            // health syscall. No permission escalation or blind socket retry.
            match self.send_class_wire(id, &wire[..n], self.health_dscp) {
                Ok(()) => {
                    self.sockets[id].health_sends.accepted();
                    let token = msg[4..].try_into().expect("fixed health token");
                    let _ = self.policy.record_health(key, token, now);
                    self.counters.health_queries_sent += 1;
                    self.counters.health_outer_bytes_sent +=
                        (HEALTH_QUERY_LEN + usize::from(self.sockets[id].overhead)) as u64;
                }
                Err(e) => {
                    let first = self.sockets[id]
                        .health_sends
                        .error(scope, e.raw_os_error(), now);
                    let noise = self.sockets[id].noise_overhead();
                    self.send_error(id, n - noise, e, now);
                    if let Some(alt) =
                        first.and_then(|t| self.policy.alternate_after_local_denial(key, t, now))
                    {
                        let backup = &self.sockets[usize::from(alt.key.id)];
                        if !backup.link_down
                            && backup.health_peer == Some(alt.key)
                            && backup.binding.remote().is_some()
                            && self.sockets[id].binding.remote() == Some(peer)
                            && self.policy.key(key.id) == Some(key)
                        {
                            self.policy.hard_down(key)?;
                            self.sockets[id].health_sends.withdrew(scope);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn sync_carrier(&mut self, id: usize, now: Instant) -> Result<()> {
        let Some(carrier) = self.sockets[id].carrier.as_mut() else {
            return Ok(());
        };
        if let CarrierLink::Tls(tls) = &mut *carrier {
            if let Some(slot) = tls.carrier.take_recovery_probe() {
                tls.probe_slot = slot;
                self.next_probe = now;
            }
        }
        if !carrier.update_generation() {
            return Ok(());
        }
        let key = self
            .policy
            .key(id as PathId)
            .ok_or("missing wrapped carrier path")?;
        self.policy.hard_down(key)?;
        let path = &mut self.sockets[id];
        path.receipts = Receipts::default();
        path.health_peer = None;
        path.health_sends = Default::default();
        path.compact = Default::default();
        path.padding = Default::default();
        self.next_probe = now;
        self.next_stats = now;
        Ok(())
    }

    fn sync_gre_peers(&mut self, now: Instant) -> Result<()> {
        if !self.cfg.paths.iter().any(|p| p.gre_autopeer) {
            return Ok(());
        }
        let observation = self
            .carrier_ids
            .iter()
            .filter_map(|&id| match self.sockets[id].carrier.as_ref()? {
                CarrierLink::Tls(c) => c.carrier.authenticated_peer(),
                CarrierLink::Quic(c) => c.authenticated_peer(),
            })
            .max_by_key(|(when, _)| *when);
        let Some((at, SocketAddr::V4(addr))) = observation else {
            return Ok(());
        };
        if self.gre_observation.is_some_and(|last| at <= last) {
            return Ok(());
        }
        let ip = *addr.ip();
        let remote = SocketAddr::new(ip.into(), 0);
        for (i, (cfg, path)) in self.cfg.paths.iter().zip(&mut self.sockets).enumerate() {
            if !cfg.gre_autopeer || path.binding.remote() == Some(remote) {
                continue;
            }
            let PathIo::Gre(gre) = &mut path.socket else {
                continue;
            };
            if let Err(e) = gre.reconnect(ip) {
                eprintln!("GRE autopeer {}: {e}", cfg.name);
                return Ok(());
            }
            path.binding = Binding::new(Some(remote), now);
            path.receipts = Receipts::default();
            path.compact = Default::default();
            path.health_peer = None;
            path.health_sends = Default::default();
            if let Some(ctrl) = &mut path.gre_lane {
                ctrl.clear_all();
            }
            path.overhead = path.base_overhead;
            if let Some(key) = self.policy.key(i as PathId) {
                let _ = self.policy.set_overhead(key, path.base_overhead);
                self.policy
                    .reset_path(key, cfg.policy_ceiling(self.cfg.overhead()))?;
            }
            self.next_stats = now;
        }
        self.gre_observation = Some(at);
        Ok(())
    }
    fn tick(&mut self, now: Instant, plain: &mut [u8], wire: &mut [u8]) -> Result<()> {
        if self.reachability.tick(now) {
            self.next_stats = now;
        }
        if self
            .prev_session
            .as_ref()
            .is_some_and(|(_, at)| now.saturating_duration_since(*at) >= Duration::from_secs(5))
        {
            self.prev_session = None;
        }
        let mut mtu_changed = false;
        for index in 0..self.carrier_ids.len() {
            let id = self.carrier_ids[index];
            self.sync_carrier(id, now)?;
            if let Some(limit) = self.sockets[id].quic_outer_limit() {
                if let Some(key) = self.policy.key(id as PathId) {
                    if let Some(route) = self.policy.route(key, now).filter(|r| r.outer_l3 > limit)
                    {
                        self.policy.too_large(key, route.outer_l3, now)?;
                        mtu_changed = true;
                    }
                }
            }
        }
        if mtu_changed {
            self.refresh_mtu(now)?;
        }
        if now >= self.next_probe && self.standby.is_some() {
            self.check_failover(now, plain, wire)?;
        }
        self.handshake_tick(now, wire)?;
        let periodic = now >= self.next_probe;
        if now >= self.next_addr_check {
            self.next_addr_check = now + Duration::from_secs(5);
            let _ = self.rebind_changed_interfaces(now, 0)?;
        }
        if periodic {
            self.sync_gre_peers(now)?;
            self.next_probe = now + PROBE_INTERVAL;
            self.policy.expire(now);
            // An OPEN lost during the blackout is visible only to the client.
            // Let the server accept a replacement before learning that stream.
            let recovering = self.reachability.recovery_window(now)
                && (self.cfg.role == Role::Server
                    || self
                        .split_tcp
                        .as_ref()
                        .is_some_and(|st| st.stats_cached.active_streams > 0));
            for &id in &self.carrier_ids {
                let path = &mut self.sockets[id];
                let active = recovering && !path.link_down;
                match &path.carrier {
                    Some(CarrierLink::Tls(link)) => link.carrier.set_recovering(active),
                    Some(CarrierLink::Quic(link)) => {
                        link.set_recovering(active);
                        let q_loss = link.effective_loss_per_mille();
                        let rotations = link.status().ecmp_rotations;
                        let rotated = rotations != path.quic_rotations_seen;
                        path.quic_rotations_seen = rotations;
                        if q_loss >= 20 || rotated {
                            if let Some(key) = self.policy.key(id as PathId) {
                                let _ = self.policy.observe_quality(key, None, q_loss, now);
                            }
                        }
                    }
                    None => {}
                }
            }
            if self.session.is_some() {
                let active_loss_pm = self
                    .policy
                    .select(TrafficClass::Bulk, now)
                    .map_or(0, |route| {
                        let pid = usize::from(route.key.id);
                        let policy_loss = self
                            .policy
                            .path_stats(route.key, now)
                            .map_or(0, |s| s.loss_per_mille);
                        let quic_loss = match &self.sockets[pid].carrier {
                            Some(CarrierLink::Quic(link)) => link.local_tx_loss_per_mille(),
                            _ => 0,
                        };
                        policy_loss.max(quic_loss)
                    });
                self.hedge.observe_loss(active_loss_pm, now);
            }
            if self.session.is_some() {
                for id in 0..self.sockets.len() {
                    if self.sockets[id].link_down || self.sockets[id].binding.remote().is_none() {
                        continue;
                    }
                    let Some(key) = self.policy.key(id as PathId) else {
                        continue;
                    };
                    let Some(mut size) = self.policy.probe_size(key) else {
                        continue;
                    };
                    if let Some(limit) = self.sockets[id].quic_outer_limit() {
                        size = size.min(limit);
                        if size < self.cfg.floor_outer_mtu {
                            continue;
                        }
                    }
                    let len = usize::from(size - self.sockets[id].overhead);
                    let mut token = [0; 16];
                    getrandom::getrandom(&mut token)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    plain[..len].fill(0);
                    plain[0] = PROBE;
                    if self.sockets[id].carrier.is_none()
                        && self.cfg.traffic.compact_mtu.unwrap_or(true)
                    {
                        if self.cfg.traffic.compact_six.unwrap_or(true) {
                            edge6::advertise(&mut plain[..len]);
                        }
                        self.sockets[id].compact.write(
                            &mut plain[..len],
                            Scope {
                                key,
                                peer: self.sockets[id].binding.remote().expect("bound probe"),
                            },
                            now,
                            self.address(false).vip,
                        );
                    }
                    if let Some(f) = self
                        .fec
                        .as_mut()
                        .filter(|_| self.sockets[id].carrier.is_none())
                    {
                        plain[FEC_CAP_OFFSET..FEC_CAP_OFFSET + 4]
                            .copy_from_slice(fec_budget::CAPABILITY);
                        let scope = Scope {
                            key,
                            peer: self.sockets[id].binding.remote().expect("bound probe"),
                        };
                        f.budgets[id].bind(scope);
                        let pos = FEC_CAP_OFFSET + 4;
                        f.budgets[id].write(&mut plain[pos..pos + fec_budget::REPORT_LEN]);
                        if self.arq.is_some() {
                            plain[ARQ_CAP_OFFSET..ARQ_CAP_OFFSET + 4].copy_from_slice(ARQ_CAP);
                            if self.cfg.traffic.hybrid_enabled() {
                                plain[HYBRID_POS..HYBRID_POS + 4].copy_from_slice(HYBRID_CAP);
                            }
                        }
                        if self.cfg.traffic.dual_enabled() {
                            plain[DUAL_CAP_OFFSET..DUAL_CAP_OFFSET + 4].copy_from_slice(DUAL_CAP);
                        }
                    }
                    if self.fast_roaming {
                        plain[ACK_SIZE..ACK_SIZE + HEALTH_CAPABILITY.len()]
                            .copy_from_slice(HEALTH_CAPABILITY);
                    }
                    if matches!(self.sockets[id].socket, PathIo::Gre(_))
                        && len >= ecmp::GRE_LANE_CAP_POS + ecmp::GRE_LANE_CAP.len()
                    {
                        plain[ecmp::GRE_LANE_CAP_POS
                            ..ecmp::GRE_LANE_CAP_POS + ecmp::GRE_LANE_CAP.len()]
                            .copy_from_slice(ecmp::GRE_LANE_CAP);
                    }
                    if len >= hedge::HEDGE_REPORT_POS + hedge::HEDGE_REPORT_LEN {
                        plain[hedge::HEDGE_CAP_POS..hedge::HEDGE_CAP_POS + hedge::HEDGE_CAP.len()]
                            .copy_from_slice(hedge::HEDGE_CAP);
                        let report = self.hedge.dedup.encode_report();
                        plain[hedge::HEDGE_REPORT_POS
                            ..hedge::HEDGE_REPORT_POS + hedge::HEDGE_REPORT_LEN]
                            .copy_from_slice(&report);
                    }
                    let embedded = if self.sockets[id].carrier.is_none()
                        && self.cfg.traffic.probe_repair.unwrap_or(true)
                    {
                        let pos = crate::probe_repair::ACK_CAP_POS;
                        plain[pos..pos + 4].copy_from_slice(crate::probe_repair::ACK_CAP);
                        let peer = self.sockets[id].binding.remote().expect("bound probe");
                        let confirmed = self.policy.route(key, now).is_some();
                        let loss = self.fec.as_ref().is_some_and(|f| f.budgets[id].full(now))
                            || self
                                .policy
                                .path_stats(key, now)
                                .is_some_and(|s| s.loss_per_mille >= 20);
                        self.sockets[id].padding.write(
                            Scope { key, peer },
                            confirmed && loss,
                            &mut plain[..len],
                            now,
                        )
                    } else {
                        (0, 0)
                    };
                    plain[1..17].copy_from_slice(&token);
                    plain[17..19].copy_from_slice(&size.to_be_bytes());
                    // A pooled TLS path needs delivery evidence on every member,
                    // including a quiet standby. Rotate only the existing probes.
                    let sent = if let Some(CarrierLink::Tls(link)) = &mut self.sockets[id].carrier {
                        let slot = link.probe_slot;
                        link.probe_slot = slot.wrapping_add(1);
                        self.seal_payload(id, &plain[..len], wire, now)
                            .and_then(|n| {
                                let path = &self.sockets[id];
                                let Some(CarrierLink::Tls(link)) = &path.carrier else {
                                    return None;
                                };
                                if !link.observed.0 || path.binding.remote().is_none() {
                                    return None;
                                }
                                let sent =
                                    link.carrier.send_probe(link.observed.1, slot, &wire[..n]);
                                self.finish_wire(id, len, n, n - path.noise_overhead(), now, sent)
                            })
                            .is_some()
                    } else {
                        self.transmit(id, &plain[..len], wire, now)
                    };
                    if sent {
                        if embedded.0 > 0 {
                            self.counters.repair_probes_sent += 1;
                            self.counters.repair_embedded_records += embedded.0;
                            self.counters.repair_padding_used += embedded.1;
                        }
                        self.policy.record_probe(key, token, size, now)?;
                        if self.sockets[id].carrier.is_none()
                            && self.cfg.traffic.compact_mtu.unwrap_or(true)
                        {
                            let peer = self.sockets[id].binding.remote().expect("accepted probe");
                            self.sockets[id].compact.sent_offer(
                                Scope { key, peer },
                                token,
                                len,
                                now,
                                self.cfg.traffic.compact_six.unwrap_or(true),
                            );
                        }
                        self.sockets[id].receipts.sent(key, token, now);
                    }
                    if self.cfg.role == Role::Server
                        && (self.rekey_requested
                            || self.session.as_ref().is_some_and(Session::needs_rekey))
                    {
                        self.transmit(id, &[REKEY], wire, now);
                    }
                }
            }
            self.refresh_mtu(now)?;
        }
        if self.next_health.is_some_and(|t| now >= t) {
            self.health_tick(now, wire)?;
            if self.shared_path {
                self.refresh_mtu(now)?;
            }
        }
        if self
            .arq
            .as_ref()
            .and_then(|a| a.deadline())
            .is_some_and(|d| now >= d)
        {
            self.arq_tick(now, wire);
        }
        if self.pressure.deadline().is_some_and(|t| now >= t) {
            self.drain_pressure(now);
        }
        self.gre_lane_tick(now, wire)?;
        self.sync_split_tcp(now);
        if now >= self.next_stats {
            self.next_stats = now + Duration::from_millis(500);
            if self
                .bittorrent
                .as_ref()
                .is_some_and(BitTorrentWorker::finished)
            {
                match BitTorrentWorker::start(&self.cfg, self.bittorrent.as_ref()) {
                    Ok(worker) => self.bittorrent = worker,
                    Err(err) => eprintln!("retrying BitTorrent egress: {err}"),
                }
            }
            self.publish_stats(now, true);
        }
        Ok(())
    }

    fn sync_split_tcp(&mut self, now: Instant) {
        if self.split_tcp.is_none() {
            return;
        }
        let count = self.sockets.len().min(perekat_path_policy::MAX_PATHS);
        let session_ready = self.session.is_some();
        let primary_id = self
            .policy
            .select(TrafficClass::Bulk, now)
            .map(|r| r.key.id);
        let realtime = self.cfg.paths[0]
            .wan_cost_ms
            .and_then(|_| self.policy.select(TrafficClass::Realtime, now))
            .map(|r| r.key.id);
        let mut any_healthy = false;
        let mut snaps = [crate::split_tcp::PathSnapshot {
            state: 0,
            payload_mtu: 0,
            srtt_us: 25_000,
            latency_cost_us: 25_000,
            tx_depth: 0,
            is_stream: false,
        }; perekat_path_policy::MAX_PATHS];
        for (id, snap) in snaps[..count].iter_mut().enumerate() {
            let link_down = self.sockets[id].link_down;
            let remote_ready = self.sockets[id].binding.remote().is_some();
            let key = self.policy.key(id as PathId);
            let usable = key.and_then(|k| self.usable_route(k, now));
            let fallback = (!link_down && remote_ready)
                .then(|| key.and_then(|k| self.policy.split_fallback_route(k, now)))
                .flatten();
            let route = usable.or(fallback);
            let state = if session_ready && !link_down && remote_ready && usable.is_some() {
                any_healthy = true;
                2
            } else if session_ready && fallback.is_some() {
                1
            } else {
                0
            };
            let payload_mtu = route.map_or(0, |r| {
                r.inner_mtu
                    .saturating_sub(crate::stream_wire::MP_DATA_HDR as u16)
            });
            let srtt_us = key
                .and_then(|k| self.policy.path_stats(k, now))
                .and_then(|s| s.srtt)
                .map_or(25_000, |d| d.as_micros().min(u128::from(u32::MAX)) as u32);
            *snap = crate::split_tcp::PathSnapshot {
                state,
                payload_mtu,
                srtt_us,
                latency_cost_us: key
                    .and_then(|k| self.policy.path_cost_us(k, now))
                    .map_or(srtt_us, |us| us.min(u64::from(u32::MAX)) as u32),
                tx_depth: (self.sockets[id].tx_depth()
                    + match &self.sockets[id].carrier {
                        Some(CarrierLink::Quic(link)) => link.queued_frames(),
                        _ => 0,
                    }) as u32,
                is_stream: self.cfg.paths[id].transport == Transport::Tls,
            };
        }
        if let Some(st) = self.split_tcp.as_mut() {
            for (id, snap) in snaps[..count].iter().enumerate() {
                st.shared_paths.update(id, *snap);
                st.shared_paths
                    .set_local_ip(id, self.cfg.paths[id].local.ip());
                if let Some(CarrierLink::Tls(link)) = &self.sockets[id].carrier {
                    if link.carrier.take_repair_request() {
                        st.shared_paths.request_pool_repair(id);
                    }
                }
            }
            st.shared_paths.set_summary(primary_id);
            st.shared_paths.set_realtime(realtime);
            st.nft.sync(any_healthy, now);
            if let Some(worker) = &self.gateway_repair {
                worker.intercept(st.nft.policy_active());
            }
            st.stats_cached = st.worker.stats();
        }
    }

    fn pick_split_tcp_route(&self, req_id: usize, len: usize, now: Instant) -> Option<Route> {
        let usable = |id: usize| -> Option<Route> {
            if id >= self.sockets.len()
                || self.sockets[id].link_down
                || self.sockets[id].binding.remote().is_none()
            {
                return None;
            }
            let key = self.policy.key(id as PathId)?;
            self.usable_route(key, now).filter(|r| r.sufficient(len))
        };
        let fallback = |id: usize| -> Option<Route> {
            if id >= self.sockets.len()
                || self.sockets[id].link_down
                || self.sockets[id].binding.remote().is_none()
            {
                return None;
            }
            let key = self.policy.key(id as PathId)?;
            self.policy
                .split_fallback_route(key, now)
                .filter(|r| r.sufficient(len))
        };
        usable(req_id)
            .or_else(|| (0..self.sockets.len()).find_map(usable))
            .or_else(|| fallback(req_id))
            .or_else(|| (0..self.sockets.len()).find_map(fallback))
    }

    fn drain_split_tcp(
        &mut self,
        now: Instant,
        split_rx: &mut Vec<RingFrame>,
        batches: Option<&mut [TxBatch]>,
        out: &mut [u8],
    ) {
        let Some(split) = &self.split_tcp else {
            return;
        };
        let ring = split.ring.clone();
        let epoch = split.shared_paths.peer_epoch();
        let mut batches = batches;
        let mut budget = 256usize;
        while budget > 0 {
            split_rx.clear();
            let popped = ring.pop_batch(split_rx, budget.min(64));
            if popped == 0 {
                break;
            }
            budget -= popped;
            if self.fast_roaming {
                self.health_until = Some(now + HEALTH_ACTIVE_FOR);
                self.next_health.get_or_insert(now);
            }
            for frame in split_rx.drain(..) {
                if frame.generation >> 8 != epoch {
                    ring.recycle(frame.data);
                    continue;
                }
                let len = frame.data.len();
                let is_data = frame.data.first().copied().is_some_and(is_split_data);
                let route_opt =
                    self.pick_split_tcp_route((frame.generation & 255) as usize, len, now);
                if let (Some(route), true) = (route_opt, self.session.is_some()) {
                    let id = usize::from(route.key.id);
                    let path = self.sockets[id]
                        .binding
                        .remote()
                        .map(|addr| (route.key, addr));
                    if !is_data {
                        let dscp = self.cfg.traffic.outer_realtime_dscp;
                        if let Some(batches) = batches.as_deref_mut() {
                            if batches[id].count != 0 {
                                self.flush_batch(&mut batches[id], now);
                            }
                        }
                        if let Some(n) = self.seal_for_path(id, &frame.data, out) {
                            if self
                                .submit_wire_flow(id, len, out, n, now, dscp, None)
                                .is_some()
                            {
                                self.counters.inner_bytes_sent += len as u64;
                                self.sockets[id].inner_tx += len as u64;
                                self.hedge
                                    .record_primary_bytes(len + usize::from(self.sockets[id].overhead));
                                if self.hedge.is_active(now)
                                    && hedge::is_critical_split_control(&frame.data)
                                {
                                    if let Some(target) =
                                        self.pick_hedge_target(id, len, false, now)
                                    {
                                        let cost = len + self.hedge_target_overhead(id, target);
                                        if self.hedge.admit(cost, true, now).is_some() {
                                            self.send_hedge_copy(id, target, &frame.data, out, dscp);
                                        }
                                    }
                                }
                            }
                        }
                    } else if let (Some(batches), Some((key, peer))) =
                        (batches.as_deref_mut(), path)
                    {
                        if batches[id].count != 0 && batches[id].path != Some((key, peer)) {
                            self.flush_batch(&mut batches[id], now);
                        }
                        let batch = &mut batches[id];
                        let slot = batch.count;
                        if let Some(n) = self.seal_for_path(id, &frame.data, &mut batch.slots[slot])
                        {
                            batch.compacted[slot] = 0;
                            batch.path = Some((key, peer));
                            batch.parity[slot] = None;
                            batch.udp_flow[slot] = None;
                            batch.flow_hash[slot] = None;
                            batch.replay_flow[slot] = None;
                            batch.arq_data[slot] = false;
                            batch.split_data_bits |= 1 << slot;
                            batch.bulk_load[slot] = len.min(usize::from(u16::MAX)) as u16;
                            batch.lengths[slot] = n;
                            batch.count += 1;
                            if batch.count == perekat_linux_io::TX_BATCH {
                                self.flush_batch(batch, now);
                            }
                        }
                    } else if let Some(n) = self.seal_for_path(id, &frame.data, out) {
                        if self
                            .submit_wire_flow(id, len, out, n, now, None, None)
                            .is_some()
                        {
                            self.counters.inner_bytes_sent += len as u64;
                            self.sockets[id].inner_tx += len as u64;
                            self.sockets[id].split_tx_bytes += len as u64;
                            self.sockets[id]
                                .receipts
                                .forwarded_bulk(len.min(usize::from(u16::MAX)) as u16);
                            self.counters.bulk_sent += 1;
                        }
                    }
                } else {
                    self.counters.no_route += 1;
                }
                ring.recycle(frame.data);
            }
        }
    }

    fn arq_scope_ok(&self, scope: Scope) -> bool {
        let id = usize::from(scope.key.id);
        let path = &self.sockets[id];
        !path.link_down
            && path.arq_peer == Some(scope.key)
            && self.policy.key(scope.key.id) == Some(scope.key)
            && path.binding.remote() == Some(scope.peer)
    }

    fn inject_arq(&mut self, scope: Scope, p: &[u8], repaired: bool) -> bool {
        if !self.arq_scope_ok(scope)
            || !packet::allowed(p, &self.cfg, true)
            || packet::classify(p, &self.cfg.traffic) != TrafficClass::Bulk
            || !arq::eligible(p)
        {
            return false;
        }
        if self.tun.write_packet(p).is_err() {
            self.counters.injected_drops += 1;
            return false;
        }
        if repaired {
            let f = self
                .fec
                .as_mut()
                .expect("ARQ repair requires negotiated FEC");
            f.stats.recovered_packets += 1;
            f.stats.recovered_bytes += p.len() as u64;
            f.budgets[usize::from(scope.key.id)].recovered += 1;
        }
        self.counters.tun_injected += 1;
        self.counters.inner_bytes_received += p.len() as u64;
        self.sockets[usize::from(scope.key.id)].delivered_inner(p.len());
        true
    }
    fn send_arq(&mut self, scope: Scope, p: &[u8], wire: &mut [u8], now: Instant) -> Option<usize> {
        let route = self.policy.route(scope.key, now)?;
        let limit = if compact::can_encode(*p.first()?) {
            self.logical_mtu(route, now)
        } else {
            route.inner_mtu
        };
        if !self.arq_scope_ok(scope) || p.len() > usize::from(limit) {
            return None;
        }
        self.transmit_len(usize::from(scope.key.id), p, wire, now, None)
    }
    fn remember_pressure(&mut self, scope: Scope, wire: &[u8], saved: u8, now: Instant) {
        let Some((key, since)) = self.policy.bulk_selection() else {
            return;
        };
        if key != scope.key {
            return;
        }
        if let Some(a) = self.arq.as_ref() {
            self.pressure.admit(
                scope,
                wire,
                saved,
                now,
                a.original_outer_bytes_sent,
                since,
                usize::from(self.sockets[usize::from(scope.key.id)].overhead)
                    - perekat_secure_link::DATA_OVERHEAD,
            );
        }
    }
    fn after_large_udp(
        &mut self,
        scope: Scope,
        funding_flow: crate::probe_repair::UdpFlow,
        submitted: usize,
        now: Instant,
    ) {
        let id = usize::from(scope.key.id);
        let path = &self.sockets[id];
        if path.carrier.is_some()
            || path.link_down
            || !path.padding.active_for(scope)
            || path.binding.remote() != Some(scope.peer)
        {
            return;
        }
        let Some((key, selected_since)) = self.policy.bulk_selection() else {
            return;
        };
        if key != scope.key {
            return;
        }
        let Some(route) = self.policy.route(key, now) else {
            return;
        };
        let header = usize::from(path.overhead) - perekat_secure_link::DATA_OVERHEAD;
        self.counters.udp_load_original_bytes += submitted as u64;
        let budget = crate::probe_repair::UdpLoad {
            scope,
            funding_flow,
            submitted,
            capacity: usize::from(route.inner_mtu) + perekat_secure_link::DATA_OVERHEAD,
            header,
            selected_since,
        };
        let Some(wire) = self.sockets[id].padding.take_on_udp_load(budget, now) else {
            return;
        };
        let pn = u32::from_be_bytes(wire[..4].try_into().expect("cached Noise header"));
        if self.session.as_ref().is_none_or(|s| {
            s.latest_sealed()
                .checked_sub(pn)
                .is_none_or(|v| v >= perekat_secure_link::FEC_HISTORY as u32)
        }) {
            self.counters.udp_load_copy_stale += 1;
            return;
        }
        let path = &self.sockets[id];
        if !path.has_send_room() {
            self.counters.udp_load_copy_local_busy += 1;
            return;
        }
        if path.send_to(&wire, scope.peer).is_err() {
            self.counters.udp_load_copy_send_errors += 1;
            return;
        }
        self.counters.udp_load_copy_records += 1;
        self.counters.udp_load_copy_outer_bytes += (wire.len() + header) as u64;
    }
    fn drain_pressure(&mut self, now: Instant) {
        let Some(c) = self.pressure.take_due(now) else {
            return;
        };
        let key = c.scope.key;
        let id = usize::from(key.id);
        if key.generation != self.generation
            || !self.arq_scope_ok(c.scope)
            || self.sockets[id].carrier.is_some()
            || self.sockets[id].link_down
            || self.policy.bulk_selection() != Some((key, c.selected_since))
        {
            self.pressure.stats.scope_denied += 1;
            return;
        }
        let plain = c.wire.len() - perekat_secure_link::DATA_OVERHEAD;
        if self
            .policy
            .route(key, now)
            .is_none_or(|r| !r.sufficient(plain))
            || usize::from(c.saved) > self.savings(key, plain, now)
        {
            self.pressure.stats.mtu_denied += 1;
            return;
        }
        if self
            .session
            .as_ref()
            .is_none_or(|s| !c.recent(s.latest_sealed()))
        {
            self.pressure.stats.stale += 1;
            return;
        }
        let sock = &self.sockets[id];
        if !sock.has_send_room() {
            self.pressure.stats.local_busy += 1;
            return;
        }
        if sock.send_to(&c.wire, c.scope.peer).is_err() {
            self.pressure.stats.send_errors += 1;
            return;
        }
        self.pressure.stats.sent += 1;
        self.pressure.stats.copy_outer_bytes += c.charge as u64;
    }
    fn arq_tick(&mut self, now: Instant, wire: &mut [u8]) {
        let Some(mut a) = self.arq.take() else {
            return;
        };
        a.rx.poll_deliver_kind(now, |scope, p, repair| self.inject_arq(scope, p, repair));
        let report_bytes = &mut a.report_outer_bytes_sent;
        let mut joined = [0u8; arq::ACK_LEN + crate::probe_repair::MAX_WIRE];
        a.rx.poll_reports(now, |scope, p| {
            let id = usize::from(scope.key.id);
            let route = self.policy.route(scope.key, now);
            let copied = if self.arq_scope_ok(scope) {
                route.and_then(|r| {
                    let load = self.sockets[id].receipts.local_bulk_bytes();
                    self.sockets[id].padding.for_ack(
                        scope,
                        load,
                        usize::from(r.inner_mtu).saturating_sub(p.len()),
                        now,
                    )
                })
            } else {
                None
            };
            let msg = if let Some(wire) = &copied {
                joined[..p.len()].copy_from_slice(p);
                joined[p.len()..p.len() + wire.len()].copy_from_slice(wire);
                &joined[..p.len() + wire.len()]
            } else {
                p
            };
            let sent = self.send_arq(scope, msg, wire, now);
            if let Some(n) = sent {
                self.sockets[id].padding.report_sent(scope, now);
                *report_bytes += (n - perekat_secure_link::DATA_OVERHEAD
                    + usize::from(self.sockets[usize::from(scope.key.id)].overhead))
                    as u64;
                if let Some(data) = copied {
                    self.counters.repair_ack_records_sent += 1;
                    self.counters.repair_ack_extra_wire_bytes += data.len() as u64;
                }
            }
            sent.is_some()
        });
        let retry_bytes = &mut a.retry_outer_bytes_sent;
        a.tx.poll_retries(now, |scope, p| {
            let sent = self.send_arq(scope, p, wire, now);
            if let Some(n) = sent {
                *retry_bytes += (n - perekat_secure_link::DATA_OVERHEAD
                    + usize::from(self.sockets[usize::from(scope.key.id)].overhead))
                    as u64;
            }
            sent.is_some()
        });
        self.arq = Some(a);
    }
    fn direct_control(&mut self, id: usize, addr: SocketAddr, msg: &[u8], out: &mut [u8]) {
        if let Some(session) = self.session.as_mut() {
            if let Ok(n) = session.seal(msg, out) {
                let _ = self.sockets[id].send_to(&out[..n], addr);
            }
        }
    }
    fn record_receive_batch(&mut self, path: usize, count: usize) {
        if matches!(self.sockets[path].socket, PathIo::Gre(_)) {
            self.counters.gre_receive_calls += 1;
            self.counters.gre_received_datagrams += count as u64;
        } else {
            self.counters.udp_receive_calls += 1;
            self.counters.udp_received_datagrams += count as u64;
        }
    }

    fn drain_ring(
        &mut self,
        id: usize,
        ring_rx: &mut Vec<RingFrame>,
        plain: &mut [u8],
        out: &mut [u8],
    ) -> Result<()> {
        let received = Instant::now();
        self.sync_carrier(id, received)?;
        let src = self.sockets[id]
            .binding
            .remote()
            .unwrap_or(self.sockets[id].local);
        let Some(ring) = self.sockets[id].socket.ring().cloned() else {
            return Ok(());
        };
        for _ in 0..4 {
            ring_rx.clear();
            let count = ring.pop_batch(ring_rx, 64);
            if count == 0 {
                break;
            }
            self.record_receive_batch(id, count);
            for frame in ring_rx.drain(..) {
                let valid_gen = self.sockets[id]
                    .carrier
                    .as_ref()
                    .is_some_and(|c| c.matches_generation(frame.generation));
                if valid_gen {
                    self.inbound(id, src, &frame.data, None, plain, out, received)?;
                }
                ring.recycle(frame.data);
            }
            if count < 64 {
                break;
            }
        }
        Ok(())
    }

    fn received_from(
        &mut self,
        id: usize,
        src: SocketAddr,
        wire: &[u8],
        plain: &mut [u8],
        out: &mut [u8],
    ) -> Result<()> {
        let received = Instant::now();
        let mut decoded_gre = Vec::new();
        let (wire, src, rx_gre_lane) = if let PathIo::Gre(gre) = &self.sockets[id].socket {
            decoded_gre = std::mem::take(&mut self.gre_plain);
            let Some((payload, lane)) = gre.open_payload_with_lane(wire, src, &mut decoded_gre)
            else {
                self.gre_plain = decoded_gre;
                self.counters.gre_invalid_envelope += 1;
                return Ok(());
            };
            (payload, gre.peer(), lane)
        } else {
            (wire, src, None)
        };
        let result = if self.sockets[id].binding.may_receive(src, received) {
            self.inbound(id, src, wire, rx_gre_lane, plain, out, received)
        } else {
            self.counters.unexpected_peer += 1;
            Ok(())
        };
        if matches!(self.sockets[id].socket, PathIo::Gre(_)) {
            self.gre_plain = decoded_gre;
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn inbound(
        &mut self,
        id: usize,
        src: SocketAddr,
        bytes: &[u8],
        rx_gre_lane: Option<u8>,
        plain: &mut [u8],
        out: &mut [u8],
        now: Instant,
    ) -> Result<()> {
        let has_carrier = self.sockets[id].has_carrier();
        let kind = if has_carrier {
            if bytes.len() >= 4 && bytes[0] == 0xff {
                let Ok(k) = wire_kind(bytes) else {
                    self.counters.auth_or_replay_drops += 1;
                    return Ok(());
                };
                k
            } else {
                WireKind::Data
            }
        } else {
            let Ok(k) = wire_kind(bytes) else {
                self.counters.auth_or_replay_drops += 1;
                return Ok(());
            };
            k
        };
        if self.gro.is_some() && kind != WireKind::Data {
            self.flush_gro();
        }
        match kind {
            WireKind::ClientHello => {
                if let Some(h) = self.responder.as_mut() {
                    if let Ok(reply) = h.accept(bytes) {
                        let _ = self.sockets[id].send_to(&reply, src);
                    }
                }
            }
            WireKind::ServerHello => {
                if let Some(a) = self.pending.as_mut() {
                    if let Exchange::Hello(h, _) = &mut a.exchange {
                        if let Ok((session, finish)) = h.finish(bytes) {
                            a.exchange = Exchange::Finish(session, finish);
                            a.next_send = now;
                        }
                    }
                }
            }
            WireKind::Finish => {
                if let Some(h) = self.responder.as_mut() {
                    if let Ok(Some(session)) = h.confirm(bytes) {
                        self.activate(session, id, src, now)?;
                        self.direct_control(id, src, &[READY], out);
                        for alt in 0..self.sockets.len() {
                            if alt != id && !self.sockets[alt].link_down {
                                if let Some(peer) = self.sockets[alt].binding.remote() {
                                    self.direct_control(alt, peer, &[READY], out);
                                }
                            }
                        }
                    }
                }
            }
            WireKind::Data => {
                // While rekeying, old-path data can continue. The client
                // promotes the new traffic keys only on a fresh encrypted READY.
                if let Some(Attempt {
                    exchange: Exchange::Finish(s, _),
                    ..
                }) = self.pending.as_mut()
                {
                    if (!has_carrier
                        || (bytes.len() == 1 + perekat_secure_link::DATA_OVERHEAD
                            && bytes[..2] == [0, 0]))
                        && s.open(bytes, plain).is_ok_and(|n| plain[..n] == [READY])
                    {
                        if let Some(Attempt {
                            exchange: Exchange::Finish(s, _),
                            ..
                        }) = self.pending.take()
                        {
                            self.activate(s, id, src, now)?;
                        }
                        return Ok(());
                    }
                }
                let mut from_prev_session = false;
                let n = if has_carrier {
                    // Noise-sealed READY / READY_REQUEST fallback during handshake/rekey
                    if bytes.len() == 1 + perekat_secure_link::DATA_OVERHEAD && bytes[..2] == [0, 0]
                    {
                        if let Some(s) = self.session.as_mut() {
                            if let Ok(n) = s.open(bytes, plain) {
                                if self.cfg.role == Role::Server && plain[..n] == [READY_REQUEST] {
                                    self.direct_control(id, src, &[READY], out);
                                }
                            }
                        }
                        return Ok(());
                    }
                    if self.session.is_none()
                        || bytes.is_empty()
                        || edge6::SAVED + bytes.len() > plain.len()
                    {
                        return Ok(());
                    }
                    plain[edge6::SAVED..edge6::SAVED + bytes.len()].copy_from_slice(bytes);
                    bytes.len()
                } else {
                    let Some(s) = self.session.as_mut() else {
                        return Ok(());
                    };
                    match s.open(bytes, &mut plain[edge6::SAVED..]) {
                        Ok(n) => n,
                        Err(reason) => {
                            if let Some((prev, _)) = self.prev_session.as_mut() {
                                if let Ok(n) = prev.open(bytes, &mut plain[edge6::SAVED..]) {
                                    from_prev_session = true;
                                    n
                                } else {
                                    self.record_open_error(id, src, bytes, reason);
                                    return Ok(());
                                }
                            } else {
                                self.record_open_error(id, src, bytes, reason);
                                return Ok(());
                            }
                        }
                    }
                };
                let physical_len = n;
                let tag = plain[edge6::SAVED];
                let wide = edge6::tagged(tag);
                let (start, n) = if wide || compact::tagged(tag) {
                    let path = &self.sockets[id];
                    let allowed = !path.link_down
                        && path.binding.remote() == Some(src)
                        && self.policy.key(id as PathId).is_some_and(|key| {
                            let scope = Scope { key, peer: src };
                            if wide {
                                path.compact.rx_six(scope, n, now)
                            } else {
                                path.compact.rx(scope, n, now)
                            }
                        });
                    let start = if wide {
                        0
                    } else {
                        edge6::SAVED - compact::SAVED
                    };
                    let logical = allowed
                        .then(|| {
                            if wide {
                                edge6::decode_headroom(plain, n, self.address(true))
                            } else {
                                compact::decode_headroom(&mut plain[start..], n, self.address(true))
                            }
                        })
                        .flatten();
                    let Some(logical) = logical else {
                        self.counters.compact_rejected += 1;
                        self.counters.six_rejected += u64::from(wide);
                        return Ok(());
                    };
                    self.counters.compact_received += 1;
                    self.counters.six_received += u64::from(wide);
                    (start, logical)
                } else {
                    (edge6::SAVED, n)
                };
                let p = &mut plain[start..start + n];
                if self.gro.is_some()
                    && (p.first() != Some(&0x45) || self.sockets[id].binding.remote() != Some(src))
                {
                    self.flush_gro();
                }
                if self.sockets[id].binding.remote() != Some(src) {
                    if p.first() == Some(&ADDRESS_ACK)
                        && p.len() == 17
                        && self.sockets[id].binding.confirm(src, &p[1..], now)
                    {
                        let key = self.policy.key(id as PathId).unwrap();
                        self.policy.reset_path(
                            key,
                            self.cfg.paths[id].policy_ceiling(self.cfg.overhead()),
                        )?;
                        self.sockets[id].receipts = Receipts::default();
                        self.next_probe = now;
                    } else {
                        if p == [READY_REQUEST] {
                            self.direct_control(id, src, &[READY], out);
                        }
                        if let Some(token) = self.sockets[id].binding.challenge(src, now) {
                            let mut challenge = [ADDRESS_CHALLENGE; 17];
                            challenge[1..].copy_from_slice(&token);
                            self.direct_control(id, src, &challenge, out);
                        }
                    }
                    return Ok(());
                }
                if matches!(
                    p.first().copied(),
                    Some(
                        PROBE
                            | ACK
                            | compact::FAST_ACK
                            | edge6::ACK
                            | HEALTH_QUERY
                            | HEALTH_REPLY
                            | CROSS_PROBE_ACK
                            | CROSS_HEALTH_REPLY
                    )
                ) {
                    if let Some(CarrierLink::Tls(link)) = &self.sockets[id].carrier {
                        link.carrier.received_probe();
                    }
                }
                match p.first().copied() {
                    Some(ADDRESS_CHALLENGE) if n == 17 && self.cfg.role == Role::Client => {
                        p[0] = ADDRESS_ACK;
                        self.transmit(id, p, out, now);
                    }
                    Some(READY_REQUEST) if p.len() == 1 && self.cfg.role == Role::Server => {
                        self.transmit(id, &[READY], out, now);
                    }
                    Some(REKEY) if p.len() == 1 && self.cfg.role == Role::Client => {
                        self.rekey_requested = true;
                    }
                    Some(PROBE) if n >= ACK_SIZE => {
                        let claimed = u16::from_be_bytes([p[17], p[18]]);
                        let rx_overhead = self.sockets[id].base_overhead
                            + if rx_gre_lane.is_some() {
                                perekat_linux_io::GRE_LANE_OVERHEAD as u16
                            } else {
                                0
                            };
                        if usize::from(claimed) == n + usize::from(rx_overhead) {
                            if self.sockets[id].gre_lane.is_some() {
                                let supported = p.get(
                                    ecmp::GRE_LANE_CAP_POS
                                        ..ecmp::GRE_LANE_CAP_POS + ecmp::GRE_LANE_CAP.len(),
                                ) == Some(ecmp::GRE_LANE_CAP);
                                let tr = self.sockets[id]
                                    .gre_lane
                                    .as_mut()
                                    .and_then(|ctrl| ctrl.set_peer_supported(supported));
                                if let Some(tr) = tr {
                                    self.apply_gre_lane_transition(id, tr, now)?;
                                }
                            }
                            let has_hedge = p.get(
                                hedge::HEDGE_CAP_POS
                                    ..hedge::HEDGE_CAP_POS + hedge::HEDGE_CAP.len(),
                            ) == Some(hedge::HEDGE_CAP);
                            self.sockets[id].hedge_peer = has_hedge;
                            if has_hedge {
                                if let Some(rep) = p.get(
                                    hedge::HEDGE_REPORT_POS
                                        ..hedge::HEDGE_REPORT_POS + hedge::HEDGE_REPORT_LEN,
                                ) {
                                    self.hedge.observe_peer_report(rep, now);
                                }
                            }
                            let compact_scope = self
                                .policy
                                .key(id as PathId)
                                .map(|key| Scope { key, peer: src });
                            let mut observed_inner = n;
                            let mut fast_ack = false;
                            let mut six_ack = false;
                            if self.sockets[id].carrier.is_none()
                                && self.cfg.traffic.compact_mtu.unwrap_or(true)
                                && !self.sockets[id].link_down
                            {
                                if let Some(scope) = compact_scope {
                                    let vip = self.address(true).vip;
                                    let pn = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                                    fast_ack =
                                        self.sockets[id].compact.observe(p, scope, pn, now, vip);
                                    six_ack = fast_ack
                                        && self.cfg.traffic.compact_six.unwrap_or(true)
                                        && self.sockets[id].compact.six_offered(scope, now);
                                    if six_ack {
                                        observed_inner += edge6::SAVED;
                                    } else if self.sockets[id].compact.rx(scope, n, now) {
                                        observed_inner += compact::SAVED;
                                    }
                                }
                            }
                            if self.sockets[id].carrier.is_none()
                                && self.cfg.traffic.probe_repair.unwrap_or(true)
                            {
                                let parent = u32::from_be_bytes(
                                    bytes[..4].try_into().expect("authenticated header"),
                                );
                                let entries = crate::probe_repair::entries(p, parent);
                                let pos = crate::probe_repair::ACK_CAP_POS;
                                if let Some(key) = self.policy.key(id as PathId) {
                                    let scope = Scope { key, peer: src };
                                    let usable = !self.sockets[id].link_down
                                        && self.policy.route(key, now).is_some();
                                    let has = usable && entries.is_some();
                                    let ack = has
                                        && p.get(pos..pos + 4)
                                            == Some(crate::probe_repair::ACK_CAP);
                                    self.sockets[id]
                                        .padding
                                        .observe(scope, parent, now, has, ack);
                                    if usable
                                        && self.sockets[id].padding.probe_supported(scope, now)
                                    {
                                        if let Some(entries) = entries {
                                            self.recover_probe_records(id, &entries);
                                        }
                                    }
                                }
                            }
                            if self.fast_roaming {
                                self.sockets[id].health_peer = if p
                                    .get(ACK_SIZE..ACK_SIZE + HEALTH_CAPABILITY.len())
                                    == Some(HEALTH_CAPABILITY)
                                {
                                    self.policy.key(id as PathId)
                                } else {
                                    None
                                };
                            }
                            if let Some(f) = self
                                .fec
                                .as_mut()
                                .filter(|_| self.sockets[id].carrier.is_none())
                            {
                                let budget = &mut f.budgets[id];
                                let pn = u32::from_be_bytes(
                                    bytes[..4].try_into().expect("authenticated probe"),
                                );
                                let peer = self.policy.key(id as PathId).filter(|&key| {
                                    budget.bind(Scope { key, peer: src });
                                    budget.confirm(
                                        pn,
                                        now,
                                        p.get(FEC_CAP_OFFSET..).unwrap_or_default(),
                                    )
                                });
                                if self.sockets[id].fec_peer != peer {
                                    f.tx.forget(id as PathId);
                                    f.rx.forget(id as PathId);
                                }
                                if peer.is_some()
                                    && !self.sockets[id].link_down
                                    && budget.confirmed_report(pn)
                                {
                                    f.rx.observe_probe_size(observed_inner);
                                    if let Some(a) = &mut self.arq {
                                        let next = peer.filter(|_| {
                                            p.get(ARQ_CAP_OFFSET..ARQ_CAP_OFFSET + 4)
                                                == Some(ARQ_CAP)
                                        });
                                        if self.sockets[id].arq_peer != next {
                                            a.tx.forget(id as PathId);
                                            a.rx.forget(id as PathId);
                                        }
                                        self.sockets[id].arq_peer = next;
                                        if let Some(h) = &mut a.hybrid {
                                            let combined = next.filter(|_| {
                                                p.get(HYBRID_POS..HYBRID_POS + 4)
                                                    == Some(HYBRID_CAP)
                                            });
                                            if combined != self.sockets[id].hybrid_peer {
                                                h.tx.forget(id as PathId);
                                                h.rx.forget(id as PathId);
                                            }
                                            self.sockets[id].hybrid_peer = combined;
                                            if combined.is_some() {
                                                h.rx.observe_probe_size(observed_inner);
                                            }
                                        }
                                        if next.is_some() {
                                            a.rx.observe_probe_size(observed_inner);
                                        }
                                    }
                                    let dual = peer.filter(|_| {
                                        self.cfg.traffic.dual_enabled()
                                            && p.get(DUAL_CAP_OFFSET..DUAL_CAP_OFFSET + 4)
                                                == Some(DUAL_CAP)
                                    });
                                    if self.sockets[id].dual_fec_peer != dual {
                                        f.tx.forget(id as PathId);
                                        f.rx.forget(id as PathId);
                                    }
                                    self.sockets[id].dual_fec_peer = dual;
                                } else if peer.is_none() {
                                    self.sockets[id].hybrid_peer = None;
                                    if self.sockets[id].arq_peer.take().is_some() {
                                        if let Some(a) = &mut self.arq {
                                            a.tx.forget(id as PathId);
                                            a.rx.forget(id as PathId);
                                        }
                                    }
                                    self.sockets[id].dual_fec_peer = None;
                                }
                                self.sockets[id].fec_peer = peer;
                            }
                            p[0] = if six_ack {
                                edge6::ACK
                            } else if fast_ack {
                                compact::FAST_ACK
                            } else {
                                ACK
                            };
                            if let Ok(token) = <&[u8; 16]>::try_from(&p[1..17]) {
                                self.sockets[id].receipts.peer_probe = Some((*token, now));
                            }
                            p[PROBE_HEADER..ACK_SIZE].copy_from_slice(
                                &self.sockets[id].receipts.received_data.to_be_bytes(),
                            );
                            let ack_kind = p[0];
                            if self.transmit(id, &p[..ACK_SIZE], out, now) && fast_ack {
                                if let Some(scope) = compact_scope {
                                    if six_ack {
                                        self.sockets[id].compact.answered_six(scope, n, now);
                                        self.counters.six_acks_sent += 1;
                                    } else {
                                        self.sockets[id].compact.answered(scope, n, now);
                                    }
                                    self.counters.compact_probe_acks_sent += 1;
                                }
                            }
                            if let Some(alt) = self.best_alternate_path(id, now) {
                                let mut cross = [0u8; CROSS_PROBE_ACK_LEN];
                                cross[0] = CROSS_PROBE_ACK;
                                cross[1] = ack_kind;
                                cross[2..18].copy_from_slice(&p[1..17]);
                                cross[18..20].copy_from_slice(&p[17..19]);
                                cross[20..28].copy_from_slice(&p[PROBE_HEADER..ACK_SIZE]);
                                if self.transmit(alt, &cross, out, now) {
                                    self.counters.cross_probe_acks_sent += 1;
                                }
                            }
                        }
                    }
                    Some(ACK | compact::FAST_ACK | edge6::ACK) if n == ACK_SIZE => {
                        let token = p[1..17].try_into().expect("fixed probe length");
                        let size = u16::from_be_bytes([p[17], p[18]]);
                        if let Some(key) = self.policy.key(id as PathId) {
                            if self.policy.ack_probe(key, token, size, now).is_ok() {
                                if let Some(q) = self.qos.get_mut(id) {
                                    if let Some(rtt) = self.policy.last_rtt_us(key) {
                                        q.sample(key, rtt, self.sockets[id].tx_depth(), now);
                                    }
                                }
                                if self.reachability.acknowledge(key.id, now) {
                                    self.next_stats = now;
                                }
                                self.counters.probe_replies += 1;
                                if matches!(p[0], compact::FAST_ACK | edge6::ACK)
                                    && self.cfg.traffic.compact_mtu.unwrap_or(true)
                                {
                                    let pn = u32::from_be_bytes(
                                        bytes[..4].try_into().expect("authenticated ACK number"),
                                    );
                                    let physical = usize::from(size - self.sockets[id].overhead);
                                    if self.sockets[id].compact.accept_typed(
                                        Scope { key, peer: src },
                                        pn,
                                        token,
                                        physical,
                                        now,
                                        p[0] == edge6::ACK,
                                    ) {
                                        self.counters.six_acks_accepted +=
                                            u64::from(p[0] == edge6::ACK);
                                        self.counters.compact_probe_acks_accepted += 1;
                                    }
                                }
                                let rec = &mut self.sockets[id].receipts;
                                rec.acknowledged(key, token);
                                let bytes = u64::from_be_bytes(
                                    p[PROBE_HEADER..ACK_SIZE].try_into().unwrap(),
                                );
                                if let Some(bps) = rec.goodput(key, bytes, now) {
                                    self.policy.observe_goodput(key, bps, now)?;
                                }
                            }
                        }
                    }
                    Some(CROSS_PROBE_ACK) if n == CROSS_PROBE_ACK_LEN => {
                        let token: [u8; 16] = p[2..18].try_into().expect("fixed probe token");
                        let size = u16::from_be_bytes([p[18], p[19]]);
                        if let Ok(orig_key) = self.policy.ack_probe_cross(token, size, now) {
                            if self.reachability.acknowledge(orig_key.id, now) {
                                self.next_stats = now;
                            }
                            self.counters.probe_replies += 1;
                            self.counters.cross_probe_acks_matched += 1;
                            let orig_id = usize::from(orig_key.id);
                            let rec = &mut self.sockets[orig_id].receipts;
                            rec.acknowledged(orig_key, token);
                            let bytes = u64::from_be_bytes(p[20..28].try_into().unwrap());
                            if let Some(bps) = rec.goodput(orig_key, bytes, now) {
                                self.policy.observe_goodput(orig_key, bps, now)?;
                            }
                        }
                    }
                    Some(HEALTH_QUERY) if n == HEALTH_QUERY_LEN && p[1..4] == [0; 3] => {
                        let path = &self.sockets[id];
                        if path.health_peer.is_some()
                            && path.health_peer == self.policy.key(id as PathId)
                            && !path.link_down
                        {
                            let mut reply = [0; HEALTH_REPLY_LEN];
                            reply[0] = HEALTH_REPLY;
                            reply[3..].copy_from_slice(&p[4..]);
                            if self.transmit_class(id, &reply, out, now, self.health_dscp) {
                                self.counters.health_replies_sent += 1;
                                self.counters.health_outer_bytes_sent += (HEALTH_REPLY_LEN
                                    + usize::from(self.sockets[id].overhead))
                                    as u64;
                            }
                            if let Some(alt) = self.best_alternate_path(id, now) {
                                let mut cross = [0u8; CROSS_HEALTH_REPLY_LEN];
                                cross[0] = CROSS_HEALTH_REPLY;
                                cross[1..17].copy_from_slice(&p[4..20]);
                                if self.transmit_class(alt, &cross, out, now, self.health_dscp) {
                                    self.counters.cross_health_replies_sent += 1;
                                }
                            }
                        }
                    }
                    Some(HEALTH_REPLY) if n == HEALTH_REPLY_LEN && p[1..3] == [0; 2] => {
                        if let Some(key) = self.sockets[id].health_peer {
                            let token = p[3..].try_into().expect("fixed health token");
                            if self.policy.ack_health(key, token, now).is_ok() {
                                self.counters.health_replies_matched += 1;
                            }
                        }
                    }
                    Some(CROSS_HEALTH_REPLY) if n == CROSS_HEALTH_REPLY_LEN => {
                        let token: [u8; 16] = p[1..17].try_into().expect("fixed health token");
                        if self.policy.ack_health_cross(token, now).is_ok() {
                            self.counters.health_replies_matched += 1;
                            self.counters.cross_health_replies_matched += 1;
                        }
                    }
                    Some(hedge::HEDGE_PRIMARY | hedge::HEDGE_COPY) => {
                        if let Some((tag, seq)) = hedge::parse_wrapped_header(p) {
                            if self.hedge.dedup.accept(tag, seq) {
                                let inner = &mut p[hedge::HEDGE_HEADER_LEN..];
                                if packet::allowed(inner, &self.cfg, true) {
                                    if self.gro.is_some() {
                                        self.flush_gro();
                                    }
                                    if !from_prev_session && inner[9] == 1 {
                                        if let Some(cache) = &mut self.destination_mtu {
                                            cache.feedback(inner, now, |key| {
                                                self.policy.route(key, now).map(|r| r.inner_mtu)
                                            });
                                        }
                                    }
                                    let syn_mtu = self.gateway_syn_mtu(inner, now);
                                    let clamped =
                                        packet::clamp_gateway_syn_mss(inner, &self.cfg, syn_mtu);
                                    if self.tun.write_packet(inner).is_ok() {
                                        self.counters.gateway_syn_mss_clamped +=
                                            u64::from(clamped);
                                        self.counters.tun_injected += 1;
                                        self.counters.inner_bytes_received += inner.len() as u64;
                                        self.sockets[id].delivered_inner(inner.len());
                                    } else {
                                        self.counters.injected_drops += 1;
                                    }
                                } else {
                                    self.counters.bad_inner += 1;
                                }
                            }
                        }
                    }
                    Some(ecmp::LANE_PROBE) if n == ecmp::LANE_PROBE_LEN => {
                        if let Some(ack) = ecmp::make_probe_ack(p) {
                            self.transmit_class(id, &ack, out, now, self.health_dscp);
                            if let Some(alt) = self.best_alternate_path(id, now) {
                                self.transmit_class(alt, &ack, out, now, self.health_dscp);
                            }
                        }
                    }
                    Some(ecmp::LANE_PROBE_ACK) if n == ecmp::LANE_PROBE_LEN => {
                        for path in &mut self.sockets {
                            if let Some(ctrl) = &mut path.gre_lane {
                                if ctrl.on_probe_ack(p, now) {
                                    break;
                                }
                            }
                        }
                    }
                    Some(WITHDRAW) if n == 17 => {
                        for other in 0..self.sockets.len() {
                            if other == id {
                                continue;
                            }
                            let Some(key) = self.policy.key(other as PathId) else {
                                continue;
                            };
                            if self.sockets[other].receipts.can_withdraw(key, &p[1..], now) {
                                self.policy.hard_down(key)?;
                                self.next_probe = now;
                                self.refresh_mtu(now)?;
                                break;
                            }
                        }
                    }
                    Some(
                        arq::DATA | MARKED_ARQ | arq::ACK | fec::ARQ_PARITY | fec::ARQ_PARITY_Q,
                    ) if self.arq.is_some() => {
                        let Some(key) = self.sockets[id].arq_peer else {
                            return Ok(());
                        };
                        let scope = Scope { key, peer: src };
                        if !self.arq_scope_ok(scope) {
                            return Ok(());
                        }
                        let pn = u32::from_be_bytes(
                            bytes[..4].try_into().expect("authenticated header"),
                        );
                        if p[0] == arq::ACK {
                            let extend = self.sockets[id].hybrid_peer != Some(scope.key)
                                || self.fec.as_ref().is_some_and(|f| f.budgets[id].full(now));
                            if p.len() > arq::ACK_LEN
                                && self.sockets[id].padding.recognizes_ack(scope)
                            {
                                let (ack, nested) = p.split_at(arq::ACK_LEN);
                                let accepted = self
                                    .arq
                                    .as_mut()
                                    .unwrap()
                                    .tx
                                    .ack_with_evidence(scope, ack, now, extend);
                                // Validate the base ARQ report independently even if
                                // the optional repair's path or grant has since expired.
                                if accepted
                                    && self.policy.route(key, now).is_some()
                                    && self.sockets[id].padding.ack_supported(scope, now)
                                    && (28 + perekat_secure_link::DATA_OVERHEAD
                                        ..=crate::probe_repair::MAX_WIRE)
                                        .contains(&nested.len())
                                {
                                    let prior = u32::from_be_bytes(
                                        nested[..4].try_into().expect("bounded record"),
                                    );
                                    if prior > 0
                                        && prior < pn
                                        && pn - prior < perekat_secure_link::REPLAY_WINDOW as u32
                                    {
                                        let before = self.counters.repair_received;
                                        self.recover_probe_records(id, &[nested]);
                                        self.counters.repair_ack_delivered +=
                                            self.counters.repair_received - before;
                                    }
                                }
                            } else {
                                self.arq
                                    .as_mut()
                                    .unwrap()
                                    .tx
                                    .ack_with_evidence(scope, p, now, extend);
                            }
                        } else if matches!(p[0], fec::ARQ_PARITY | fec::ARQ_PARITY_Q) {
                            if self.sockets[id].hybrid_peer == Some(key)
                                && (p[0] != fec::ARQ_PARITY_Q
                                    || self.sockets[id].dual_fec_peer == Some(key))
                            {
                                self.lane_evidence(
                                    scope,
                                    Incoming {
                                        pn,
                                        physical: physical_len,
                                    },
                                    p,
                                    now,
                                    true,
                                );
                            }
                        } else {
                            let protected = p[0] == MARKED_ARQ;
                            if protected {
                                if self.sockets[id].hybrid_peer != Some(key) {
                                    return Ok(());
                                }
                                p[0] = arq::DATA;
                            }
                            if let Some(stamp) = arq::restore(p) {
                                if packet::allowed(p, &self.cfg, true)
                                    && packet::classify(p, &self.cfg.traffic) == TrafficClass::Bulk
                                    && arq::eligible(p)
                                {
                                    if protected {
                                        arq::encode(p, stamp);
                                        self.lane_evidence(
                                            scope,
                                            Incoming {
                                                pn,
                                                physical: physical_len,
                                            },
                                            p,
                                            now,
                                            false,
                                        );
                                        arq::restore(p).expect("validated lane");
                                    }
                                    let mut a = self.arq.take().unwrap();
                                    a.rx.receive_kind(
                                        scope,
                                        stamp,
                                        p,
                                        now,
                                        false,
                                        |s, data, repair| self.inject_arq(s, data, repair),
                                    );
                                    self.arq = Some(a);
                                } else {
                                    self.counters.bad_inner += 1;
                                }
                            }
                        }
                    }
                    Some(fec::PARITY | fec::PARITY_Q) if self.fec.is_some() => {
                        let pn = u32::from_be_bytes(bytes[..4].try_into().expect("data header"));
                        self.receive_fec(
                            id,
                            src,
                            Incoming {
                                pn,
                                physical: physical_len,
                            },
                            p,
                            now,
                            false,
                        );
                    }
                    Some(0x60..=0x6f) => {
                        if !self
                            .cfg
                            .tun
                            .ipv6
                            .is_some_and(|v| v.allowed(p, self.cfg.role == Role::Server))
                        {
                            self.counters.bad_inner += 1;
                        } else if self.tun.write_ipv6(p).is_ok() {
                            self.counters.tun_injected += 1;
                            self.counters.inner_bytes_received += n as u64;
                            self.sockets[id].delivered_inner(n);
                        } else {
                            self.counters.injected_drops += 1;
                        }
                    }
                    Some(0x45 | fec_budget::MARKED_IP) => {
                        let marked = p[0] == fec_budget::MARKED_IP;
                        if marked {
                            // The sender can receive our capability probe before we
                            // receive its own. Always admit the genuine IP record
                            // under the usual inner ACL; only caching needs a
                            // mutually confirmed capability and current scope.
                            if self.fec.is_none() {
                                return Ok(());
                            }
                            p[0] = 0x45;
                            if !fec::eligible(p)
                                || packet::classify(p, &self.cfg.traffic) != TrafficClass::Bulk
                            {
                                return Ok(());
                            }
                        }
                        if packet::allowed(p, &self.cfg, true) {
                            if !marked
                                && self
                                    .arq
                                    .as_ref()
                                    .is_some_and(|a| a.rx.stats.held_packets != 0)
                                && packet::classify(p, &self.cfg.traffic) == TrafficClass::Bulk
                            {
                                if let Some(key) = self.policy.key(id as PathId) {
                                    let scope = Scope { key, peer: src };
                                    if self.arq_scope_ok(scope)
                                        && self
                                            .arq
                                            .as_mut()
                                            .is_some_and(|a| a.rx.defer_plain(scope, p, now))
                                    {
                                        self.flush_gro();
                                        // A data-bearing ACK can carry SACK options. Preserve
                                        // the ordinary inbound observer even when its TUN write waits.
                                        if self.fec.is_some() {
                                            let pn = u32::from_be_bytes(
                                                bytes[..4].try_into().expect("data header"),
                                            );
                                            self.receive_fec(
                                                id,
                                                src,
                                                Incoming {
                                                    pn,
                                                    physical: physical_len,
                                                },
                                                p,
                                                now,
                                                false,
                                            );
                                        }
                                        return Ok(());
                                    }
                                }
                            }
                            // Admitted GRO members cannot carry SACK options. The FEC
                            // observer ignores unmarked ordinary data without SACK.
                            if !from_prev_session
                                && !marked
                                && self.gro.is_some()
                                && self.stage_gro(id, src, p)
                            {
                                return Ok(());
                            }
                            if !from_prev_session && !has_carrier && self.fec.is_some() {
                                let pn =
                                    u32::from_be_bytes(bytes[..4].try_into().expect("data header"));
                                self.receive_fec(
                                    id,
                                    src,
                                    Incoming {
                                        pn,
                                        physical: physical_len,
                                    },
                                    p,
                                    now,
                                    marked,
                                );
                            }
                            if !from_prev_session && p[9] == 1 {
                                if let Some(cache) = &mut self.destination_mtu {
                                    cache.feedback(p, now, |key| {
                                        self.policy.route(key, now).map(|r| r.inner_mtu)
                                    });
                                }
                            }
                            let syn_mtu = self.gateway_syn_mtu(p, now);
                            let clamped = packet::clamp_gateway_syn_mss(p, &self.cfg, syn_mtu);
                            if self.tun.write_packet(p).is_ok() {
                                self.counters.gateway_syn_mss_clamped += u64::from(clamped);
                                self.counters.tun_injected += 1;
                                self.counters.inner_bytes_received += n as u64;
                                self.sockets[id].delivered_inner(n);
                            } else {
                                self.counters.injected_drops += 1
                            }
                        } else {
                            if self.gro.is_some() {
                                self.flush_gro();
                            }
                            self.counters.bad_inner += 1
                        }
                    }
                    Some(b) if crate::stream_wire::is_stream_frame(b) => {
                        if let Some(st) = &self.split_tcp {
                            let tag = (st.shared_paths.peer_epoch() << 8) | id as u64;
                            if st.ring.send(tag, p).is_ok() {
                                self.counters.inner_bytes_received += n as u64;
                                self.sockets[id].delivered_inner(n);
                                if is_split_data(b) {
                                    self.sockets[id].split_rx_bytes += n as u64;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn record_open_error(
        &mut self,
        id: usize,
        src: SocketAddr,
        bytes: &[u8],
        reason: perekat_secure_link::Error,
    ) {
        self.counters.auth_or_replay_drops += 1;
        match reason {
            perekat_secure_link::Error::Replay => {
                if bytes.len() >= 4 {
                    let seq = u32::from_be_bytes(bytes[..4].try_into().expect("data header"));
                    if let (Some(f), Some(s)) = (&mut self.fec, &self.session) {
                        if self.sockets[id].binding.remote() == Some(src)
                            && s.largest_received().saturating_sub(seq)
                                < perekat_secure_link::FEC_HISTORY as u32
                            && f.claimed[seq as usize % perekat_secure_link::FEC_HISTORY] == seq
                        {
                            f.stats.rejected_recovered_number += 1;
                        }
                    }
                    if self
                        .session
                        .as_ref()
                        .is_some_and(|s| s.outside_receive_window(seq))
                    {
                        self.counters.rejected_outside_window += 1;
                    } else {
                        self.counters.rejected_duplicate_number += 1;
                    }
                }
            }
            perekat_secure_link::Error::Authentication => {
                self.counters.rejected_authentication += 1;
            }
            _ => {}
        }
    }

    fn recover_probe_records(&mut self, id: usize, entries: &[&[u8]]) {
        let Some(session) = &mut self.session else {
            return;
        };
        let mut ip = [0u8; crate::probe_repair::MAX_WIRE];
        for wire in entries.iter().rev().filter(|w| !w.is_empty()) {
            use perekat_secure_link::Delivery;
            match session.open_for_delivery(
                wire,
                &mut ip,
                |data| {
                    crate::probe_repair::eligible(data) && packet::allowed(data, &self.cfg, true)
                },
                |data| match self.tun.write_packet_status(data) {
                    Ok(true) => Delivery::Complete(()),
                    Ok(false) => Delivery::Ambiguous,
                    Err(_) => Delivery::NotAccepted,
                },
            ) {
                Ok(Delivery::Complete(n)) => {
                    self.counters.repair_received += 1;
                    self.counters.tun_injected += 1;
                    self.counters.inner_bytes_received += n as u64;
                    self.sockets[id].delivered_inner(n);
                }
                Ok(Delivery::NotAccepted) => {
                    self.counters.repair_sink_unaccepted += 1;
                    self.counters.injected_drops += 1;
                }
                Ok(Delivery::Ambiguous) => {
                    self.counters.repair_sink_ambiguous += 1;
                    self.counters.injected_drops += 1;
                }
                Err(perekat_secure_link::Error::Replay) => self.counters.repair_replays += 1,
                Err(_) => self.counters.repair_rejected += 1,
            }
        }
    }

    fn stage_gro(&mut self, id: usize, peer: SocketAddr, ip: &[u8]) -> bool {
        let Some(key) = self.policy.key(id as PathId) else {
            self.flush_gro();
            return false;
        };
        if self.sockets[id].link_down
            || self.sockets[id].binding.remote() != Some(peer)
            || packet::classify(ip, &self.cfg.traffic) != TrafficClass::Bulk
        {
            return false;
        }
        let scope = Scope { key, peer };
        let Some(mut g) = self.gro.take() else {
            return false;
        };
        let mut checksum_bypass = false;
        let handled = g.table.push(
            scope,
            ip,
            &mut || checksum_bypass = true,
            &mut |s, batch| self.submit_gro(s, batch, &mut g.stats),
        );
        if checksum_bypass {
            g.stats.checksum_bypasses += 1;
        }
        self.gro = Some(g);
        handled
    }
    fn flush_gro(&mut self) {
        let Some(mut g) = self.gro.take() else {
            return;
        };
        g.table
            .flush_all(|scope, batch| self.submit_gro(scope, batch, &mut g.stats));
        self.gro = Some(g);
    }
    fn submit_gro(&mut self, scope: Scope, batch: &perekat_linux_io::TunGro, stats: &mut GroStats) {
        let count = batch.count();
        let bytes = batch.bytes();
        let path = &mut self.sockets[usize::from(scope.key.id)];
        if path.link_down
            || self.policy.key(scope.key.id) != Some(scope.key)
            || path.binding.remote() != Some(scope.peer)
        {
            stats.scope_drops += count as u64;
            return;
        }
        if count >= 2 {
            stats.aggregate_attempts += 1;
            match self.tun.write_gro(batch) {
                Ok(true) => {
                    self.counters.tun_injected += count as u64;
                    self.counters.inner_bytes_received += bytes as u64;
                    path.delivered_inner(bytes);
                    stats.aggregates += 1;
                    stats.aggregated_packets += count as u64;
                    stats.aggregated_inner_bytes += bytes as u64;
                    return;
                }
                Ok(false) => {
                    stats.ambiguous_writes += 1;
                    self.counters.injected_drops += count as u64;
                    return;
                }
                Err(_) => {
                    stats.fallback_groups += 1;
                }
            }
        } else {
            stats.singleton_writes += 1;
        }
        for i in 0..count {
            let ip = batch.packet(i);
            if self.tun.write_packet(ip).is_ok() {
                self.counters.tun_injected += 1;
                self.counters.inner_bytes_received += ip.len() as u64;
                path.delivered_inner(ip.len());
                if count >= 2 {
                    stats.fallback_packets += 1;
                }
            } else {
                self.counters.injected_drops += 1;
            }
        }
    }
    // All callers arrive after AEAD verification and exact binding admission.
    fn receive_fec(
        &mut self,
        id: usize,
        peer: SocketAddr,
        record: Incoming,
        p: &[u8],
        now: Instant,
        marked: bool,
    ) {
        let pn = record.pn;
        let path = &mut self.sockets[id];
        let Some(key) = path.fec_peer else {
            return;
        };
        if path.link_down
            || self.policy.key(id as PathId) != Some(key)
            || path.binding.remote() != Some(peer)
        {
            return;
        }
        let Some(f) = self.fec.as_mut() else {
            return;
        };
        let Some(session) = self.session.as_mut() else {
            return;
        };
        let scope = Scope { key, peer };
        let q = p[0] == fec::PARITY_Q;
        if q && path.dual_fec_peer != Some(key) {
            return;
        }
        let parity = p[0] == fec::PARITY || q;
        if !parity {
            if f.tx_flows.observe_sack(p, now, SEND_LEASE) {
                f.stats.tx_sack_signals += 1;
            }
            if marked {
                f.stats.marked_received += 1;
            }
            if !marked
                || !f.rx_flows.active(p, now)
                || !fec::eligible(p)
                || packet::classify(p, &self.cfg.traffic) != TrafficClass::Bulk
            {
                return;
            }
            f.stats.data_observed += 1;
        } else {
            f.stats.parity_received += 1;
            if q {
                f.stats.q_received += 1;
                f.stats.q_outer_bytes_received +=
                    (record.physical + usize::from(path.overhead)) as u64;
            }
            f.budgets[id].seen += 1;
            f.stats.parity_outer_bytes_received +=
                (record.physical + usize::from(path.overhead)) as u64;
            if !f.rx_flows.awake(now) {
                return;
            }
        }
        let largest = session.largest_received();
        let recovered_before = f.stats.recovered_packets;
        let mut emit = |origin: Scope, missing: u32, data: &[u8]| {
            // A reconstruction has authority only within this bound session,
            // from an armed Bulk flow, inside its existing replay window.
            if origin != scope
                || !f.rx_flows.active(data, now)
                || !fec::eligible(data)
                || !packet::allowed(data, &self.cfg, true)
                || packet::classify(data, &self.cfg.traffic) != TrafficClass::Bulk
                || session.claim_recovered(missing, data.len()).is_err()
            {
                return;
            }
            f.claimed[missing as usize % perekat_secure_link::FEC_HISTORY] = missing;
            if self.tun.write_packet(data).is_ok() {
                f.stats.recovered_packets += 1;
                f.budgets[id].recovered += 1;
                f.stats.recovered_bytes += data.len() as u64;
                self.counters.tun_injected += 1;
                self.counters.inner_bytes_received += data.len() as u64;
                path.delivered_inner(data.len());
            } else {
                self.counters.injected_drops += 1;
            }
        };
        if parity {
            f.rx.parity(scope, pn, p, now, largest, &mut emit);
        } else {
            f.rx.original(scope, pn, p, now, largest, &mut emit);
        }
        if f.stats.recovered_packets - recovered_before >= 2 {
            f.stats.multi_delivery_events += 1;
        }
    }

    fn lane_evidence(
        &mut self,
        scope: Scope,
        record: Incoming,
        p: &[u8],
        now: Instant,
        parity: bool,
    ) {
        let pn = record.pn;
        let id = usize::from(scope.key.id);
        if self.sockets[id].hybrid_peer != Some(scope.key) || !self.arq_scope_ok(scope) {
            return;
        }
        let largest = self
            .session
            .as_ref()
            .expect("authenticated")
            .largest_received();
        let mut a = self.arq.take().expect("negotiated");
        let h = a.hybrid.as_mut().expect("negotiated");
        let f = self.fec.as_mut().expect("negotiated");
        let before = f.stats.recovered_packets;
        if parity {
            f.stats.parity_received += 1;
            let outer = (record.physical + usize::from(self.sockets[id].overhead)) as u64;
            f.stats.parity_outer_bytes_received += outer;
            if p[0] == fec::ARQ_PARITY_Q {
                f.stats.q_received += 1;
                f.stats.q_outer_bytes_received += outer;
            }
            f.budgets[id].seen += 1;
        } else {
            f.stats.data_observed += 1;
            h.originals += 1;
        }
        let rx = &mut a.rx;
        let mut emit = |origin: Scope, missing: u32, encoded: &[u8]| {
            if scope != origin {
                return;
            }
            h.scratch.clear();
            h.scratch.extend_from_slice(encoded);
            let data = &mut h.scratch;
            let Some(stamp) = arq::restore(data) else {
                h.rejected += 1;
                return;
            };
            if !arq::eligible(data)
                || !packet::allowed(data, &self.cfg, true)
                || packet::classify(data, &self.cfg.traffic) != TrafficClass::Bulk
                || self
                    .session
                    .as_mut()
                    .unwrap()
                    .claim_recovered(missing, data.len())
                    .is_err()
            {
                h.rejected += 1;
                return;
            }
            self.fec.as_mut().unwrap().claimed
                [missing as usize % perekat_secure_link::FEC_HISTORY] = missing;
            h.offers += 1;
            rx.receive_kind(origin, stamp, data, now, true, |s, ip, repair| {
                self.inject_arq(s, ip, repair)
            });
        };
        if parity {
            h.rx.parity(scope, pn, p, now, largest, &mut emit);
        } else {
            h.rx.original(scope, pn, p, now, largest, &mut emit);
        }
        let f = self.fec.as_mut().unwrap();
        if f.stats.recovered_packets - before >= 2 {
            f.stats.multi_delivery_events += 1;
        }
        self.arq = Some(a);
    }

    fn prepare_arq(&mut self, scope: Scope, p: &mut [u8], now: Instant) -> arq::Admission {
        if self.arq.is_none() || !self.arq_scope_ok(scope) {
            return arq::Admission::Other;
        }
        let open = self.fec.as_ref().is_some_and(|f| {
            f.budgets[usize::from(scope.key.id)].full(now) && f.tx_flows.active(p, now)
        });
        let id = usize::from(scope.key.id);
        let keep = self.sockets[id].hybrid_peer == Some(scope.key)
            && self.fec.as_ref().is_some_and(|f| f.budgets[id].full(now));
        self.arq
            .as_mut()
            .unwrap()
            .tx
            .prepare_status(scope, p, now, open, keep)
    }

    fn protect(&self, key: PathKey, data: &[u8], now: Instant) -> bool {
        let id = usize::from(key.id);
        self.fec.as_ref().is_some_and(|f| {
            self.sockets[id].fec_peer == Some(key)
                && f.tx_flows.active(data, now)
                && fec::eligible(data)
                && f.budgets[id].available(now)
        })
    }

    fn build_parity(
        &mut self,
        scope: Scope,
        pn: u32,
        data: &[u8],
        now: Instant,
        out: &mut ParityBuffers,
    ) -> Option<(usize, bool)> {
        let f = self.fec.as_mut()?;
        let id = usize::from(scope.key.id);
        let budget = &mut f.budgets[id];
        // A negotiated live reliable lane protects all its eligible ordinals,
        // including the finite tail after the admission budget goes quiet.
        let reliable = data[0] == arq::DATA;
        let dual =
            self.sockets[id].dual_fec_peer == Some(scope.key) && (reliable || budget.full(now));
        let tx = if data[0] == arq::DATA {
            &mut self.arq.as_mut()?.hybrid.as_mut()?.tx
        } else {
            &mut f.tx
        };
        let result = tx.push_dual(
            scope,
            pn,
            data,
            now,
            pn.checked_add(1)?,
            &mut out.p,
            dual.then_some(out.q.as_mut_slice()),
        )?;
        if budget.full(now) {
            f.stats.full_rate_groups += 1;
        } else if reliable {
            self.counters.protected_lane_tail_groups += 1;
        } else {
            f.stats.sampled_groups += 1;
            budget.issued(now);
        }
        Some(result)
    }

    fn migration_selection(&mut self, route: Option<Route>, now: Instant) {
        let Some(m) = self.migration.as_ref() else {
            return;
        };
        let next = route.and_then(|r| {
            self.sockets[usize::from(r.key.id)]
                .binding
                .remote()
                .map(|peer| Scope { key: r.key, peer })
        });
        let fast = self.policy.fast_switches();
        if m.current == next && m.fast_count == fast {
            return;
        }
        let mut m = self.migration.take().expect("enabled");
        let live = m.current.is_some_and(|s| {
            let path = &self.sockets[usize::from(s.key.id)];
            !path.link_down
                && path.binding.remote() == Some(s.peer)
                && self.policy.route(s.key, now).is_some()
        });
        let latest = self.session.as_ref().map_or(0, Session::latest_sealed);
        let inner = route.map_or(0, |r| usize::from(r.inner_mtu));
        let outer = route.map_or(0, |r| {
            usize::from(self.sockets[usize::from(r.key.id)].overhead)
        });
        m.select(next, fast, live, latest, inner, outer, now, |wire| {
            let Some(dest) = next else {
                return false;
            };
            let id = usize::from(dest.key.id);
            let len = wire.len() - self.sockets[id].noise_overhead();
            if self.sockets[id].link_down
                || self.sockets[id].binding.remote() != Some(dest.peer)
                || !self
                    .usable_route(dest.key, now)
                    .is_some_and(|r| r.sufficient(len))
            {
                return false;
            }
            if let Err(e) = self.sockets[id].send(wire) {
                self.send_error(id, len, e, now);
                return false;
            }
            true
        });
        self.migration = Some(m);
    }

    fn parallel_route(&self, id: usize, now: Instant) -> Option<Route> {
        let path = &self.sockets[id];
        if path.link_down || path.binding.remote().is_none() {
            return None;
        }
        let key = self.policy.key(id as PathId)?;
        self.policy.parallel_route(key, now)
    }

    fn usable_route(&self, key: PathKey, now: Instant) -> Option<Route> {
        let path = &self.sockets[usize::from(key.id)];
        if path.link_down || path.binding.remote().is_none() {
            return None;
        }
        if self.cfg.paths[usize::from(key.id)].wan_cost_ms.is_some() {
            return self.policy.route(key, now);
        }
        self.policy.nondegraded_route(key, now)
    }

    fn fitting_parallel_route(&self, id: usize, size: usize, now: Instant) -> Option<Route> {
        let route = self.parallel_route(id, now)?;
        (size <= usize::from(self.logical_mtu(route, now))).then_some(route)
    }

    fn best_alternate_path(&self, exclude: usize, now: Instant) -> Option<usize> {
        (0..self.sockets.len())
            .filter(|&alt| {
                alt != exclude
                    && !self.sockets[alt].link_down
                    && self.sockets[alt].binding.remote().is_some()
            })
            .filter_map(|alt| {
                let key = self.policy.key(alt as PathId)?;
                self.usable_route(key, now)
                    .or_else(|| self.policy.route(key, now))?;
                let degraded = self.usable_route(key, now).is_none();
                let is_stream = matches!(self.cfg.paths[alt].transport, Transport::Tls);
                let srtt = self
                    .policy
                    .path_stats(key, now)
                    .and_then(|s| s.srtt)
                    .map_or(u64::MAX, |d| d.as_micros() as u64);
                Some(((degraded, is_stream, srtt, alt), alt))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, alt)| alt)
    }

    fn flow_route(&mut self, flow: (u64, u64), size: usize, now: Instant) -> Option<Route> {
        let datagram_first = self.cfg.traffic.multipath_datagram_first();
        let datagram_available = datagram_first
            && (0..self.sockets.len()).any(|id| {
                self.cfg.paths[id].transport != Transport::Tls
                    && self.fitting_parallel_route(id, size, now).is_some()
            });
        if let Some(id) = self.flow_affinity.path(flow, now) {
            let idx = usize::from(id);
            let failback_due = datagram_available
                && self.cfg.paths[idx].transport == Transport::Tls
                && self
                    .flow_affinity
                    .assigned_age(flow, now)
                    .is_some_and(|a| a >= Duration::from_secs(10));
            if !failback_due {
                if let Some(route) = self.fitting_parallel_route(idx, size, now) {
                    return Some(route);
                }
            }
        }
        let route = if self.cfg.traffic.multipath_rate_bias {
            let candidates = (0..self.sockets.len()).filter_map(|id| {
                if datagram_available && self.cfg.paths[id].transport == Transport::Tls {
                    return None;
                }
                let route = self.fitting_parallel_route(id, size, now)?;
                let delivery_bps = self
                    .policy
                    .path_stats(route.key, now)
                    .and_then(|s| s.goodput_bps);
                Some(crate::scheduler::Candidate {
                    route,
                    name: &self.cfg.paths[id].name,
                    delivery_bps,
                })
            });
            crate::scheduler::choose(flow, candidates, true)?
        } else {
            let candidates = (0..self.sockets.len()).filter_map(|id| {
                if datagram_available && self.cfg.paths[id].transport == Transport::Tls {
                    return None;
                }
                let route = self.fitting_parallel_route(id, size, now)?;
                let cost_us = self.policy.path_cost_us(route.key, now).unwrap_or(10_000);
                let tx_depth = self.sockets[id].tx_depth();
                Some(crate::scheduler::WeightedCandidate {
                    route,
                    name: &self.cfg.paths[id].name,
                    cost_us,
                    tx_depth,
                })
            });
            crate::scheduler::choose_balanced(flow, candidates)?
        };
        self.flow_affinity.insert(flow, route.key.id, now);
        Some(route)
    }

    fn packet_mtu(&self, route: Route, ip: &[u8], now: Instant) -> u16 {
        let ceiling = self.logical_mtu(route, now);
        match &self.destination_mtu {
            Some(cache) if ip.first() == Some(&0x45) => {
                cache.cap(route.key, &ip[16..20], ceiling, now)
            }
            _ => ceiling,
        }
    }

    fn outbound_route(&mut self, class: TrafficClass, bytes: &[u8], now: Instant) -> TunRoute {
        let size = bytes.len();
        let common = self.policy.select(class, now);
        if self.migration.is_some() {
            self.migration_selection(common, now);
        }
        let flow = (self.cfg.paths[0].wan_cost_ms.is_none()
            && self.cfg.traffic.multipath_tcp
            && class == TrafficClass::Bulk)
            .then(|| packet::tcp_flow(bytes))
            .flatten();
        let preferred = flow
            .and_then(|flow| self.flow_route(flow, size, now))
            // Re-read the key: migration replay may have changed its epoch.
            .or_else(|| common.and_then(|r| self.usable_route(r.key, now)))
            .or_else(|| {
                common.and_then(|r| {
                    (!self.sockets[usize::from(r.key.id)].link_down)
                        .then(|| self.policy.route(r.key, now))
                        .flatten()
                })
            });
        let route = if let Some(route) =
            preferred.filter(|r| size <= usize::from(self.packet_mtu(*r, bytes, now)))
        {
            route
        } else {
            // Try nondegraded routes first; fall back to any live route before declaring Unavailable.
            let largest = (0..self.sockets.len())
                .filter_map(|id| self.policy.key(id as PathId))
                .filter_map(|key| self.usable_route(key, now))
                .map(|r| (self.packet_mtu(r, bytes, now), r))
                .max_by_key(|(mtu, _)| *mtu)
                .or_else(|| {
                    (0..self.sockets.len())
                        .filter(|&id| {
                            !self.sockets[id].link_down
                                && self.sockets[id].binding.remote().is_some()
                        })
                        .filter_map(|id| self.policy.key(id as PathId))
                        .filter_map(|key| self.policy.route(key, now))
                        .map(|r| (self.packet_mtu(r, bytes, now), r))
                        .max_by_key(|(mtu, _)| *mtu)
                });
            let Some((mtu, best)) = largest else {
                self.counters.no_route += 1;
                return TunRoute::Unavailable;
            };
            if size > usize::from(mtu) {
                self.counters.oversize += 1;
                return TunRoute::TooLarge { best, mtu };
            }
            best
        };
        if self.cfg.traffic.flow_affinity_receipts {
            if let Some(flow) = flow {
                self.flow_affinity.observe(flow, route.key.id, now);
            }
        }
        TunRoute::Forward(AdmittedTun {
            route,
            length: size,
        })
    }

    fn send_pmtu_feedback(&mut self, ip: &[u8], mtu: u16, now: Instant) {
        let mut reply = [0; 576];
        // Enter through the TUN on the return leg of the original NAT mapping.
        // Conntrack can then translate both the destination and the quoted tuple.
        let Some(n) = packet::frag_needed(ip, self.cfg.tun.peer, mtu, &mut reply) else {
            return;
        };
        if now.saturating_duration_since(self.pmtu_feedback_window) >= Duration::from_millis(100) {
            self.pmtu_feedback_window = now;
            self.pmtu_feedback_count = 0;
        }
        if self.pmtu_feedback_count >= 8 {
            self.counters.pmtu_feedback_limited += 1;
            return;
        }
        self.pmtu_feedback_count += 1;
        if self.tun.write_packet(&reply[..n]).is_ok() {
            self.counters.pmtu_feedback_sent += 1;
        } else {
            self.counters.pmtu_feedback_errors += 1;
        }
    }

    fn flush_batch(&mut self, batch: &mut TxBatch, now: Instant) {
        let Some((key, addr)) = batch.path.take() else {
            return;
        };
        let count = std::mem::take(&mut batch.count);
        let pressure_bits = std::mem::take(&mut batch.pressure_bits);
        let split_data_bits = std::mem::take(&mut batch.split_data_bits);
        let offload_safe = std::mem::replace(&mut batch.offload_safe, true);
        let id = usize::from(key.id);
        let records: [&[u8]; perekat_linux_io::TX_BATCH] =
            std::array::from_fn(|i| &batch.slots[i][..batch.lengths[i]]);
        let Some(route) = self.usable_route(key, now).or_else(|| {
            (!self.sockets[id].link_down)
                .then(|| self.policy.route(key, now))
                .flatten()
        }) else {
            self.counters.no_route += count as u64;
            return;
        };
        if self.sockets[id].binding.remote() != Some(addr) {
            self.counters.no_route += count as u64;
            return;
        }
        let noise = self.sockets[id].noise_overhead();
        let savings = self.savings(key, usize::from(route.inner_mtu), now);
        let all_fit = records[..count].iter().enumerate().all(|(i, wire)| {
            (usize::from(batch.compacted[i]) <= savings) && route.sufficient(wire.len() - noise)
        });
        let accepted = if !self.sockets[id].has_carrier() && count > 1 && all_fit {
            let records = &records[..count];
            let ready = self.sockets[id].segment_retry.is_none_or(|at| now >= at);
            let mut segmented = false;
            if offload_safe && self.sockets[id].socket.udp().is_some() && ready {
                let expected_bytes: usize = records.iter().map(|r| r.len()).sum();
                match perekat_linux_io::send_segmented_to(
                    self.sockets[id]
                        .socket
                        .udp()
                        .expect("UDP segmentation socket"),
                    records,
                    addr,
                ) {
                    Ok(Some(bytes)) if bytes == expected_bytes => {
                        self.counters.udp_segment_calls += 1;
                        self.counters.udp_segment_records += count as u64;
                        segmented = true;
                    }
                    Ok(Some(_)) => {
                        // Datagram writes are atomic. A surprising short success
                        // has ambiguous ownership; never replay these nonces.
                        self.counters.udp_segment_short += 1;
                        self.counters.socket_drops += count as u64;
                        return;
                    }
                    Ok(None) => {}
                    Err(_) => {
                        self.counters.udp_segment_rejected += 1;
                        self.sockets[id].segment_retry = Some(now + Duration::from_secs(10));
                    }
                }
            }
            let sent = if segmented {
                count
            } else {
                let sent = self.sockets[id]
                    .socket
                    .send_batch(records, addr, self.sockets[id].active_gre_lane())
                    .unwrap_or(0);
                if self.sockets[id].socket.udp().is_some() {
                    self.counters.batch_calls += 1;
                    self.counters.batched_datagrams += sent as u64;
                } else {
                    self.counters.gre_batch_calls += 1;
                    self.counters.gre_batched_datagrams += sent as u64;
                }
                sent
            };
            self.counters.batch_fallback_datagrams += (count - sent) as u64;
            sent
        } else {
            0
        };
        // sendmmsg accepts an ordered prefix. Only its unsent suffix goes
        // through individual sends, retaining the original ciphertext/nonces.
        let mut last_udp = None;
        let mut udp_bytes = 0;
        for (i, wire) in records[..count].iter().enumerate() {
            let inner_len = wire.len() - noise;
            if i >= accepted {
                if (batch.compacted[i] != 0
                    && usize::from(batch.compacted[i]) > self.savings(key, inner_len, now))
                    || !route.sufficient(inner_len)
                    || !self
                        .policy
                        .route(key, now)
                        .is_some_and(|r| r.sufficient(inner_len))
                {
                    self.counters.no_route += 1;
                    continue;
                }
                if let Err(e) = self.sockets[id].send_flow(wire, batch.flow_hash[i]) {
                    self.send_error(id, inner_len, e, now);
                    continue;
                }
            }
            if batch.compacted[i] != 0 {
                self.counters.six_sent +=
                    u64::from(usize::from(batch.compacted[i]) == edge6::SAVED);
                self.counters.compact_sent += 1;
            }
            if pressure_bits & (1 << i) != 0 {
                // Only the accepted sendmmsg prefix or a successful scalar suffix reaches this point.
                self.remember_pressure(Scope { key, peer: addr }, wire, batch.compacted[i], now);
            }
            if let Some(flow) = batch.udp_flow[i] {
                if wire.len() <= crate::probe_repair::MAX_WIRE && batch.compacted[i] == 0 {
                    self.sockets[id].padding.remember_udp(
                        Scope { key, peer: addr },
                        wire,
                        Some(flow),
                        now,
                    );
                }
                if usize::from(batch.bulk_load[i]) >= crate::probe_repair::LOAD_PACKET {
                    last_udp = Some(flow);
                    udp_bytes += usize::from(batch.bulk_load[i]);
                }
            }
            if let (Some(m), Some(flow)) = (&mut self.migration, batch.replay_flow[i]) {
                m.remember(Scope { key, peer: addr }, flow, wire, now);
            }
            if let Some(kind) = batch.parity[i] {
                if let Some(f) = &mut self.fec {
                    f.stats
                        .sent(kind, inner_len + usize::from(self.sockets[id].overhead));
                }
            } else {
                if batch.arq_data[i] {
                    if let Some(a) = self.arq.as_mut() {
                        a.originals_sent += 1;
                        a.original_outer_bytes_sent +=
                            (inner_len + usize::from(self.sockets[id].overhead)) as u64;
                    }
                }
                self.sockets[id].receipts.forwarded_bulk(batch.bulk_load[i]);
                let sent_inner = (inner_len + usize::from(batch.compacted[i])) as u64;
                self.counters.inner_bytes_sent += sent_inner;
                self.sockets[id].inner_tx += sent_inner;
                self.hedge
                    .record_primary_bytes(inner_len + usize::from(self.sockets[id].overhead));
                if split_data_bits & (1 << i) != 0 {
                    self.sockets[id].split_tx_bytes += sent_inner;
                }
                self.counters.bulk_sent += 1;
            }
        }
        if let Some(flow) = last_udp {
            self.after_large_udp(Scope { key, peer: addr }, flow, udp_bytes, now);
        }
    }

    fn queue_parity(
        &mut self,
        batch: &mut TxBatch,
        key: PathKey,
        peer: SocketAddr,
        msg: &[u8],
        kind: ParityKind,
        now: Instant,
    ) -> bool {
        let id = usize::from(key.id);
        if self
            .policy
            .route(key, now)
            .is_none_or(|r| msg.len() > usize::from(self.logical_mtu(r, now)))
            || self.sockets[id].binding.remote() != Some(peer)
        {
            return false;
        }
        let slot = batch.count;
        let Some(n) = self.seal_payload(id, msg, &mut batch.slots[slot], now) else {
            return false;
        };
        let noise = self.sockets[id].noise_overhead();
        batch.compacted[slot] = (msg.len() - (n - noise)) as u8;
        batch.path = Some((key, peer));
        batch.lengths[slot] = n;
        batch.offload_safe = false;
        batch.parity[slot] = Some(kind);
        batch.udp_flow[slot] = None;
        batch.flow_hash[slot] = None;
        batch.replay_flow[slot] = None;
        batch.arq_data[slot] = false;
        batch.bulk_load[slot] = 0;
        batch.count += 1;
        if batch.count == perekat_linux_io::TX_BATCH {
            self.flush_batch(batch, now);
        }
        true
    }

    fn outbound(
        &mut self,
        bytes: &mut [u8],
        out: &mut [u8],
        now: Instant,
        batches: Option<&mut [TxBatch]>,
        parity_buf: &mut ParityBuffers,
    ) {
        self.counters.tun_packets += 1;
        if bytes.first().is_some_and(|b| b >> 4 == 6) {
            if !self
                .cfg
                .tun
                .ipv6
                .is_some_and(|v| v.allowed(bytes, self.cfg.role == Role::Client))
            {
                self.counters.bad_inner += 1;
                return;
            }
            // No IPv4 savings, repair markers, or fragmentation on this lane.
            let fits = |r: &Route| r.inner_mtu >= 1280 && r.sufficient(bytes.len());
            let route = self
                .policy
                .select(TrafficClass::Bulk, now)
                .and_then(|r| self.usable_route(r.key, now))
                .filter(fits)
                .or_else(|| {
                    (0..self.sockets.len())
                        .filter_map(|i| self.policy.key(i as PathId))
                        .filter_map(|key| self.usable_route(key, now))
                        .find(fits)
                });
            if let Some(r) = route {
                let id = usize::from(r.key.id);
                if self.transmit(id, bytes, out, now) {
                    self.counters.inner_bytes_sent += bytes.len() as u64;
                    self.sockets[id].inner_tx += bytes.len() as u64;
                }
            } else {
                self.counters.no_route += 1;
            }
            return;
        }
        if !packet::allowed(bytes, &self.cfg, false) {
            self.counters.bad_inner += 1;
            return;
        }
        let class = packet::classify(bytes, &self.cfg.traffic);
        if self.fast_roaming
            && (self.shared_path
                || self.cfg.traffic.multipath_tcp
                || class == TrafficClass::Realtime)
        {
            self.health_until = Some(now + HEALTH_ACTIVE_FOR);
            self.next_health.get_or_insert(now);
        }
        self.route_packet(class, bytes, out, now, batches, parity_buf);
    }

    fn route_packet(
        &mut self,
        class: TrafficClass,
        bytes: &mut [u8],
        out: &mut [u8],
        now: Instant,
        batches: Option<&mut [TxBatch]>,
        parity_buf: &mut ParityBuffers,
    ) {
        match self.outbound_route(class, bytes, now) {
            TunRoute::Forward(admission) => {
                self.send_admitted(admission, class, bytes, out, now, batches, parity_buf);
            }
            TunRoute::TooLarge { best, mtu } => {
                if bytes[6] & 0x40 != 0 {
                    self.send_pmtu_feedback(bytes, mtu, now);
                } else {
                    let mut batches = batches;
                    let sent = packet::fragments(bytes, mtu, |fragment| {
                        let admission = AdmittedTun {
                            route: best,
                            length: fragment.len(),
                        };
                        self.send_admitted(
                            admission,
                            class,
                            fragment,
                            out,
                            now,
                            batches.as_deref_mut(),
                            parity_buf,
                        );
                    });
                    self.counters.pmtu_fragmented += u64::from(sent);
                }
            }
            TunRoute::Unavailable => {}
        }
    }

    fn flow_hash(bytes: &[u8]) -> u64 {
        use std::hash::{DefaultHasher, Hash, Hasher};
        if let Some(flow) = packet::tcp_flow(bytes) {
            let mut h = DefaultHasher::new();
            flow.hash(&mut h);
            h.finish()
        } else {
            crate::fq::FqScheduler::flow_bucket(bytes) as u64
        }
    }

    fn send_admitted(
        &mut self,
        admission: AdmittedTun,
        class: TrafficClass,
        bytes: &mut [u8],
        out: &mut [u8],
        now: Instant,
        batches: Option<&mut [TxBatch]>,
        parity_buf: &mut ParityBuffers,
    ) {
        let key = admission.route.key;
        let id = usize::from(key.id);
        if class == TrafficClass::Bulk && !self.qos.is_empty() && !crate::qos::control(bytes) {
            if let Some(peer) = self.sockets[id].binding.remote() {
                if self.qos[id].defer(key, peer, bytes, now) {
                    return;
                }
            }
        }
        self.send_ready(admission, class, bytes, out, now, batches, parity_buf);
    }

    fn drain_qos(
        &mut self,
        out: &mut [u8],
        mut batches: Option<&mut [TxBatch]>,
        parity_buf: &mut ParityBuffers,
    ) {
        for id in 0..self.qos.len() {
            self.qos[id].tick(self.policy.key(id as PathId), Instant::now());
            for _ in 0..64 {
                let now = Instant::now();
                let Some(mut p) = self.qos[id].pop(now) else {
                    break;
                };
                let length = p.bytes.len();
                let current = self.policy.route(p.key, now).filter(|_| {
                    self.session.is_some()
                        && !self.sockets[id].link_down
                        && self.sockets[id].binding.remote() == Some(p.peer)
                });
                if let Some(route) = current {
                    // Feedback can reduce PMTU while this packet waits. Reapply
                    // normal alternate-path, DF and fragmentation handling.
                    if length > usize::from(self.packet_mtu(route, &p.bytes, now)) {
                        self.route_packet(
                            TrafficClass::Bulk,
                            &mut p.bytes,
                            out,
                            now,
                            batches.as_deref_mut(),
                            parity_buf,
                        );
                        continue;
                    }
                    self.send_ready(
                        AdmittedTun { route, length },
                        TrafficClass::Bulk,
                        &mut p.bytes,
                        out,
                        now,
                        batches.as_deref_mut(),
                        parity_buf,
                    );
                } else {
                    self.counters.no_route += 1;
                }
            }
        }
    }

    fn pick_hedge_target(
        &self,
        primary_id: usize,
        payload_len: usize,
        require_hedge_peer: bool,
        now: Instant,
    ) -> Option<HedgeTarget> {
        // Priority 1: Best healthy alternate carrier/path (e.g. QUIC <-> GRE <-> TLS).
        let alt = (0..self.sockets.len())
            .filter(|&i| {
                i != primary_id
                    && !self.sockets[i].link_down
                    && self.sockets[i].binding.remote().is_some()
                    && self.sockets[i].has_send_room()
                    && (!require_hedge_peer || self.sockets[i].hedge_peer)
            })
            .filter_map(|i| {
                let key = self.policy.key(i as PathId)?;
                let route = self.policy.route(key, now)?;
                route.sufficient(payload_len).then(|| {
                    let cost = self.policy.path_cost_us(key, now).unwrap_or(u64::MAX / 2);
                    (cost, i)
                })
            })
            .min_by_key(|&(cost, i)| (cost, i))
            .map(|(_, i)| HedgeTarget::AlternatePath(i));
        if alt.is_some() {
            return alt;
        }
        // Priority 2: Alternate GRE ECMP lane on the same GRE path.
        if let Some(ctrl) = &self.sockets[primary_id].gre_lane {
            if let Some(backup) = ctrl.backup_lane() {
                if Some(backup) != ctrl.active_lane() {
                    let extra = if ctrl.active_lane().is_none() {
                        perekat_linux_io::GRE_LANE_OVERHEAD
                    } else {
                        0
                    };
                    if let Some(key) = self.policy.key(primary_id as PathId) {
                        if let Some(route) = self.policy.route(key, now) {
                            if route.sufficient(payload_len + extra) {
                                return Some(HedgeTarget::GreBackupLane(backup));
                            }
                        }
                    }
                }
            }
        }
        // Priority 3: Warm secondary QUIC slot (distinct ephemeral local port).
        if let Some(CarrierLink::Quic(link)) = &self.sockets[primary_id].carrier {
            if link.has_secondary() {
                return Some(HedgeTarget::QuicSecondary);
            }
        }
        None
    }

    fn hedge_target_overhead(&self, primary_id: usize, target: HedgeTarget) -> usize {
        match target {
            HedgeTarget::AlternatePath(alt) => usize::from(self.sockets[alt].overhead),
            HedgeTarget::GreBackupLane(_) => {
                usize::from(self.sockets[primary_id].base_overhead)
                    + perekat_linux_io::GRE_LANE_OVERHEAD
            }
            HedgeTarget::QuicSecondary => usize::from(self.sockets[primary_id].overhead),
        }
    }

    fn send_hedge_copy(
        &mut self,
        primary_id: usize,
        target: HedgeTarget,
        payload: &[u8],
        out: &mut [u8],
        dscp: Option<u8>,
    ) {
        match target {
            HedgeTarget::AlternatePath(alt) => {
                if let Some(n) = self.seal_for_path(alt, payload, out) {
                    let _ = self.send_class_wire(alt, &out[..n], dscp);
                }
            }
            HedgeTarget::GreBackupLane(lane) => {
                if let Some(peer) = self.sockets[primary_id].binding.remote() {
                    if let Some(n) = self.seal_for_path(primary_id, payload, out) {
                        let _ = self.sockets[primary_id]
                            .socket
                            .send_to(&out[..n], peer, dscp, Some(lane));
                    }
                }
            }
            HedgeTarget::QuicSecondary => {
                if let (Some(CarrierLink::Quic(link)), Some(ring)) = (
                    &self.sockets[primary_id].carrier,
                    self.sockets[primary_id].socket.ring(),
                ) {
                    let _ = link.send_secondary(ring, payload);
                }
            }
        }
    }

    fn send_ready(
        &mut self,
        mut admission: AdmittedTun,
        class: TrafficClass,
        bytes: &mut [u8],
        out: &mut [u8],
        now: Instant,
        mut batches: Option<&mut [TxBatch]>,
        parity_buf: &mut ParityBuffers,
    ) {
        let mut route = admission.route;
        let id = usize::from(route.key.id);
        let flow_hash = Self::flow_hash(bytes);
        // Loss-gated cross-path / cross-ECMP-tuple hedging for critical packets
        // (TCP SYN/SYN-ACK/RST, small interactive UDP, ICMP, explicit realtime).
        if self.hedge.is_active(now)
            && self.sockets[id].hedge_peer
            && hedge::is_critical_ipv4(bytes, class)
        {
            let wrapped_len = bytes.len() + hedge::HEDGE_HEADER_LEN;
            if route.sufficient(wrapped_len) && wrapped_len <= self.hedge_buf.len() {
                if let Some(target) = self.pick_hedge_target(id, wrapped_len, true, now) {
                    let copy_cost = wrapped_len + self.hedge_target_overhead(id, target);
                    if let Some(seq) = self.hedge.admit(copy_cost, false, now) {
                        if let Some(bs) = batches.as_deref_mut() {
                            if bs[id].count != 0 {
                                self.flush_batch(&mut bs[id], now);
                            }
                        }
                        let dscp = if class == TrafficClass::Realtime {
                            self.cfg.traffic.outer_realtime_dscp
                        } else {
                            None
                        };
                        let mut buf = std::mem::take(&mut self.hedge_buf);
                        if let Some(wn) =
                            hedge::encode_wrapped(hedge::HEDGE_PRIMARY, seq, bytes, &mut buf)
                        {
                            let primary_ok = self
                                .seal_for_path(id, &buf[..wn], out)
                                .and_then(|n| {
                                    self.submit_wire_flow(
                                        id,
                                        wn,
                                        out,
                                        n,
                                        now,
                                        dscp,
                                        Some(flow_hash),
                                    )
                                })
                                .is_some();
                            if primary_ok {
                                buf[0] = hedge::HEDGE_COPY;
                                self.send_hedge_copy(id, target, &buf[..wn], out, dscp);
                                self.hedge.record_primary_bytes(
                                    bytes.len() + usize::from(self.sockets[id].overhead),
                                );
                                self.counters.inner_bytes_sent += bytes.len() as u64;
                                self.sockets[id].inner_tx += bytes.len() as u64;
                                match class {
                                    TrafficClass::Bulk => self.counters.bulk_sent += 1,
                                    TrafficClass::Realtime => self.counters.realtime_sent += 1,
                                }
                                self.hedge_buf = buf;
                                return;
                            }
                        }
                        self.hedge_buf = buf;
                    }
                }
            }
        }
        if let Some(f) = &mut self.fec {
            if self.sockets[id].fec_peer == Some(route.key)
                && f.rx_flows.observe_sack(bytes, now, SEND_LEASE + fec::LEASE)
            {
                f.stats.rx_sack_signals += 1;
            }
        }
        let marked = class == TrafficClass::Bulk && self.protect(route.key, bytes, now);

        if let Some(batches) = batches {
            let path = self.sockets[id]
                .binding
                .remote()
                .map(|addr| (route.key, addr));
            if batches[id].count != 0
                && (batches[id].path != path || class == TrafficClass::Realtime)
            {
                self.flush_batch(&mut batches[id], now);
                // Keep the validated route snapshot unless a flush could have
                // changed its epoch/MTU. All queued wires are rechecked at submit.
                let Some(current) = self
                    .usable_route(route.key, now)
                    .filter(|r| bytes.len() <= usize::from(self.packet_mtu(*r, bytes, now)))
                else {
                    // The batch is empty. Route the still-unsealed packet again so a
                    // smaller remaining path can return PMTU feedback to its sender.
                    self.route_packet(class, bytes, out, now, Some(batches), parity_buf);
                    return;
                };
                route = current;
                admission = AdmittedTun {
                    route: current,
                    length: bytes.len(),
                };
            }
            if let (TrafficClass::Bulk, Some((key, peer))) = (class, path) {
                let batch = &mut batches[id];
                if self.session.is_none() {
                    return;
                }
                let admission_status = self.prepare_arq(Scope { key, peer }, bytes, now);
                let tracked = admission_status == arq::Admission::Tracked;
                let combined = tracked && self.sockets[id].hybrid_peer == Some(key);
                let marked = marked && !tracked;
                let slot = batch.count;
                if marked {
                    bytes[0] = fec_budget::MARKED_IP;
                }
                if combined {
                    bytes[0] = MARKED_ARQ;
                }
                let sealed = self.seal_admitted_tun_data(admission, bytes, &mut batch.slots[slot]);
                if combined {
                    bytes[0] = arq::DATA;
                }
                let lane_parity = if combined && sealed.is_some() {
                    let pn = u32::from_be_bytes(batch.slots[slot][..4].try_into().unwrap());
                    self.build_parity(Scope { key, peer }, pn, bytes, now, parity_buf)
                } else {
                    None
                };
                if tracked {
                    arq::restore(bytes).expect("self-encoded TCP");
                }
                if marked {
                    bytes[0] = 0x45;
                }
                let Some(n) = sealed else {
                    return;
                };
                let noise = self.sockets[id].noise_overhead();
                if let Some(cache) = &mut self.destination_mtu {
                    cache.sent(key, bytes, now);
                }
                batch.compacted[slot] = (bytes.len() - (n - noise)) as u8;
                batch.path = path;
                batch.parity[slot] = None;
                batch.offload_safe &= !marked && !tracked;
                batch.udp_flow[slot] = crate::probe_repair::udp_flow(bytes);
                batch.flow_hash[slot] = Some(flow_hash);
                batch.replay_flow[slot] = if batch.compacted[slot] == 0 && !marked && !tracked {
                    self.migration.as_ref().and_then(|m| m.flow(key, bytes))
                } else {
                    None
                };
                batch.arq_data[slot] = tracked;
                if admission_status == arq::Admission::SpanFull
                    && !marked
                    && self.sockets[id].carrier.is_none()
                {
                    batch.pressure_bits |= 1 << slot;
                }
                batch.bulk_load[slot] = crate::receipt::bulk_load_bytes(bytes);
                batch.lengths[slot] = n;
                batch.count += 1;
                let parity_len = if tracked {
                    lane_parity
                } else if marked {
                    let pn = u32::from_be_bytes(
                        batch.slots[slot][..4].try_into().expect("sealed header"),
                    );
                    self.build_parity(Scope { key, peer }, pn, bytes, now, parity_buf)
                } else {
                    None
                };
                if batch.count == perekat_linux_io::TX_BATCH {
                    self.flush_batch(batch, now);
                }
                if let Some((len, dual)) = parity_len {
                    // No other origin or control can be sealed between these
                    // repair records. Each one revalidates the path after a
                    // possible batch flush, and has its own AEAD number.
                    let queued = self.queue_parity(
                        batch,
                        key,
                        peer,
                        &parity_buf.p[..len],
                        ParityKind::P,
                        now,
                    );
                    if dual && queued {
                        self.queue_parity(
                            batch,
                            key,
                            peer,
                            &parity_buf.q[..len],
                            ParityKind::Q,
                            now,
                        );
                    }
                }
                return;
            }
        }
        let dscp = if class == TrafficClass::Realtime {
            self.cfg.traffic.outer_realtime_dscp
        } else {
            None
        };
        let admission_status = if class == TrafficClass::Bulk {
            self.sockets[id]
                .binding
                .remote()
                .map_or(arq::Admission::Other, |peer| {
                    self.prepare_arq(
                        Scope {
                            key: route.key,
                            peer,
                        },
                        bytes,
                        now,
                    )
                })
        } else {
            arq::Admission::Other
        };
        let tracked = admission_status == arq::Admission::Tracked;
        let marked = marked && !tracked;
        if marked {
            bytes[0] = fec_budget::MARKED_IP;
        }
        let combined = tracked && self.sockets[id].hybrid_peer == Some(route.key);
        if combined {
            bytes[0] = MARKED_ARQ;
        }
        let wire_len = self
            .seal_admitted_tun_data(admission, bytes, out)
            .and_then(|n| {
                self.submit_wire_flow(id, bytes.len(), out, n, now, dscp, Some(flow_hash))
            });
        let sent = wire_len.is_some();
        if combined {
            bytes[0] = arq::DATA;
        }
        let lane_parity = if combined && sent {
            let pn = u32::from_be_bytes(out[..4].try_into().unwrap());
            let peer = self.sockets[id].binding.remote().unwrap();
            self.build_parity(
                Scope {
                    key: route.key,
                    peer,
                },
                pn,
                bytes,
                now,
                parity_buf,
            )
        } else {
            None
        };
        if marked {
            bytes[0] = 0x45;
        }
        if tracked {
            arq::restore(bytes).expect("self-encoded TCP");
        }
        if let Some(wire_len) = wire_len {
            if let Some(cache) = &mut self.destination_mtu {
                cache.sent(route.key, bytes, now);
            }
            let noise = self.sockets[id].noise_overhead();
            if admission_status == arq::Admission::SpanFull
                && !marked
                && self.sockets[id].carrier.is_none()
            {
                let peer = self.sockets[id]
                    .binding
                    .remote()
                    .expect("accepted UDP send");
                let saved = bytes.len() - (wire_len - noise);
                self.remember_pressure(
                    Scope {
                        key: route.key,
                        peer,
                    },
                    &out[..wire_len],
                    saved as u8,
                    now,
                );
            }
            let physical = wire_len - noise;
            let legacy = physical == bytes.len();
            if let (Some(flow), Some(peer)) = (
                crate::probe_repair::udp_flow(bytes),
                self.sockets[id].binding.remote(),
            ) {
                let scope = Scope {
                    key: route.key,
                    peer,
                };
                if legacy && wire_len <= crate::probe_repair::MAX_WIRE {
                    self.sockets[id]
                        .padding
                        .remember_udp(scope, &out[..wire_len], Some(flow), now);
                }
                if class == TrafficClass::Bulk && bytes.len() >= crate::probe_repair::LOAD_PACKET {
                    self.after_large_udp(scope, flow, bytes.len(), now);
                }
            }
            if legacy && !marked && !tracked {
                if let Some(m) = &mut self.migration {
                    if let (Some(flow), Some(peer)) =
                        (m.flow(route.key, bytes), self.sockets[id].binding.remote())
                    {
                        m.remember(
                            Scope {
                                key: route.key,
                                peer,
                            },
                            flow,
                            &out[..wire_len],
                            now,
                        );
                    }
                }
            }
            if tracked {
                let a = self.arq.as_mut().unwrap();
                a.originals_sent += 1;
                a.original_outer_bytes_sent +=
                    (physical + usize::from(self.sockets[id].overhead)) as u64;
            }
            self.counters.inner_bytes_sent += bytes.len() as u64;
            self.sockets[id].inner_tx += bytes.len() as u64;
            self.hedge
                .record_primary_bytes(bytes.len() + usize::from(self.sockets[id].overhead));
            match class {
                TrafficClass::Bulk => {
                    self.counters.bulk_sent += 1;
                    self.sockets[id]
                        .receipts
                        .forwarded_bulk(crate::receipt::bulk_load_bytes(bytes));
                    if marked || lane_parity.is_some() {
                        let peer = self.sockets[id].binding.remote().expect("successful send");
                        let pn = u32::from_be_bytes(out[..4].try_into().expect("sealed header"));
                        let repair = if tracked {
                            lane_parity
                        } else {
                            self.build_parity(
                                Scope {
                                    key: route.key,
                                    peer,
                                },
                                pn,
                                bytes,
                                now,
                                parity_buf,
                            )
                        };
                        if let Some((n, dual)) = repair {
                            let ip_udp = usize::from(self.sockets[id].overhead)
                                - perekat_secure_link::DATA_OVERHEAD;
                            if let Some(wire) =
                                self.transmit_len(id, &parity_buf.p[..n], out, now, None)
                            {
                                let outer = wire + ip_udp;
                                self.fec.as_mut().unwrap().stats.sent(ParityKind::P, outer);
                                if let Some(wire) = dual
                                    .then(|| {
                                        self.transmit_len(id, &parity_buf.q[..n], out, now, None)
                                    })
                                    .flatten()
                                {
                                    let outer = wire + ip_udp;
                                    self.fec.as_mut().unwrap().stats.sent(ParityKind::Q, outer);
                                }
                            }
                        }
                    }
                }
                TrafficClass::Realtime => self.counters.realtime_sent += 1,
            }
        }
    }

    fn gateway_syn_mtu(&mut self, ip: &[u8], now: Instant) -> u16 {
        // A SYN advertises receive capacity for packets going back to its source.
        if ip.len() < 44 || ip[0] != 0x45 || ip[9] != 6 || ip[33] & 2 == 0 {
            return self.tun.mtu();
        }
        let class = packet::classify(ip, &self.cfg.traffic);
        let wan = self.cfg.paths[0].wan_cost_ms.is_some();
        if !self.cfg.traffic.multipath_tcp
            || wan
            || (self.destination_mtu.is_some() && class == TrafficClass::Realtime)
        {
            if wan || self.destination_mtu.is_some() {
                if let Some(route) = self.policy.select(class, now) {
                    let ceiling = self.tun.mtu().min(self.logical_mtu(route, now));
                    return self.destination_mtu.as_ref().map_or(ceiling, |cache| {
                        cache.cap(route.key, &ip[12..16], ceiling, now)
                    });
                }
            }
            return self.tun.mtu();
        }
        let dg_first = self.cfg.traffic.multipath_datagram_first();
        let has_dg = dg_first
            && (0..self.sockets.len()).any(|id| {
                self.cfg.paths[id].transport != Transport::Tls
                    && self.parallel_route(id, now).is_some()
            });
        (0..self.sockets.len())
            .filter(|&id| !(has_dg && self.cfg.paths[id].transport == Transport::Tls))
            .filter_map(|id| self.parallel_route(id, now))
            .map(|r| {
                let ceiling = self.logical_mtu(r, now);
                self.destination_mtu
                    .as_ref()
                    .map_or(ceiling, |cache| cache.cap(r.key, &ip[12..16], ceiling, now))
            })
            .min()
            .unwrap_or_else(|| self.tun.mtu())
    }

    fn refresh_mtu(&mut self, now: Instant) -> Result<()> {
        if let Some(cache) = &mut self.destination_mtu {
            cache.expire(now, |id| self.policy.key(id));
        }
        let selected = self.policy.select(TrafficClass::Bulk, now);
        if let Some(m) = &mut self.migration {
            let mut live = [0usize; perekat_path_policy::MAX_PATHS];
            for (i, path) in self.sockets.iter().enumerate() {
                if !path.link_down && path.binding.remote().is_some() {
                    live[i] = self
                        .policy
                        .key(i as PathId)
                        .and_then(|k| self.policy.route(k, now))
                        .map_or(0, |r| usize::from(r.inner_mtu));
                }
            }
            for i in 0..self.sockets.len() {
                m.limits[i] = live
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, x)| *x)
                    .max()
                    .unwrap_or(0);
            }
            self.migration_selection(selected, now);
        }
        let selected_mtu = selected.map_or(
            self.cfg.floor_outer_mtu - self.cfg.largest_overhead(),
            |r| self.logical_mtu(r, now),
        );
        let mtu = if selected_mtu < perekat_path_policy::QUIC_SAFE_INNER_MTU {
            let fallback = (0..self.sockets.len())
                .filter(|&id| {
                    !self.sockets[id].link_down && self.sockets[id].binding.remote().is_some()
                })
                .filter_map(|id| self.policy.key(id as PathId))
                .filter_map(|key| {
                    self.usable_route(key, now)
                        .or_else(|| self.policy.route(key, now))
                })
                .map(|r| self.logical_mtu(r, now))
                .max()
                .unwrap_or(selected_mtu);
            selected_mtu.max(fallback)
        } else {
            selected_mtu
        };
        if self.cfg.tun.ipv6.is_none() && mtu != self.tun.mtu() {
            let decreased = mtu < self.tun.mtu();
            self.tun.set_mtu(mtu)?;
            self.counters.tun_mtu_decreases += u64::from(decreased);
        }
        Ok(())
    }
    fn rebind_changed_interfaces(&mut self, now: Instant, netlink_down_mask: u8) -> Result<bool> {
        let mut rebound = false;
        for i in 0..self.cfg.paths.len() {
            let Some(iface) = self.cfg.paths[i].interface.clone() else {
                continue;
            };
            let found = match interface_ipv4_state(&iface) {
                Ok(v) => v.map(|s| (s.ip, s.ifindex, s.link_up)),
                Err(_) if self.cfg.paths[i].wan_cost_ms.is_some() => None,
                Err(_) => continue,
            };
            let old_ip = self.cfg.paths[i].local.ip();
            let old_ifindex = self.sockets[i].ifindex;
            let saw_down = (netlink_down_mask & (1u8 << i)) != 0;
            match self.cfg.decide_rebind(
                i,
                old_ip,
                old_ifindex,
                self.sockets[i].link_down,
                found,
                saw_down,
            ) {
                RebindDecision::MarkDown => {
                    if !self.sockets[i].link_down {
                        self.sockets[i].link_down = true;
                        let key = self.policy.key(i as PathId).unwrap();
                        self.policy.hard_down(key)?;
                    }
                }
                RebindDecision::Rebind {
                    new_ip,
                    new_ifindex,
                    effective_up,
                } => {
                    let key = self.policy.key(i as PathId).unwrap();
                    let key = self.policy.hard_down(key)?;
                    self.cfg.paths[i].local.set_ip(new_ip.into());
                    self.cfg.paths[i].ifindex = Some(new_ifindex);
                    let replacement =
                        open_path_socket(&self.cfg, &self.cfg.paths[i], &self.identity, None)
                            .and_then(|socket| {
                                if let Some(standby) = &mut self.standby {
                                    standby.rebind(&mut self.cfg, i)?;
                                }
                                Ok(socket)
                            });
                    match replacement {
                        Ok(mut fresh) => {
                            eprintln!(
                                "perekat: rebound path {} ({}) {} -> {} (link_up={})",
                                self.cfg.paths[i].name, iface, old_ip, new_ip, effective_up
                            );
                            fresh.link_down = !effective_up;
                            // Traffic totals belong to the configured path. The
                            // replacement socket starts with new delivery proofs.
                            fresh.inner_tx = self.sockets[i].inner_tx;
                            fresh.inner_rx = self.sockets[i].inner_rx;
                            fresh.split_tx_bytes = self.sockets[i].split_tx_bytes;
                            fresh.split_rx_bytes = self.sockets[i].split_rx_bytes;
                            fresh.rebinds = self.sockets[i].rebinds.saturating_add(1);
                            self.sockets[i] = fresh;
                            let _ = self.policy.set_overhead(key, self.sockets[i].overhead);
                            if let Some(f) = &mut self.fec {
                                f.tx.forget(i as PathId);
                                f.rx.forget(i as PathId);
                            }
                            if let Some(a) = &mut self.arq {
                                a.tx.forget(i as PathId);
                                a.rx.forget(i as PathId);
                                if let Some(h) = &mut a.hybrid {
                                    h.tx.forget(i as PathId);
                                    h.rx.forget(i as PathId);
                                }
                            }
                            if effective_up {
                                self.policy.reset_path(
                                    key,
                                    self.cfg.paths[i].policy_ceiling(self.cfg.overhead()),
                                )?;
                                self.next_probe = now;
                            }
                            rebound = true;
                        }
                        Err(err) => {
                            eprintln!(
                                "perekat: rebind path {} ({}) to {} deferred: {}",
                                self.cfg.paths[i].name, iface, new_ip, err
                            );
                            self.cfg.paths[i].local.set_ip(old_ip);
                            self.cfg.paths[i].ifindex = old_ifindex;
                            self.sockets[i].link_down = true;
                        }
                    }
                }
                RebindDecision::RecoverUp => {
                    self.sockets[i].link_down = false;
                    let key = self.policy.key(i as PathId).unwrap();
                    self.policy
                        .reset_path(key, self.cfg.paths[i].policy_ceiling(self.cfg.overhead()))?;
                    self.next_probe = now;
                }
                RebindDecision::Unchanged => {}
            }
        }
        if rebound {
            if let Some(st) = self.split_tcp.as_mut() {
                for (id, p) in self.cfg.paths.iter().enumerate() {
                    st.shared_paths.set_local_ip(id, p.local.ip());
                }
                st.nft.refresh_config(&self.cfg);
            }
            self.refresh_mtu(now)?;
        }
        Ok(rebound)
    }

    fn link_events(&mut self, now: Instant, out: &mut [u8]) -> Result<bool> {
        let mut changed = [None; 8];
        let mut saw_down = [false; 8];
        let mut addr_changed = false;
        let bittorrent_index = self.gateway.as_ref().and_then(|gw| gw.bittorrent_ifindex());
        let mut bittorrent_link_changed = false;
        let sockets = &self.sockets;
        let event = self.links.drain_events(|ev| match ev {
            LinkEvent::Link { ifindex, up } => {
                if Some(ifindex) == bittorrent_index {
                    bittorrent_link_changed |= up;
                }
                for (i, s) in sockets.iter().enumerate() {
                    if s.ifindex == Some(ifindex) {
                        saw_down[i] |= !up;
                        changed[i] = Some(up);
                        if up {
                            addr_changed = true;
                        }
                    }
                }
            }
            LinkEvent::AddrChange { ifindex } => {
                bittorrent_link_changed |= Some(ifindex) == bittorrent_index;
                addr_changed = true;
            }
        });
        if let Err(e) = event {
            if e.raw_os_error() != Some(libc::ENOBUFS) {
                return Err(e.into());
            }
            addr_changed = true;
            bittorrent_link_changed = bittorrent_index.is_some();
            for i in 0..self.sockets.len() {
                let key = self.policy.key(i as PathId).unwrap();
                self.policy.hard_down(key)?;
                self.sockets[i].link_down = self.sockets[i]
                    .ifindex
                    .is_some_and(|idx| !ifindex_link_up(idx).unwrap_or(true));
            }
            self.next_probe = now;
        }
        if bittorrent_link_changed {
            if let Some(gw) = &self.gateway {
                if let Err(err) = gw.restore_bittorrent_route() {
                    eprintln!("BitTorrent route recovery: {err}");
                }
            }
        }
        let mut netlink_down_mask = 0u8;
        for (i, up) in changed.into_iter().take(self.sockets.len()).enumerate() {
            let Some(up) = up else { continue };
            if !up {
                netlink_down_mask |= 1u8 << i;
            }
            // Preserve a DOWN even when an UP for the same numeric link is
            // in this netlink read. The old proof cannot survive that interval.
            if saw_down[i] && !self.sockets[i].link_down {
                self.sockets[i].link_down = true;
                self.next_probe = now;
                let key = self.policy.key(i as PathId).unwrap();
                self.policy.hard_down(key)?;
                if let Some((token, at)) = self.sockets[i].receipts.peer_probe.take() {
                    if now.saturating_duration_since(at) < Duration::from_secs(1) {
                        let mut msg = [WITHDRAW; 17];
                        msg[1..].copy_from_slice(&token);
                        for alt in 0..self.sockets.len() {
                            if alt != i && !self.sockets[alt].link_down {
                                self.transmit(alt, &msg, out, now);
                            }
                        }
                    }
                }
            }
            if up && self.sockets[i].link_down {
                self.sockets[i].link_down = false;
                let key = self.policy.key(i as PathId).unwrap();
                self.policy
                    .reset_path(key, self.cfg.paths[i].policy_ceiling(self.cfg.overhead()))?;
                self.next_probe = now;
            }
        }
        let rebound = if addr_changed {
            self.rebind_changed_interfaces(now, netlink_down_mask)?
        } else {
            false
        };
        self.refresh_mtu(now)?;
        Ok(rebound)
    }
    fn publish_stats(&mut self, now: Instant, running: bool) -> Option<u64> {
        if self.stats_writer.is_none() && self.dashboard.is_none() {
            return None;
        }
        if let Some(st) = self.split_tcp.as_mut() {
            st.stats_cached = st.worker.stats();
        }
        let bulk = self
            .policy
            .select(TrafficClass::Bulk, now)
            .map(|r| r.key.id);
        let realtime = self
            .policy
            .select(TrafficClass::Realtime, now)
            .map(|r| r.key.id);
        let paths:Vec<_>=self.sockets.iter().enumerate().map(|(i,s)|{
            let r=self.policy.key(i as PathId).and_then(|key|self.policy.route(key,now));
            let tls = match &s.carrier {
                Some(CarrierLink::Tls(link)) => Some(link.carrier.status()),
                _ => None,
            };
            let quic = match &s.carrier {
                Some(CarrierLink::Quic(link)) => Some(link.status()),
                _ => None,
            };
            let wan_peer = match (&tls, &quic) {
                (Some(z), _) => z.wan_peer.or(self.cfg.paths[i].peer),
                (_, Some(z)) => z.wan_peer.or(self.cfg.paths[i].peer),
                _ => s.binding.remote(),
            };
            let wan_local = tls.as_ref().and_then(|z| z.wan_local).unwrap_or(s.local);
            let online = s.carrier.as_ref().map(|carrier| carrier.link_state());
            let detail = tls.as_ref().map(|z| serde_json::json!({
                "online": z.online,
                "generation": z.generation,
                "min_connections": z.min_connections,
                "max_connections": z.sockets.len(),
                "target_connections": z.target_connections,
                "online_connections": z.sockets.iter().filter(|s| s.online).count(),
                "sockets": z.sockets.iter().enumerate().map(|(id, slot)| serde_json::json!({
                    "sleeping": slot.sleeping, "draining": slot.draining,
                    "id": id, "online": slot.online, "generation": slot.generation,
                    "rtt_us": slot.rtt_us, "retrans_per_mille": slot.retrans_per_mille,
                    "ecmp_rotations": slot.ecmp_rotations, "unacked": slot.unacked, "ack_wait_ms": slot.ack_wait_ms,
                    "not_sent_bytes": slot.not_sent_bytes, "deferred": slot.deferred,
                    "stalled": slot.stalled(), "stalls": slot.stalls,
                    "last_stall_ms": slot.last_stall_ms, "last_recovery_ms": slot.last_recovery_ms,
                    "tx_bytes": slot.tx_bytes, "rx_bytes": slot.rx_bytes,
                })).collect::<Vec<_>>(),
                "tx_records": z.tx_records,
                "tx_batches": z.tx_batches,
                "max_tx_batch": z.max_tx_batch,
                "rx_records": z.rx_records,
                "tx_bytes": z.tx_bytes,
                "rx_bytes": z.rx_bytes,
                "dropped_offline": z.dropped_offline,
                "dropped_oversize": z.dropped_oversize,
                "dropped_backpressure": z.dropped_backpressure,
                "dropped_generation": z.dropped_generation,
                "auth_failures": z.auth_failures,
                "io_disconnects": z.io_disconnects,
                "rx_idle_disconnects": z.rx_idle_disconnects,
                "connect_attempts": z.connect_attempts,
                "slow_connects": z.slow_connects,
                "connect_timeouts": z.connect_timeouts,
                "syn_hedge": self.cfg.paths[i].tls.as_ref().is_some_and(|tls| tls.syn_hedge),
                "syn_hedges": z.syn_hedges,
                "syn_hedge_wins": z.syn_hedge_wins,
                "ecmp_rotations": z.ecmp_rotations,
                "negotiated_alpn": z.negotiated_alpn
            }));
            serde_json::json!({"id":i,"name":self.cfg.paths[i].name,"transport":match self.cfg.paths[i].transport {Transport::Udp=>"udp", Transport::Tls=>"tls",Transport::Gre=>"gre",Transport::Quic=>"quic"},
                "wan_cost_ms":self.cfg.paths[i].wan_cost_ms,"bound_ifindex":self.cfg.paths[i].ifindex,
                "transport_ready":online.map_or(r.is_some() && !s.link_down, |state|state.0),"transport_generation":online.map(|state|state.1),
                "rebinds":s.rebinds,"inner_tx_bytes":s.inner_tx,"inner_rx_bytes":s.inner_rx,"parallel_tcp_eligible":self.cfg.traffic.multipath_tcp && self.parallel_route(i,now).is_some(),
                "qos":self.qos.get(i).map(crate::qos::Controller::stats),
                "split_tx_bytes":s.split_tx_bytes,"split_rx_bytes":s.split_rx_bytes,
                "carrier_local":wan_local,"carrier_peer":wan_peer,"tls":detail,"quic":quic,"gre_lane":s.gre_lane.as_ref().map(GreLaneController::stats),"record_mtu":tls.as_ref().and_then(|_|r.map(|v|v.inner_mtu)),"inner_mtu":r.map(|v|v.inner_mtu),
                "outer_mtu":r.filter(|_|tls.is_none()).map(|v|v.outer_l3),"compact_tx":r.is_some_and(|v|self.can_compact(v.key,usize::from(v.inner_mtu),now)),"logical_inner_mtu":r.map(|v|self.logical_mtu(v,now)),"compact6_tx":r.is_some_and(|v|self.savings(v.key,usize::from(v.inner_mtu),now)==edge6::SAVED),"recv_buffer":s.recv_buffer,"send_buffer":s.send_buffer,"link_down":s.link_down,"local_health_sends":&s.health_sends.stats,"peer_endpoint":wan_peer,"hybrid_peer":s.hybrid_peer.is_some() && s.hybrid_peer==self.policy.key(i as PathId),"arq_peer":s.arq_peer.is_some() && s.arq_peer==self.policy.key(i as PathId),"dual_fec_peer":s.dual_fec_peer.is_some() && s.dual_fec_peer==self.policy.key(i as PathId),"fec_peer":s.fec_peer.is_some() && s.fec_peer == self.policy.key(i as PathId),"fast_roaming_peer":s.health_peer.is_some() && s.health_peer==self.policy.key(i as PathId),
                "srtt_us":self.policy.key(i as PathId).and_then(|k|self.policy.path_stats(k,now)).and_then(|s|s.srtt).map(|d|d.as_micros() as u64),
                "probe_loss_per_mille":self.policy.key(i as PathId).and_then(|k|self.policy.path_stats(k,now)).map(|s|s.loss_per_mille),
                "jitter_us":self.policy.key(i as PathId).and_then(|k|self.policy.path_stats(k,now)).and_then(|s|s.jitter).map(|d|d.as_micros() as u64),
                "delivered_bps":self.policy.key(i as PathId).and_then(|k|self.policy.path_stats(k,now)).and_then(|s|s.goodput_bps)})
        }).collect();
        let arq=self.arq.as_ref().map(|a|serde_json::json!({"tx":a.tx.stats,"rx":a.rx.stats,"hybrid":a.hybrid.as_ref().map(|h|serde_json::json!({"originals":h.originals,"offers":h.offers,"rejected":h.rejected})),
            "originals_sent":a.originals_sent,"original_outer_bytes_sent":a.original_outer_bytes_sent,
            "retry_outer_bytes_sent":a.retry_outer_bytes_sent,"report_outer_bytes_sent":a.report_outer_bytes_sent}));
        let tun_gso=self.tun.gso_stats().map(|s|serde_json::json!({"read_calls":s.read_calls,"ignored_ipv6":s.ignored_ipv6,"records":s.records,"aggregates":s.aggregates,"segments":s.segments,"ordinary":s.ordinary,"partial_completed":s.partial_completed,"partial_noncanonical":s.partial_noncanonical,"transport_checksums":s.partial_completed+s.segments,"ipv4_checksums":s.segments,"rejected":s.rejected}));
        let tcp_affinities = self
            .cfg
            .traffic
            .flow_affinity_receipts
            .then(|| self.flow_affinity.receipts(now).collect::<Vec<_>>());
        let dns = self.dns.as_ref().map(perekat_dns::DnsForwarder::stats);
        let dashboard_ready = self.cfg.dashboard_listen.map(|_| {
            self.dashboard
                .as_ref()
                .is_some_and(crate::dashboard::Dashboard::ready)
        });
        let stats_export = self.cfg.stats_file.as_ref().map(|_| {
            self.stats_writer.as_ref().map_or(
                crate::stats_writer::Export {
                    state: crate::stats_writer::State::Failed,
                    failures: 0,
                    last_success_age_ms: None,
                },
                |writer| writer.status(now),
            )
        });
        let mut value = serde_json::json!({"dashboard_ready":dashboard_ready,"stats_export":stats_export,
            "gateway_repair": self.gateway_repair.as_ref().map(|w| w.stats()),
            "reachability": self.reachability.status(now),
            "destination_mtu": self.destination_mtu.as_ref().map(|cache| cache.status()),
            "dns":dns,"dns_listen":self.cfg.dns.as_ref().map(|d|d.listen),"socks_direct":self.cfg.socks.as_ref().and_then(|s|s.direct),"socks_tunnel":self.cfg.socks.as_ref().and_then(|s|s.tunnel),"policy_table":self.routing.as_ref().map(|_|perekat_gateway::policy_table(&self.cfg.tun.name)),"tcp_affinities":tcp_affinities,"bittorrent":self.bittorrent.as_ref().map(BitTorrentWorker::stats),"split_tcp":self.split_tcp.as_ref().map(|s|&s.stats_cached),"pressure_copy":self.pressure.stats,"hedge":self.hedge.stats(now),"migration":self.migration.as_ref().map(|m|&m.stats),"arq":arq,"tun_gso":tun_gso,"tun_gro":self.gro.as_ref().map(|g|&g.stats),"running":running,"authenticated":self.session.is_some(),"generation":self.generation,"tun_mtu":self.tun.mtu(),
            "bulk_reason":self.policy.wan_reason(TrafficClass::Bulk),"realtime_reason":self.policy.wan_reason(TrafficClass::Realtime),
            "bulk_path":bulk,"realtime_path":realtime,"fast_switches":self.policy.fast_switches(),"shared_fast_path":self.shared_path,"fec":self.fec.as_ref().map(|f|&f.stats),"paths":paths,"counters":self.counters});
        if let Some(standby) = &self.standby {
            value["failover"] = serde_json::json!(standby.stats);
        }
        let snapshot = Arc::new(value);
        let seq = self
            .stats_writer
            .as_ref()
            .map(|writer| writer.publish(snapshot.clone(), running));
        if let Some(dashboard) = &self.dashboard {
            dashboard.publish(now, snapshot);
        }
        seq
    }
}

pub fn run(mut cfg: Config, identity: Identity) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(libc::SIGTERM, Arc::clone(&stop))?;
    signal_hook::flag::register(libc::SIGINT, Arc::clone(&stop))?;
    cfg.resolve_path_interfaces()?;
    let mut e = new_engine(cfg, identity)?;
    let _socks = crate::proxy::Socks::start(&e.cfg)?;
    let mut queue = e
        .routing
        .as_ref()
        .map(crate::quic_queue::Worker::start)
        .transpose()?
        .flatten();
    let mut queue_retry = Instant::now();
    e.dns = e
        .cfg
        .dns
        .as_ref()
        .map(|cfg| {
            if let Some(policy) = &e.routing {
                let mut tunneled = cfg.clone();
                tunneled.interface = Some(e.cfg.tun.name.clone());
                tunneled.mark = Some(perekat_gateway::TUNNEL);
                let mut direct = policy.config.direct_dns.clone();
                if let Some(d) = &mut direct {
                    d.mark = None;
                    if d.interface.is_none() {
                        d.interface = Some(crate::proxy::Egress::new(&e.cfg)?.wan);
                    }
                }
                perekat_dns::DnsForwarder::start_with_policy(
                    &tunneled,
                    direct.as_ref(),
                    policy.clone(),
                )
            } else if e.cfg.tun.ipv6.is_some() && e.cfg.role == Role::Client {
                let mut tunneled = cfg.clone();
                tunneled.interface = Some(e.cfg.tun.name.clone());
                perekat_dns::DnsForwarder::start(&tunneled)
            } else {
                perekat_dns::DnsForwarder::start(cfg)
            }
        })
        .transpose()?;
    // Let all data-plane listeners bind before the optional HTTP server.
    // A conflicting dashboard address must not prevent SOCKS or DNS startup.
    e.dashboard = e.cfg.dashboard_listen.and_then(|addr| {
        let diagnostics = e
            .routing
            .as_ref()
            .and_then(|p| crate::diagnostics::Diagnostics::new(&e.cfg, p.clone(), true).ok())
            .map(Arc::new);
        crate::dashboard::Dashboard::start(
            addr,
            &e.cfg,
            e.gateway
                .as_ref()
                .and_then(|g| g.meter_source())
                .or_else(|| {
                    e.client_gateway
                        .as_ref()
                        .or_else(|| e.gateway_repair.as_ref().map(|w| &w.gateway))?
                        .lock()
                        .ok()?
                        .meter_source()
                }),
            diagnostics,
        )
        .inspect_err(|err| eprintln!("cannot start dashboard worker: {err}"))
        .ok()
    });
    // Peer -> local can have a larger PMTU than local -> peer. Preserve the
    // scalar reader's entire protocol range, including unauthenticated hello.
    // One shared slab costs 8 * 65,507 bytes, independent of the path count.
    let wire_capacity = if e.cfg.paths.iter().any(|p| p.transport == Transport::Gre) {
        usize::from(u16::MAX)
    } else {
        perekat_secure_link::MAX_WIRE
    };
    let mut rx_batch = if e.cfg.traffic.batch_receive.unwrap_or(true) {
        Some(UdpBatch::new(wire_capacity)?)
    } else {
        None
    };
    let mut wire = if rx_batch.is_some() {
        Vec::new()
    } else {
        vec![0; wire_capacity]
    };
    let mut plain = vec![0; u16::MAX as usize];
    let mut out = vec![0; perekat_secure_link::MAX_WIRE];
    let inner_limit = usize::from(e.cfg.max_record_plain()) + edge6::SAVED;
    let mut parity_buf = ParityBuffers {
        p: vec![0; if e.fec.is_some() { inner_limit } else { 0 }],
        q: vec![
            0;
            if e.cfg.traffic.dual_enabled() {
                inner_limit
            } else {
                0
            }
        ],
    };
    let mut tx_batches = e.cfg.traffic.batch_send.unwrap_or(true).then(|| {
        let max_plain = e.cfg.max_record_plain();
        (0..e.sockets.len())
            .map(|_| TxBatch::new(usize::from(max_plain) + perekat_secure_link::DATA_OVERHEAD))
            .collect::<Vec<_>>()
    });
    let mut fq = crate::fq::FqScheduler::new();
    let mut ring_rx: Vec<RingFrame> = Vec::with_capacity(64);
    let mut split_rx: Vec<RingFrame> = Vec::with_capacity(64);
    let has_split = e.split_tcp.is_some();
    let split_slot = has_split.then_some(1usize);
    let sock_offset = 1 + usize::from(has_split);
    let n = sock_offset + e.sockets.len() + 1;
    let control = reload::Control::start(&mut e, inner_limit)
        .inspect_err(|_| eprintln!("reload unavailable"))
        .ok();
    let start_now = Instant::now();
    let initial_stats_seq = e.publish_stats(start_now, true);
    e.next_stats = start_now + Duration::from_millis(500);
    let mut pending_ready = if let Some(socket) = std::env::var_os("NOTIFY_SOCKET") {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::{ffi::OsStrExt, net::SocketAddr},
        };
        let addr = match socket.as_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(socket)?,
        };
        Some((addr, initial_stats_seq, start_now + Duration::from_millis(200)))
    } else {
        None
    };
    while !stop.load(Ordering::Relaxed) {
        if let Some(ctrl) = &control {
            ctrl.apply(&mut e, &mut parity_buf);
        }
        if queue.as_ref().is_some_and(|q| q.finished()) && Instant::now() >= queue_retry {
            if let Some(policy) = &e.routing {
                match crate::quic_queue::Worker::start(policy) {
                    Ok(worker) => queue = worker,
                    Err(err) => eprintln!("retrying QUIC classifier: {err}"),
                }
            }
            queue_retry = Instant::now() + Duration::from_secs(1);
        }
        let now = Instant::now();
        e.tick(now, &mut plain, &mut out)?;
        if let Some((addr, target_seq, ready_deadline)) = &pending_ready {
            let settled = target_seq
                .is_none_or(|seq| e.stats_writer.as_ref().is_none_or(|w| w.is_settled(seq)));
            if settled || Instant::now() >= *ready_deadline {
                std::os::unix::net::UnixDatagram::unbound()?.send_to_addr(b"READY=1", addr)?;
                pending_ready = None;
            }
        }
        let pending_tun = e.tun.gso_pending();
        let pending_split = e.split_tcp.as_ref().is_some_and(|s| s.ring.rx_depth() > 0);
        let mut ready = [false; MAX_POLL_FDS];
        {
            let mut fds = [e.tun.as_fd(); MAX_POLL_FDS];
            if let (Some(slot), Some(st)) = (split_slot, &e.split_tcp) {
                fds[slot] = st.ring.as_fd();
            }
            for (i, path) in e.sockets.iter().enumerate() {
                fds[sock_offset + i] = path.socket.as_fd();
            }
            fds[n - 1] = e.links.as_fd();
            let deadline = e
                .pending
                .as_ref()
                .map_or(e.next_probe, |a| e.next_probe.min(a.next_send));
            let deadline = e.next_health.map_or(deadline, |t| deadline.min(t));
            let deadline = e
                .arq
                .as_ref()
                .and_then(|a| a.deadline())
                .map_or(deadline, |t| deadline.min(t));
            let deadline = e
                .pressure
                .deadline()
                .map_or(deadline, |at| deadline.min(at));
            let deadline = e
                .qos
                .iter()
                .filter_map(crate::qos::Controller::deadline)
                .fold(deadline, Instant::min);
            let deadline = e
                .sockets
                .iter()
                .filter_map(|s| s.gre_lane.as_ref().and_then(GreLaneController::next_deadline))
                .fold(deadline, Instant::min);
            let wait_timeout = if pending_tun || pending_split {
                Duration::ZERO
            } else {
                let mut timeout = deadline.saturating_duration_since(Instant::now());
                if pending_ready.is_some() {
                    timeout = timeout.min(Duration::from_millis(1));
                }
                timeout
            };
            wait_readable(&fds[..n], &mut ready[..n], wait_timeout)?;
        }
        if let Some((addr, target_seq, ready_deadline)) = &pending_ready {
            let settled = target_seq
                .is_none_or(|seq| e.stats_writer.as_ref().is_none_or(|w| w.is_settled(seq)));
            if settled || Instant::now() >= *ready_deadline {
                std::os::unix::net::UnixDatagram::unbound()?.send_to_addr(b"READY=1", addr)?;
                pending_ready = None;
            }
        }
        if ready[n - 1] && e.link_events(Instant::now(), &mut out)? {
            continue;
        }
        for i in 0..e.sockets.len() {
            if !ready[sock_offset + i] {
                continue;
            }
            if e.sockets[i].socket.ring().is_some() {
                e.drain_ring(i, &mut ring_rx, &mut plain, &mut out)?;
                continue;
            }
            if let Some(reader) = &mut rx_batch {
                let mut remaining = 32;
                while remaining > 0 {
                    let slots = remaining.min(UDP_BATCH_SIZE);
                    match reader.receive_socket(e.sockets[i].socket.as_fd(), slots) {
                        Ok(n) => {
                            e.record_receive_batch(i, n);
                            if n > 1 {
                                e.counters.udp_multi_receive_calls += 1;
                            }
                            remaining -= n;
                            for item in reader.packets() {
                                match item {
                                    Ok((payload, src)) => {
                                        e.received_from(i, src, payload, &mut plain, &mut out)?
                                    }
                                    Err(BatchPacketError::Truncated) => {
                                        e.counters.udp_truncated += 1;
                                        e.counters.socket_drops += 1;
                                    }
                                    Err(BatchPacketError::InvalidSource) => {
                                        e.counters.udp_invalid_source += 1;
                                        e.counters.socket_drops += 1;
                                    }
                                }
                            }
                            if n < slots {
                                break;
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            break
                        }
                        Err(_) => {
                            e.counters.socket_drops += 1;
                            break;
                        }
                    }
                }
            } else {
                for _ in 0..32 {
                    match e.sockets[i].socket.recv_from(&mut wire) {
                        Ok((size, src)) => {
                            e.record_receive_batch(i, 1);
                            e.received_from(i, src, &wire[..size], &mut plain, &mut out)?;
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            e.counters.socket_drops += 1;
                            break;
                        }
                    }
                }
            }
        }
        // Finish the already-readable receive burst before TUN work or a new poll.
        if e.gro.is_some() {
            e.flush_gro();
        }
        if ready[0] || pending_tun {
            let mut drained = 0usize;
            while drained < 64 {
                match if e.cfg.tun.ipv6.is_some() {
                    e.tun.read_dual(&mut plain)
                } else {
                    e.tun.read_for_routing(&mut plain)
                } {
                    Ok(None) => {
                        drained += 1;
                        continue;
                    }
                    Ok(Some(size)) => {
                        if plain[0] >> 4 == 6 || !fq.enqueue(&plain[..size]) {
                            e.outbound(
                                &mut plain[..size],
                                &mut out,
                                Instant::now(),
                                tx_batches.as_deref_mut(),
                                &mut parity_buf,
                            );
                        }
                        drained += 1;
                    }
                    Err(err) if e.tun.gso_enabled() && err.kind() == io::ErrorKind::InvalidData => {
                        continue
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            while let Some(mut pkt) = fq.dequeue() {
                e.outbound(
                    &mut pkt,
                    &mut out,
                    Instant::now(),
                    tx_batches.as_deref_mut(),
                    &mut parity_buf,
                );
                fq.recycle(pkt);
            }
        }
        if split_slot.is_some_and(|slot| ready[slot]) || pending_split {
            e.drain_split_tcp(
                Instant::now(),
                &mut split_rx,
                tx_batches.as_deref_mut(),
                &mut out,
            );
        }
        e.drain_qos(&mut out, tx_batches.as_deref_mut(), &mut parity_buf);
        if let Some(batches) = tx_batches.as_mut() {
            let now = Instant::now();
            for batch in batches.iter_mut() {
                e.flush_batch(batch, now);
            }
        }
    }
    drop(control);
    if let Some(st) = e.split_tcp.as_mut() {
        st.nft.uninstall();
    }
    e.publish_stats(Instant::now(), false);
    if let Some(forwarder) = e.dns.as_mut() {
        forwarder.close()?;
    }
    // Stop egress sockets and NFQUEUE verdicts while the policy guards exist.
    drop(e.split_tcp.take());
    drop(e.bittorrent.take());
    if let Some(worker) = e.gateway_repair.as_mut() {
        worker.close()?;
    }
    if let Some(gw) = e.client_gateway.as_ref() {
        gw.lock().unwrap().close()?;
    }
    if let Some(gw) = e.gateway.as_mut() {
        gw.close()?;
    }
    Ok(())
}
