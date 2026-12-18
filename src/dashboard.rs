//! Local read-only telemetry. The packet loop never waits for a browser or a history lock.
mod archive;
mod export;
mod http;
mod lan;
#[cfg(test)]
mod panel_tests;

use crate::reachability::{State as Reachability, Status as ProbeStatus};
use crate::stats_writer::{Export, State};
use perekat_path_policy::PathId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

const WINDOW_MS: u64 = 15 * 60 * 1000;
const MAX_POINTS: usize = 1802;
const QUEUE_LIMIT: usize = 2;

struct QueueState {
    items: VecDeque<(Instant, Arc<Value>)>,
    closed: bool,
}

/// Bounded drop-oldest publication queue: retains the two latest snapshots when
/// the dashboard worker is busy so final/recent states are never displaced.
struct Queue {
    state: Mutex<QueueState>,
    notify: Notify,
}

impl Queue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(QueueState {
                items: VecDeque::with_capacity(QUEUE_LIMIT),
                closed: false,
            }),
            notify: Notify::new(),
        })
    }

    fn push(&self, now: Instant, value: Arc<Value>) {
        let mut guard = self.state.lock().unwrap();
        if guard.closed {
            return;
        }
        let evicted = if guard.items.len() == QUEUE_LIMIT {
            guard.items.pop_front()
        } else {
            None
        };
        guard.items.push_back((now, value));
        drop(guard);
        self.notify.notify_one();
        drop(evicted);
    }

    fn close(&self) {
        self.state.lock().unwrap().closed = true;
        self.notify.notify_one();
    }

    async fn recv(&self) -> Option<(Instant, Arc<Value>)> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut guard = self.state.lock().unwrap();
                if let Some(item) = guard.items.pop_front() {
                    return Some(item);
                }
                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

pub struct Dashboard {
    queue: Arc<Queue>,
    worker: Option<thread::JoinHandle<()>>,
    ready: Arc<AtomicBool>,
}

async fn listen(
    diagnostics: Option<Arc<crate::diagnostics::Diagnostics>>,
    addr: SocketAddr,
    allowed_lan: Option<ipnet::Ipv4Net>,
    history: Arc<Mutex<History>>,
    ready: Arc<AtomicBool>,
) {
    let mut failed = false;
    loop {
        let result = match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                if failed {
                    eprintln!("dashboard_listen {addr} restored");
                }
                ready.store(true, Ordering::Release);
                let reader = history.clone();
                let result = http::serve(
                    {
                        let diagnostics = diagnostics.clone();
                        let snapshots = history.clone();
                        Arc::new(move |client, target| {
                            let mut v = diagnostics.as_ref()?.explain(client, target).ok()?;
                            if let Some(s) = snapshots.lock().ok()?.diagnostic_snapshot() {
                                v["observed_ready"] = serde_json::json!(s
                                    .paths
                                    .iter()
                                    .filter(|p| p.transport_ready
                                        && !p.link_down
                                        && p.inner_mtu.is_some())
                                    .map(|p| &p.transport)
                                    .collect::<Vec<_>>());
                            }
                            serde_json::to_vec(&v).ok()
                        })
                    },
                    listener,
                    allowed_lan,
                    move |since| reader.lock().unwrap().query(since),
                )
                .await;
                ready.store(false, Ordering::Release);
                failed = false;
                result
            }
            Err(err) => Err(err),
        };
        if !failed {
            if let Err(err) = result {
                eprintln!("dashboard_listen {addr} unavailable, retrying: {err}");
            }
            failed = true;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

impl Dashboard {
    pub fn start(
        addr: SocketAddr,
        cfg: &crate::config::Config,
        source: Option<lan::Source>,
        diagnostics: Option<Arc<crate::diagnostics::Diagnostics>>,
    ) -> io::Result<Self> {
        let allowed_lan = match (addr.ip(), &cfg.gateway) {
            (
                std::net::IpAddr::V4(ip),
                Some(perekat_gateway::GatewayConfig::Client { source_cidr, .. }),
            ) if !addr.ip().is_loopback() && ip.is_private() && source_cidr.contains(&ip) => {
                Some(*source_cidr)
            }
            _ => None,
        };
        if (!addr.ip().is_loopback() && allowed_lan.is_none()) || addr.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected local or client-gateway LAN dashboard address",
            ));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let history = Arc::new(Mutex::new(History::new(cfg.tun.name.clone())));
        let persistence = cfg.dashboard_history_file.clone().map(|file| {
            use std::hash::{Hash, Hasher};
            let mut hash = std::collections::hash_map::DefaultHasher::new();
            cfg.tun.name.hash(&mut hash);
            for p in &cfg.paths {
                p.name.hash(&mut hash);
                p.peer.hash(&mut hash);
                p.interface.hash(&mut hash);
            }
            if let Some(backup) = &cfg.failover {
                backup.peers.hash(&mut hash);
            }
            (file, cfg.history_inputs(), hash.finish(), cfg.paths.len())
        });
        let queue = Queue::new();
        let rx = queue.clone();
        let ready = Arc::new(AtomicBool::new(false));
        let bound = ready.clone();
        let worker = thread::Builder::new()
            .name("perekat-dashboard".into())
            .spawn(move || {
                if let Some(source) = source {
                    lan::watch(source, Arc::downgrade(&history));
                }
                let mut store = persistence.and_then(|(file, inputs, key, count)| {
                    let mut h = history.lock().unwrap();
                    archive::Store::open(&mut h, file, inputs, key, count)
                        .inspect_err(|_| h.disk = Some(State::Failed))
                        .ok()
                });
                runtime.block_on(async move {
                    // History keeps advancing even while the port is occupied.
                    let server = listen(diagnostics, addr, allowed_lan, history.clone(), bound);
                    tokio::pin!(server);
                    loop {
                        tokio::select! {
                            _ = &mut server => break,
                            message = rx.recv() => {
                                let Some((now, value)) = message else { break };
                                match Snapshot::deserialize(value.as_ref()) {
                                    Ok(snapshot) => {
                                        let running = snapshot.running;
                                        let mut h = history.lock().unwrap();
                                        h.push(now, snapshot);
                                        if let Some(store) = &mut store {
                                            store.update(&mut h, now, running);
                                        }
                                    },
                                    Err(e) => eprintln!("invalid dashboard snapshot: {e}"),
                                }
                            }
                        }
                    }
                });
            })?;
        Ok(Self {
            queue,
            worker: Some(worker),
            ready,
        })
    }

    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn publish(&self, now: Instant, value: Arc<Value>) {
        self.queue.push(now, value);
    }
}

impl Drop for Dashboard {
    fn drop(&mut self) {
        self.queue.close();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Explicit allowlist. Private status also includes socket addresses, TCP tuples and
// transport details, which must never become part of the HTTP API by accident.
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
struct Failover {
    backup_active: bool,
    unavailable: bool,
    probing: bool,
    switches: u64,
    timeouts: u64,
    rejected: u64,
    attempts: u64,
}

#[derive(Deserialize, Serialize)]
struct Repair {
    checks: u64,
    repairs: u64,
    failures: u64,
    conflicts: u64,
    consecutive_failures: u32,
}

#[derive(Deserialize, Serialize)]
struct Pacing {
    rate_kbps: u64,
    base_us: u64,
    queue_delay_us: u64,
    queued_bytes: u64,
    drops: u64,
    cuts: u64,
    split_deferrals: u64,
}

#[derive(Deserialize, Serialize)]
struct Mtu {
    entries: u64,
    accepted: u64,
    rejected: u64,
}

#[derive(Deserialize, Serialize)]
struct Snapshot {
    gateway_repair: Option<Repair>,
    destination_mtu: Option<Mtu>,
    bulk_reason: Option<String>,
    realtime_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failover: Option<Failover>,
    running: bool,
    stats_export: Option<Export>,
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reachability: Option<ProbeStatus>,
    tun_mtu: u16,
    fast_switches: u64,
    bulk_path: Option<PathId>,
    realtime_path: Option<PathId>,
    paths: Vec<Path>,
    counters: Counters,
    dns: Option<perekat_dns::DnsStats>,
    split_tcp: Option<SplitTcp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hedge: Option<Hedge>,
}

#[derive(Deserialize, Serialize)]
struct Hedge {
    active: bool,
    circuit_breaker_paused: bool,
    copies_sent: u64,
    copy_bytes_sent: u64,
    split_ctrl_copies_sent: u64,
    budget_denied: u64,
    breaker_trips: u64,
    primary_wins: u64,
    hedge_saves: u64,
    duplicates_dropped: u64,
}

#[derive(Deserialize, Serialize)]
struct GreLane {
    peer_supported: bool,
    mode: String,
    active_lane: Option<u8>,
    backup_lane: Option<u8>,
    switches: u64,
    reverts_to_normal: u64,
    probe_rounds: u64,
    probes_sent: u64,
    probes_acked: u64,
}

#[derive(Deserialize, Serialize)]
struct QuicSummary {
    #[serde(default)]
    local_port: u16,
    #[serde(default)]
    tx_loss_per_mille: u16,
    #[serde(default)]
    peer_tx_loss_per_mille: u16,
    #[serde(default)]
    ecmp_rotations: u64,
    #[serde(default)]
    ecmp_probes: u64,
    #[serde(default)]
    secondary_online: bool,
}

#[derive(Deserialize, Serialize)]
struct Path {
    wan_cost_ms: Option<u16>,
    qos: Option<Pacing>,
    id: PathId,
    name: String,
    transport: String,
    transport_ready: bool,
    link_down: bool,
    inner_mtu: Option<u16>,
    srtt_us: Option<u64>,
    jitter_us: Option<u64>,
    probe_loss_per_mille: Option<u16>,
    inner_rx_bytes: u64,
    inner_tx_bytes: u64,
    #[serde(default)]
    split_rx_bytes: u64,
    #[serde(default)]
    split_tx_bytes: u64,
    #[serde(default)]
    rebinds: u64,
    tls: Option<TlsConnects>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quic: Option<QuicSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gre_lane: Option<GreLane>,
}

#[derive(Deserialize, Serialize)]
struct TlsConnects {
    target_connections: Option<u64>,
    online_connections: Option<u64>,
    min_connections: Option<u64>,
    max_connections: Option<u64>,
    syn_hedge: bool,
    connect_attempts: u64,
    slow_connects: u64,
    connect_timeouts: u64,
    syn_hedges: u64,
    syn_hedge_wins: u64,
    #[serde(default)]
    ecmp_rotations: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sockets: Vec<TlsSocket>,
}

#[derive(Deserialize, Serialize)]
struct TlsSocket {
    #[serde(default)]
    sleeping: bool,
    #[serde(default)]
    draining: bool,
    id: usize,
    online: bool,
    generation: u64,
    stalled: bool,
    rtt_us: Option<u32>,
    #[serde(default)]
    retrans_per_mille: Option<u16>,
    #[serde(default)]
    ecmp_rotations: u64,
    unacked: Option<u32>,
    not_sent_bytes: Option<u32>,
    #[serde(default)]
    deferred: bool,
    ack_wait_ms: Option<u64>,
    stalls: u64,
    last_stall_ms: Option<u64>,
    last_recovery_ms: Option<u64>,
    tx_bytes: u64,
    rx_bytes: u64,
}

// Keep only changes in history. A socket can stall and reconnect between
// successive snapshots, leaving both samples online.
#[derive(Serialize)]
struct SocketEvent {
    path: PathId,
    id: usize,
    stalls: u64,
    wait_ms: Option<u64>,
    recovered: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    reconnect: bool,
    recovery_ms: Option<u64>,
}

impl Snapshot {
    fn collect_events(&self, before: &Self, point: &mut Point) {
        if let (Some(old), Some(new)) = (before.reachability, self.reachability) {
            // The counter advances at the start of a gap. Subtract the open
            // one so an earlier duration is never attributed to a new gap.
            let completed = |s: ProbeStatus| {
                s.interruptions
                    .saturating_sub(u64::from(matches!(s.state, Reachability::Unconfirmed)))
            };
            if completed(new) > completed(old) {
                if let Some(ms) = new.last_gap_ms.filter(|&ms| ms > 0) {
                    point.probe_gap_ms = Some(ms);
                    point.probe_recovered_path = new.recovered_path;
                }
            }
        }
        if let (Some(old), Some(new)) = (&before.dns, &self.dns) {
            point.dns_udp_overflow = point
                .dns_udp_overflow
                .saturating_add(new.udp_overflow.saturating_sub(old.udp_overflow));
            point.dns_tcp_overflow = point
                .dns_tcp_overflow
                .saturating_add(new.tcp_overflow.saturating_sub(old.tcp_overflow));
        }
        if let (Some(old), Some(new)) = (&before.split_tcp, &self.split_tcp) {
            point.window_resumes += new.window_resumes.saturating_sub(old.window_resumes);
            if let (Some(a), Some(b)) = (old.buffer_pressure_events, new.buffer_pressure_events) {
                point.buffer_pressure_events = point
                    .buffer_pressure_events
                    .saturating_add(b.saturating_sub(a));
            }
        }
        if let (Some(old), Some(new)) = (before.stats_export, self.stats_export) {
            if old.state != new.state && !(old.state == State::Starting && new.state == State::Ok) {
                point.export_event = Some(new.state);
            }
        }
        for path in &self.paths {
            let Some(old_path) = before.paths.iter().find(|p| p.id == path.id) else {
                continue;
            };
            if path.rebinds != old_path.rebinds {
                // Socket IDs belong to one binding. Do not compare counters
                // across two distinct pools after a WAN address change.
                point.rebound.push(path.id);
                continue;
            }
            let (Some(tls), Some(previous)) = (&path.tls, &old_path.tls) else {
                continue;
            };
            for socket in &tls.sockets {
                let Some(old) = previous.sockets.iter().find(|s| s.id == socket.id) else {
                    continue;
                };
                let Some(stalls) = socket.stalls.checked_sub(old.stalls) else {
                    continue;
                };
                let recovered = socket.online && !socket.stalled && (old.stalled || stalls > 0);
                // A peer may close the connection before our local ACK timer
                // trips. Report a replacement without inferring why it closed.
                let reconnect = !recovered
                    && old.generation != 0
                    && socket.generation > old.generation
                    && socket.online;
                if stalls > 0 || recovered || reconnect {
                    point.socket_events.push(SocketEvent {
                        path: path.id,
                        id: socket.id,
                        stalls,
                        wait_ms: (stalls > 0).then_some(socket.last_stall_ms).flatten(),
                        recovered,
                        reconnect,
                        recovery_ms: recovered.then_some(socket.last_recovery_ms).flatten(),
                    });
                }
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
struct Counters {
    inner_bytes_received: u64,
    inner_bytes_sent: u64,
}

#[derive(Deserialize, Serialize)]
struct SplitTcp {
    active_streams: usize,
    total_streams: u64,
    retransmits: u64,
    path_migrations: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    #[serde(default)]
    window_probes: u64,
    #[serde(default)]
    window_resumes: u64,
    #[serde(default)]
    blocked_streams: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    buffered_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_buffered_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buffer_limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buffer_pressure_events: Option<u64>,
}

fn zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct Point {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    queue: Vec<Option<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway: Option<[u64; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failover: Option<Failover>,
    jitter: Vec<Option<u64>>,
    reasons: Vec<usize>,
    switches: u64,
    t: u64,
    rx: u64,
    tx: u64,
    bulk: Option<PathId>,
    realtime: Option<PathId>,
    auth: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    probe_unconfirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_gap_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_recovered_path: Option<PathId>,
    // Path order is fixed for the lifetime of the daemon. Keep history compact.
    // Received bytes, sent bytes, RTT (µs), probe loss (‰), usable route.
    paths: Vec<(u64, u64, Option<u64>, Option<u16>, bool)>,
    // Per-transport Split-TCP data frames (RX, TX) in the same path order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    split: Vec<(u64, u64)>,
    #[serde(skip_serializing_if = "zero")]
    window_resumes: u64,
    // Delta since the previous sample, even if the buffer has already drained.
    #[serde(skip_serializing_if = "zero")]
    buffer_pressure_events: u64,
    #[serde(skip_serializing_if = "zero")]
    dns_udp_overflow: u64,
    #[serde(skip_serializing_if = "zero")]
    dns_tcp_overflow: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    socket_events: Vec<SocketEvent>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rebound: Vec<PathId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_event: Option<State>,
}

struct History {
    archive: archive::Archive,
    devices: Option<lan::Devices>,
    disk: Option<State>,
    tun: String,
    started: Instant,
    started_ms: u64,
    latest: Option<Snapshot>,
    points: VecDeque<Point>,
}

impl History {
    fn new(tun: String) -> Self {
        Self {
            archive: Default::default(),
            devices: None,
            disk: None,
            tun,
            started: Instant::now(),
            started_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            latest: None,
            points: VecDeque::new(),
        }
    }

    fn push(&mut self, now: Instant, snapshot: Snapshot) {
        let t = now.saturating_duration_since(self.started).as_millis() as u64;
        let previous = self
            .latest
            .as_ref()
            .zip(self.points.back())
            .map(|(s, p)| (s, t.saturating_sub(p.t)));
        self.archive
            .record(self.started_ms + t, previous, &snapshot);
        let mut point = Point {
            gateway: snapshot
                .gateway_repair
                .as_ref()
                .map(|r| [r.repairs, r.failures, u64::from(r.consecutive_failures)]),
            failover: snapshot.failover,
            queue: if snapshot.paths.iter().any(|p| p.qos.is_some()) {
                snapshot
                    .paths
                    .iter()
                    .map(|p| p.qos.as_ref().map(|q| q.queue_delay_us))
                    .collect()
            } else {
                Vec::new()
            },
            jitter: snapshot.paths.iter().map(|p| p.jitter_us).collect(),
            reasons: snapshot
                .paths
                .iter()
                .map(|p| archive::state(p, false))
                .collect(),
            switches: previous.map_or(0, |(s, _)| archive::switches(s, &snapshot)),
            t,
            probe_unconfirmed: snapshot
                .reachability
                .is_some_and(|s| matches!(s.state, Reachability::Unconfirmed)),
            probe_gap_ms: None,
            probe_recovered_path: None,
            window_resumes: 0,
            buffer_pressure_events: 0,
            dns_udp_overflow: 0,
            dns_tcp_overflow: 0,
            split: if snapshot.split_tcp.is_some() {
                snapshot
                    .paths
                    .iter()
                    .map(|p| (p.split_rx_bytes, p.split_tx_bytes))
                    .collect()
            } else {
                Vec::new()
            },
            socket_events: vec![],
            rebound: vec![],
            export_event: None,
            rx: snapshot.counters.inner_bytes_received,
            tx: snapshot.counters.inner_bytes_sent,
            bulk: snapshot.bulk_path,
            realtime: snapshot.realtime_path,
            auth: snapshot.authenticated,
            paths: snapshot
                .paths
                .iter()
                .map(|p| {
                    (
                        p.inner_rx_bytes,
                        p.inner_tx_bytes,
                        p.srtt_us,
                        p.probe_loss_per_mille,
                        p.transport_ready && !p.link_down && p.inner_mtu.is_some(),
                    )
                })
                .collect(),
        };
        if self.points.back().is_some_and(|last| last.t == t) {
            let old = self.points.pop_back().unwrap();
            point.switches = point.switches.saturating_add(old.switches);
            point.probe_gap_ms = old.probe_gap_ms;
            point.probe_recovered_path = old.probe_recovered_path;
            point.window_resumes = old.window_resumes;
            point.buffer_pressure_events = old.buffer_pressure_events;
            point.dns_udp_overflow = old.dns_udp_overflow;
            point.dns_tcp_overflow = old.dns_tcp_overflow;
            point.socket_events = old.socket_events;
            point.rebound = old.rebound;
            point.export_event = old.export_event;
        }
        if let Some(previous) = &self.latest {
            snapshot.collect_events(previous, &mut point);
        }
        while self.points.len() >= MAX_POINTS
            || self.points.front().is_some_and(|p| p.t + WINDOW_MS < t)
        {
            self.points.pop_front();
        }
        self.points.push_back(point);
        self.latest = Some(snapshot);
    }

    fn reply(&self, since: Option<u64>) -> Vec<u8> {
        #[derive(Serialize)]
        struct Reply<'a> {
            devices: &'a Option<lan::Devices>,
            disk: Option<State>,
            version: &'static str,
            tun: &'a str,
            started_ms: u64,
            age_ms: Option<u64>,
            latest: &'a Option<Snapshot>,
            history: Vec<&'a Point>,
        }
        // Include points at `t == since` so updates merged within the same
        // millisecond after an earlier poll are re-delivered to the client.
        let start = since.map_or(0, |t| self.points.partition_point(|p| p.t < t));
        let elapsed = self.started.elapsed().as_millis() as u64;
        let reply = Reply {
            devices: &self.devices,
            disk: self.disk,
            version: env!("CARGO_PKG_VERSION"),
            tun: &self.tun,
            started_ms: self.started_ms,
            age_ms: self.points.back().map(|p| elapsed.saturating_sub(p.t)),
            latest: &self.latest,
            history: self.points.range(start..).collect(),
        };
        serde_json::to_vec(&reply).expect("serializable dashboard metrics")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    pub(super) fn sample() -> Snapshot {
        serde_json::from_value(json!({
            "running": true, "authenticated": true, "tun_mtu": 1412, "fast_switches": 1,
            "bulk_path": 0, "realtime_path": 0, "tcp_affinities": ["private"],
            "paths": [{"name": "tls443", "transport": "tls", "id": 0, "inner_mtu": 1412,
                "transport_ready": true, "link_down": false, "inner_rx_bytes": 60,
                "inner_tx_bytes": 30, "carrier_peer": "private", "tls": {
                    "syn_hedge": true, "connect_attempts": 6, "slow_connects": 3,
                    "connect_timeouts": 1, "syn_hedges": 3, "syn_hedge_wins": 2, "debug": "private"
                }}],
            "counters": {"inner_bytes_received": 60, "inner_bytes_sent": 30, "extra": "private"}
        }))
        .unwrap()
    }

    #[test]
    fn history_is_bounded_incremental_and_excludes_private_status() {
        let mut h = History::new("pk0".into());
        let reply = |h: &History, since| serde_json::from_slice::<Value>(&h.reply(since)).unwrap();
        assert_eq!(reply(&h, None)["latest"], Value::Null);
        for ms in [0, 0, 500, 1000] {
            h.push(h.started + Duration::from_millis(ms), sample());
        }
        let all = reply(&h, None);
        assert!(!all.to_string().contains("private"));
        assert_eq!(all["latest"]["paths"][0]["tls"]["syn_hedge_wins"], 2);
        assert_eq!(all["history"].as_array().unwrap().len(), 3);
        assert_eq!(
            all["history"][0]["paths"][0],
            json!([60, 30, null, null, true])
        );
        assert_eq!(
            reply(&h, Some(500))["history"],
            json!([all["history"][1], all["history"][2]])
        );
        assert_eq!(reply(&h, Some(1000))["history"], json!([all["history"][2]]));
        assert_eq!(reply(&h, Some(1001))["history"], json!([]));
        h.push(h.started + Duration::from_millis(WINDOW_MS + 501), sample());
        assert_eq!(h.points.front().unwrap().t, 1000);
    }

    #[test]
    fn probe_history_keeps_completed_gaps_without_replaying_the_previous_one() {
        let mut h = History::new("pk0".into());
        h.push(h.started, sample());
        for (t, state, count, gap, path) in [
            (500, "starting", 0, None, None),
            (1000, "online", 0, None, None),
            (1500, "unconfirmed", 1, None, None),
            (2000, "online", 1, Some(928), Some(0)),
            (2000, "online", 1, Some(928), Some(0)),
            (2500, "unconfirmed", 2, Some(928), Some(0)),
            (3000, "unconfirmed", 2, Some(928), Some(0)),
            (3500, "online", 2, Some(1210), Some(0)),
            (4000, "online", 3, Some(611), None),
            (4500, "online", 3, Some(611), None),
            (5000, "starting", 0, None, None),
        ] {
            let mut s = sample();
            s.reachability = Some(
                serde_json::from_value(json!({
                    "state": state, "interruptions": count, "last_gap_ms": gap,
                    "current_gap_ms": (state == "unconfirmed").then_some(501),
                    "longest_gap_ms": gap, "recovered_path": path,
                    "last_ack_age_ms": 12, "peer": "private"
                }))
                .unwrap(),
            );
            h.push(h.started + Duration::from_millis(t), s);
        }
        let all: Value = serde_json::from_slice(&h.reply(None)).unwrap();
        let points = &all["history"];
        assert_eq!(points[3]["probe_unconfirmed"], true);
        assert_eq!(points[4]["probe_gap_ms"], 928);
        assert_eq!(points[4]["probe_recovered_path"], 0);
        assert_eq!(points[7]["probe_gap_ms"], 1210);
        assert_eq!(points[8]["probe_gap_ms"], 611);
        assert!(points[8].get("probe_recovered_path").is_none());
        for i in [0, 1, 2, 3, 5, 6, 9, 10] {
            assert!(points[i].get("probe_gap_ms").is_none());
            assert!(points[i].get("probe_recovered_path").is_none());
        }
        assert_eq!(all["latest"]["reachability"]["state"], "starting");
        assert!(!all.to_string().contains("private"));
        let next: Value = serde_json::from_slice(&h.reply(Some(4000))).unwrap();
        assert_eq!(next["history"].as_array().unwrap().len(), 3);
        assert_eq!(next["history"][0]["probe_gap_ms"], 611);
        assert!(next["history"][1].get("probe_gap_ms").is_none());
    }

    #[test]
    fn split_history_uses_actual_transport_and_counts_each_reopen_once() {
        let mut h = History::new("pk0".into());
        for (t, count) in [(0, 3), (500, 5), (500, 6), (1000, 6)] {
            let mut s = sample();
            s.paths[0].split_rx_bytes = t;
            s.paths[0].split_tx_bytes = 50;
            s.split_tcp = Some(
                serde_json::from_value(json!({
                    "active_streams": 2, "total_streams": 6, "retransmits": 0,
                    "path_migrations": 0, "bytes_tx": 21, "bytes_rx": 19,
                    "window_probes": 9, "window_resumes": count, "blocked_streams": 1,
                    "origin_tcp_info": "private"
                }))
                .unwrap(),
            );
            h.push(h.started + Duration::from_millis(t), s);
        }
        let reply: Value = serde_json::from_slice(&h.reply(Some(0))).unwrap();
        assert_eq!(reply["history"][1]["split"], json!([[500, 50]]));
        assert_eq!(reply["history"][1]["window_resumes"], 3);
        assert!(reply["history"][2].get("window_resumes").is_none());
        assert_eq!(reply["latest"]["split_tcp"]["window_probes"], 9);
        assert!(!reply.to_string().contains("private"));
    }

    #[test]
    fn dns_load_events_only_include_new_drops_and_keep_views_public() {
        let mut h = History::new("pk0".into());
        for (t, udp, tcp) in [
            (0, 3, 5),
            (500, 7, 5),
            (500, 9, 6),
            (1000, 9, 6),
            (1500, 0, 0),
        ] {
            let mut s = sample();
            s.dns = Some(serde_json::from_value(json!({
                "primary": {"queries": 10, "upstream_queries": 2, "coalesced": 8, "query_name": "private"},
                "secondary": {"queries": 1, "cache_hits": 1},
                "udp_overflow": udp, "tcp_overflow": tcp, "clients": ["private"]
            })).unwrap());
            h.push(h.started + Duration::from_millis(t), s);
        }
        let reply: Value = serde_json::from_slice(&h.reply(None)).unwrap();
        assert_eq!(reply["latest"]["dns"]["primary"]["coalesced"], 8);
        assert_eq!(reply["latest"]["dns"]["secondary"]["coalesced"], 0);
        assert_eq!(reply["history"][1]["dns_udp_overflow"], 6);
        assert_eq!(reply["history"][1]["dns_tcp_overflow"], 1);
        for i in [0, 2, 3] {
            assert!(reply["history"][i].get("dns_udp_overflow").is_none());
            assert!(reply["history"][i].get("dns_tcp_overflow").is_none());
        }
        assert!(!reply.to_string().contains("private"));
    }

    #[test]
    fn split_buffer_history_preserves_short_bursts_without_replaying_old_counts() {
        let mut h = History::new("pk0".into());
        for (t, count) in [
            (0, None),
            (500, Some(4)),
            (1000, Some(6)),
            (1000, Some(7)),
            (1500, Some(7)),
            (2000, Some(0)),
            (2500, Some(1)),
        ] {
            let mut s = sample();
            let mut tcp = json!({
                "active_streams": 1, "total_streams": 3, "retransmits": 0,
                "path_migrations": 0, "bytes_tx": 21, "bytes_rx": 19,
                "buffered_streams": ["private"]
            });
            if let Some(n) = count {
                tcp["buffered_bytes"] = json!(0);
                tcp["peak_buffered_bytes"] = json!(960);
                tcp["buffer_limit_bytes"] = json!(1024);
                tcp["buffer_pressure_events"] = json!(n);
            }
            s.split_tcp = Some(serde_json::from_value(tcp).unwrap());
            h.push(h.started + Duration::from_millis(t), s);
            if count.is_none() {
                let old: Value = serde_json::from_slice(&h.reply(None)).unwrap();
                assert!(old["latest"]["split_tcp"].get("buffered_bytes").is_none());
            }
        }
        let reply: Value = serde_json::from_slice(&h.reply(None)).unwrap();
        let tcp = &reply["latest"]["split_tcp"];
        assert_eq!(tcp["buffered_bytes"], 0);
        assert_eq!(tcp["peak_buffered_bytes"], 960);
        assert_eq!(tcp["buffer_limit_bytes"], 1024);
        assert_eq!(tcp["buffer_pressure_events"], 1);
        assert!(!reply.to_string().contains("private"));
        let points = &reply["history"];
        for i in [0usize, 1, 3, 4] {
            assert!(points[i].get("buffer_pressure_events").is_none());
        }
        assert_eq!(points[2]["buffer_pressure_events"], 3);
        assert_eq!(points[5]["buffer_pressure_events"], 1);
        let next: Value = serde_json::from_slice(&h.reply(Some(1000))).unwrap();
        assert_eq!(next["history"].as_array().unwrap().len(), 4);
        assert_eq!(next["history"][0]["buffer_pressure_events"], 3);
        assert_eq!(next["history"][3]["buffer_pressure_events"], 1);
    }

    #[test]
    fn socket_history_keeps_fast_recoveries_without_repeating_private_details() {
        let mut h = History::new("pk0".into());
        let mut record = |ms, generation, stalls, stalled: bool, recovery| {
            let mut s = sample();
            s.paths[0].tls.as_mut().unwrap().sockets.push(
                serde_json::from_value(json!({
                    "id": 0, "generation": generation, "online": !stalled, "stalled": stalled,
                    "stalls": stalls, "rtt_us": 30000, "unacked": 3, "ack_wait_ms": 20,
                    "last_stall_ms": 310, "last_recovery_ms": recovery, "rx_bytes": 60,
                    "tx_bytes": 20, "local": "private", "peer": "private"
                }))
                .unwrap(),
            );
            h.push(h.started + Duration::from_millis(ms), s);
        };
        record(0, 1, 0, false, None);
        record(500, 2, 1, false, Some(112));
        record(1000, 2, 1, false, Some(112));
        record(1500, 2, 2, true, None);
        record(2000, 3, 2, false, Some(107));
        record(2500, 4, 2, false, Some(107));
        let all: Value = serde_json::from_slice(&h.reply(None)).unwrap();
        let points = &all["history"];
        assert!(!all.to_string().contains("private"));
        assert_eq!(all["latest"]["paths"][0]["tls"]["sockets"][0]["unacked"], 3);
        assert!(points[0].get("socket_events").is_none());
        assert_eq!(
            points[1]["socket_events"],
            json!([{
                "path": 0, "id": 0, "stalls": 1, "wait_ms": 310,
                "recovered": true, "recovery_ms": 112
            }])
        );
        assert!(points[2].get("socket_events").is_none());
        assert_eq!(points[3]["socket_events"][0]["recovered"], false);
        assert_eq!(points[4]["socket_events"][0]["stalls"], 0);
        assert_eq!(points[4]["socket_events"][0]["recovery_ms"], 107);
        assert_eq!(points[5]["socket_events"][0]["reconnect"], true);
        assert_eq!(points[5]["socket_events"][0]["stalls"], 0);
        assert!(points[5]["socket_events"][0]["recovery_ms"].is_null());
    }

    #[tokio::test]
    async fn dashboard_queue_keeps_two_latest_publications_on_overflow() {
        let queue = Queue::new();
        let now = Instant::now();
        for n in [1u64, 2, 3] {
            queue.push(now, Arc::new(json!(n)));
        }
        queue.close();
        let mut drained = Vec::new();
        while let Some((_, v)) = queue.recv().await {
            drained.push(v.as_u64().unwrap());
        }
        assert_eq!(drained, vec![2, 3]);
    }

    #[test]
    fn same_millisecond_update_is_redelivered_on_inclusive_since_poll() {
        let mut h = History::new("pk0".into());
        let make = |udp: u64| {
            let mut s = sample();
            s.dns = Some(
                serde_json::from_value(json!({
                    "primary": {"queries": 10},
                    "udp_overflow": udp,
                    "tcp_overflow": 0
                }))
                .unwrap(),
            );
            s
        };
        // First snapshot at t=0, poll, then same-ms update at t=0.
        h.push(h.started, make(0));
        let first: Value = serde_json::from_slice(&h.reply(None)).unwrap();
        assert_eq!(first["history"].as_array().unwrap().len(), 1);
        assert!(first["history"][0].get("dns_udp_overflow").is_none());

        h.push(h.started, make(4));
        let reread_zero: Value = serde_json::from_slice(&h.reply(Some(0))).unwrap();
        assert_eq!(reread_zero["history"].as_array().unwrap().len(), 1);
        assert_eq!(reread_zero["history"][0]["t"], 0);
        assert_eq!(reread_zero["history"][0]["dns_udp_overflow"], 4);

        // First snapshot at t=500, poll, then same-ms update adding 4 more UDP overflows.
        h.push(h.started + Duration::from_millis(500), make(4));
        let mid: Value = serde_json::from_slice(&h.reply(Some(0))).unwrap();
        assert_eq!(mid["history"].as_array().unwrap().len(), 2);
        assert!(mid["history"][1].get("dns_udp_overflow").is_none());

        h.push(h.started + Duration::from_millis(500), make(8));
        let reread_500: Value = serde_json::from_slice(&h.reply(Some(500))).unwrap();
        assert_eq!(reread_500["history"].as_array().unwrap().len(), 1);
        assert_eq!(reread_500["history"][0]["t"], 500);
        assert_eq!(reread_500["history"][0]["dns_udp_overflow"], 4);
    }
}
