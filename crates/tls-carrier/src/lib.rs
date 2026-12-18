//! One authenticated TCP/TLS stream carrying complete datagrams for a fixed, local Noise engine.
mod adaptive;
mod firefox_tls;
#[cfg(target_os = "linux")]
mod progress;
mod worker;
use perekat_linux_io::ring_bridge::{DEFAULT_MAX_BYTES, DEFAULT_RING_CAPACITY};
pub use perekat_linux_io::{EventFd, PeerRingEndpoint, RingBridge, RingEndpoint, RingFrame};
use rustls::{
    client::Resumption, pki_types::ServerName, server::WebPkiClientVerifier, ClientConfig,
    RootCertStore, ServerConfig,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, BufReader, Read},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub const MAX_DATAGRAM: usize = 65507 - 8;
pub const DEFAULT_RING_ALPNS: &[&[u8]] = &[b"h2", b"http/1.1"];
const KEYFILE_LIMIT: u64 = 256 * 1024;

#[derive(Clone, Debug)]
pub enum Mode {
    Dial {
        peer: SocketAddr,
        server_name: String,
    },
    Listen {
        peer_ip: Option<IpAddr>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fingerprint {
    #[default]
    Firefox,
    Rustls,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub mode: Mode,
    pub bind: SocketAddr,
    pub interface: Option<String>,
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub peer_cert_sha256: Option<[u8; 32]>,
    pub alpn: Option<Vec<Vec<u8>>>,
    pub fingerprint: Fingerprint,
    /// Allow one delayed TCP attempt on a different ephemeral port before TLS.
    pub syn_hedge: bool,
    /// Maximum complete Noise UDP payload accepted in either direction, before the two-byte header.
    pub max_record: usize,
}

/// A worker slot survives TCP reconnects. RTT and ACK progress belong to its
/// current connection; byte and stall counters are cumulative for the slot.
#[derive(Clone, Debug, Default)]
pub struct SocketStatus {
    pub sleeping: bool,
    pub draining: bool,
    pub online: bool,
    pub generation: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub rtt_us: Option<u32>,
    pub retrans_per_mille: Option<u16>,
    pub ecmp_rotations: u64,
    pub unacked: Option<u32>,
    pub not_sent_bytes: Option<u32>,
    pub deferred: bool,
    pub ack_wait_ms: Option<u64>,
    pub stalls: u64,
    pub last_stall_ms: Option<u64>,
    pub last_recovery_ms: Option<u64>,
    stalled_at: Option<Instant>,
}

impl SocketStatus {
    pub fn stalled(&self) -> bool {
        self.stalled_at.is_some()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Status {
    pub min_connections: Option<usize>,
    pub target_connections: usize,
    pub online: bool,
    /// Increments once on each fresh mutually authenticated session.
    pub generation: u64,
    pub wan_local: Option<SocketAddr>,
    pub wan_peer: Option<SocketAddr>,
    pub(crate) peer_since: Option<std::time::Instant>,
    pub negotiated_alpn: Option<String>,
    /// Counted once rustls ciphertext was accepted by the local TCP socket.
    pub tx_records: u64,
    /// Count plaintext batches actually flushed to the local TCP socket.
    pub tx_batches: u64,
    pub max_tx_batch: usize,
    pub tx_bytes: u64,
    /// Counted only after a complete frame was delivered to the local ring bridge.
    pub rx_records: u64,
    pub rx_bytes: u64,
    pub dropped_generation: u64,
    pub tx_abandoned: u64,
    pub dropped_offline: u64,
    pub dropped_oversize: u64,
    pub dropped_backpressure: u64,
    pub auth_failures: u64,
    pub io_disconnects: u64,
    /// Listener sessions retired after no authenticated inbound carrier records.
    pub rx_idle_disconnects: u64,
    /// Logical TCP dials across all workers, excluding additional sockets.
    pub connect_attempts: u64,
    /// Primary TCP dials still pending at the hedge threshold, even if disabled.
    pub slow_connects: u64,
    /// Dials that exhausted the shared TCP deadline before starting TLS.
    pub connect_timeouts: u64,
    pub syn_hedges: u64,
    pub syn_hedge_wins: u64,
    pub ecmp_rotations: u64,
    pub rejected_peer_ip: u64,
    pub protocol_errors: u64,
    pub local_io_drops: u64,
    pub sockets: Vec<SocketStatus>,
    // Per-worker state; only the aggregate returned by status() has a sockets list.
    socket: SocketStatus,
}

const ECMP_ROTATE_COOLDOWN: Duration = Duration::from_secs(12);
const ECMP_DEGRADED_RETRANS_PM: u16 = 50;
const ECMP_CLEAN_MARGIN_PM: u16 = 30;

/// Consistent flow-to-slot assignment for pooled TLS rings. Keeps each hash on
/// its primary slot `hash % total` whenever that slot is eligible, and falls
/// back via Rendezvous (HRW) hashing among the remaining eligible slots so
/// dropping a socket never remaps flows already assigned to healthy siblings.
pub(crate) fn select_flow_slot(mask: usize, total: usize, hash: u64) -> Option<usize> {
    let total = total.min(8);
    if total == 0 {
        return None;
    }
    let eligible = mask & ((1usize << total) - 1);
    if eligible == 0 {
        return None;
    }
    let primary = (hash as usize) % total;
    if eligible & (1usize << primary) != 0 {
        return Some(primary);
    }
    let mut best = None;
    let mut best_score = 0u64;
    for i in 0..total {
        if eligible & (1usize << i) != 0 {
            let mut x = hash ^ (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let score = x ^ (x >> 31);
            if best.is_none() || score > best_score {
                best = Some(i);
                best_score = score;
            }
        }
    }
    best
}

pub(crate) struct PoolCoord {
    adaptive: Option<adaptive::Adaptive>,
    online_mask: AtomicUsize,
    recovering: AtomicBool,
    probe_slot: AtomicUsize,
    deferred: AtomicUsize,
    repair: AtomicBool,
    pool_state: Arc<AtomicU64>,
    // Per-slot lock-free TCP quality metrics updated by workers from TCP_INFO.
    slot_retrans_pm: [AtomicU16; 4],
    slot_score_us: [AtomicU32; 4],
    rr_cursor: AtomicUsize,
    last_ecmp_rotate: Mutex<Option<Instant>>,
    // Serializes membership changes and records the last TCP ACK progress of
    // each slot. Packet selection only needs the published atomic bitmask.
    progress: Mutex<[Option<Instant>; 4]>,
}

impl PoolCoord {
    pub(crate) fn new(pool_state: Arc<AtomicU64>) -> Self {
        Self {
            adaptive: None,
            online_mask: AtomicUsize::new(0),
            recovering: AtomicBool::new(false),
            probe_slot: AtomicUsize::new(0),
            deferred: AtomicUsize::new(0),
            repair: AtomicBool::new(false),
            pool_state,
            slot_retrans_pm: std::array::from_fn(|_| AtomicU16::new(0)),
            slot_score_us: std::array::from_fn(|_| AtomicU32::new(0)),
            rr_cursor: AtomicUsize::new(0),
            last_ecmp_rotate: Mutex::new(None),
            progress: Mutex::new([None; 4]),
        }
    }

    pub(crate) fn update_quality(&self, idx: usize, retrans_pm: u16, score_us: u32) {
        if idx < 4 {
            self.slot_retrans_pm[idx].store(retrans_pm, Ordering::Release);
            self.slot_score_us[idx].store(score_us, Ordering::Release);
        }
    }

    pub(crate) fn slot_score(&self, idx: usize) -> u32 {
        if idx < 4 {
            self.slot_score_us[idx].load(Ordering::Acquire)
        } else {
            0
        }
    }

    /// Filter `base_mask` to avoid sockets with heavy TCP retransmissions when
    /// at least one substantially cleaner sibling socket is online.
    pub(crate) fn healthy_mask(&self, base_mask: usize) -> usize {
        if base_mask.count_ones() <= 1 {
            return base_mask;
        }
        let mut min_retrans = u16::MAX;
        for i in 0..4 {
            if base_mask & (1 << i) != 0 {
                min_retrans = min_retrans.min(self.slot_retrans_pm[i].load(Ordering::Acquire));
            }
        }
        let mut filtered = 0usize;
        for i in 0..4 {
            if base_mask & (1 << i) != 0 {
                let r = self.slot_retrans_pm[i].load(Ordering::Acquire);
                let degraded = r >= ECMP_DEGRADED_RETRANS_PM
                    && r >= min_retrans.saturating_add(ECMP_CLEAN_MARGIN_PM);
                if !degraded {
                    filtered |= 1 << i;
                }
            }
        }
        if filtered == 0 {
            base_mask
        } else {
            filtered
        }
    }

    pub(crate) fn next_rr(&self) -> usize {
        self.rr_cursor.fetch_add(1, Ordering::Relaxed)
    }

    /// Request bounded rotation of the single worst persistently degraded slot
    /// while guaranteeing at least one other online socket keeps carrying traffic.
    pub(crate) fn reserve_ecmp_rotation(&self, idx: usize, now: Instant) -> bool {
        if idx >= 4 || self.recovering.load(Ordering::Acquire) {
            return false;
        }
        let online = self.online_mask.load(Ordering::Acquire);
        if online.count_ones() < 2 || online & (1 << idx) == 0 {
            return false;
        }
        let my_retrans = self.slot_retrans_pm[idx].load(Ordering::Acquire);
        if my_retrans < ECMP_DEGRADED_RETRANS_PM {
            return false;
        }
        // Only rotate the single worst online socket (never two at once).
        let my_key = (my_retrans, self.slot_score_us[idx].load(Ordering::Acquire), idx);
        for i in 0..4 {
            if i != idx && online & (1 << i) != 0 {
                let other_key = (
                    self.slot_retrans_pm[i].load(Ordering::Acquire),
                    self.slot_score_us[i].load(Ordering::Acquire),
                    i,
                );
                if other_key > my_key {
                    return false;
                }
            }
        }
        let mut last = self
            .last_ecmp_rotate
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|at| now.saturating_duration_since(at) < ECMP_ROTATE_COOLDOWN) {
            return false;
        }
        // Ensure at least one non-deferred sibling remains online to absorb traffic.
        let deferred = self.deferred.load(Ordering::Acquire);
        if (online & !(deferred | (1 << idx))) == 0 {
            return false;
        }
        self.deferred.fetch_or(1 << idx, Ordering::AcqRel);
        *last = Some(now);
        true
    }

    pub(crate) fn mark_online(&self, idx: usize) -> u64 {
        let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        progress[idx] = Some(Instant::now());
        if idx < 4 {
            self.slot_retrans_pm[idx].store(0, Ordering::Release);
            self.slot_score_us[idx].store(0, Ordering::Release);
        }
        self.deferred.fetch_and(!(1 << idx), Ordering::Release);
        let old_mask = self.online_mask.fetch_or(1usize << idx, Ordering::AcqRel);
        let cur = self.pool_state.load(Ordering::Acquire);
        let gen = cur >> 1;
        let next_gen = if old_mask == 0 {
            gen.checked_add(1)
                .filter(|g| *g <= u64::MAX >> 1)
                .unwrap_or(1)
        } else {
            gen
        };
        self.pool_state
            .store((next_gen << 1) | 1, Ordering::Release);
        if self.recovering.load(Ordering::Acquire) {
            self.probe_slot.store(idx + 1, Ordering::Release);
        }
        next_gen
    }

    pub(crate) fn mark_offline(&self, idx: usize) {
        let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        progress[idx] = None;
        if idx < 4 {
            self.slot_retrans_pm[idx].store(0, Ordering::Release);
            self.slot_score_us[idx].store(0, Ordering::Release);
        }
        let bit = 1usize << idx;
        let old = self.online_mask.load(Ordering::Acquire);
        let mask = old & !bit;
        self.online_mask.store(mask, Ordering::Release);
        if mask != 0 && old & bit != 0 && self.deferred.load(Ordering::Relaxed) & bit == 0 {
            self.repair.store(true, Ordering::Release);
        }
        let gen = self.pool_state.load(Ordering::Acquire) >> 1;
        self.pool_state
            .store((gen << 1) | u64::from(mask != 0), Ordering::Release);
    }

    pub(crate) fn online_mask(&self) -> usize {
        let online = self.online_mask.load(Ordering::Acquire);
        let ready = online & !self.deferred.load(Ordering::Acquire);
        // A live but delayed member is preferable to no carrier at all.
        if ready == 0 {
            online
        } else {
            ready
        }
    }

    #[cfg(target_os = "linux")]
    fn reserve_recovery_slot(&self, idx: usize, now: Instant) -> bool {
        // Only one predetermined worker may refresh in a common outage.
        // Keep another authenticated connection alive, even if it is slow.
        if idx != 0 || !self.recovering.load(Ordering::Acquire) {
            return false;
        }
        let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        if progress[0].is_none()
            || !progress[1..].iter().any(Option::is_some)
            || progress
                .iter()
                .flatten()
                .any(|&at| now.saturating_duration_since(at) < std::time::Duration::from_secs(1))
        {
            return false;
        }
        progress[0] = None;
        self.deferred.fetch_or(1, Ordering::AcqRel);
        self.repair.store(true, Ordering::Release);
        true
    }

    #[cfg(target_os = "linux")]
    fn acknowledged(&self, idx: usize, now: Instant) {
        self.progress.lock().unwrap_or_else(|e| e.into_inner())[idx] = Some(now);
    }

    #[cfg(target_os = "linux")]
    fn defer_if_alternate(&self, idx: usize, since: Instant, now: Instant, retire: bool) -> bool {
        let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        // Never retire the last slot or assume the entire WAN failing is
        // evidence against one socket. Two workers cannot retire each other.
        let deferred = self.deferred.load(Ordering::Acquire);
        // An ACK sampled just after the outage may still predate the loss.
        // Require a recent witness, especially before closing a connection.
        let fresh = std::time::Duration::from_millis(175);
        if !progress.iter().enumerate().any(|(i, at)| {
            i != idx
                && deferred & (1 << i) == 0
                && at.is_some_and(|t| t > since && now.saturating_duration_since(t) < fresh)
        }) {
            self.resume(idx);
            return false;
        }
        if deferred & (1 << idx) == 0 {
            self.deferred.fetch_or(1 << idx, Ordering::AcqRel);
            self.repair.store(true, Ordering::Release);
        }
        if retire {
            progress[idx] = None;
        }
        true
    }

    #[cfg(target_os = "linux")]
    fn resume(&self, idx: usize) {
        let bit = 1 << idx;
        if self.deferred.load(Ordering::Relaxed) & bit != 0 {
            self.deferred.fetch_and(!bit, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod ecmp_pool_tests {
    use super::*;

    #[test]
    fn healthy_mask_steers_away_from_high_retrans_slot() {
        let pool = PoolCoord::new(Arc::new(AtomicU64::new(0)));
        pool.mark_online(0);
        pool.mark_online(1);
        assert_eq!(pool.healthy_mask(0b11), 0b11);

        // Slot 0 hits broken ECMP branch (11.5% retrans), slot 1 is clean (1.6%).
        pool.update_quality(0, 115, 83_750);
        pool.update_quality(1, 16, 49_000);
        assert_eq!(pool.healthy_mask(0b11), 0b10);

        // If BOTH slots are equally degraded, never starve the pool.
        pool.update_quality(1, 110, 82_000);
        assert_eq!(pool.healthy_mask(0b11), 0b11);

        // Once slot 0 recovers, both sockets are eligible again.
        pool.update_quality(0, 10, 40_000);
        pool.update_quality(1, 12, 42_000);
        assert_eq!(pool.healthy_mask(0b11), 0b11);
    }

    #[test]
    fn reserve_ecmp_rotation_picks_single_worst_slot_with_cooldown_and_keeps_pool_alive() {
        let pool = PoolCoord::new(Arc::new(AtomicU64::new(0)));
        pool.mark_online(0);
        let now = Instant::now();

        // Never rotate the last online socket.
        pool.update_quality(0, 150, 90_000);
        assert!(!pool.reserve_ecmp_rotation(0, now));

        // Add clean sibling slot 1 -> worst slot 0 rotates, slot 1 cannot rotate.
        pool.mark_online(1);
        pool.update_quality(1, 10, 45_000);
        assert!(!pool.reserve_ecmp_rotation(1, now));
        assert!(pool.reserve_ecmp_rotation(0, now));
        // Slot 0 is now deferred while slot 1 stays active.
        assert_eq!(pool.online_mask(), 0b10);

        // Cooldown prevents immediate second rotation even if slot 1 also degrades.
        pool.mark_offline(0);
        pool.mark_online(0);
        pool.update_quality(1, 120, 85_000);
        assert!(!pool.reserve_ecmp_rotation(1, now + Duration::from_secs(5)));
        assert!(pool.reserve_ecmp_rotation(1, now + ECMP_ROTATE_COOLDOWN));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod pool_tests {
    use super::*;

    #[test]
    fn common_outage_reserves_only_one_slot_and_never_the_last_one() {
        let pool = PoolCoord::new(Arc::new(AtomicU64::new(0)));
        pool.mark_online(0);
        let now = Instant::now() + std::time::Duration::from_secs(3);
        pool.recovering.store(true, Ordering::Release);
        assert!(!pool.reserve_recovery_slot(0, now));
        pool.mark_online(1);
        assert!(!pool.reserve_recovery_slot(1, now));
        assert!(!pool.reserve_recovery_slot(0, Instant::now()));
        pool.recovering.store(false, Ordering::Release);
        assert!(!pool.reserve_recovery_slot(0, now));
        pool.recovering.store(true, Ordering::Release);
        assert!(pool.reserve_recovery_slot(0, now));
        assert_eq!(pool.online_mask(), 2);
        assert!(!pool.reserve_recovery_slot(0, now));
        assert!(!pool.reserve_recovery_slot(1, now));
        pool.mark_offline(0);
        assert_eq!(pool.mark_online(0), 1);
        assert_eq!(pool.online_mask(), 3);
    }

    #[test]
    fn a_deferred_slot_needs_fresh_alternate_delivery_and_keeps_the_pool_alive() {
        let pool = PoolCoord::new(Arc::new(AtomicU64::new(0)));
        assert_eq!(pool.mark_online(0), 1);
        assert_eq!(pool.mark_online(1), 1);
        let start = Instant::now();
        assert!(!pool.defer_if_alternate(0, start, start, true));
        let later = start + std::time::Duration::from_millis(50);
        pool.acknowledged(1, later);
        assert!(pool.defer_if_alternate(0, start, later, false));
        assert_eq!(pool.online_mask(), 0b10);
        assert!(pool.repair.swap(false, Ordering::AcqRel));
        assert!(pool.defer_if_alternate(0, start, later, true));
        assert!(!pool.repair.load(Ordering::Acquire));
        assert!(!pool.defer_if_alternate(1, start, later, true));
        pool.mark_offline(0);
        assert_eq!(pool.online_mask(), 0b10);
        assert_eq!(pool.mark_online(0), 1);
        assert_eq!(pool.online_mask(), 0b11);
        pool.mark_offline(1);
        assert!(!pool.defer_if_alternate(0, start, later, true));
        assert_eq!(pool.online_mask(), 1);
    }

    #[test]
    fn the_last_ack_before_a_shared_outage_is_not_a_healthy_alternate() {
        let pool = PoolCoord::new(Arc::new(AtomicU64::new(0)));
        pool.mark_online(0);
        pool.mark_online(1);
        let start = Instant::now();
        pool.acknowledged(1, start + std::time::Duration::from_millis(25));
        let now = start + std::time::Duration::from_millis(300);
        assert!(!pool.defer_if_alternate(0, start, now, true));
        assert_eq!(pool.online_mask(), 3);
        assert!(!pool.repair.load(Ordering::Acquire));
    }

    #[test]
    fn a_short_delay_does_not_replace_a_connection() {
        let pool = PoolCoord::new(Arc::new(AtomicU64::new(0)));
        pool.mark_online(0);
        pool.mark_online(1);
        let start = Instant::now();
        let later = start + std::time::Duration::from_millis(20);
        pool.acknowledged(0, later);
        assert!(pool.defer_if_alternate(1, start, later, false));
        assert_eq!(pool.online_mask(), 1);
        pool.resume(1);
        assert_eq!(pool.online_mask(), 3);
        assert_eq!(pool.pool_state.load(Ordering::Acquire), 3);
    }
}

pub(crate) struct AcceptQueue {
    streams: Mutex<VecDeque<TcpStream>>,
    wake_fd: Arc<EventFd>,
}

impl AcceptQueue {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            streams: Mutex::new(VecDeque::with_capacity(32)),
            wake_fd: Arc::new(EventFd::new()?),
        })
    }

    pub(crate) fn wake_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.wake_fd.as_raw_fd()
    }

    pub(crate) fn push(&self, s: TcpStream) {
        let mut q = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= 32 {
            let _ = q.pop_front();
        }
        q.push_back(s);
        self.wake_fd.signal();
    }

    pub(crate) fn pop(&self) -> Option<TcpStream> {
        let mut q = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        let s = q.pop_front();
        if q.is_empty() {
            self.wake_fd.drain();
        }
        s
    }
}

pub struct Carrier {
    addr: SocketAddr,
    state: Arc<AtomicU64>,
    pool: Option<Arc<PoolCoord>>,
    tx_rings: Vec<RingEndpoint>,
    stops: Vec<UnixStream>,
    workers: Vec<JoinHandle<()>>,
    statuses: Vec<Arc<Mutex<Status>>>,
}

pub(crate) fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s.to_string())
}
fn unicast(v: IpAddr) -> bool {
    !v.is_unspecified() && !v.is_multicast() && !matches!(v,IpAddr::V4(x) if x.is_broadcast())
}
fn pem(path: &Path) -> io::Result<BufReader<std::io::Cursor<Vec<u8>>>> {
    let f = File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(invalid("PEM input must be a regular file"));
    }
    let mut bytes = Vec::new();
    f.take(KEYFILE_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > KEYFILE_LIMIT {
        return Err(invalid("PEM file exceeds 256 KiB"));
    }
    Ok(BufReader::new(std::io::Cursor::new(bytes)))
}
pub(crate) enum Tls {
    Client(Arc<ClientConfig>, ServerName<'static>),
    FirefoxClient(firefox_tls::FirefoxConfig),
    Server(Arc<ServerConfig>),
}
impl Config {
    fn effective_alpns(&self) -> io::Result<Vec<Vec<u8>>> {
        let alpns: Vec<Vec<u8>> = match &self.alpn {
            Some(custom) => custom.clone(),
            None => DEFAULT_RING_ALPNS.iter().map(|a| a.to_vec()).collect(),
        };
        if alpns.is_empty()
            || alpns.len() > 8
            || alpns.iter().any(|a| a.is_empty() || a.len() > 255)
        {
            return Err(invalid(
                "alpn must contain 1 to 8 non-empty entries up to 255 bytes",
            ));
        }
        Ok(alpns)
    }

    fn load(
        &self,
        embedded: Option<perekat_peer_tls::Material>,
    ) -> io::Result<(Tls, Vec<Vec<u8>>)> {
        let alpns = self.effective_alpns()?;
        if self.syn_hedge && (!matches!(self.mode, Mode::Dial { .. }) || self.bind.port() != 0) {
            return Err(invalid(
                "SYN hedging requires a dialer with an ephemeral port",
            ));
        }
        if !(1..=MAX_DATAGRAM).contains(&self.max_record) || !unicast(self.bind.ip()) {
            return Err(invalid(
                "invalid record limit or explicit local unicast TCP address",
            ));
        }
        if let Some(dev) = &self.interface {
            if dev.is_empty() || dev.len() >= libc::IF_NAMESIZE || dev.as_bytes().contains(&0) {
                return Err(invalid("invalid interface name"));
            }
            #[cfg(not(target_os = "linux"))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "physical device binding requires Linux",
            ));
        } else if !self.bind.ip().is_loopback() {
            return Err(invalid(
                "a non-loopback WAN bind requires an explicit interface",
            ));
        }
        let addr = match &self.mode {
            Mode::Dial { peer, .. } => {
                if peer.port() == 0 {
                    return Err(invalid("missing dial peer TCP port"));
                }
                Some(peer.ip())
            }
            Mode::Listen { peer_ip } => *peer_ip,
        };
        if addr.is_some_and(|ip| !unicast(ip) || ip.is_ipv4() != self.bind.is_ipv4()) {
            return Err(invalid("invalid fixed peer IP address or family"));
        }
        let (roots, certificates, key) = if let Some(m) = embedded {
            (m.roots, m.chain, m.key)
        } else {
            let mut roots = RootCertStore::empty();
            for cert in rustls_pemfile::certs(&mut pem(&self.ca_file)?) {
                roots.add(cert?).map_err(invalid)?;
            }
            if roots.is_empty() {
                return Err(invalid("no trusted CA certificates"));
            }
            let certificates = rustls_pemfile::certs(&mut pem(&self.cert_file)?)
                .collect::<io::Result<Vec<_>>>()?;
            if certificates.is_empty() {
                return Err(invalid("no local certificate"));
            }
            let key = rustls_pemfile::private_key(&mut pem(&self.key_file)?)?
                .ok_or_else(|| invalid("missing local private key"))?;
            (roots, certificates, key)
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        match &self.mode {
            Mode::Dial { server_name, .. } => {
                let name = ServerName::try_from(server_name.clone()).map_err(invalid)?;
                match self.fingerprint {
                    Fingerprint::Firefox => {
                        let fc = firefox_tls::FirefoxConfig::new(
                            roots,
                            certificates,
                            key,
                            name,
                            alpns.clone(),
                        )?;
                        Ok((Tls::FirefoxClient(fc), alpns))
                    }
                    Fingerprint::Rustls => {
                        let mut c = ClientConfig::builder_with_provider(provider)
                            .with_protocol_versions(&[&rustls::version::TLS13])
                            .map_err(invalid)?
                            .with_root_certificates(roots)
                            .with_client_auth_cert(certificates, key)
                            .map_err(invalid)?;
                        c.alpn_protocols = alpns.clone();
                        c.resumption = Resumption::disabled();
                        Ok((Tls::Client(Arc::new(c), name), alpns))
                    }
                }
            }
            Mode::Listen { .. } => {
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                        .build()
                        .map_err(invalid)?;
                let mut s = ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(invalid)?
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(certificates, key)
                    .map_err(invalid)?;
                s.alpn_protocols = alpns.clone();
                s.send_tls13_tickets = 0;
                Ok((Tls::Server(Arc::new(s)), alpns))
            }
        }
    }
    pub fn validate(&self) -> io::Result<()> {
        self.load(None).map(|_| ())
    }
    fn peer_material(
        &self,
        id: &dyn perekat_peer_tls::PeerCredentials,
    ) -> io::Result<(perekat_peer_tls::Material, [u8; 32])> {
        let material = id.material()?;
        let digest = ring::digest::digest(&ring::digest::SHA256, material.peer.as_ref());
        let pin = digest
            .as_ref()
            .try_into()
            .expect("SHA-256 returns 32 bytes");
        if self
            .peer_cert_sha256
            .is_some_and(|existing| existing != pin)
        {
            return Err(invalid("peer pin differs from embedded certificate"));
        }
        Ok((material, pin))
    }
    pub fn validate_with_identity(
        &self,
        id: &dyn perekat_peer_tls::PeerCredentials,
    ) -> io::Result<()> {
        let (material, _) = self.peer_material(id)?;
        self.load(Some(material)).map(|_| ())
    }
    pub(crate) fn socket(&self) -> io::Result<Socket> {
        let s = Socket::new(
            Domain::for_address(self.bind),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        s.set_nonblocking(true)?;
        s.set_reuse_address(true)?;
        #[cfg(target_os = "linux")]
        {
            if let Some(dev) = &self.interface {
                s.bind_device(Some(dev.as_bytes()))?;
                if s.device()?.as_deref() != Some(dev.as_bytes()) {
                    return Err(invalid("SO_BINDTODEVICE readback differed"));
                }
            }
            let _ = s.set_recv_buffer_size(4 * 1024 * 1024);
            let _ = s.set_send_buffer_size(4 * 1024 * 1024);
        }
        if self.bind.is_ipv6() {
            s.set_only_v6(true)?;
        }
        // Let TCP autotune its WAN windows as bandwidth and RTT change.
        s.bind(&self.bind.into())?;
        Ok(s)
    }
}
impl Carrier {
    /// Start the TLS 1.3 carrier backed by an in-process bounded RingBridge (`EventFd`),
    /// eliminating loopback UDP copies and syscalls.
    pub fn start_ring(cfg: Config) -> io::Result<(Self, RingEndpoint)> {
        Self::start_single(cfg, None)
    }
    fn start_single(
        cfg: Config,
        embedded: Option<perekat_peer_tls::Material>,
    ) -> io::Result<(Self, RingEndpoint)> {
        let (engine_ring, peer_ring) =
            RingBridge::new_eventfd_pair(DEFAULT_RING_CAPACITY, DEFAULT_MAX_BYTES)?;
        let (tls, alpns) = cfg.load(embedded)?;
        let initial = cfg.socket()?;
        let (listener, dial, addr) = match cfg.mode {
            Mode::Listen { .. } => {
                initial.listen(16)?;
                let listener: TcpListener = initial.into();
                let addr = listener.local_addr()?;
                (Some(listener), None, addr)
            }
            Mode::Dial { .. } => (None, Some(initial), cfg.bind),
        };
        let (stop, cancel) = UnixStream::pair()?;
        cancel.set_nonblocking(true)?;
        let status = Arc::new(Mutex::new(Status::default()));
        let share = status.clone();
        let state = Arc::new(AtomicU64::new(0));
        let link = state.clone();
        let engine_tx = engine_ring.clone();
        let worker = thread::Builder::new()
            .name("perekat-tls".into())
            .spawn(move || {
                worker::run(
                    cfg, tls, alpns, peer_ring, cancel, share, link, listener, dial, None,
                )
            })?;
        Ok((
            Self {
                addr,
                state,
                pool: None,
                tx_rings: vec![engine_tx],
                stops: vec![stop],
                workers: vec![worker],
                statuses: vec![status],
            },
            engine_ring,
        ))
    }

    /// Start a pooled TLS 1.3 carrier with `connections` (1..=4) parallel mTLS TCP
    /// streams sharing one RX EventFd toward the engine.
    pub fn start_ring_pooled(cfg: Config, connections: usize) -> io::Result<(Self, RingEndpoint)> {
        Self::start_with_identity(cfg, connections, None)
    }
    pub fn start_with_identity(
        cfg: Config,
        connections: usize,
        id: Option<&dyn perekat_peer_tls::PeerCredentials>,
    ) -> io::Result<(Self, RingEndpoint)> {
        Self::start_pool(cfg, connections, None, id)
    }

    pub fn start_pool(
        mut cfg: Config,
        connections: usize,
        min: Option<usize>,
        id: Option<&dyn perekat_peer_tls::PeerCredentials>,
    ) -> io::Result<(Self, RingEndpoint)> {
        if let Some(n) = min {
            if !cfg!(target_os = "linux")
                || !matches!(cfg.mode, Mode::Dial { .. })
                || cfg.bind.port() != 0
                || !(1..connections).contains(&n)
                || connections > 4
            {
                return Err(invalid("invalid adaptive TLS pool"));
            }
        }
        let embedded = match id {
            Some(id) => {
                let (material, pin) = cfg.peer_material(id)?;
                cfg.peer_cert_sha256 = Some(pin);
                Some(material)
            }
            None => None,
        };
        let connections = connections.clamp(1, 4);
        if connections == 1 {
            return Self::start_single(cfg, embedded);
        }
        let (engine_rings, peer_rings) =
            RingBridge::new_pooled_eventfd(connections, DEFAULT_RING_CAPACITY, DEFAULT_MAX_BYTES)?;
        let (tls, alpns) = cfg.load(embedded)?;
        let state = Arc::new(AtomicU64::new(0));
        let mut coord = PoolCoord::new(state.clone());
        coord.adaptive = min.map(|n| adaptive::Adaptive::new(n, connections));
        let pool = Arc::new(coord);
        let mut stops = Vec::with_capacity(connections + 1);
        let mut workers = Vec::with_capacity(connections + 1);
        let mut statuses = Vec::with_capacity(connections);
        let primary_ring = engine_rings[0].clone();

        let (addr, accept_queue) = match cfg.mode {
            Mode::Listen { peer_ip } => {
                let initial = cfg.socket()?;
                initial.listen(32)?;
                let listener: TcpListener = initial.into();
                let addr = listener.local_addr()?;
                let queue = Arc::new(AcceptQueue::new()?);
                let (acc_stop, acc_cancel) = UnixStream::pair()?;
                acc_cancel.set_nonblocking(true)?;
                let acc_queue = queue.clone();
                let acc_status = Arc::new(Mutex::new(Status::default()));
                let acc_status_ref = acc_status.clone();
                statuses.push(acc_status);
                let acc = thread::Builder::new()
                    .name("perekat-tls-acc".into())
                    .spawn(move || {
                        worker::accept_loop(
                            listener,
                            peer_ip,
                            acc_cancel,
                            acc_queue,
                            acc_status_ref,
                        );
                    })?;
                stops.push(acc_stop);
                workers.push(acc);
                (addr, Some(queue))
            }
            Mode::Dial { .. } => (cfg.bind, None),
        };

        for (idx, peer_ring) in peer_rings.into_iter().enumerate() {
            let mut w_cfg = cfg.clone();
            if matches!(w_cfg.mode, Mode::Dial { .. }) {
                w_cfg.bind = SocketAddr::new(cfg.bind.ip(), 0);
            }
            let initial = match w_cfg.mode {
                Mode::Dial { .. } if idx >= min.unwrap_or(connections) => None,
                Mode::Dial { .. } => Some(w_cfg.socket()?),
                Mode::Listen { .. } => None,
            };
            let w_tls = match &tls {
                Tls::Client(c, n) => Tls::Client(c.clone(), n.clone()),
                Tls::FirefoxClient(fc) => Tls::FirefoxClient(fc.clone()),
                Tls::Server(s) => Tls::Server(s.clone()),
            };
            let (stop, cancel) = UnixStream::pair()?;
            cancel.set_nonblocking(true)?;
            let status = Arc::new(Mutex::new(Status::default()));
            let share = status.clone();
            statuses.push(status);
            stops.push(stop);
            let w_link = Arc::new(AtomicU64::new(0));
            let w_pool = pool.clone();
            let w_accept = accept_queue.clone();
            let w_alpns = alpns.clone();
            let handle = thread::Builder::new()
                .name(format!("perekat-tls-{idx}"))
                .spawn(move || {
                    worker::run(
                        w_cfg,
                        w_tls,
                        w_alpns,
                        peer_ring,
                        cancel,
                        share,
                        w_link,
                        None,
                        initial,
                        Some((idx, w_pool, w_accept)),
                    )
                })?;
            workers.push(handle);
        }

        Ok((
            Self {
                addr,
                state,
                pool: Some(pool),
                tx_rings: engine_rings,
                stops,
                workers,
                statuses,
            },
            primary_ring,
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn link_state(&self) -> (bool, u64) {
        let v = self.state.load(Ordering::Acquire);
        (v & 1 != 0, v >> 1)
    }
    pub fn take_repair_request(&self) -> bool {
        self.pool.as_ref().is_some_and(|p| {
            p.repair.load(Ordering::Acquire) && p.repair.swap(false, Ordering::AcqRel)
        })
    }

    /// Enable bounded recovery of an established pool after all tunnel
    /// probes have gone unanswered. Single-connection carriers are unchanged.
    pub fn set_recovering(&self, active: bool) {
        if let Some(pool) = &self.pool {
            pool.recovering.store(active, Ordering::Release);
        }
    }

    /// A newly authenticated socket can join without changing the generation
    /// of the pool. Return its index in the current scheduling mask once.
    pub fn take_recovery_probe(&self) -> Option<u64> {
        let pool = self.pool.as_ref()?;
        if pool.probe_slot.load(Ordering::Acquire) == 0 {
            return None;
        }
        let idx = pool.probe_slot.swap(0, Ordering::AcqRel).checked_sub(1)?;
        let mask = pool.online_mask();
        let bit = 1usize << idx;
        (mask & bit != 0).then(|| u64::from((mask & (bit - 1)).count_ones()))
    }
    pub fn send_ring(
        &self,
        generation: u64,
        flow_hash: Option<u64>,
        data: &[u8],
    ) -> io::Result<()> {
        self.send_inner(generation, flow_hash, data, false)
    }

    /// Call once for each received record identified as a control probe
    /// by the authenticated inner protocol. No payload inspection here.
    pub fn received_probe(&self) {
        if let Some(a) = self.pool.as_ref().and_then(|p| p.adaptive.as_ref()) {
            a.inbound.fetch_sub(1, Ordering::Release);
        }
    }

    pub fn send_probe(&self, generation: u64, slot: u64, data: &[u8]) -> io::Result<()> {
        self.send_inner(generation, Some(slot), data, true)
    }

    fn send_inner(
        &self,
        generation: u64,
        flow_hash: Option<u64>,
        data: &[u8],
        probe: bool,
    ) -> io::Result<()> {
        let state = self.link_state();
        if !state.0 || state.1 != generation || self.tx_rings.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.tx_rings.len() == 1 {
            return self.tx_rings[0].send(generation, data);
        }
        if let Some(pool) = &self.pool {
            if let Some(a) = &pool.adaptive {
                return a.send(pool, &self.tx_rings, generation, flow_hash, probe, data);
            }
        }
        let mask = self.pool.as_ref().map_or(1, |p| p.online_mask());
        if mask == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        // Keep probes cycling across all online sockets so degraded members stay
        // measured, while steering real traffic away from high-retrans sockets.
        let sel_mask = if probe {
            mask
        } else {
            self.pool.as_ref().map_or(mask, |p| p.healthy_mask(mask))
        };
        let mut active = [0usize; 8];
        let mut n = 0usize;
        for i in 0..self.tx_rings.len().min(8) {
            if sel_mask & (1 << i) != 0 {
                active[n] = i;
                n += 1;
            }
        }
        if n == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let chosen = if let Some(h) = flow_hash {
            if probe {
                active[(h as usize) % n]
            } else {
                select_flow_slot(sel_mask, self.tx_rings.len(), h)
                    .ok_or(io::ErrorKind::WouldBlock)?
            }
        } else {
            // Quality-aware least-queued selection with fair round-robin tie-break
            // (fixes active[0] starvation bias when multiple sockets are idle).
            let start = self.pool.as_ref().map_or(0, |p| p.next_rr()) % n;
            let mut best_idx = active[start];
            let mut best_key = (
                self.tx_rings[best_idx].tx_depth(),
                self.pool
                    .as_ref()
                    .map_or(0, |p| p.slot_score(best_idx) / 8_000),
            );
            for step in 1..n {
                let idx = active[(start + step) % n];
                let key = (
                    self.tx_rings[idx].tx_depth(),
                    self.pool.as_ref().map_or(0, |p| p.slot_score(idx) / 8_000),
                );
                if key < best_key {
                    best_key = key;
                    best_idx = idx;
                }
            }
            best_idx
        };
        self.tx_rings[chosen].send(generation, data)
    }
    pub fn total_tx_depth(&self) -> usize {
        let mask = self.pool.as_ref().map_or(1, |pool| pool.online_mask());
        self.tx_rings
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, ring)| ring.tx_depth())
            .sum()
    }
    pub fn authenticated_peer(&self) -> Option<(std::time::Instant, SocketAddr)> {
        self.statuses
            .iter()
            .filter_map(|st| {
                let s = st.lock().unwrap_or_else(|e| e.into_inner());
                if s.online {
                    Some((s.peer_since?, s.wan_peer?))
                } else {
                    None
                }
            })
            .max_by_key(|(at, _)| *at)
    }
    pub fn status(&self) -> Status {
        let mut out = Status::default();
        let (online, generation) = self.link_state();
        // A pooled listener also has one acceptor, which has no TCP data slot.
        let first = self.statuses.len() - self.tx_rings.len();
        for (i, st) in self.statuses.iter().enumerate() {
            let s = st.lock().unwrap_or_else(|e| e.into_inner());
            if i >= first {
                out.sockets.push(SocketStatus {
                    online: s.online,
                    generation: s.generation,
                    tx_bytes: s.tx_bytes,
                    rx_bytes: s.rx_bytes,
                    ..s.socket.clone()
                });
            }
            if out.wan_local.is_none() {
                out.wan_local = s.wan_local;
            }
            if out.wan_peer.is_none() {
                out.wan_peer = s.wan_peer;
            }
            if out.negotiated_alpn.is_none() {
                out.negotiated_alpn = s.negotiated_alpn.clone();
            }
            out.tx_records += s.tx_records;
            out.tx_batches += s.tx_batches;
            out.max_tx_batch = out.max_tx_batch.max(s.max_tx_batch);
            out.tx_bytes += s.tx_bytes;
            out.rx_records += s.rx_records;
            out.rx_bytes += s.rx_bytes;
            out.dropped_generation += s.dropped_generation;
            out.tx_abandoned += s.tx_abandoned;
            out.dropped_offline += s.dropped_offline;
            out.dropped_oversize += s.dropped_oversize;
            out.dropped_backpressure += s.dropped_backpressure;
            out.auth_failures += s.auth_failures;
            out.io_disconnects += s.io_disconnects;
            out.rx_idle_disconnects += s.rx_idle_disconnects;
            out.connect_attempts += s.connect_attempts;
            out.slow_connects += s.slow_connects;
            out.connect_timeouts += s.connect_timeouts;
            out.syn_hedges += s.syn_hedges;
            out.syn_hedge_wins += s.syn_hedge_wins;
            out.ecmp_rotations += s.socket.ecmp_rotations;
            out.rejected_peer_ip += s.rejected_peer_ip;
            out.protocol_errors += s.protocol_errors;
            out.local_io_drops += s.local_io_drops;
        }
        out.target_connections = out.sockets.len();
        if let Some(a) = self.pool.as_ref().and_then(|p| p.adaptive.as_ref()) {
            out.min_connections = Some(a.min);
            out.target_connections = a.target.load(Ordering::Acquire);
            let enabled = a.enabled.load(Ordering::Acquire);
            for (i, slot) in out.sockets.iter_mut().enumerate() {
                slot.sleeping = i >= enabled && !slot.online;
                slot.draining = i >= out.target_connections && !slot.sleeping;
            }
        }
        out.online = online;
        out.generation = generation;
        out
    }
    pub fn shutdown(&mut self) -> io::Result<()> {
        for stop in self.stops.drain(..) {
            let _ = stop.shutdown(std::net::Shutdown::Both);
        }
        let mut panicked = false;
        for worker in self.workers.drain(..) {
            if worker.join().is_err() {
                panicked = true;
            }
        }
        if panicked {
            return Err(io::Error::other("TLS carrier worker panicked"));
        }
        Ok(())
    }
}
impl Drop for Carrier {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod consistent_hash_tests {
    use super::*;

    #[test]
    fn consistent_flow_slot_preserves_healthy_sockets_on_4_to_3_and_3_to_2() {
        for drop_idx in 0..4usize {
            let mask3 = 0b1111 & !(1usize << drop_idx);
            let mut moved_total = 0usize;
            let mut moved_healthy = 0usize;
            let mut dst_counts = [0usize; 4];
            for h in 0..10_000u64 {
                let before = select_flow_slot(0b1111, 4, h).unwrap();
                let after = select_flow_slot(mask3, 4, h).unwrap();
                if before != after {
                    moved_total += 1;
                    if before != drop_idx {
                        moved_healthy += 1;
                    }
                    dst_counts[after] += 1;
                }
            }
            assert_eq!(
                moved_healthy, 0,
                "healthy slots must not remap when slot {drop_idx} drops"
            );
            assert_eq!(
                moved_total, 2_500,
                "only slot {drop_idx}'s hashes should remap"
            );
            for (slot, &count) in dst_counts.iter().enumerate() {
                if slot == drop_idx {
                    assert_eq!(count, 0);
                } else {
                    assert!(
                        (700..=950).contains(&count),
                        "uneven fallback distribution for slot {slot}: {count}"
                    );
                }
            }
            // Dropping a second socket must never move hashes already on the two remaining healthy sockets.
            let drop2 = (drop_idx + 1) % 4;
            let mask2 = mask3 & !(1usize << drop2);
            let mut moved_remaining = 0usize;
            for h in 0..10_000u64 {
                let s3 = select_flow_slot(mask3, 4, h).unwrap();
                let s2 = select_flow_slot(mask2, 4, h).unwrap();
                if s3 != drop2 && s2 != s3 {
                    moved_remaining += 1;
                }
            }
            assert_eq!(moved_remaining, 0);
        }
    }
}
