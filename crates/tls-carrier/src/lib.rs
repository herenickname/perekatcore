//! One authenticated TCP/TLS stream carrying complete datagrams for a fixed, local Noise engine.
mod firefox_tls;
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
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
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
    /// Maximum complete Noise UDP payload accepted in either direction, before the two-byte header.
    pub max_record: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Status {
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
    pub connect_attempts: u64,
    pub rejected_peer_ip: u64,
    pub protocol_errors: u64,
    pub local_io_drops: u64,
}

pub(crate) struct PoolCoord {
    online_mask: AtomicUsize,
    pool_state: Arc<AtomicU64>,
    lock: Mutex<()>,
}

impl PoolCoord {
    pub(crate) fn new(pool_state: Arc<AtomicU64>) -> Self {
        Self {
            online_mask: AtomicUsize::new(0),
            pool_state,
            lock: Mutex::new(()),
        }
    }

    pub(crate) fn mark_online(&self, idx: usize) -> u64 {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let old_mask = self.online_mask.fetch_or(1usize << idx, Ordering::AcqRel);
        let cur = self.pool_state.load(Ordering::Acquire);
        let gen = cur >> 1;
        let next_gen = if old_mask == 0 {
            gen.checked_add(1).filter(|g| *g <= u64::MAX >> 1).unwrap_or(1)
        } else {
            gen
        };
        self.pool_state
            .store((next_gen << 1) | 1, Ordering::Release);
        next_gen
    }

    pub(crate) fn mark_offline(&self, idx: usize) {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mask = self.online_mask.load(Ordering::Acquire) & !(1usize << idx);
        self.online_mask.store(mask, Ordering::Release);
        let gen = self.pool_state.load(Ordering::Acquire) >> 1;
        self.pool_state
            .store((gen << 1) | u64::from(mask != 0), Ordering::Release);
    }

    pub(crate) fn online_mask(&self) -> usize {
        self.online_mask.load(Ordering::Acquire)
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
            return Err(invalid("alpn must contain 1 to 8 non-empty entries up to 255 bytes"));
        }
        Ok(alpns)
    }

    fn load(
        &self,
        embedded: Option<perekat_peer_tls::Material>,
    ) -> io::Result<(Tls, Vec<Vec<u8>>)> {
        let alpns = self.effective_alpns()?;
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
                    cfg,
                    tls,
                    alpns,
                    peer_ring,
                    cancel,
                    share,
                    link,
                    listener,
                    dial,
                    None,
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
        mut cfg: Config,
        connections: usize,
        id: Option<&dyn perekat_peer_tls::PeerCredentials>,
    ) -> io::Result<(Self, RingEndpoint)> {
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
        let pool = Arc::new(PoolCoord::new(state.clone()));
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
                        worker::accept_loop(listener, peer_ip, acc_cancel, acc_queue, acc_status_ref);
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
    pub fn send_ring(
        &self,
        generation: u64,
        flow_hash: Option<u64>,
        data: &[u8],
    ) -> io::Result<()> {
        let state = self.link_state();
        if !state.0 || state.1 != generation || self.tx_rings.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.tx_rings.len() == 1 {
            return self.tx_rings[0].send(generation, data);
        }
        let mask = self.pool.as_ref().map_or(1, |p| p.online_mask());
        if mask == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut active = [0usize; 8];
        let mut n = 0usize;
        for i in 0..self.tx_rings.len().min(8) {
            if mask & (1 << i) != 0 {
                active[n] = i;
                n += 1;
            }
        }
        if n == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let chosen = if let Some(h) = flow_hash {
            active[(h as usize) % n]
        } else {
            let mut best_idx = active[0];
            let mut best_depth = self.tx_rings[best_idx].tx_depth();
            for &idx in &active[1..n] {
                let d = self.tx_rings[idx].tx_depth();
                if d < best_depth {
                    best_depth = d;
                    best_idx = idx;
                }
            }
            best_idx
        };
        self.tx_rings[chosen].send(generation, data)
    }
    pub fn total_tx_depth(&self) -> usize {
        self.tx_rings.iter().map(|r| r.tx_depth()).sum()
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
        for st in &self.statuses {
            let s = st.lock().unwrap_or_else(|e| e.into_inner());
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
            out.rejected_peer_ip += s.rejected_peer_ip;
            out.protocol_errors += s.protocol_errors;
            out.local_io_drops += s.local_io_drops;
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
