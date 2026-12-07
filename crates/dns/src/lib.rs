//! A bounded forwarding resolver for explicitly configured tunnel/LAN clients.
//! There is no cache, recursive DNS algorithm, public default upstream, or
//! process-wide resolver change. See README.md for the DNS and shutdown policy.
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd, RawFd},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
        Arc, Mutex, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(feature = "doh")]
mod doh;
mod wire;
#[cfg(feature = "doh")]
pub use doh::DohConfig;

/// Per-client DNS routing for a gateway serving ordinary LAN clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsView {
    Primary,
    Secondary,
    NoData,
    Refused,
}

pub trait DnsPolicy: Send + Sync {
    fn select(&self, client: IpAddr, name: &str, qtype: u16) -> DnsView;
    fn observe(
        &self,
        _client: IpAddr,
        _name: &str,
        _records: &[(Ipv4Addr, u32)],
    ) -> io::Result<()> {
        Ok(())
    }
}

fn local_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 5353))
}
fn trusted() -> Vec<String> {
    vec!["127.0.0.0/8".into(), "::1/128".into()]
}
fn slots() -> usize {
    64
}
fn timeout() -> u64 {
    2000
}
fn max_udp() -> u16 {
    4096
}
fn cache_ttl() -> u64 {
    60
}
const MAX_CACHE_ENTRIES: usize = 4096;
const STALE_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const STALE_REPLY_TTL: u32 = 15;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default = "local_listen")]
    pub listen: SocketAddr,
    /// Numeric address; resolving a hostname through this forwarder could recurse.
    pub upstream: SocketAddr,
    #[serde(skip)]
    pub mark: Option<u32>,
    #[serde(default)]
    #[cfg(feature = "doh")]
    pub doh: Option<DohConfig>,
    #[serde(default = "trusted")]
    pub trusted_clients: Vec<String>,
    #[serde(default)]
    pub source_ip: Option<IpAddr>,
    /// Linux outgoing network device. The OS must grant permission for the bind.
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default = "slots")]
    pub max_in_flight: usize,
    #[serde(default = "timeout")]
    pub timeout_ms: u64,
    #[serde(default = "max_udp")]
    pub max_udp_payload: u16,
    #[serde(default = "cache_ttl")]
    pub cache_ttl_secs: u64,
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
impl DnsConfig {
    pub fn check_upstream(&self) -> io::Result<()> {
        self.validate()?;
        #[cfg(feature = "doh")]
        if let Some(cfg) = &self.doh { doh::Client::new(cfg)?; }
        Ok(())
    }
    pub fn validate(&self) -> io::Result<()> {
        let peer = self.upstream.ip();
        if self.upstream.port() == 0
            || peer.is_unspecified()
            || peer.is_multicast()
            || peer == IpAddr::V4(Ipv4Addr::BROADCAST)
            || self.listen.ip().is_multicast()
            || self.listen == self.upstream
            || (self.listen.ip().is_unspecified()
                && peer.is_loopback()
                && self.listen.port() == self.upstream.port())
        {
            return Err(invalid("invalid upstream/listener or resolver loop"));
        }
        if self.source_ip.is_some_and(|s| {
            s.is_ipv4() != peer.is_ipv4()
                || s.is_multicast()
                || s == IpAddr::V4(Ipv4Addr::BROADCAST)
        }) {
            return Err(invalid("DNS source address must match the upstream family"));
        }
        if self.interface.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() >= libc::IFNAMSIZ
                || s.bytes()
                    .any(|b| b == 0 || b == b'/' || b.is_ascii_whitespace())
        }) {
            return Err(invalid("invalid DNS interface name"));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if self.interface.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interface binding unavailable on this platform",
            ));
        }
        if !(1..=256).contains(&self.max_in_flight)
            || !(50..=5000).contains(&self.timeout_ms)
            || !(512..=65507).contains(&self.max_udp_payload)
            || self.cache_ttl_secs > 3600
        {
            return Err(invalid(
                "DNS bounds: 1..256 jobs, 50..5000 ms, UDP 512..65507 bytes, cache 0..3600 s",
            ));
        }
        self.prefixes()?;
        Ok(())
    }
    fn prefixes(&self) -> io::Result<Vec<IpNet>> {
        if self.trusted_clients.is_empty() || self.trusted_clients.len() > 64 {
            return Err(invalid("expected 1..64 trusted client CIDRs"));
        }
        self.trusted_clients
            .iter()
            .map(|v| {
                v.parse()
                    .map_err(|_| invalid("invalid trusted client CIDR"))
            })
            .collect()
    }
}

struct CacheEntry {
    reply: Vec<u8>,
    inserted: Instant,
    expires: Instant,
}

struct State {
    config: DnsConfig,
    #[cfg(feature = "doh")]
    doh: Option<doh::Client>,
    trusted: Vec<IpNet>,
    stop: Arc<AtomicBool>,
    secondary: Option<Box<State>>,
    policy: Option<Arc<dyn DnsPolicy>>,
    cache: RwLock<HashMap<(Vec<u8>, u16, u16), CacheEntry>>,
    jobs: AtomicUsize,
}
impl State {
    fn new(config: &DnsConfig, stop: Arc<AtomicBool>) -> io::Result<Self> {
        config.validate()?;
        Ok(Self {
            config: config.clone(),
            #[cfg(feature = "doh")]
            doh: config.doh.as_ref().map(doh::Client::new).transpose()?,
            trusted: config.prefixes()?,
            stop,
            secondary: None,
            policy: None,
            cache: RwLock::new(HashMap::new()),
            jobs: AtomicUsize::new(0),
        })
    }
    fn cache_get(&self, key: &(Vec<u8>, u16, u16), client_id: [u8; 2]) -> Option<Vec<u8>> {
        if self.config.cache_ttl_secs == 0 {
            return None;
        }
        let now = Instant::now();
        let guard = self.cache.read().ok()?;
        let entry = guard.get(key)?;
        if now >= entry.expires {
            return None;
        }
        let elapsed = now.saturating_duration_since(entry.inserted).as_secs().min(u32::MAX as u64) as u32;
        let mut reply = entry.reply.clone();
        reply[..2].copy_from_slice(&client_id);
        if elapsed > 0 {
            wire::decrement_ttls(&mut reply, elapsed);
        }
        Some(reply)
    }
    fn cache_get_stale(&self, key: &(Vec<u8>, u16, u16), client_id: [u8; 2]) -> Option<Vec<u8>> {
        if self.config.cache_ttl_secs == 0 {
            return None;
        }
        let now = Instant::now();
        let guard = self.cache.read().ok()?;
        let entry = guard.get(key)?;
        if now.saturating_duration_since(entry.inserted) > STALE_MAX_AGE {
            return None;
        }
        let mut reply = entry.reply.clone();
        reply[..2].copy_from_slice(&client_id);
        wire::clamp_ttls(&mut reply, STALE_REPLY_TTL);
        Some(reply)
    }
    fn cache_put(&self, key: (Vec<u8>, u16, u16), reply: &[u8]) {
        let cap = self.config.cache_ttl_secs;
        if cap == 0 {
            return;
        }
        let wire_ttl = match wire::cache_action(reply) {
            wire::CacheAction::KeepStale => return,
            wire::CacheAction::Evict => {
                if let Ok(mut guard) = self.cache.write() {
                    guard.remove(&key);
                }
                return;
            }
            wire::CacheAction::Store(ttl) => ttl,
        };
        let ttl = u64::from(wire_ttl).min(cap);
        if ttl == 0 {
            return;
        }
        let now = Instant::now();
        if let Ok(mut guard) = self.cache.write() {
            if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&key) {
                guard.retain(|_, v| now.saturating_duration_since(v.inserted) <= STALE_MAX_AGE);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    if let Some(oldest) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.inserted)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&oldest);
                    }
                }
            }
            guard.insert(
                key,
                CacheEntry {
                    reply: reply.to_vec(),
                    inserted: now,
                    expires: now + Duration::from_secs(ttl),
                },
            );
        }
    }
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms)
    }
    fn allowed(&self, addr: IpAddr) -> bool {
        let canonical = match addr {
            IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(addr),
            _ => addr,
        };
        self.trusted.iter().any(|n| n.contains(&canonical))
    }
    fn alive(&self, end: Instant) -> io::Result<()> {
        if self.stop.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "DNS closed"));
        }
        if Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS transaction deadline",
            ));
        }
        Ok(())
    }
    fn wait(&self, fd: RawFd, events: i16, end: Instant) -> io::Result<()> {
        loop {
            self.alive(end)?;
            let wait = end
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50));
            let mut p = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            // poll only borrows a stack descriptor for the duration of the call.
            let n = unsafe { libc::poll(&mut p, 1, wait.as_millis().max(1) as i32) };
            if n > 0 {
                return Ok(());
            }
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
    fn outbound(&self, kind: Type, proto: Protocol) -> io::Result<Socket> {
        let peer = self.config.upstream;
        let sock = Socket::new(Domain::for_address(peer), kind, Some(proto))?;
        #[cfg(target_os = "linux")]
        if let Some(mark) = self.config.mark {
            sock.set_mark(mark)?;
        }
        if let Some(dev) = &self.config.interface {
            bind_interface(&sock, dev, peer.is_ipv4())?;
        }
        let ip = self.config.source_ip.unwrap_or(if peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        });
        sock.bind(&SocketAddr::new(ip, 0).into())?;
        sock.set_nonblocking(true)?;
        Ok(sock)
    }
}

fn read_exact(s: &mut TcpStream, buf: &mut [u8], state: &State, end: Instant) -> io::Result<bool> {
    let mut offset = 0;
    while offset < buf.len() {
        state.alive(end)?;
        match s.read(&mut buf[offset..]) {
            Ok(0) if offset == 0 => return Ok(false),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short DNS TCP frame",
                ))
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                state.wait(s.as_raw_fd(), libc::POLLIN, end)?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}
fn read_frame(s: &mut TcpStream, state: &State, end: Instant) -> io::Result<Option<Vec<u8>>> {
    let mut n = [0; 2];
    if !read_exact(s, &mut n, state, end)? {
        return Ok(None);
    }
    let len = u16::from_be_bytes(n) as usize;
    if len < 12 {
        return Err(invalid("DNS TCP frame shorter than a header"));
    }
    let mut b = vec![0; len];
    if !read_exact(s, &mut b, state, end)? {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "missing DNS message",
        ));
    }
    Ok(Some(b))
}
fn write_frame(s: &mut TcpStream, b: &[u8], state: &State, end: Instant) -> io::Result<()> {
    let len = u16::try_from(b.len())
        .map_err(|_| invalid("DNS message exceeds TCP length"))?
        .to_be_bytes();
    for mut part in [&len[..], b] {
        while !part.is_empty() {
            state.alive(end)?;
            match s.write(part) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "DNS frame write")),
                Ok(n) => part = &part[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    state.wait(s.as_raw_fd(), libc::POLLOUT, end)?
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}
fn connect_upstream(s: &State, end: Instant) -> io::Result<TcpStream> {
    s.alive(end)?;
    let sock = s.outbound(Type::STREAM, Protocol::TCP)?;
    match sock.connect(&s.config.upstream.into()) {
        Ok(()) => {}
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock
                || e.raw_os_error() == Some(libc::EINPROGRESS) =>
        {
            s.wait(sock.as_raw_fd(), libc::POLLOUT, end)?;
            if let Some(e) = sock.take_error()? {
                return Err(e);
            }
        }
        Err(e) => return Err(e),
    }
    Ok(sock.into())
}
fn query_tcp(
    req: &[u8],
    id: u16,
    q: &wire::Question,
    s: &State,
    end: Instant,
) -> io::Result<Vec<u8>> {
    let mut stream = connect_upstream(s, end)?;
    write_frame(&mut stream, req, s, end)?;
    let response = read_frame(&mut stream, s, end)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "upstream closed before response",
        )
    })?;
    if wire::answer(&response, id, q)? {
        return Err(invalid("upstream truncated a TCP answer"));
    }
    Ok(response)
}
fn query_udp(
    req: &[u8],
    id: u16,
    q: &wire::Question,
    s: &State,
    end: Instant,
) -> io::Result<(Vec<u8>, bool)> {
    let fd = s.outbound(Type::DGRAM, Protocol::UDP)?;
    fd.connect(&s.config.upstream.into())?;
    let sock: UdpSocket = fd.into();
    loop {
        s.alive(end)?;
        match sock.send(req) {
            Ok(n) if n == req.len() => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short DNS UDP send",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                s.wait(sock.as_raw_fd(), libc::POLLOUT, end)?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let mut buf = vec![0; 65535];
    let mut rejected = 0;
    loop {
        s.alive(end)?;
        match sock.recv(&mut buf) {
            Ok(n) => match wire::answer(&buf[..n], id, q) {
                Ok(tc) => {
                    buf.truncate(n);
                    return Ok((buf, tc));
                }
                Err(_) if rejected < 8 => rejected += 1,
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                s.wait(sock.as_raw_fd(), libc::POLLIN, end)?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
fn resolve(req: Vec<u8>, tcp: bool, s: &State, end: Instant, addr: IpAddr) -> Vec<u8> {
    let parsed = match wire::query(&req, s.config.max_udp_payload) {
        Ok(q) => q,
        Err(rc) => return wire::local_reply(&req, None, u16::from(rc), false),
    };
    let Some(policy) = &s.policy else {
        return resolve_parsed(req, tcp, s, end, &parsed);
    };
    let Some(hostname) = parsed.question.hostname() else {
        return wire::local_reply(&req, Some(&parsed), 5, false);
    };
    let state = match policy.select(addr, &hostname, parsed.question.kind()) {
        DnsView::Primary => s,
        DnsView::Secondary => match &s.secondary {
            Some(v) => v,
            None => return wire::local_reply(&req, Some(&parsed), 2, false),
        },
        DnsView::NoData => return wire::local_reply(&req, Some(&parsed), 0, false),
        DnsView::Refused => return wire::local_reply(&req, Some(&parsed), 5, false),
    };
    let reply = resolve_parsed(req, tcp, state, end, &parsed);
    let observed = wire::reachable_a(&reply).and_then(|records| {
        if records.is_empty() {
            Ok(())
        } else {
            policy.observe(addr, &hostname, &records)
        }
    });
    if observed.is_err() {
        return wire::local_reply(&reply, Some(&parsed), 2, false);
    }
    reply
}

fn resolve_parsed(
    mut req: Vec<u8>,
    tcp: bool,
    s: &State,
    end: Instant,
    parsed: &wire::Query,
) -> Vec<u8> {
    let client = [req[0], req[1]];
    let key = parsed.question.cache_key();
    if let Some(cached) = s.cache_get(&key, client) {
        if !tcp && cached.len() > parsed.udp_limit {
            return wire::local_reply(&req, Some(parsed), wire::rcode(&cached), true);
        }
        return cached;
    }
    let mut random = [0; 2];
    if getrandom::getrandom(&mut random).is_err() {
        return wire::local_reply(&req, Some(parsed), 2, false);
    }
    req[..2].copy_from_slice(&random);
    let id = u16::from_be_bytes(random);
    #[cfg(feature = "doh")]
    let https = s
        .doh
        .as_ref()
        .map(|client| client.query(&req, id, &parsed.question, s, end));
    #[cfg(not(feature = "doh"))]
    let https: Option<io::Result<Vec<u8>>> = None;
    let (result, short) = if let Some(answer) = https {
        (answer, None)
    } else if tcp || req.len() > usize::from(s.config.max_udp_payload) {
        (query_tcp(&req, id, &parsed.question, s, end), None)
    } else {
        match query_udp(&req, id, &parsed.question, s, end) {
            Ok((b, false)) => (Ok(b), None),
            Ok((b, true)) => (
                query_tcp(&req, id, &parsed.question, s, end),
                Some(wire::rcode(&b)),
            ),
            Err(e) => (Err(e), None),
        }
    };
    req[..2].copy_from_slice(&client);
    match result {
        Ok(b) if !tcp && b.len() > parsed.udp_limit => {
            s.cache_put(key, &b);
            wire::local_reply(&req, Some(parsed), wire::rcode(&b), true)
        }
        Ok(mut b) => {
            s.cache_put(key, &b);
            b[..2].copy_from_slice(&client);
            b
        }
        Err(_) if !tcp && short.is_some() => {
            wire::local_reply(&req, Some(parsed), short.unwrap_or(0), true)
        }
        Err(_) => {
            if let Some(stale) = s.cache_get_stale(&key, client) {
                if !tcp && stale.len() > parsed.udp_limit {
                    wire::local_reply(&req, Some(parsed), wire::rcode(&stale), true)
                } else {
                    stale
                }
            } else {
                wire::local_reply(&req, Some(parsed), 2, false)
            }
        }
    }
}

enum Client {
    Udp(Vec<u8>, SocketAddr, Arc<UdpSocket>),
    Tcp(TcpStream, SocketAddr),
}
struct Job {
    client: Client,
    accepted: Instant,
}
fn handle(job: Job, s: &State) {
    let timeout = s.timeout();
    let end = job.accepted + timeout;
    match job.client {
        Client::Udp(b, addr, sock) => {
            let response = resolve(b, false, s, end, addr.ip());
            if !s.stop.load(Ordering::Acquire) {
                let _ = sock.send_to(&response, addr);
            }
        }
        Client::Tcp(mut sock, addr) => {
            // Each client can pipeline multiple queries. Its connections,
            // time, messages and memory are bounded independently of peer behavior.
            let connection_end = job.accepted + timeout * 4;
            let mut deadline = end;
            for _ in 0..16 {
                let Ok(Some(b)) = read_frame(&mut sock, s, deadline) else {
                    break;
                };
                let response = resolve(b, true, s, deadline, addr.ip());
                // A timed-out upstream query still gets a short bounded SERVFAIL write.
                let send_end =
                    connection_end.min(Instant::now() + timeout.min(Duration::from_millis(200)));
                if write_frame(&mut sock, &response, s, send_end).is_err() {
                    break;
                }
                deadline = connection_end.min(Instant::now() + timeout);
            }
        }
    }
}

fn enqueue(s: &State, tx: &SyncSender<Job>, client: Client) {
    if s.jobs.load(Ordering::Acquire) >= s.config.max_in_flight {
        return;
    }
    s.jobs.fetch_add(1, Ordering::AcqRel);
    if tx
        .try_send(Job {
            client,
            accepted: Instant::now(),
        })
        .is_err()
    {
        s.jobs.fetch_sub(1, Ordering::AcqRel);
    }
}

fn dispatch(
    s: Arc<State>,
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    tx: SyncSender<Job>,
) -> io::Result<()> {
    let mut scratch = vec![0; 65535];
    while !s.stop.load(Ordering::Acquire) {
        let mut fds = [
            libc::pollfd {
                fd: udp.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: tcp.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if fds[0].revents & libc::POLLIN != 0 {
            match udp.recv_from(&mut scratch) {
                Ok((n, addr))
                    if n >= 12
                        && scratch[2] & 0x80 == 0
                        && s.allowed(addr.ip())
                        && s.jobs.load(Ordering::Acquire) < s.config.max_in_flight =>
                {
                    enqueue(
                        &s,
                        &tx,
                        Client::Udp(scratch[..n].to_vec(), addr, udp.clone()),
                    )
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionReset
                    ) => {}
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                    ) =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
        if fds[1].revents & libc::POLLIN != 0 {
            match tcp.accept() {
                Ok((sock, addr)) if s.allowed(addr.ip()) => {
                    if sock.set_nonblocking(true).is_ok() {
                        enqueue(&s, &tx, Client::Tcp(sock, addr));
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::TimedOut
                    ) || matches!(
                        e.raw_os_error(),
                        Some(
                            libc::EPROTO
                                | libc::EHOSTUNREACH
                                | libc::ENETUNREACH
                                | libc::ENOPROTOOPT
                                | libc::EPERM
                        )
                    ) => {}
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                    ) =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

pub struct DnsForwarder {
    addr: SocketAddr,
    state: Arc<State>,
    dispatcher: Option<JoinHandle<io::Result<()>>>,
    workers: Vec<JoinHandle<()>>,
}
impl DnsForwarder {
    pub fn start(cfg: &DnsConfig) -> io::Result<Self> {
        Self::start_inner(cfg, None, None)
    }
    pub fn start_with_policy(
        cfg: &DnsConfig,
        secondary: Option<&DnsConfig>,
        policy: Arc<dyn DnsPolicy>,
    ) -> io::Result<Self> {
        Self::start_inner(cfg, secondary, Some(policy))
    }
    fn start_inner(
        cfg: &DnsConfig,
        secondary: Option<&DnsConfig>,
        policy: Option<Arc<dyn DnsPolicy>>,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut state = State::new(cfg, stop.clone())?;
        state.policy = policy;
        if let Some(secondary) = secondary {
            let mut alt = cfg.clone();
            alt.upstream = secondary.upstream;
            alt.mark = secondary.mark;
            #[cfg(feature = "doh")]
            {
                alt.doh = secondary.doh.clone();
            }
            alt.interface = secondary.interface.clone();
            alt.source_ip = secondary.source_ip;
            alt.cache_ttl_secs = secondary.cache_ttl_secs;
            state.secondary = Some(Box::new(State::new(&alt, stop)?));
        }
        let udp = Arc::new(UdpSocket::bind(cfg.listen)?);
        let addr = udp.local_addr()?;
        if addr == cfg.upstream {
            return Err(invalid("DNS listening socket equals upstream"));
        }
        let tcp = TcpListener::bind(addr)?;
        udp.set_nonblocking(true)?;
        tcp.set_nonblocking(true)?;
        let state = Arc::new(state);
        for view in std::iter::once(state.as_ref()).chain(state.secondary.as_deref()) {
            if addr == view.config.upstream {
                return Err(invalid("DNS listening socket equals upstream"));
            }
            if view.config.source_ip.is_some() || view.config.interface.is_some() {
                drop(view.outbound(Type::DGRAM, Protocol::UDP)?);
                drop(view.outbound(Type::STREAM, Protocol::TCP)?);
            }
        }
        let (tx, rx) = mpsc::sync_channel::<Job>(cfg.max_in_flight);
        let rx = Arc::new(Mutex::new(rx));
        let mut service = Self {
            addr,
            state: state.clone(),
            dispatcher: None,
            workers: Vec::new(),
        };
        let result = (|| {
            for _ in 0..cfg.max_in_flight {
                let s = state.clone();
                let queue = rx.clone();
                service.workers.push(
                    thread::Builder::new()
                        .name("perekat-dns-worker".into())
                        .stack_size(256 * 1024)
                        .spawn(move || loop {
                            let job = match queue.lock() {
                                Ok(q) => q.recv(),
                                Err(_) => break,
                            };
                            let Ok(job) = job else { break };
                            if !s.stop.load(Ordering::Acquire) {
                                handle(job, &s);
                            }
                            s.jobs.fetch_sub(1, Ordering::AcqRel);
                        })?,
                );
            }
            service.dispatcher = Some(
                thread::Builder::new()
                    .name("perekat-dns-listener".into())
                    .spawn(move || dispatch(state, udp, tcp, tx))?,
            );
            Ok::<(), io::Error>(())
        })();
        result?;
        Ok(service)
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn close(&mut self) -> io::Result<()> {
        self.state.stop.store(true, Ordering::Release);
        let mut result = Ok(());
        if let Some(h) = self.dispatcher.take() {
            result = h
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("DNS listener panicked")))
        }
        for h in self.workers.drain(..) {
            if h.join().is_err() {
                result = Err(io::Error::other("DNS worker panicked"));
            }
        }
        result
    }
}
impl Drop for DnsForwarder {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Resolves an IPv4 SOCKS domain on an explicit egress. Uses the same checked
/// upstream transaction, including TCP retry on truncation, as the LAN forwarder.
pub struct Ipv4Resolver(State);
impl Ipv4Resolver {
    pub fn new(config: &DnsConfig) -> io::Result<Self> {
        Ok(Self(State::new(config, Arc::new(AtomicBool::new(false)))?))
    }
    pub fn lookup(&self, hostname: &str) -> io::Result<Vec<(Ipv4Addr, u32)>> {
        let req = wire::ipv4_query(hostname)?;
        let parsed = wire::query(&req, self.0.config.max_udp_payload)
            .map_err(|_| invalid("invalid name query"))?;
        let deadline = Instant::now() + self.0.timeout();
        let reply = resolve_parsed(req, false, &self.0, deadline, &parsed);
        // Large recursive answers can exceed the client's UDP limit even after
        // a successful upstream TCP retry. Explicitly request the full frame.
        let reply = if reply[2] & 2 != 0 {
            resolve_parsed(
                wire::ipv4_query(hostname)?,
                true,
                &self.0,
                Instant::now() + self.0.timeout(),
                &parsed,
            )
        } else {
            reply
        };
        let records = wire::reachable_a(&reply)?;
        if records.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS returned no reachable A record",
            ));
        }
        Ok(records)
    }
}

/// Pin a new outbound DNS or proxy socket before connect/send. No fallback.
pub fn bind_interface(socket: &Socket, device: &str, ipv4: bool) -> io::Result<()> {
    if device.is_empty()
        || device.len() >= libc::IFNAMSIZ
        || device
            .bytes()
            .any(|b| b == 0 || b == b'/' || b.is_ascii_whitespace())
    {
        return Err(invalid("invalid network interface"));
    }
    #[cfg(target_os = "linux")]
    {
        let _ = ipv4;
        socket.bind_device(Some(device.as_bytes()))
    }
    #[cfg(target_os = "macos")]
    {
        use std::{ffi::CString, num::NonZeroU32};
        let name = CString::new(device).map_err(|_| invalid("invalid interface"))?;
        let index = NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
            .ok_or_else(io::Error::last_os_error)?;
        if ipv4 {
            socket.bind_device_by_index_v4(Some(index))
        } else {
            socket.bind_device_by_index_v6(Some(index))
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (socket, ipv4);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface binding unavailable",
        ))
    }
}
