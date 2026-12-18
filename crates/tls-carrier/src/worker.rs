use crate::{
    firefox_tls::FirefoxClient, AcceptQueue, Config, Mode, PeerRingEndpoint, PoolCoord, RingFrame,
    Status, Tls,
};
use rustls::{
    pki_types::CertificateDer, ClientConnection, Connection, ProtocolVersion, ServerConnection,
};

enum SessionConn {
    Rustls(Box<Connection>),
    Firefox(Box<FirefoxClient>),
}

impl SessionConn {
    fn set_buffer_limit(&mut self, limit: Option<usize>) {
        match self {
            Self::Rustls(c) => c.set_buffer_limit(limit),
            Self::Firefox(c) => c.set_buffer_limit(limit),
        }
    }
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Rustls(c) => c.is_handshaking(),
            Self::Firefox(c) => c.is_handshaking(),
        }
    }
    fn wants_read(&self) -> bool {
        match self {
            Self::Rustls(c) => c.wants_read(),
            Self::Firefox(c) => c.wants_read(),
        }
    }
    fn wants_write(&self) -> bool {
        match self {
            Self::Rustls(c) => c.wants_write(),
            Self::Firefox(c) => c.wants_write(),
        }
    }
    fn read_tls(&mut self, rd: &mut impl Read) -> io::Result<usize> {
        match self {
            Self::Rustls(c) => c.read_tls(rd),
            Self::Firefox(c) => c.read_tls(rd),
        }
    }
    fn write_tls(&mut self, wr: &mut impl Write) -> io::Result<usize> {
        match self {
            Self::Rustls(c) => c.write_tls(wr),
            Self::Firefox(c) => c.write_tls(wr),
        }
    }
    fn process_new_packets(&mut self) -> io::Result<()> {
        match self {
            Self::Rustls(c) => c
                .process_new_packets()
                .map(|_| ())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Self::Firefox(c) => c.process_new_packets(),
        }
    }
    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Rustls(c) => c.reader().read(buf),
            Self::Firefox(c) => c.read_plaintext(buf),
        }
    }
    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Rustls(c) => c.writer().write_all(buf),
            Self::Firefox(c) => c.write_plaintext(buf),
        }
    }
    fn send_close_notify(&mut self) {
        match self {
            Self::Rustls(c) => c.send_close_notify(),
            Self::Firefox(c) => c.send_close_notify(),
        }
    }
    fn protocol_version(&self) -> Option<ProtocolVersion> {
        match self {
            Self::Rustls(c) => c.protocol_version(),
            Self::Firefox(c) => c.protocol_version(),
        }
    }
    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Rustls(c) => c.alpn_protocol(),
            Self::Firefox(c) => c.alpn_protocol(),
        }
    }
    fn peer_certificates(&self) -> Option<&[CertificateDer<'_>]> {
        match self {
            Self::Rustls(c) => c.peer_certificates(),
            Self::Firefox(c) => c.peer_certificates(),
        }
    }
}
use socket2::Socket;
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, RawFd},
        unix::net::UnixStream,
    },
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const CONNECT: Duration = Duration::from_secs(3);
const RECOVERY_SPACING: Duration = Duration::from_millis(200);
fn recovery_timeout(rtt: Duration) -> Duration {
    // At least one round trip plus scheduling and jitter allowance. Preserve
    // the ordinary timeout when there is no useful previous measurement.
    if rtt.is_zero() {
        return CONNECT;
    }
    (rtt + rtt / 4 + Duration::from_millis(20)).clamp(Duration::from_millis(150), CONNECT)
}
const HEDGE_AFTER: Duration = Duration::from_millis(250);
const HANDSHAKE: Duration = Duration::from_secs(5);
const STALL: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(90);
// The native engine probes mapped carriers every 100 ms, with a 3 s route-
// health window. Allow more than two windows of receive silence.
const LISTEN_RX_IDLE: Duration = Duration::from_secs(8);
const FIRST_RETRY: Duration = Duration::from_millis(100);
const MAX_RETRY: Duration = Duration::from_secs(2);
const BATCH: usize = 32;
const TLS_FRAGMENT: usize = 16 * 1024;
// Keep transient WAN send pressure in the bounded bridge. Persistent
// pressure still uses the existing drop accounting and stall timeout.
const LOCAL_READ_GRACE: Duration = Duration::from_millis(25);

#[derive(Clone, Copy)]
struct PendingWrite {
    bytes: usize,
    records: usize,
    since: Instant,
}

#[derive(Clone, Copy, PartialEq)]
enum End {
    Park,
    Stopped,
    Io,
    Auth,
    Protocol,
    ReceiveIdle,
}
type Result<T> = std::result::Result<T, End>;
fn blocked(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn transient_accept(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::TimedOut
    ) || matches!(
        e.raw_os_error(),
        Some(
            libc::EPROTO | libc::EHOSTUNREACH | libc::ENETUNREACH | libc::ENOPROTOOPT | libc::EPERM
        )
    )
}

fn resource_exhausted(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

#[cfg(target_os = "linux")]
fn enable_quickack(tcp: &TcpStream) {
    const TCP_QUICKACK: libc::c_int = 12;
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_QUICKACK,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(target_os = "linux")]
fn tune_wan_tcp(tcp: &TcpStream) {
    const TCP_CONGESTION: libc::c_int = 13;
    const TCP_NOTSENT_LOWAT: libc::c_int = 25;
    let raw = tcp.as_raw_fd();
    let sock = socket2::SockRef::from(tcp);
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    let lowat: libc::c_int = 65536;
    unsafe {
        libc::setsockopt(
            raw,
            libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&lowat as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let bbr = b"bbr";
        libc::setsockopt(
            raw,
            libc::IPPROTO_TCP,
            TCP_CONGESTION,
            bbr.as_ptr().cast(),
            bbr.len() as libc::socklen_t,
        );
    }
    enable_quickack(tcp);
}

struct Worker {
    cfg: Config,
    previous_rtt: Duration,
    tls: Tls,
    expected_alpns: Vec<Vec<u8>>,
    ring: PeerRingEndpoint,
    wake: UnixStream,
    status: Arc<Mutex<Status>>,
    link: Arc<AtomicU64>,
    pool: Option<(usize, Arc<PoolCoord>, Option<Arc<AcceptQueue>>)>,
    ring_rx: Vec<RingFrame>,
    ring_staged: VecDeque<RingFrame>,
}

pub(super) fn accept_loop(
    listener: TcpListener,
    peer_ip: Option<IpAddr>,
    wake: UnixStream,
    queue: Arc<AcceptQueue>,
    status: Arc<Mutex<Status>>,
) {
    loop {
        let mut fds = [
            libc::pollfd {
                fd: wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 60_000) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[0].revents != 0 {
            break;
        }
        if fds[1].revents == 0 {
            continue;
        }
        loop {
            match listener.accept() {
                Ok((s, a)) => {
                    if peer_ip.is_some_and(|ip| ip != a.ip()) {
                        status
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .rejected_peer_ip += 1;
                        continue;
                    }
                    if s.set_nonblocking(true).is_ok() {
                        queue.push(s);
                    }
                }
                Err(e) if blocked(&e) => break,
                Err(e) if transient_accept(&e) => continue,
                Err(e) if resource_exhausted(&e) => {
                    let _ = unsafe { libc::poll(fds.as_mut_ptr(), 1, 20) };
                    break;
                }
                Err(_) => return,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    cfg: Config,
    tls: Tls,
    expected_alpns: Vec<Vec<u8>>,
    ring: PeerRingEndpoint,
    wake: UnixStream,
    status: Arc<Mutex<Status>>,
    link: Arc<AtomicU64>,
    listener: Option<TcpListener>,
    mut initial: Option<Socket>,
    pool: Option<(usize, Arc<PoolCoord>, Option<Arc<AcceptQueue>>)>,
) {
    let is_client = matches!(cfg.mode, Mode::Dial { .. });
    let mut w = Worker {
        previous_rtt: Duration::ZERO,
        ring_rx: Vec::with_capacity(64),
        ring_staged: VecDeque::with_capacity(64),
        cfg,
        tls,
        expected_alpns,
        ring,
        wake,
        status,
        link,
        pool,
    };
    let mut backoff = FIRST_RETRY;
    loop {
        if let Some((idx, pool, _)) = &w.pool {
            if pool
                .adaptive
                .as_ref()
                .is_some_and(|a| *idx >= a.enabled.load(Ordering::Acquire))
            {
                if w.delay(Duration::from_millis(100)).is_err() {
                    break;
                }
                continue;
            }
        }
        let attempt_started = Instant::now();
        let tcp = if let Some(l) = &listener {
            w.accept(l)
        } else if let Some((_, _, Some(queue))) = &w.pool {
            let q = queue.clone();
            w.accept_pooled(&q)
        } else {
            w.stat(|s| s.connect_attempts += 1);
            w.dial(initial.take())
        };
        let before = w.link.load(Ordering::Acquire) >> 1;
        let reason = match tcp {
            Ok(stream) => w.session(stream),
            Err(e) => e,
        };
        let generation = w.link.load(Ordering::Acquire) >> 1;
        w.link.store(generation << 1, Ordering::Release);
        if let Some((idx, ref coord, _)) = w.pool {
            coord.mark_offline(idx);
        }
        w.drop_staged();
        if let Some(us) = w
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .socket
            .rtt_us
        {
            w.previous_rtt = Duration::from_micros(u64::from(us));
        }
        w.stat(|s| {
            s.online = false;
            s.socket.rtt_us = None;
            s.socket.unacked = None;
            s.socket.not_sent_bytes = None;
            s.socket.deferred = false;
            s.socket.ack_wait_ms = None;
            s.wan_local = None;
            s.wan_peer = None;
            s.negotiated_alpn = None;
            match reason {
                End::Auth => s.auth_failures += 1,
                End::Io => s.io_disconnects += 1,
                End::ReceiveIdle => {
                    s.io_disconnects += 1;
                    s.rx_idle_disconnects += 1;
                }
                End::Protocol => s.protocol_errors += 1,
                End::Stopped | End::Park => {}
            }
        });
        if reason == End::Stopped {
            break;
        }
        if reason == End::Park {
            backoff = FIRST_RETRY;
            continue;
        }
        if is_client {
            if before != generation {
                backoff = FIRST_RETRY;
            }
            let fast = w.recovery_dial() && reason == End::Io;
            let pause = if fast {
                RECOVERY_SPACING
                    .saturating_sub(attempt_started.elapsed())
                    .max(Duration::from_millis(50))
            } else {
                backoff
            };
            if w.delay(pause).is_err() {
                break;
            }
            backoff = if fast {
                FIRST_RETRY
            } else {
                (backoff * 2).min(MAX_RETRY)
            };
        }
    }
}
impl Worker {
    fn recovery_dial(&self) -> bool {
        self.link.load(Ordering::Acquire) >> 1 != 0
            && self
                .pool
                .as_ref()
                .is_some_and(|(idx, pool, _)| *idx == 0 && pool.recovering.load(Ordering::Acquire))
    }

    fn drop_staged(&mut self) {
        let n = self.ring_staged.len();
        while let Some(f) = self.ring_staged.pop_front() {
            self.ring.recycle(f.data);
        }
        if n != 0 {
            self.stat(|s| s.dropped_offline += n as u64);
        }
    }
    fn stat(&self, f: impl FnOnce(&mut Status)) {
        f(&mut self.status.lock().unwrap_or_else(|p| p.into_inner()));
    }
    fn poll(
        &self,
        net: RawFd,
        events: i16,
        watch_local: bool,
        until: Instant,
    ) -> Result<(i16, bool)> {
        let ([ready, _], local) = self.poll_network([net, -1], events, watch_local, until)?;
        Ok((ready, local))
    }
    fn poll_network(
        &self,
        net: [RawFd; 2],
        events: i16,
        watch_local: bool,
        until: Instant,
    ) -> Result<([i16; 2], bool)> {
        let mut fds = [
            libc::pollfd {
                fd: self.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if watch_local {
                    self.ring.rx_fd().expect("eventfd ring bridge")
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: net[0],
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: net[1],
                events,
                revents: 0,
            },
        ];
        let timeout = until
            .saturating_duration_since(Instant::now())
            .as_nanos()
            .div_ceil(1_000_000)
            .min(i32::MAX as u128) as i32;
        let count = if net[1] < 0 { 3 } else { 4 };
        // The worker owns these descriptors and all count entries are initialized.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), count, timeout) };
        if n < 0 {
            return if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                Ok(([0, 0], false))
            } else {
                Err(End::Io)
            };
        }
        if fds[0].revents != 0 {
            return Err(End::Stopped);
        }
        if fds[1..].iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
            return Err(End::Io);
        }
        Ok(([fds[2].revents, fds[3].revents], fds[1].revents != 0))
    }
    fn discard(&mut self) -> bool {
        self.drop_staged();
        let n = self.ring.discard_except_generation(None);
        if n != 0 {
            self.stat(|s| s.dropped_offline += n as u64);
        }
        true
    }
    fn delay(&mut self, d: Duration) -> Result<()> {
        let end = Instant::now() + d;
        while Instant::now() < end {
            let (_, local) = self.poll(-1, 0, true, end)?;
            if local {
                self.discard();
            }
        }
        Ok(())
    }
    fn accept(&mut self, l: &TcpListener) -> Result<TcpStream> {
        loop {
            let (net, local) =
                self.poll(l.as_raw_fd(), libc::POLLIN, true, Instant::now() + IDLE)?;
            if local {
                self.discard();
            }
            if net == 0 {
                continue;
            }
            match l.accept() {
                Ok((s, a)) => {
                    if matches!(self.cfg.mode,Mode::Listen{peer_ip:Some(ip)} if ip!=a.ip()) {
                        self.stat(|s| s.rejected_peer_ip += 1);
                        continue;
                    }
                    s.set_nonblocking(true).map_err(|_| End::Io)?;
                    return Ok(s);
                }
                Err(e) if blocked(&e) || transient_accept(&e) => continue,
                Err(e) if resource_exhausted(&e) => {
                    self.delay(Duration::from_millis(20))?;
                    continue;
                }
                Err(_) => return Err(End::Io),
            }
        }
    }
    fn accept_pooled(&mut self, queue: &AcceptQueue) -> Result<TcpStream> {
        loop {
            if let Some(s) = queue.pop() {
                return Ok(s);
            }
            let (_net, local) = self.poll(
                queue.wake_raw_fd(),
                libc::POLLIN,
                true,
                Instant::now() + IDLE,
            )?;
            if local {
                self.discard();
            }
        }
    }
    fn dial(&mut self, first: Option<Socket>) -> Result<TcpStream> {
        let Mode::Dial { peer, .. } = self.cfg.mode else {
            return Err(End::Io);
        };
        let sock = match first {
            Some(s) => s,
            None => self.cfg.socket().map_err(|_| End::Io)?,
        };
        // Both in-progress and immediately connected sockets report POLLOUT.
        let start = |s: Socket| match s.connect(&peer.into()) {
            Ok(()) => Some(s),
            Err(e) if blocked(&e) || e.raw_os_error() == Some(libc::EINPROGRESS) => Some(s),
            Err(_) => None,
        };
        let now = Instant::now();
        // A single previously authenticated pool slot can sample reachability
        // during a bounded outage. Initial dials keep the normal deadline.
        let recovery = self.recovery_dial();
        let deadline = now
            + if recovery {
                recovery_timeout(self.previous_rtt)
            } else {
                CONNECT
            };
        let mut until = (now + HEDGE_AFTER).min(deadline);
        let mut sockets = [start(sock), None];
        while sockets.iter().any(Option::is_some) {
            let fds = sockets
                .each_ref()
                .map(|s| s.as_ref().map_or(-1, AsRawFd::as_raw_fd));
            let (events, local) = self.poll_network(fds, libc::POLLOUT, true, until)?;
            if local {
                self.discard();
            }
            // Prefer the original when both completed in the same poll. Returning
            // drops the other socket before session() creates any TLS state.
            for (i, event) in events.into_iter().enumerate() {
                if event == 0 {
                    continue;
                }
                let socket = sockets[i].take().expect("polled TCP dial");
                if !matches!(socket.take_error(), Ok(None)) {
                    continue;
                }
                let tcp: TcpStream = socket.into();
                if tcp.peer_addr().ok() == Some(peer) {
                    if i == 1 {
                        self.stat(|s| s.syn_hedge_wins += 1);
                    }
                    return Ok(tcp);
                }
            }
            let now = Instant::now();
            if now >= deadline {
                self.stat(|s| s.connect_timeouts += 1);
                break;
            }
            if now >= until && sockets[0].is_some() {
                until = deadline;
                self.stat(|s| s.slow_connects += 1);
                if self.cfg.syn_hedge && !recovery {
                    // Same interface and local IP. A failed backup must never
                    // cancel the primary or reset the three-second deadline.
                    if let Ok(backup) = self.cfg.socket() {
                        self.stat(|s| s.syn_hedges += 1);
                        sockets[1] = start(backup);
                    }
                }
            }
        }
        Err(End::Io)
    }
    fn session(&mut self, mut tcp: TcpStream) -> End {
        if !tcp
            .local_addr()
            .is_ok_and(|local| local.ip() == self.cfg.bind.ip())
        {
            return End::Io;
        }
        #[cfg(target_os = "linux")]
        if let Some(dev) = &self.cfg.interface {
            let socket = socket2::SockRef::from(&tcp);
            if !socket
                .device()
                .is_ok_and(|v| v.as_deref() == Some(dev.as_bytes()))
            {
                return End::Io;
            }
        }
        if tcp.set_nodelay(true).is_err() {
            return End::Io;
        }
        #[cfg(target_os = "linux")]
        tune_wan_tcp(&tcp);
        let conn = match &self.tls {
            Tls::Client(c, name) => ClientConnection::new(c.clone(), name.clone())
                .map(|c| SessionConn::Rustls(Box::new(Connection::Client(c))))
                .ok(),
            Tls::FirefoxClient(fc) => FirefoxClient::new(fc.clone())
                .map(|c| SessionConn::Firefox(Box::new(c)))
                .ok(),
            Tls::Server(s) => ServerConnection::new(s.clone())
                .map(|c| SessionConn::Rustls(Box::new(Connection::Server(c))))
                .ok(),
        };
        let Some(mut conn) = conn else {
            return End::Auth;
        };
        conn.set_buffer_limit(Some(4 * self.cfg.max_record + 65536));
        let mut tx = None;
        let result = self.drive(&mut conn, &mut tcp, &mut tx);
        if let Some(pending) = tx {
            self.stat(|s| s.tx_abandoned += pending.records as u64);
        }
        // A single nonblocking best effort. Dropping the stream also releases
        // partial frames and rustls ciphertext, even if the peer never reads.
        if tx.is_none() && !conn.is_handshaking() {
            conn.send_close_notify();
            let _ = conn.write_tls(&mut tcp);
        }
        let _ = tcp.shutdown(Shutdown::Both);
        result.err().unwrap_or(End::Io)
    }
    fn flush(
        &self,
        conn: &mut SessionConn,
        tcp: &mut TcpStream,
        tx: &mut Option<PendingWrite>,
    ) -> Result<()> {
        for _ in 0..8 {
            if !conn.wants_write() {
                break;
            }
            match conn.write_tls(tcp) {
                Ok(0) => return Err(End::Io),
                Ok(_) => {}
                Err(e) if blocked(&e) => break,
                Err(_) => return Err(End::Io),
            }
        }
        if !conn.wants_write() {
            if let Some(pending) = tx.take() {
                self.stat(|s| {
                    s.tx_records += pending.records as u64;
                    s.tx_bytes += pending.bytes as u64;
                    s.tx_batches += 1;
                    s.max_tx_batch = s.max_tx_batch.max(pending.records);
                });
            }
        }
        Ok(())
    }
    fn admit(&self, conn: &SessionConn) -> Result<()> {
        if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || !conn
                .alpn_protocol()
                .is_some_and(|got| self.expected_alpns.iter().any(|a| a.as_slice() == got))
        {
            return Err(End::Auth);
        }
        let leaf = conn
            .peer_certificates()
            .and_then(|v| v.first())
            .ok_or(End::Auth)?;
        if self.cfg.peer_cert_sha256.is_some_and(|pin| {
            ring::digest::digest(&ring::digest::SHA256, leaf.as_ref()).as_ref() != pin
        }) {
            return Err(End::Auth);
        }
        Ok(())
    }
    fn online(&self, tcp: &TcpStream, negotiated_alpn: Option<String>) -> Result<u64> {
        let old = self.link.load(Ordering::Acquire) >> 1;
        let local_gen = old
            .checked_add(1)
            .filter(|g| *g <= u64::MAX >> 1)
            .ok_or(End::Io)?;
        let local = tcp.local_addr().map_err(|_| End::Io)?;
        let peer = tcp.peer_addr().map_err(|_| End::Io)?;
        self.stat(|s| {
            s.generation = local_gen;
            s.online = true;
            s.wan_local = Some(local);
            s.wan_peer = Some(peer);
            let now = Instant::now();
            s.peer_since = Some(now);
            if let Some(at) = s.socket.stalled_at.take() {
                s.socket.last_recovery_ms = Some(now.duration_since(at).as_millis() as u64);
            }
            s.negotiated_alpn = negotiated_alpn;
        });
        self.link.store((local_gen << 1) | 1, Ordering::Release);
        let generation = if let Some((idx, coord, _)) = &self.pool {
            coord.mark_online(*idx)
        } else {
            local_gen
        };
        self.ring.notify_engine();
        Ok(generation)
    }

    #[cfg(target_os = "linux")]
    fn sample_tcp(
        &self,
        tcp: &TcpStream,
        watch: &mut crate::progress::Watch,
        now: Instant,
        last_rx: Instant,
        ecmp_retire_at: &mut Option<Instant>,
    ) -> Result<()> {
        let Some(sample) = crate::progress::Sample::read(tcp) else {
            *watch = Default::default();
            if let Some((idx, pool, _)) = &self.pool {
                pool.update_quality(*idx, 0, 0);
                if ecmp_retire_at.is_none() {
                    pool.resume(*idx);
                }
            }
            self.stat(|s| {
                s.socket.rtt_us = None;
                s.socket.retrans_per_mille = None;
                s.socket.unacked = None;
                s.socket.not_sent_bytes = None;
                s.socket.deferred = false;
                s.socket.ack_wait_ms = None;
            });
            return Ok(());
        };
        let obs = watch.observe(now, sample);
        if let Some((idx, pool, _)) = &self.pool {
            pool.update_quality(*idx, obs.retrans_per_mille, obs.score_us);
            if ecmp_retire_at.is_none()
                && obs.ecmp_degraded
                && pool.reserve_ecmp_rotation(*idx, now)
            {
                *ecmp_retire_at = Some(now + Duration::from_millis(500));
            }
        }
        let deferred = self.pool.as_ref().is_some_and(|(idx, pool, _)| {
            if obs.advanced {
                pool.acknowledged(*idx, now);
            }
            if ecmp_retire_at.is_some() {
                return true;
            }
            if let Some(since) = obs.delayed_since {
                pool.defer_if_alternate(*idx, since, now, obs.stalled)
            } else {
                pool.resume(*idx);
                false
            }
        });
        let outage = !deferred
            && obs.stalled
            && obs.wait >= Duration::from_millis(1200)
            && now.saturating_duration_since(last_rx) >= Duration::from_secs(1)
            && self
                .pool
                .as_ref()
                .is_some_and(|(idx, pool, _)| pool.reserve_recovery_slot(*idx, now));
        let retire = (deferred && obs.stalled && ecmp_retire_at.is_none()) || outage;
        self.stat(|s| {
            let slot = &mut s.socket;
            slot.rtt_us = (sample.rtt_us != 0).then_some(sample.rtt_us);
            slot.retrans_per_mille = Some(obs.retrans_per_mille);
            slot.unacked = Some(sample.unacked);
            slot.not_sent_bytes = Some(sample.not_sent);
            slot.deferred = deferred;
            slot.ack_wait_ms = Some(obs.wait.as_millis() as u64);
            if retire {
                slot.stalled_at = Some(now);
                slot.stalls += 1;
                slot.last_stall_ms = slot.ack_wait_ms;
                slot.last_recovery_ms = None;
            }
        });
        if retire {
            return Err(End::Io);
        }
        Ok(())
    }

    fn drive(
        &mut self,
        conn: &mut SessionConn,
        tcp: &mut TcpStream,
        tx: &mut Option<PendingWrite>,
    ) -> Result<()> {
        let start = Instant::now();
        let mut last = start;
        let mut last_tx = start;
        let mut last_rx = start;
        let listen = matches!(self.cfg.mode, Mode::Listen { .. });
        let mut verified = false;
        let mut ready = [0; 2];
        let mut ready_n = 0;
        let mut generation = 0;
        #[cfg(target_os = "linux")]
        let (mut watch, mut next_sample, mut ecmp_retire_at) =
            (crate::progress::Watch::default(), start, None::<Instant>);
        let mut frame = Decoder::new(self.cfg.max_record);
        let mut batch = Vec::with_capacity(TLS_FRAGMENT.max(self.cfg.max_record + 2));
        let (mut net, mut local_ready) = (libc::POLLOUT, false);
        loop {
            let now = Instant::now();
            if generation == 0 && now.duration_since(start) >= HANDSHAKE {
                return Err(End::Auth);
            }
            // Local writes can thrive on an old accepted socket even while it
            // receives no carrier records and holds up the listener backlog.
            if listen && generation != 0 && now.duration_since(last_rx) >= LISTEN_RX_IDLE {
                return Err(End::ReceiveIdle);
            }
            if generation != 0
                && (now.duration_since(last) >= IDLE
                    || tx.is_some_and(|pending| now.duration_since(pending.since) >= STALL)
                    || frame.since.is_some_and(|t| now.duration_since(t) >= STALL))
            {
                return Err(End::Io);
            }
            if net & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && conn.wants_read() {
                match conn.read_tls(tcp) {
                    Ok(0) => {
                        return Err(if generation == 0 {
                            End::Auth
                        } else if frame.since.is_some() {
                            End::Protocol
                        } else {
                            End::Io
                        })
                    }
                    Ok(_) => {
                        #[cfg(target_os = "linux")]
                        enable_quickack(tcp);
                        conn.process_new_packets().map_err(|_| {
                            if generation == 0 {
                                End::Auth
                            } else {
                                End::Protocol
                            }
                        })?;
                    }
                    Err(e) if blocked(&e) => {}
                    Err(_) => return Err(if generation == 0 { End::Auth } else { End::Io }),
                }
            }
            if !verified && !conn.is_handshaking() {
                self.admit(conn)?;
                conn.write_plaintext(&[0, 0]).map_err(|_| End::Io)?;
                verified = true;
            }
            if verified && ready_n < 2 {
                match conn.read_plaintext(&mut ready[ready_n..]) {
                    Ok(0) => return Err(End::Auth),
                    Ok(n) => ready_n += n,
                    Err(e) if blocked(&e) => {}
                    Err(_) => return Err(End::Auth),
                }
                if ready_n == 2 && ready != [0, 0] {
                    return Err(End::Protocol);
                }
            }
            self.flush(conn, tcp, tx)?;
            let mut again = false;
            if generation == 0 && verified && ready_n == 2 && !conn.wants_write() {
                if self.discard() {
                    let negotiated = conn
                        .alpn_protocol()
                        .and_then(|a| std::str::from_utf8(a).ok())
                        .map(str::to_owned);
                    generation = self.online(tcp, negotiated)?;
                    last = now;
                    last_rx = now;
                    local_ready = false;
                } else {
                    again = true;
                }
            }
            if generation != 0 {
                #[cfg(target_os = "linux")]
                if now >= next_sample {
                    self.sample_tcp(tcp, &mut watch, now, last_rx, &mut ecmp_retire_at)?;
                    next_sample = now + crate::progress::INTERVAL;
                    if let Some(deadline) = ecmp_retire_at {
                        let drained = tx.is_none()
                            && !conn.wants_write()
                            && self.ring_staged.is_empty()
                            && self.ring.rx_depth() == 0;
                        if drained || now >= deadline {
                            self.stat(|s| s.socket.ecmp_rotations += 1);
                            return Err(End::Io);
                        }
                    }
                    if let Some((idx, pool, _)) = &self.pool {
                        if let Some(a) = &pool.adaptive {
                            let s = self.status.lock().unwrap();
                            let socket = &s.socket;
                            let delayed = socket.ack_wait_ms.is_some_and(|ms| ms >= 150)
                                || socket.rtt_us.is_some_and(|us| us >= 200_000)
                                || socket
                                    .retrans_per_mille
                                    .is_some_and(|r| r >= crate::progress::DEGRADED_RETRANS_PM);
                            let clear =
                                socket.unacked == Some(0) && socket.not_sent_bytes == Some(0);
                            drop(s);
                            a.sample(pool, *idx, now, delayed);
                            let flushed = clear
                                && tx.is_none()
                                && !conn.wants_write()
                                && self.ring_staged.is_empty();
                            if flushed {
                                a.cleared(*idx, || self.ring.rx_depth() == 0);
                            }
                            if flushed
                                && net == 0
                                && !again
                                && frame.since.is_none()
                                && now.duration_since(last_tx) >= Duration::from_millis(50)
                                && now.duration_since(last_rx) >= Duration::from_millis(50)
                                && a.retire(pool, *idx, || self.ring.rx_depth() == 0)
                            {
                                return Err(End::Park);
                            }
                        }
                    }
                }
                for i in 0..BATCH {
                    match frame.read(conn)? {
                        Some(n) => {
                            if let Some(a) =
                                self.pool.as_ref().and_then(|(_, p, _)| p.adaptive.as_ref())
                            {
                                a.received(n);
                            }
                            let ok = self.ring.send(generation, &frame.buf[8..8 + n]).is_ok();
                            if ok {
                                self.stat(|s| {
                                    s.rx_records += 1;
                                    s.rx_bytes += n as u64;
                                });
                            } else {
                                self.stat(|s| s.local_io_drops += 1);
                            }
                            last = now;
                            last_rx = now;
                        }
                        None => break,
                    }
                    if i + 1 == BATCH {
                        again = true;
                    }
                }
                let has_pending_local =
                    local_ready || !self.ring_staged.is_empty() || self.ring.rx_depth() > 0;
                if has_pending_local && !tx.is_some_and(|p| now < p.since + LOCAL_READ_GRACE) {
                    batch.clear();
                    let mut records = 0;
                    if tx.is_none() && !conn.wants_write() {
                        if self.ring_staged.len() < BATCH {
                            self.ring_rx.clear();
                            let need = BATCH - self.ring_staged.len();
                            self.ring.pop_batch(&mut self.ring_rx, need);
                            for f in self.ring_rx.drain(..) {
                                self.ring_staged.push_back(f);
                            }
                        }
                        while let Some(front) = self.ring_staged.front() {
                            let size = front.data.len();
                            if !batch.is_empty() && batch.len() + size + 2 > TLS_FRAGMENT {
                                again = true;
                                break;
                            }
                            let f = self.ring_staged.pop_front().unwrap();
                            if size == 0 || size > self.cfg.max_record {
                                self.ring.recycle(f.data);
                                self.stat(|s| s.dropped_oversize += 1);
                                continue;
                            }
                            if f.generation != generation {
                                self.ring.recycle(f.data);
                                self.stat(|s| s.dropped_generation += 1);
                                continue;
                            }
                            batch.extend_from_slice(&(size as u16).to_be_bytes());
                            batch.extend_from_slice(&f.data);
                            self.ring.recycle(f.data);
                            records += 1;
                        }
                        if !self.ring_staged.is_empty() || self.ring.rx_depth() > 0 {
                            again = true;
                        }
                    }
                    if records != 0 {
                        conn.write_plaintext(&batch).map_err(|_| End::Io)?;
                        *tx = Some(PendingWrite {
                            bytes: batch.len() - 2 * records,
                            records,
                            since: now,
                        });
                        last = now;
                        last_tx = now;
                        self.flush(conn, tcp, tx)?;
                    }
                }
            } else if local_ready {
                self.discard();
            }
            let mut end = if generation == 0 {
                start + HANDSHAKE
            } else {
                last + IDLE
            };
            #[cfg(target_os = "linux")]
            if generation != 0 {
                end = end.min(next_sample);
            }
            if listen && generation != 0 {
                end = end.min(last_rx + LISTEN_RX_IDLE);
            }
            if let Some(pending) = tx {
                end = end.min(pending.since + STALL);
            }
            if let Some(t) = frame.since {
                end = end.min(t + STALL);
            }
            if again {
                end = Instant::now();
            }
            let mask = if conn.wants_read() { libc::POLLIN } else { 0 }
                | if conn.wants_write() { libc::POLLOUT } else { 0 };
            let watch_bridge = tx.is_none() && !conn.wants_write() && self.ring_staged.is_empty();
            if let Some(deadline) = tx
                .as_ref()
                .map(|p| p.since + LOCAL_READ_GRACE)
                .filter(|deadline| *deadline > Instant::now())
            {
                end = end.min(deadline);
            }
            (net, local_ready) = self.poll(tcp.as_raw_fd(), mask, watch_bridge, end)?;
        }
    }
}

struct Decoder {
    head: [u8; 2],
    head_n: usize,
    body_n: usize,
    expected: usize,
    buf: Vec<u8>,
    since: Option<Instant>,
}
impl Decoder {
    fn new(limit: usize) -> Self {
        Self {
            head: [0; 2],
            head_n: 0,
            body_n: 0,
            expected: 0,
            buf: vec![0; limit + 8],
            since: None,
        }
    }
    fn read(&mut self, c: &mut SessionConn) -> Result<Option<usize>> {
        while self.head_n < 2 {
            match c.read_plaintext(&mut self.head[self.head_n..]) {
                Ok(0) => {
                    return Err(if self.head_n == 0 {
                        End::Io
                    } else {
                        End::Protocol
                    })
                }
                Ok(n) => {
                    self.since.get_or_insert_with(Instant::now);
                    self.head_n += n;
                }
                Err(e) if blocked(&e) => return Ok(None),
                Err(_) => return Err(End::Protocol),
            }
        }
        if self.expected == 0 {
            self.expected = usize::from(u16::from_be_bytes(self.head));
            if self.expected == 0 || self.expected > self.buf.len() - 8 {
                return Err(End::Protocol);
            }
        }
        while self.body_n < self.expected {
            match c.read_plaintext(&mut self.buf[8 + self.body_n..8 + self.expected]) {
                Ok(0) => return Err(End::Protocol),
                Ok(n) => self.body_n += n,
                Err(e) if blocked(&e) => return Ok(None),
                Err(_) => return Err(End::Protocol),
            }
        }
        let n = self.expected;
        self.head_n = 0;
        self.body_n = 0;
        self.expected = 0;
        self.since = None;
        Ok(Some(n))
    }
}

#[test]
fn recovery_connect_limit_allows_the_previous_round_trip() {
    assert_eq!(recovery_timeout(Duration::ZERO), CONNECT);
    assert_eq!(
        recovery_timeout(Duration::from_millis(30)),
        Duration::from_millis(150)
    );
    assert!(recovery_timeout(Duration::from_millis(300)) > Duration::from_millis(300));
    assert_eq!(recovery_timeout(Duration::from_secs(3)), CONNECT);
}
