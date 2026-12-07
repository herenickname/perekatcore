//! Server-side BitTorrent egress for traffic arriving as IPv4 through the TUN.
use super::{tcp_prefix, udp_datagram, Detection, MAX_DHT_BYTES, TCP_PREFIX_LIMIT};
use crate::{
    config::Config,
    packet::{udp_prefix, UdpFlow},
};
use nfq::{Queue, Verdict};
use perekat_gateway::{GatewayConfig, BITTORRENT};
use socket2::SockRef;
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use tokio::{
    io::{unix::AsyncFd, AsyncReadExt, AsyncWriteExt, Interest},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{oneshot, Semaphore},
    time::{timeout, timeout_at},
};

pub(crate) fn bind_socket(socket: &TcpSocket, interface: &str) -> io::Result<()> {
    let fd = SockRef::from(socket);
    fd.bind_device(Some(interface.as_bytes()))?;
    fd.set_mark(BITTORRENT)
}

#[derive(Default)]
struct State {
    udp_routes: tokio::sync::Mutex<Decisions>,
    udp_matched: AtomicU64,
    raw_tcp_connected: AtomicU64,
}

pub struct Worker {
    stop: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
    state: Arc<State>,
}

impl Worker {
    pub fn start(cfg: &Config, previous: Option<&Self>) -> io::Result<Option<Self>> {
        let Some(GatewayConfig::Server {
            bittorrent: Some(policy),
            egress_interface,
            egress_source_ip,
        }) = &cfg.gateway
        else {
            return Ok(None);
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let guard = rt.enter();
        let listener = TcpSocket::new_v4()?;
        listener.set_reuseaddr(true)?;
        SockRef::from(&listener).bind_device(Some(cfg.tun.name.as_bytes()))?;
        listener.bind((cfg.tun.local, policy.tcp_port).into())?;
        let listener = listener.listen(256)?;

        let mut queue = Queue::open()?;
        queue.bind(policy.queue)?;
        // Include the longest IPv4 header and one byte beyond the DHT limit,
        // so an oversized dictionary can never appear valid after truncation.
        queue.set_copy_range(policy.queue, 60 + 8 + MAX_DHT_BYTES as u16 + 1)?;
        queue.set_queue_max_len(policy.queue, 1024)?;
        queue.set_fail_open(policy.queue, false)?;
        queue.set_recv_enobufs(false)?;
        queue.set_nonblocking(true);
        // SAFETY: Queue owns its netlink socket until drop. recv and verdict
        // never close or replace the descriptor registered with Tokio.
        let queue = unsafe { AsyncFd::register_with_interest(queue, Interest::READABLE) }?;
        drop(guard);

        // A restarted NFQUEUE worker inherits the decisions for tuples that
        // could not reach POSTROUTING while the selected interface was down.
        let state = previous
            .map(|worker| worker.state.clone())
            .unwrap_or_default();
        let egress = Arc::new(Egress {
            bittorrent: policy.interface.clone(),
            wan: egress_interface.clone(),
            wan_ip: *egress_source_ip,
            state: state.clone(),
        });
        let (stop, quit) = oneshot::channel();
        let stats = state.clone();
        let local = cfg.tun.local;
        let peer = cfg.tun.peer;
        let join = thread::Builder::new()
            .name("perekat-bittorrent".into())
            .spawn(move || {
                let result = rt.block_on(async move {
                    tokio::select! {
                        _ = quit => Ok(()),
                        r = serve_tcp(listener, local, peer, egress) => r,
                        r = serve_udp(queue, &stats) => r,
                    }
                });
                if let Err(err) = result {
                    eprintln!("BitTorrent egress: {err}");
                }
            })?;
        Ok(Some(Self {
            stop: Some(stop),
            join: Some(join),
            state,
        }))
    }

    pub fn finished(&self) -> bool {
        self.join
            .as_ref()
            .is_some_and(thread::JoinHandle::is_finished)
    }

    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({
            "udp_matched": self.state.udp_matched.load(Relaxed),
            "raw_tcp_connected": self.state.raw_tcp_connected.load(Relaxed),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct Egress {
    bittorrent: String,
    wan: String,
    wan_ip: Ipv4Addr,
    state: Arc<State>,
}

async fn serve_tcp(
    listener: TcpListener,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    egress: Arc<Egress>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(1024));
    loop {
        let (stream, source) = match listener.accept().await {
            Ok(client) => client,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                ) =>
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(err) => return Err(err),
        };
        if source.ip() != peer {
            continue;
        }
        let Some((dst, port)) = crate::split_tcp::original_dst(stream.as_raw_fd()) else {
            continue;
        };
        // A direct connection to the listener has no translated destination.
        if dst == local {
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let egress = egress.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = relay(stream, (dst, port).into(), &egress).await;
        });
    }
}

async fn relay(mut stream: TcpStream, dst: SocketAddr, egress: &Egress) -> io::Result<()> {
    let mut prefix = [0; TCP_PREFIX_LIMIT];
    let mut used = 0;
    let mut deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let matched = loop {
        match timeout_at(deadline, stream.read(&mut prefix[used..])).await {
            // Server-first protocols need the origin's greeting before they can write.
            Err(_) if used == 0 => break false,
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
            Ok(Ok(0)) if used == 0 => break false,
            Ok(Ok(0)) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                if used == 0 {
                    deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                }
                used += n?;
            }
        }
        match tcp_prefix(&prefix[..used]) {
            Detection::Other => break false,
            Detection::BitTorrent => break true,
            Detection::NeedMore => continue,
        }
    };

    let socket = TcpSocket::new_v4()?;
    if matched {
        bind_socket(&socket, &egress.bittorrent)?;
    } else {
        SockRef::from(&socket).bind_device(Some(egress.wan.as_bytes()))?;
        socket.bind((egress.wan_ip, 0).into())?;
    }
    let mut out = timeout(Duration::from_secs(5), socket.connect(dst)).await??;
    if matched {
        egress.state.raw_tcp_connected.fetch_add(1, Relaxed);
    }
    out.write_all(&prefix[..used]).await?;
    tokio::io::copy_bidirectional_with_sizes(&mut stream, &mut out, 32768, 32768).await?;
    Ok(())
}

// Several datagrams can enter NFQUEUE before the first verdict confirms the
// NAT mapping. Give each queued copy of that tuple the first packet's route.
// Established flows never enter this queue.
const UDP_BITTORRENT_IDLE: Duration = Duration::from_secs(120);
const QUEUED_SIBLINGS: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Decisions {
    // When the egress is down the first packet may be dropped before conntrack
    // confirmation. Preserve its decision across opaque application retries.
    routes: HashMap<UdpFlow, (bool, Instant)>,
    next_sweep: Option<Instant>,
}

impl Decisions {
    fn select(&mut self, flow: UdpFlow, data: &[u8], now: Instant) -> Option<bool> {
        if self.next_sweep.is_none_or(|at| now >= at) {
            self.routes.retain(|_, (_, expiry)| *expiry > now);
            self.next_sweep = Some(now + QUEUED_SIBLINGS);
        }
        if let Some((route, expiry)) = self.routes.get_mut(&flow) {
            if *expiry > now {
                if *route {
                    *expiry = now + UDP_BITTORRENT_IDLE;
                }
                return Some(*route);
            }
        } else if self.routes.len() >= 65536 {
            // Evicting a live decision here could reveal a peer on the WAN.
            return None;
        }
        let route = udp_datagram(data);
        let lifetime = if route {
            UDP_BITTORRENT_IDLE
        } else {
            QUEUED_SIBLINGS
        };
        self.routes.insert(flow, (route, now + lifetime));
        Some(route)
    }
}

async fn serve_udp(mut queue: AsyncFd<Queue>, state: &State) -> io::Result<()> {
    let mut recent = state.udp_routes.lock().await;
    loop {
        let mut ready = queue.readable_mut().await?;
        let mut msg = match ready.try_io(|q| q.get_mut().recv()) {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(err)) => return Err(err),
            Err(_) => continue,
        };
        let choice = udp_prefix(msg.get_payload(), msg.get_original_len())
            .and_then(|(flow, bytes)| recent.select(flow, bytes, Instant::now()));
        match choice {
            Some(true) => {
                msg.set_nfmark(BITTORRENT);
                state.udp_matched.fetch_add(1, Relaxed);
            }
            Some(false) => {}
            None => msg.set_verdict(Verdict::Drop),
        }
        if let Err(err) = queue.get_mut().verdict(msg) {
            // A packet may already have expired or its device may have disappeared.
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err);
            }
        }
    }
}
