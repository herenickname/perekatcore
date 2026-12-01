use crate::{config::Config, routing::Policy};
use socket2::SockRef;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{oneshot, Semaphore},
    time::timeout,
};

#[derive(Clone)]
pub struct Egress {
    pub wan: String,
    pub tun: String,
}
impl Egress {
    pub fn new(cfg: &Config) -> io::Result<Self> {
        let p = &cfg.paths[0];
        let idx = p
            .ifindex
            .or(perekat_linux_io::local_ifindex(p.local.ip())?)
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let mut name = [0; libc::IFNAMSIZ];
        if unsafe { libc::if_indextoname(idx, name.as_mut_ptr()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        let wan = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_str()
            .map_err(io::Error::other)?
            .to_owned();
        Ok(Self {
            wan,
            tun: cfg.tun.name.clone(),
        })
    }
    pub async fn connect(&self, direct: bool, dst: SocketAddr) -> io::Result<TcpStream> {
        let socket = TcpSocket::new_v4()?;
        let fd = SockRef::from(&socket);
        let dev = if direct { &self.wan } else { &self.tun };
        fd.bind_device(Some(dev.as_bytes()))?;
        if !direct {
            fd.set_mark(perekat_gateway::TUNNEL)?;
        }
        timeout(Duration::from_secs(5), socket.connect(dst)).await?
    }
}

pub async fn direct_tls(stream: &TcpStream, policy: &Policy) -> bool {
    // Peek so a tunneled stream still receives the original handshake bytes.
    let probe = async {
        let mut buf = vec![0u8; 32768];
        loop {
            let n = stream.peek(&mut buf).await.ok()?;
            if n == 0 || buf[0] != 22 {
                return None;
            }
            let mut reader = &buf[..n];
            let mut parser = rustls::server::Acceptor::default();
            while !reader.is_empty() {
                if parser.read_tls(&mut reader).ok()? == 0 {
                    break;
                }
                if let Some(hello) = parser.accept().ok()? {
                    return hello
                        .client_hello()
                        .server_name()
                        .map(|name| policy.direct_name(name));
                }
            }
            if n == buf.len() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_millis(200), probe)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

pub struct Socks {
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Drop for Socks {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}
impl Socks {
    pub fn start(cfg: &Config) -> io::Result<Option<Self>> {
        let Some(s) = &cfg.socks else { return Ok(None) };
        let egress = Egress::new(cfg)?;
        let mut listeners = Vec::new();
        for (addr, direct) in [(s.direct, true), (s.tunnel, false)] {
            let Some(addr) = addr else { continue };
            let l = std::net::TcpListener::bind(addr)?;
            l.set_nonblocking(true)?;
            let dns = if direct {
                cfg.routing.as_ref().and_then(|r| r.direct_dns.as_ref())
            } else {
                cfg.dns.as_ref()
            };
            let resolver = dns
                .cloned()
                .map(|mut d| {
                    if !direct {
                        d.mark = Some(perekat_gateway::TUNNEL);
                        d.interface = Some(egress.tun.clone());
                    } else if d.interface.is_none() {
                        d.interface = Some(egress.wan.clone());
                    }
                    perekat_dns::Ipv4Resolver::new(&d).map(Arc::new)
                })
                .transpose()?;
            listeners.push((l, direct, resolver));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (tx, rx) = oneshot::channel::<()>();
        let worker = thread::Builder::new()
            .name("perekat-socks".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let limit = Arc::new(Semaphore::new(64));
                    for (l, direct, dns) in listeners {
                        let e = egress.clone();
                        let limit = limit.clone();
                        tokio::spawn(async move {
                            let Ok(l) = TcpListener::from_std(l) else {
                                return;
                            };
                            while let Ok((mut stream, _)) = l.accept().await {
                                let Ok(slot) = limit.clone().try_acquire_owned() else {
                                    continue;
                                };
                                let (e, dns) = (e.clone(), dns.clone());
                                tokio::spawn(async move {
                                    let _slot = slot;
                                    match timeout(
                                        Duration::from_secs(8),
                                        socks_connect(&mut stream, &e, direct, dns),
                                    )
                                    .await
                                    {
                                        Ok(Ok(mut out)) => {
                                            if stream
                                                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                                                .await
                                                .is_ok()
                                            {
                                                let _ = tokio::io::copy_bidirectional(
                                                    &mut stream,
                                                    &mut out,
                                                )
                                                .await;
                                            }
                                        }
                                        _ => {
                                            let _ = stream
                                                .write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0])
                                                .await;
                                        }
                                    }
                                });
                            }
                        });
                    }
                    let _ = rx.await;
                })
            })?;
        Ok(Some(Self {
            stop: Some(tx),
            worker: Some(worker),
        }))
    }
}
async fn socks_connect(
    s: &mut TcpStream,
    e: &Egress,
    direct: bool,
    dns: Option<Arc<perekat_dns::Ipv4Resolver>>,
) -> io::Result<TcpStream> {
    let mut hdr = [0; 2];
    s.read_exact(&mut hdr).await?;
    let mut methods = vec![0; usize::from(hdr[1])];
    s.read_exact(&mut methods).await?;
    if hdr[0] != 5 || !methods.contains(&0) {
        s.write_all(&[5, 255]).await?;
        return Err(io::ErrorKind::Unsupported.into());
    }
    s.write_all(&[5, 0]).await?;
    let mut cmd = [0; 4];
    s.read_exact(&mut cmd).await?;
    if cmd[..3] != [5, 1, 0] {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let ip = match cmd[3] {
        1 => Ipv4Addr::from(s.read_u32().await?),
        3 => {
            let mut name = vec![0; s.read_u8().await? as usize];
            s.read_exact(&mut name).await?;
            let name = String::from_utf8(name).map_err(io::Error::other)?;
            let resolver = dns.ok_or(io::ErrorKind::Unsupported)?;
            tokio::task::spawn_blocking(move || resolver.lookup(&name))
                .await
                .map_err(io::Error::other)??
                .first()
                .ok_or(io::ErrorKind::NotFound)?
                .0
        }
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    e.connect(direct, SocketAddr::new(IpAddr::V4(ip), s.read_u16().await?))
        .await
}
