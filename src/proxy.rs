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
        let wan = if let Some(iface) = &p.interface {
            iface.clone()
        } else {
            let idx = perekat_linux_io::resolve_bound_ifindex(p.local.ip(), p.ifindex)?;
            let mut name = [0; libc::IFNAMSIZ];
            if unsafe { libc::if_indextoname(idx, name.as_mut_ptr()) }.is_null() {
                return Err(io::Error::last_os_error());
            }
            unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
                .to_str()
                .map_err(io::Error::other)?
                .to_owned()
        };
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

pub async fn direct_tls(
    stream: &TcpStream,
    policy: &Policy,
    client: std::net::Ipv4Addr,
    ip: std::net::Ipv4Addr,
) -> bool {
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
                        .map(|name| policy.direct_sni(client, ip, name));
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
            let dns_choice = if direct {
                cfg.routing
                    .as_ref()
                    .and_then(|r| r.direct_dns.as_ref())
                    .map(|d| (d, true))
                    .or_else(|| cfg.dns.as_ref().map(|d| (d, false)))
            } else {
                cfg.dns.as_ref().map(|d| (d, false))
            };
            let resolver = dns_choice
                .map(|(dns, wan_dns)| {
                    let mut d = dns.clone();
                    if !wan_dns {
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
                            loop {
                                let (mut stream, _) = match l.accept().await {
                                    Ok(pair) => pair,
                                    Err(e)
                                        if matches!(
                                            e.raw_os_error(),
                                            Some(
                                                libc::EMFILE
                                                    | libc::ENFILE
                                                    | libc::ENOBUFS
                                                    | libc::ENOMEM
                                            )
                                        ) =>
                                    {
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                        continue;
                                    }
                                    Err(_) => continue,
                                };
                                let Ok(slot) = limit.clone().try_acquire_owned() else {
                                    continue;
                                };
                                let (e, dns) = (e.clone(), dns.clone());
                                tokio::spawn(async move {
                                    let _slot = slot;
                                    let Ok(parsed) = timeout(
                                        Duration::from_secs(8),
                                        socks_read_target(&mut stream, dns),
                                    )
                                    .await
                                    else {
                                        return;
                                    };
                                    let dst = match parsed {
                                        Ok(dst) => dst,
                                        Err(SocksFail::Reply(code)) => {
                                            let _ = socks_reply(&mut stream, code).await;
                                            return;
                                        }
                                        Err(SocksFail::Silent) => return,
                                    };
                                    match e.connect(direct, dst).await {
                                        Ok(mut out) => {
                                            if socks_reply(&mut stream, 0).await.is_ok() {
                                                let _ = tokio::io::copy_bidirectional(
                                                    &mut stream,
                                                    &mut out,
                                                )
                                                .await;
                                            }
                                        }
                                        Err(err) => {
                                            let _ = socks_reply(
                                                &mut stream,
                                                connect_error_code(&err),
                                            )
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
#[derive(Debug, PartialEq, Eq)]
enum SocksFail {
    Silent,
    Reply(u8),
}

async fn socks_reply(s: &mut TcpStream, code: u8) -> io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

fn connect_error_code(err: &io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => 5,
        io::ErrorKind::NetworkUnreachable => 3,
        io::ErrorKind::HostUnreachable | io::ErrorKind::TimedOut => 4,
        _ => 1,
    }
}

async fn socks_read_target(
    s: &mut TcpStream,
    dns: Option<Arc<perekat_dns::Ipv4Resolver>>,
) -> Result<SocketAddr, SocksFail> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await.map_err(|_| SocksFail::Silent)?;
    let mut methods = vec![0u8; usize::from(hdr[1])];
    s.read_exact(&mut methods)
        .await
        .map_err(|_| SocksFail::Silent)?;
    if hdr[0] != 5 || !methods.contains(&0) {
        let _ = s.write_all(&[5, 255]).await;
        return Err(SocksFail::Silent);
    }
    s.write_all(&[5, 0]).await.map_err(|_| SocksFail::Silent)?;

    let mut cmd = [0u8; 4];
    s.read_exact(&mut cmd).await.map_err(|_| SocksFail::Silent)?;
    if cmd[0] != 5 || cmd[2] != 0 {
        return Err(SocksFail::Reply(1));
    }

    // Consume the full address and port before returning any rejection so
    // closing the socket does not emit TCP RST over unread request bytes.
    enum AddrField {
        V4(Ipv4Addr),
        Domain(Vec<u8>),
        Unsupported,
    }
    let addr = match cmd[3] {
        1 => AddrField::V4(Ipv4Addr::from(
            s.read_u32().await.map_err(|_| SocksFail::Silent)?,
        )),
        3 => {
            let len = usize::from(s.read_u8().await.map_err(|_| SocksFail::Silent)?);
            let mut name = vec![0u8; len];
            s.read_exact(&mut name)
                .await
                .map_err(|_| SocksFail::Silent)?;
            AddrField::Domain(name)
        }
        4 => {
            let mut v6 = [0u8; 16];
            s.read_exact(&mut v6).await.map_err(|_| SocksFail::Silent)?;
            AddrField::Unsupported
        }
        _ => return Err(SocksFail::Reply(8)),
    };
    let port = s.read_u16().await.map_err(|_| SocksFail::Silent)?;

    if cmd[1] != 1 {
        return Err(SocksFail::Reply(7));
    }

    let ip = match addr {
        AddrField::V4(ip) => ip,
        AddrField::Domain(raw) => {
            let name = String::from_utf8(raw).map_err(|_| SocksFail::Reply(4))?;
            if let Ok(v4) = name.parse::<Ipv4Addr>() {
                v4
            } else {
                let resolver = dns.ok_or(SocksFail::Reply(8))?;
                let res = tokio::task::spawn_blocking(move || resolver.lookup(&name))
                    .await
                    .map_err(|_| SocksFail::Reply(1))?;
                match res {
                    Ok(records) => records.first().ok_or(SocksFail::Reply(4))?.0,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        return Err(SocksFail::Reply(4));
                    }
                    Err(_) => return Err(SocksFail::Reply(1)),
                }
            }
        }
        AddrField::Unsupported => return Err(SocksFail::Reply(8)),
    };
    Ok(SocketAddr::new(IpAddr::V4(ip), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_read_target_handles_domain_ipv4_literals_and_clean_rejections() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. ATYP=3 with IPv4 literal works even when DNS is unconfigured.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client = tokio::spawn(async move {
                let mut c = TcpStream::connect(addr).await.unwrap();
                c.write_all(&[5, 1, 0]).await.unwrap();
                let mut m = [0u8; 2];
                c.read_exact(&mut m).await.unwrap();
                assert_eq!(m, [5, 0]);
                let host = b"203.0.113.7";
                let mut req = vec![5, 1, 0, 3, host.len() as u8];
                req.extend_from_slice(host);
                req.extend_from_slice(&8080u16.to_be_bytes());
                c.write_all(&req).await.unwrap();
                socks_reply(&mut c, 0).await.ok();
            });
            let (mut server_side, _) = listener.accept().await.unwrap();
            let dst = socks_read_target(&mut server_side, None).await.unwrap();
            assert_eq!(dst, "203.0.113.7:8080".parse().unwrap());
            let _ = client.await;

            // 2. ATYP=3 hostname without configured DNS drains DST.PORT and returns Reply(8).
            let client = tokio::spawn(async move {
                let mut c = TcpStream::connect(addr).await.unwrap();
                c.write_all(&[5, 1, 0]).await.unwrap();
                let mut m = [0u8; 2];
                c.read_exact(&mut m).await.unwrap();
                assert_eq!(m, [5, 0]);
                let host = b"example.invalid";
                let mut req = vec![5, 1, 0, 3, host.len() as u8];
                req.extend_from_slice(host);
                req.extend_from_slice(&443u16.to_be_bytes());
                c.write_all(&req).await.unwrap();
                let mut rep = [0u8; 10];
                c.read_exact(&mut rep).await.unwrap();
                assert_eq!(rep, [5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
            });
            let (mut server_side, _) = listener.accept().await.unwrap();
            let err = socks_read_target(&mut server_side, None).await.unwrap_err();
            assert_eq!(err, SocksFail::Reply(8));
            if let SocksFail::Reply(code) = err {
                socks_reply(&mut server_side, code).await.unwrap();
            }
            drop(server_side);
            client.await.unwrap();

            // 3. ATYP=4 (IPv6) drains 16-byte address + 2-byte port and returns Reply(8).
            let client = tokio::spawn(async move {
                let mut c = TcpStream::connect(addr).await.unwrap();
                c.write_all(&[5, 1, 0]).await.unwrap();
                let mut m = [0u8; 2];
                c.read_exact(&mut m).await.unwrap();
                let mut req = vec![5, 1, 0, 4];
                req.extend_from_slice(&[0u8; 16]);
                req.extend_from_slice(&443u16.to_be_bytes());
                c.write_all(&req).await.unwrap();
                let mut rep = [0u8; 10];
                c.read_exact(&mut rep).await.unwrap();
                assert_eq!(rep, [5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
            });
            let (mut server_side, _) = listener.accept().await.unwrap();
            let err = socks_read_target(&mut server_side, None).await.unwrap_err();
            assert_eq!(err, SocksFail::Reply(8));
            if let SocksFail::Reply(code) = err {
                socks_reply(&mut server_side, code).await.unwrap();
            }
            drop(server_side);
            client.await.unwrap();
        });
    }
}
