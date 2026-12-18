//! Local / gateway-LAN read-only dashboard. Each connection carries one bounded, read-only request.
use ipnet::Ipv4Net;
use std::{
    borrow::Cow,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};

const MAX_CONNECTIONS: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const BAD_REQUEST: &str = "400 Bad Request";
const FORBIDDEN: &str = "403 Forbidden";

type Explain = std::sync::Arc<dyn Fn(Ipv4Addr, &str) -> Option<Vec<u8>> + Send + Sync>;
#[derive(Clone, Copy)]
pub(super) enum Query {
    Live(Option<u64>),
    Level(usize),
    Report,
    Metrics,
}

pub(super) async fn serve(
    explain: Explain,
    listener: TcpListener,
    allowed_lan: Option<Ipv4Net>,
    api: impl Fn(Query) -> Vec<u8> + Clone + Send + Sync + 'static,
) -> io::Result<()> {
    let local = listener.local_addr()?;
    let bind_ok = local.ip().is_loopback()
        || matches!((local.ip(), allowed_lan), (IpAddr::V4(ip), Some(cidr)) if ip.is_private() && cidr.contains(&ip));
    if !bind_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dashboard requires loopback or configured client-gateway LAN IPv4",
        ));
    }
    let allowed_lan_ip = match local.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && allowed_lan.is_some() => Some(ip),
        _ => None,
    };
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)) => {
                        sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted) => continue,
                    Err(e) => return Err(e),
                };
                let peer_ok = peer.ip().is_loopback()
                    || matches!((peer.ip(), allowed_lan), (IpAddr::V4(ip), Some(cidr)) if cidr.contains(&ip));
                if peer_ok {
                    let api = api.clone();
                    let explain = explain.clone();
                    connections.spawn(async move {
                        let _ = timeout(REQUEST_TIMEOUT, respond(stream, api, explain, allowed_lan_ip, local)).await;
                    });
                }
            }
        }
    }
}

// Allow SSH port forwarding and exact bound gateway LAN IPv4, never arbitrary DNS names.
fn allowed_host(authority: &str, allowed_lan_ip: Option<Ipv4Addr>, local: SocketAddr) -> bool {
    if authority == "[::1]" {
        return true;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port))
            if port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p != 0) =>
        {
            (host, port.parse::<u16>().ok())
        }
        Some(_) => return false,
        None => (authority, None),
    };
    if host.eq_ignore_ascii_case("localhost")
        || host == "[::1]"
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
    {
        return true;
    }
    if let Some(lan_ip) = allowed_lan_ip {
        if host.parse::<Ipv4Addr>().ok() == Some(lan_ip)
            && port.is_none_or(|p| p == local.port())
        {
            return true;
        }
    }
    false
}

type Content = (&'static str, Cow<'static, [u8]>);

fn route(
    explain: &Explain,
    input: &[u8],
    allowed_lan_ip: Option<Ipv4Addr>,
    local: SocketAddr,
    api: impl FnOnce(Query) -> Vec<u8>,
) -> Result<Content, &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(input) != Ok(httparse::Status::Complete(input.len())) {
        return Err(BAD_REQUEST);
    }
    if req.method != Some("GET") {
        return Err("405 Method Not Allowed");
    }
    let mut hosts = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    let host =
        std::str::from_utf8(hosts.next().ok_or(BAD_REQUEST)?.value).map_err(|_| BAD_REQUEST)?;
    if hosts.next().is_some() || !allowed_host(host, allowed_lan_ip, local) {
        return Err(FORBIDDEN);
    }
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("origin")
            && !h
                .value
                .strip_prefix(b"http://")
                .is_some_and(|v| v.eq_ignore_ascii_case(host.as_bytes()))
        {
            return Err(FORBIDDEN);
        }
        if h.name.eq_ignore_ascii_case("sec-fetch-site")
            && !matches!(h.value, b"same-origin" | b"none")
        {
            return Err(FORBIDDEN);
        }
        if h.name.eq_ignore_ascii_case("transfer-encoding")
            || (h.name.eq_ignore_ascii_case("content-length") && h.value != b"0")
        {
            return Err(BAD_REQUEST);
        }
    }
    match req.path.ok_or(BAD_REQUEST)? {
        "/" => Ok((
            "text/html",
            Cow::Borrowed(include_bytes!("../../web/index.html")),
        )),
        "/app.css" => Ok((
            "text/css",
            Cow::Borrowed(include_bytes!("../../web/app.css")),
        )),
        "/app.js" => Ok((
            "text/javascript",
            Cow::Borrowed(include_bytes!("../../web/app.js")),
        )),
        "/api/explain" => {
            let one = |key: &str| {
                let mut values = req
                    .headers
                    .iter()
                    .filter(|h| h.name.eq_ignore_ascii_case(key));
                let value = values.next().ok_or(BAD_REQUEST)?.value;
                if values.next().is_some() {
                    return Err(BAD_REQUEST);
                }
                std::str::from_utf8(value).map_err(|_| BAD_REQUEST)
            };
            let client = one("X-Perekat-Client")?.parse().map_err(|_| BAD_REQUEST)?;
            let target = one("X-Perekat-Target")?;
            Ok((
                "application/json",
                Cow::Owned(explain(client, target).ok_or(BAD_REQUEST)?),
            ))
        }
        "/metrics" => Ok(("text/plain; version=0.0.4", Cow::Owned(api(Query::Metrics)))),
        "/api/report" => Ok(("application/json", Cow::Owned(api(Query::Report)))),
        "/api/hour" => Ok(("application/json", Cow::Owned(api(Query::Level(0))))),
        "/api/day" => Ok(("application/json", Cow::Owned(api(Query::Level(1))))),
        "/api/week" => Ok(("application/json", Cow::Owned(api(Query::Level(2))))),
        "/api/live" => Ok(("application/json", Cow::Owned(api(Query::Live(None))))),
        path if path.starts_with("/api/live?") => {
            let since = path
                .strip_prefix("/api/live?since=")
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .ok_or(BAD_REQUEST)?;
            Ok((
                "application/json",
                Cow::Owned(api(Query::Live(Some(since)))),
            ))
        }
        _ => Err("404 Not Found"),
    }
}

async fn respond(
    mut stream: TcpStream,
    api: impl FnOnce(Query) -> Vec<u8>,
    explain: Explain,
    allowed_lan_ip: Option<Ipv4Addr>,
    local: SocketAddr,
) -> io::Result<()> {
    let mut buf = vec![0; 8192];
    let mut used = 0;
    while used < buf.len() {
        let n = stream.read(&mut buf[used..]).await?;
        if n == 0 {
            return Ok(());
        }
        let start = used.saturating_sub(3);
        used += n;
        if buf[start..used].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let (status, mime, body) = match route(&explain, &buf[..used], allowed_lan_ip, local, api) {
        Ok((mime, body)) => ("200 OK", mime, body),
        Err(status) => (status, "text/plain", Cow::Borrowed(status.as_bytes())),
    };
    let headers = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nAllow: GET\r\n\
         Content-Type: {mime}; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\n\
         X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; \
         script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(&body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(target: &str, headers: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(
            std::sync::Arc::new(|_, s| (s == "example.org").then(|| b"{}".to_vec())),
            listener,
            None,
            |q| match q {
                Query::Live(since) => serde_json::to_vec(&since).unwrap(),
                _ => vec![],
            },
        ));
        let mut client = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {target} HTTP/1.1\r\n{headers}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        server.abort();
        reply
    }

    #[tokio::test]
    async fn serves_embedded_assets_and_live_json() {
        for (path, mime, body) in [
            ("/", "text/html", include_str!("../../web/index.html")),
            ("/app.css", "text/css", include_str!("../../web/app.css")),
            (
                "/app.js",
                "text/javascript",
                include_str!("../../web/app.js"),
            ),
            ("/metrics", "text/plain; version=0.0.4", ""),
            ("/api/report", "application/json", ""),
            ("/api/week", "application/json", ""),
            ("/api/live", "application/json", "null"),
            ("/api/live?since=123", "application/json", "123"),
        ] {
            let reply = get(path, "Host: localhost:9876\r\nOrigin: http://localhost:9876\r\nSec-Fetch-Site: same-origin").await;
            let (headers, content) = reply.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("HTTP/1.1 200 OK"));
            assert!(headers.contains(&format!("Content-Type: {mime};")));
            assert!(headers.contains(&format!("Content-Length: {}\r\n", body.len())));
            assert!(headers.contains("Cache-Control: no-store"));
            assert!(headers.contains("frame-ancestors 'none'"));
            assert!(!headers.contains("Access-Control-Allow-Origin"));
            assert_eq!(content, body);
        }
        for host in ["127.0.0.1", "127.0.0.2:9090", "[::1]", "[::1]:8080"] {
            let reply = get("/api/live?since=0", &format!("Host: {host}")).await;
            assert!(reply.ends_with("\r\n\r\n0"));
        }
    }

    #[tokio::test]
    async fn explicit_explain_only() {
        let h = "Host: localhost\r\nX-Perekat-Client: 192.168.1.5\r\nX-Perekat-Target: example.org";
        assert!(get("/api/explain", h).await.ends_with("\r\n\r\n{}"));
        for (extra, code) in [
            ("\r\nOrigin: http://other.test", 403),
            ("\r\nX-Perekat-Client: 192.168.1.6", 400),
            ("\r\nSec-Fetch-Site: cross-site", 403),
        ] {
            assert!(get("/api/explain", &format!("{h}{extra}"))
                .await
                .starts_with(&format!("HTTP/1.1 {code}")));
        }
        assert!(get("/api/explain", "Host: localhost")
            .await
            .starts_with("HTTP/1.1 400"));
    }

    #[tokio::test]
    async fn rejects_external_and_ambiguous_requests() {
        for headers in [
            "Host: other.test:8787",
            "Host: localhost.test",
            "Host: 127.0.0.1:1234@other.test",
            "Host: 127.0.0.1\r\nhOst: localhost",
            "Host: localhost\r\nOrigin: http://other.test",
            "Host: localhost\r\nSec-Fetch-Site: cross-site",
            "Host: localhost\r\nOrigin: http://localhost:9999",
        ] {
            for url in ["/api/live", "/api/report", "/metrics", "/api/day"] {
                assert!(get(url, headers).await.starts_with("HTTP/1.1 403"));
            }
        }
        for target in [
            "/api/live?since=",
            "/api/live?since=+2",
            "/api/live?since=2&since=3",
            "/api/live?since=18446744073709551616",
        ] {
            assert!(get(target, "Host: localhost")
                .await
                .starts_with("HTTP/1.1 400"));
        }
        assert!(get("/index.html", "Host: localhost")
            .await
            .starts_with("HTTP/1.1 404"));
        for request in [
            "POST /api/live HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET /api/live HTTP/1.1\r\n\r\n",
            "GET /api/live HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET /api/live HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n",
        ] {
            assert!(route(
                &(std::sync::Arc::new(|_, _: &str| None) as Explain),
                request.as_bytes(),
                None,
                "127.0.0.1:8787".parse().unwrap(),
                |_| panic!("unexpected API call")
            )
            .is_err());
        }
        // Bound gateway LAN IPv4 is accepted only for exact IP:port, never DNS names or other IPs.
        let lan_ip: Ipv4Addr = "192.168.1.2".parse().unwrap();
        let lan_addr: SocketAddr = "192.168.1.2:8787".parse().unwrap();
        assert!(allowed_host("192.168.1.2:8787", Some(lan_ip), lan_addr));
        assert!(allowed_host("192.168.1.2", Some(lan_ip), lan_addr));
        assert!(!allowed_host("192.168.1.2:9999", Some(lan_ip), lan_addr));
        assert!(!allowed_host("192.168.1.3:8787", Some(lan_ip), lan_addr));
        assert!(!allowed_host("gateway.local:8787", Some(lan_ip), lan_addr));
        assert!(!allowed_host("192.168.1.2:8787", None, "127.0.0.1:8787".parse().unwrap()));
    }
}
