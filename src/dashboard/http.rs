//! Loopback-only dashboard. Each connection carries one bounded, read-only request.
use std::{borrow::Cow, io, net::Ipv4Addr, time::Duration};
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

pub(super) async fn serve(
    listener: TcpListener,
    api: impl Fn(Option<u64>) -> Vec<u8> + Clone + Send + Sync + 'static,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dashboard requires loopback",
        ));
    }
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
                if peer.ip().is_loopback() {
                    let api = api.clone();
                    connections.spawn(async move {
                        let _ = timeout(REQUEST_TIMEOUT, respond(stream, api)).await;
                    });
                }
            }
        }
    }
}

// Allow SSH port forwarding, but never a DNS name that can be rebound to loopback.
fn local_host(authority: &str) -> bool {
    if authority == "[::1]" {
        return true;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port))
            if port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p != 0) =>
        {
            host
        }
        Some(_) => return false,
        None => authority,
    };
    host.eq_ignore_ascii_case("localhost")
        || host == "[::1]"
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

type Content = (&'static str, Cow<'static, [u8]>);

fn route(input: &[u8], api: impl FnOnce(Option<u64>) -> Vec<u8>) -> Result<Content, &'static str> {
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
    if hosts.next().is_some() || !local_host(host) {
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
        "/api/live" => Ok(("application/json", Cow::Owned(api(None)))),
        path if path.starts_with("/api/live?") => {
            let since = path
                .strip_prefix("/api/live?since=")
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .ok_or(BAD_REQUEST)?;
            Ok(("application/json", Cow::Owned(api(Some(since)))))
        }
        _ => Err("404 Not Found"),
    }
}

async fn respond(
    mut stream: TcpStream,
    api: impl FnOnce(Option<u64>) -> Vec<u8>,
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
    let (status, mime, body) = match route(&buf[..used], api) {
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
        let server = tokio::spawn(serve(listener, |since| serde_json::to_vec(&since).unwrap()));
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
            assert!(get("/api/live", headers).await.starts_with("HTTP/1.1 403"));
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
            assert!(route(request.as_bytes(), |_| panic!("unexpected API call")).is_err());
        }
    }
}
