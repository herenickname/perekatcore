use super::{connect_upstream, invalid, wire, State};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{client::conn, header, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, DnsName, ServerName},
    ClientConfig, RootCertStore,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DohConfig {
    pub hostname: String,
    pub ca_file: Option<PathBuf>,
    pub ca_pem: Option<String>,
}
impl DohConfig {
    /// External trust store used by this resolver, if it does not embed a CA.
    pub fn ca_path(&self) -> Option<&Path> {
        self.ca_pem.is_none().then(|| {
            self.ca_file
                .as_deref()
                .unwrap_or_else(|| Path::new("/etc/ssl/certs/ca-certificates.crt"))
        })
    }
}

pub(super) struct Client {
    host: DnsName<'static>,
    tls: tokio_rustls::TlsConnector,
    handle: tokio::runtime::Handle,
    next_gen: AtomicU64,
    h2: tokio::sync::Mutex<Option<(u64, conn::http2::SendRequest<Full<Bytes>>)>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    driver: Option<thread::JoinHandle<()>>,
}

fn clear_if_matching_gen<T>(slot: &mut Option<(u64, T)>, target_gen: Option<u64>) -> bool {
    if let Some(expected) = target_gen {
        if slot
            .as_ref()
            .is_some_and(|(current, _)| *current == expected)
        {
            *slot = None;
            return true;
        }
    }
    false
}
impl Drop for Client {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.driver.take() {
            let _ = j.join();
        }
    }
}
impl Client {
    pub(super) fn new(config: &DohConfig) -> io::Result<Self> {
        let host = DnsName::try_from(config.hostname.clone())
            .map_err(|_| invalid("invalid DoH hostname"))?;
        let mut roots = RootCertStore::empty();
        match (&config.ca_pem, &config.ca_file) {
            (Some(_), Some(_)) => return Err(invalid("choose doh.ca_pem or doh.ca_file")),
            (Some(pem), None) => {
                for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    roots
                        .add(cert.map_err(io::Error::other)?)
                        .map_err(io::Error::other)?;
                }
            }
            (None, _) => {
                let path = config
                    .ca_path()
                    .ok_or_else(|| invalid("missing DoH trust store"))?;
                for cert in CertificateDer::pem_file_iter(path).map_err(io::Error::other)? {
                    roots
                        .add(cert.map_err(io::Error::other)?)
                        .map_err(io::Error::other)?;
                }
            }
        }
        if roots.is_empty() {
            return Err(invalid("empty DoH trust store"));
        }
        let mut tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let handle = runtime.handle().clone();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let driver = thread::Builder::new()
            .name("perekat-doh".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                runtime.block_on(async move {
                    let _ = stop_rx.await;
                });
            })?;
        Ok(Self {
            host,
            tls: Arc::new(tls).into(),
            handle,
            next_gen: AtomicU64::new(0),
            h2: tokio::sync::Mutex::new(None),
            stop: Some(stop_tx),
            driver: Some(driver),
        })
    }

    fn build_request(&self, req: &[u8], port: u16, h2: bool) -> io::Result<Request<Full<Bytes>>> {
        let authority = if port == 443 {
            self.host.as_ref().to_owned()
        } else {
            format!("{}:{port}", self.host.as_ref())
        };
        let uri = if h2 {
            format!("https://{authority}/dns-query")
        } else {
            "/dns-query".into()
        };
        let mut builder = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/dns-message")
            .header(header::ACCEPT, "application/dns-message");
        if !h2 {
            builder = builder.header(header::HOST, authority);
        }
        builder
            .body(Full::new(Bytes::copy_from_slice(req)))
            .map_err(io::Error::other)
    }

    async fn send_once(
        &self,
        req: &[u8],
        id: u16,
        question: &wire::Question,
        state: &State,
        end: Instant,
        use_cached_h2: bool,
        used_gen: &mut Option<u64>,
    ) -> io::Result<Vec<u8>> {
        let port = state.config.upstream.port();
        let response = if use_cached_h2 {
            let cached = {
                let mut guard = self.h2.lock().await;
                if guard.as_ref().is_some_and(|(_, s)| s.is_ready()) {
                    guard.clone()
                } else {
                    *guard = None;
                    None
                }
            };
            if let Some((gen_id, mut sender)) = cached {
                *used_gen = Some(gen_id);
                let request = self.build_request(req, port, true)?;
                match sender.send_request(request).await {
                    Ok(resp) => resp,
                    Err(_) => {
                        let mut guard = self.h2.lock().await;
                        clear_if_matching_gen(&mut guard, Some(gen_id));
                        drop(guard);
                        self.connect_and_send(req, state, end, used_gen).await?
                    }
                }
            } else {
                self.connect_and_send(req, state, end, used_gen).await?
            }
        } else {
            self.connect_and_send(req, state, end, used_gen).await?
        };
        if !response.status().is_success()
            || !response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .map(str::trim)
                .is_some_and(|v| v.eq_ignore_ascii_case("application/dns-message"))
        {
            return Err(invalid("unexpected DoH response"));
        }
        let body = Limited::new(response.into_body(), 65535)
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        if wire::answer(&body, id, question)? {
            return Err(invalid("truncated DoH answer"));
        }
        Ok(body.to_vec())
    }

    async fn connect_and_send(
        &self,
        req: &[u8],
        state: &State,
        end: Instant,
        used_gen: &mut Option<u64>,
    ) -> io::Result<hyper::Response<hyper::body::Incoming>> {
        let socket = connect_upstream(state, end)?;
        let stream = self
            .tls
            .connect(
                ServerName::DnsName(self.host.clone()),
                tokio::net::TcpStream::from_std(socket)?,
            )
            .await?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(stream);
        let request = self.build_request(req, state.config.upstream.port(), h2)?;
        if h2 {
            let (mut sender, connection) = conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(connection);
            let gen_id = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
            *used_gen = Some(gen_id);
            *self.h2.lock().await = Some((gen_id, sender.clone()));
            sender.send_request(request).await.map_err(io::Error::other)
        } else {
            *used_gen = None;
            let (mut sender, connection) =
                conn::http1::handshake(io).await.map_err(io::Error::other)?;
            tokio::spawn(connection);
            sender.send_request(request).await.map_err(io::Error::other)
        }
    }

    pub(super) fn query(
        &self,
        req: &[u8],
        id: u16,
        question: &wire::Question,
        state: &State,
        end: Instant,
    ) -> io::Result<Vec<u8>> {
        self.handle.block_on(async {
            let mut used_gen = None;
            // Keep the same request future across wakeups. A quiet TLS or
            // HTTP/2 peer must not hold shutdown until the upstream timeout.
            let error = {
                let mut exchange = std::pin::pin!(self.send_once(
                    req,
                    id,
                    question,
                    state,
                    end,
                    true,
                    &mut used_gen
                ));
                loop {
                    if let Err(e) = state.alive(end) {
                        break e;
                    }
                    let wake = end.min(Instant::now() + Duration::from_millis(50));
                    if let Ok(result) =
                        tokio::time::timeout_at(wake.into(), exchange.as_mut()).await
                    {
                        return result;
                    }
                }
            };
            let mut guard = self.h2.lock().await;
            clear_if_matching_gen(&mut guard, used_gen);
            Err(error)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::clear_if_matching_gen;

    #[test]
    fn late_timeout_only_evicts_the_matching_h2_generation() {
        let mut slot = Some((2u64, "fresh_h2_sender"));
        assert!(!clear_if_matching_gen(&mut slot, Some(1)));
        assert_eq!(slot, Some((2, "fresh_h2_sender")));
        assert!(!clear_if_matching_gen(&mut slot, None));
        assert_eq!(slot, Some((2, "fresh_h2_sender")));
        assert!(clear_if_matching_gen(&mut slot, Some(2)));
        assert!(slot.is_none());
    }
}
