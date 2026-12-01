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
use std::{io, path::PathBuf, sync::Arc, time::Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DohConfig {
    pub hostname: String,
    pub ca_file: Option<PathBuf>,
    pub ca_pem: Option<String>,
}
fn system_roots() -> PathBuf {
    "/etc/ssl/certs/ca-certificates.crt".into()
}

pub(super) struct Client {
    host: DnsName<'static>,
    tls: tokio_rustls::TlsConnector,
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
            (None, file) => {
                let default = system_roots();
                for cert in CertificateDer::pem_file_iter(file.as_ref().unwrap_or(&default))
                    .map_err(io::Error::other)?
                {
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
        Ok(Self {
            host,
            tls: Arc::new(tls).into(),
        })
    }
    pub(super) fn query(
        &self,
        req: &[u8],
        id: u16,
        question: &wire::Question,
        state: &State,
        end: Instant,
    ) -> io::Result<Vec<u8>> {
        let socket = connect_upstream(state, end)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            tokio::time::timeout_at(end.into(), async {
                let stream = self
                    .tls
                    .connect(
                        ServerName::DnsName(self.host.clone()),
                        tokio::net::TcpStream::from_std(socket)?,
                    )
                    .await?;
                let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                let io = TokioIo::new(stream);
                let port = state.config.upstream.port();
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
                let request = builder
                    .body(Full::new(Bytes::copy_from_slice(req)))
                    .map_err(io::Error::other)?;
                let response = if h2 {
                    let (mut sender, connection) = conn::http2::handshake(TokioExecutor::new(), io)
                        .await
                        .map_err(io::Error::other)?;
                    tokio::spawn(connection);
                    sender.send_request(request).await
                } else {
                    let (mut sender, connection) =
                        conn::http1::handshake(io).await.map_err(io::Error::other)?;
                    tokio::spawn(connection);
                    sender.send_request(request).await
                }
                .map_err(io::Error::other)?;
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
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DoH deadline"))?
        })
    }
}
