//! Standard TLS 1.3 for one mutually authenticated gateway pair.
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        WebPkiClientVerifier,
    },
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    SignatureScheme,
};
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, BufReader},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub peer_cert_file: PathBuf,
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

fn certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(File::open(path)?);
    let chain: Vec<_> = rustls_pemfile::certs(&mut reader).collect::<Result<_, _>>()?;
    if chain.is_empty() {
        return Err(invalid("empty PEM certificate file"));
    }
    Ok(chain)
}

struct Material {
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    peer: CertificateDer<'static>,
}

impl Identity {
    fn load(&self, alpns: &[Vec<u8>]) -> io::Result<Material> {
        if alpns.is_empty()
            || alpns.len() > 8
            || alpns.iter().any(|a| a.is_empty() || a.len() > 255)
        {
            return Err(invalid("invalid ALPN list"));
        }
        let mut roots = RootCertStore::empty();
        for ca in certs(&self.ca_file)? {
            roots.add(ca).map_err(invalid)?;
        }
        let mut peer = certs(&self.peer_cert_file)?.into_iter();
        let pin = peer.next().expect("nonempty PEM");
        if peer.next().is_some() {
            return Err(invalid(
                "peer_cert_file must contain exactly one leaf certificate",
            ));
        }
        let chain = certs(&self.cert_file)?;
        if chain[0] == pin {
            return Err(invalid("local and peer certificates must be distinct"));
        }
        let key = rustls_pemfile::private_key(&mut BufReader::new(File::open(&self.key_file)?))?
            .ok_or_else(|| invalid("missing PEM private key"))?;
        Ok(Material {
            roots: Arc::new(roots),
            chain,
            key,
            peer: pin,
        })
    }
}

fn check_leaf(cert: &CertificateDer<'_>, pin: &CertificateDer<'_>) -> Result<(), Error> {
    if cert == pin {
        Ok(())
    } else {
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }
}

#[derive(Debug)]
struct PeerServer {
    pkix: Arc<WebPkiServerVerifier>,
    pin: CertificateDer<'static>,
}

impl ServerCertVerifier for PeerServer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        check_leaf(leaf, &self.pin)?;
        self.pkix
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.pkix.verify_tls12_signature(msg, cert, sig)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.pkix.verify_tls13_signature(msg, cert, sig)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.pkix.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct PeerClient {
    pkix: Arc<dyn ClientCertVerifier>,
    pin: CertificateDer<'static>,
}

impl ClientCertVerifier for PeerClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.pkix.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        check_leaf(leaf, &self.pin)?;
        self.pkix.verify_client_cert(leaf, intermediates, now)
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.pkix.verify_tls12_signature(msg, cert, sig)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.pkix.verify_tls13_signature(msg, cert, sig)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.pkix.supported_verify_schemes()
    }
}

pub fn client_tls(id: &Identity, alpn: &[u8]) -> io::Result<rustls::ClientConfig> {
    client_tls_alpns(id, &[alpn.to_vec()])
}

pub fn client_tls_alpns(id: &Identity, alpns: &[Vec<u8>]) -> io::Result<rustls::ClientConfig> {
    let material = id.load(alpns)?;
    let provider = Arc::new(default_provider());
    let pkix = WebPkiServerVerifier::builder_with_provider(material.roots, provider.clone())
        .build()
        .map_err(invalid)?;
    let verifier = PeerServer {
        pkix,
        pin: material.peer,
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(invalid)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(material.chain, material.key)
        .map_err(invalid)?;
    tls.alpn_protocols = alpns.to_vec();
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    Ok(tls)
}

pub fn server_tls(id: &Identity, alpn: &[u8]) -> io::Result<rustls::ServerConfig> {
    server_tls_alpns(id, &[alpn.to_vec()])
}

pub fn server_tls_alpns(id: &Identity, alpns: &[Vec<u8>]) -> io::Result<rustls::ServerConfig> {
    let material = id.load(alpns)?;
    let provider = Arc::new(default_provider());
    let pkix = WebPkiClientVerifier::builder_with_provider(material.roots, provider.clone())
        .build()
        .map_err(invalid)?;
    let verifier = PeerClient {
        pkix,
        pin: material.peer,
    };
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(invalid)?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(material.chain, material.key)
        .map_err(invalid)?;
    tls.alpn_protocols = alpns.to_vec();
    tls.send_tls13_tickets = 0;
    tls.max_early_data_size = 0;
    Ok(tls)
}
