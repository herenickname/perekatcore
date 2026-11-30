//! Mutually authenticated TLS 1.3 connections between the configured pair.
mod identity;
pub use identity::{
    client_tls, client_tls_alpns, server_tls, server_tls_alpns, EmbeddedIdentity, Identity,
    Material, PeerCredentials,
};
use rustls::{pki_types::ServerName, ProtocolVersion};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpSocket, TcpStream},
    time::timeout,
};
use tokio_rustls::{client, server, TlsAcceptor, TlsConnector};

const SETUP_TIMEOUT: Duration = Duration::from_secs(6);

fn verify_negotiation(conn: &rustls::CommonState, alpn: &[u8]) -> io::Result<()> {
    if conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
        && conn.alpn_protocol() == Some(alpn)
        && conn
            .peer_certificates()
            .is_some_and(|chain| !chain.is_empty())
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "required peer TLS 1.3 protocol not negotiated",
        ))
    }
}

pub async fn connect(
    bind: SocketAddr,
    peer: SocketAddr,
    server_name: &str,
    id: &Identity,
    alpn: &[u8],
) -> io::Result<client::TlsStream<TcpStream>> {
    if bind.is_ipv4() != peer.is_ipv4() || peer.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid peer or bind address",
        ));
    }
    let verifier = TlsConnector::from(Arc::new(client_tls(id, alpn)?));
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS peer name"))?;
    if !matches!(name, ServerName::DnsName(_)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected peer certificate DNS name",
        ));
    }
    let socket = if peer.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(bind)?;
    timeout(SETUP_TIMEOUT, async {
        let tcp = socket.connect(peer).await?;
        tcp.set_nodelay(true)?;
        let tls = verifier.connect(name, tcp).await?;
        verify_negotiation(tls.get_ref().1, alpn)?;
        Ok(tls)
    })
    .await?
}

pub struct Acceptor {
    tls: TlsAcceptor,
    alpn: Vec<u8>,
}

pub fn acceptor(id: &Identity, alpn: &[u8]) -> io::Result<Acceptor> {
    Ok(Acceptor {
        tls: TlsAcceptor::from(Arc::new(server_tls(id, alpn)?)),
        alpn: alpn.to_vec(),
    })
}

impl Acceptor {
    pub async fn accept(&self, tcp: TcpStream) -> io::Result<server::TlsStream<TcpStream>> {
        tcp.set_nodelay(true)?;
        let tls = timeout(SETUP_TIMEOUT, self.tls.accept(tcp)).await??;
        verify_negotiation(tls.get_ref().1, &self.alpn)?;
        Ok(tls)
    }
}
