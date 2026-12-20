//! Peer endpoints restricted to QUIC v1 and the deployment's TLS identity.
pub use perekat_peer_tls::{client_tls, client_tls_alpns, server_tls, server_tls_alpns, Identity};
pub use quinn;
use quinn::{
    congestion::{BbrConfig, CubicConfig},
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    ConnectionId, ConnectionIdGenerator, Endpoint, EndpointConfig, MtuDiscoveryConfig,
    TransportConfig, VarInt,
};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

const SHORT_CID_LEN: usize = 4;
const MTU_BLACK_HOLE_COOLDOWN: Duration = Duration::from_secs(2);
const MTU_REDISCOVERY_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CongestionControl {
    #[default]
    Bbr,
    Cubic,
}

struct ShortCidGenerator;

impl ConnectionIdGenerator for ShortCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut buf = [0u8; SHORT_CID_LEN];
        let _ = rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut buf);
        ConnectionId::new(&buf)
    }

    fn cid_len(&self) -> usize {
        SHORT_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn invalid(s: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s.to_string())
}

pub fn validate_server_name(name: &str) -> io::Result<()> {
    match rustls::pki_types::ServerName::try_from(name) {
        Ok(rustls::pki_types::ServerName::DnsName(_)) => Ok(()),
        _ => Err(invalid("QUIC SNI must be a valid DNS name")),
    }
}

/// Build a fresh `EndpointConfig` matching Perekat's QUIC v1 parameters so a
/// client can bind new ephemeral UDP sockets during make-before-break rotation.
pub fn endpoint_config(bind: SocketAddr, outer_mtu: u16) -> io::Result<EndpointConfig> {
    let overhead = if bind.is_ipv4() { 28 } else { 48 };
    let payload = outer_mtu
        .checked_sub(overhead)
        .filter(|x| *x >= 1200)
        .ok_or_else(|| invalid("QUIC v1 requires an outer UDP payload of at least 1200 bytes"))?;
    let mut endpoint = EndpointConfig::default();
    endpoint.supported_versions(vec![1]);
    endpoint.cid_generator(|| Box::new(ShortCidGenerator));
    endpoint.max_udp_payload_size(payload).map_err(invalid)?;
    Ok(endpoint)
}

fn settings(
    bind: SocketAddr,
    outer_mtu: u16,
    receive_bytes: usize,
    send_bytes: usize,
    cc: CongestionControl,
) -> io::Result<(EndpointConfig, Arc<TransportConfig>)> {
    let overhead = if bind.is_ipv4() { 28 } else { 48 };
    let payload = outer_mtu
        .checked_sub(overhead)
        .filter(|x| *x >= 1200)
        .ok_or_else(|| invalid("QUIC v1 requires an outer UDP payload of at least 1200 bytes"))?;
    let mut endpoint = EndpointConfig::default();
    endpoint.supported_versions(vec![1]);
    endpoint.cid_generator(|| Box::new(ShortCidGenerator));
    endpoint.max_udp_payload_size(payload).map_err(invalid)?;
    let mut discover = MtuDiscoveryConfig::default();
    discover
        .upper_bound(payload)
        .minimum_change(1)
        .black_hole_cooldown(MTU_BLACK_HOLE_COOLDOWN)
        .interval(MTU_REDISCOVERY_INTERVAL);
    let mut transport = TransportConfig::default();
    transport
        .min_mtu(1200)
        .initial_mtu(1200)
        .mtu_discovery_config(Some(discover));
    match cc {
        CongestionControl::Bbr => {
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        CongestionControl::Cubic => {
            transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
    }
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    transport.datagram_receive_buffer_size(Some(receive_bytes));
    transport.datagram_send_buffer_size(send_bytes);
    transport.keep_alive_interval(Some(Duration::from_secs(1)));
    transport.max_idle_timeout(Some(Duration::from_secs(8).try_into().map_err(invalid)?));
    Ok((endpoint, Arc::new(transport)))
}

pub fn client_endpoint(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
) -> io::Result<Endpoint> {
    let (config, client) = client_configuration(bind, id, alpn, outer_mtu, 2 * 1024 * 1024)?;
    let mut endpoint = Endpoint::new(
        config,
        None,
        UdpSocket::bind(bind)?,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(client);
    Ok(endpoint)
}

pub fn server_endpoint(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
) -> io::Result<Endpoint> {
    let (config, server) = server_configuration(bind, id, alpn, outer_mtu, 2 * 1024 * 1024)?;
    Endpoint::new(
        config,
        Some(server),
        UdpSocket::bind(bind)?,
        Arc::new(quinn::TokioRuntime),
    )
}

/// Build the standard QUIC configuration while leaving physical socket
/// ownership with a caller that pins the underlay interface.
pub fn client_configuration(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
    datagram_buffer: usize,
) -> io::Result<(EndpointConfig, quinn::ClientConfig)> {
    client_configuration_with_buffers(bind, id, alpn, outer_mtu, datagram_buffer, datagram_buffer)
}

/// Configure receive burst capacity separately from the outgoing DATAGRAM backlog.
pub fn client_configuration_with_buffers(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
    receive_bytes: usize,
    send_bytes: usize,
) -> io::Result<(EndpointConfig, quinn::ClientConfig)> {
    client_configuration_with_cc(
        bind,
        id,
        alpn,
        outer_mtu,
        receive_bytes,
        send_bytes,
        CongestionControl::default(),
    )
}

pub fn client_configuration_with_cc(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
    receive_bytes: usize,
    send_bytes: usize,
    cc: CongestionControl,
) -> io::Result<(EndpointConfig, quinn::ClientConfig)> {
    client_configuration_with_cc_alpns(
        bind,
        id,
        &[alpn.to_vec()],
        outer_mtu,
        receive_bytes,
        send_bytes,
        cc,
    )
}

pub fn client_configuration_with_cc_alpns(
    bind: SocketAddr,
    id: &dyn perekat_peer_tls::PeerCredentials,
    alpns: &[Vec<u8>],
    outer_mtu: u16,
    receive_bytes: usize,
    send_bytes: usize,
    cc: CongestionControl,
) -> io::Result<(EndpointConfig, quinn::ClientConfig)> {
    let (config, transport) = settings(bind, outer_mtu, receive_bytes, send_bytes, cc)?;
    let crypto = QuicClientConfig::try_from(client_tls_alpns(id, alpns)?).map_err(invalid)?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(transport);
    Ok((config, client))
}

pub fn server_configuration(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
    datagram_buffer: usize,
) -> io::Result<(EndpointConfig, quinn::ServerConfig)> {
    server_configuration_with_buffers(bind, id, alpn, outer_mtu, datagram_buffer, datagram_buffer)
}

/// Configure receive burst capacity separately from the outgoing DATAGRAM backlog.
pub fn server_configuration_with_buffers(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
    receive_bytes: usize,
    send_bytes: usize,
) -> io::Result<(EndpointConfig, quinn::ServerConfig)> {
    server_configuration_with_cc(
        bind,
        id,
        alpn,
        outer_mtu,
        receive_bytes,
        send_bytes,
        CongestionControl::default(),
    )
}

pub fn server_configuration_with_cc(
    bind: SocketAddr,
    id: &Identity,
    alpn: &[u8],
    outer_mtu: u16,
    receive_bytes: usize,
    send_bytes: usize,
    cc: CongestionControl,
) -> io::Result<(EndpointConfig, quinn::ServerConfig)> {
    server_configuration_with_cc_alpns(
        bind,
        id,
        &[alpn.to_vec()],
        outer_mtu,
        receive_bytes,
        send_bytes,
        cc,
    )
}

pub fn server_configuration_with_cc_alpns(
    bind: SocketAddr,
    id: &dyn perekat_peer_tls::PeerCredentials,
    alpns: &[Vec<u8>],
    outer_mtu: u16,
    receive_bytes: usize,
    send_bytes: usize,
    cc: CongestionControl,
) -> io::Result<(EndpointConfig, quinn::ServerConfig)> {
    let (config, transport) = settings(bind, outer_mtu, receive_bytes, send_bytes, cc)?;
    let crypto = QuicServerConfig::try_from(server_tls_alpns(id, alpns)?).map_err(invalid)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(transport);
    Ok((config, server))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn mtu_blackhole_recovery_timers_are_bounded() {
        assert!(MTU_BLACK_HOLE_COOLDOWN <= Duration::from_secs(5));
        assert!(MTU_REDISCOVERY_INTERVAL <= Duration::from_secs(120));
    }

    #[test]
    fn settings_builds_valid_v4_and_v6_configs_and_rejects_below_quic_min() {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        assert!(settings(v4, 1500, 1024 * 1024, 1024 * 1024, CongestionControl::Bbr).is_ok());
        assert!(settings(v6, 1500, 1024 * 1024, 1024 * 1024, CongestionControl::Cubic).is_ok());
        assert!(settings(v4, 1220, 1024 * 1024, 1024 * 1024, CongestionControl::Bbr).is_err());
    }
}
