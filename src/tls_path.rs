//! In-process RingBridge link between the Engine event loop and the TLS carrier worker.
use crate::config::{NetworkPath, Role};
use perekat_linux_io::{resolve_bound_ifindex, RingEndpoint};
use perekat_tls_carrier::{Carrier, Config, Fingerprint, Mode};
use std::{ffi::CStr, io};

pub struct TlsLink {
    pub carrier: Carrier,
    pub observed: (bool, u64),
    pub probe_slot: u64,
}

fn wan_interface(path: &NetworkPath) -> io::Result<(u32, String)> {
    let index = resolve_bound_ifindex(path.local.ip(), path.ifindex)?;
    let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: if_indextoname writes at most IFNAMSIZ bytes and returns a NUL-terminated name.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    let ifname = unsafe { CStr::from_ptr(name.as_ptr()) }
        .to_str()
        .map_err(io::Error::other)?
        .to_owned();
    Ok((index, ifname))
}

pub fn settings(path: &NetworkPath, role: Role, overhead: u16) -> io::Result<Config> {
    let tls = path.tls.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
    let (_, ifname) = wan_interface(path)?;
    let mode = match role {
        Role::Client => Mode::Dial {
            peer: path.peer.ok_or(io::ErrorKind::InvalidInput)?,
            server_name: tls.server_name.clone().ok_or(io::ErrorKind::InvalidInput)?,
        },
        Role::Server => Mode::Listen {
            peer_ip: path.peer.map(|p| p.ip()),
        },
    };
    let peer_cert_sha256 = tls
        .peer_cert_sha256
        .as_ref()
        .map(|s| {
            let mut hash = [0; 32];
            hex::decode_to_slice(s, &mut hash).map_err(io::Error::other)?;
            Ok::<_, io::Error>(hash)
        })
        .transpose()?;
    let path_overhead = path.overhead(overhead);
    let max_plain = path.policy_ceiling(overhead).saturating_sub(path_overhead);
    let fingerprint = match tls.fingerprint.as_deref() {
        None | Some("firefox") => Fingerprint::Firefox,
        Some("rustls") => Fingerprint::Rustls,
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tls.fingerprint must be \"firefox\" or \"rustls\"",
            ))
        }
    };
    Ok(Config {
        mode,
        bind: path.local,
        interface: Some(ifname),
        syn_hedge: tls.syn_hedge,
        ca_file: tls.ca_file.clone(),
        cert_file: tls.cert_file.clone(),
        key_file: tls.key_file.clone(),
        peer_cert_sha256,
        alpn: tls
            .alpn
            .as_ref()
            .map(|v| v.iter().map(|s| s.as_bytes().to_vec()).collect()),
        fingerprint,
        max_record: usize::from(max_plain) + perekat_secure_link::DATA_OVERHEAD,
    })
}

impl TlsLink {
    pub fn start(
        path: &NetworkPath,
        role: Role,
        overhead: u16,
        identity: Option<&perekat_peer_tls::EmbeddedIdentity>,
    ) -> io::Result<(Self, RingEndpoint)> {
        let connections = usize::from(path.tls.as_ref().and_then(|t| t.connections).unwrap_or(1));
        let (carrier, ring) = Carrier::start_pool(
            settings(path, role, overhead)?,
            connections,
            path.tls
                .as_ref()
                .and_then(|t| t.min_connections)
                .map(usize::from),
            identity.map(|id| id as &dyn perekat_peer_tls::PeerCredentials),
        )?;
        Ok((
            Self {
                carrier,
                observed: (false, 0),
                probe_slot: 0,
            },
            ring,
        ))
    }

    pub fn send_flow(
        &self,
        _ring: &RingEndpoint,
        flow_hash: Option<u64>,
        data: &[u8],
    ) -> io::Result<()> {
        let state = self.carrier.link_state();
        if !state.0 || state != self.observed {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.carrier.send_ring(state.1, flow_hash, data)
    }

    pub fn tx_depth(&self) -> usize {
        self.carrier.total_tx_depth()
    }

    pub fn matches_generation(&self, generation: u64) -> bool {
        let state = self.carrier.link_state();
        state.0 && state == self.observed && generation == state.1
    }
}
