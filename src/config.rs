use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

mod failover;

pub const MAX_RECORD_MTU: u16 = 9216;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Server,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeIdentity {
    pub private_key: String,
    pub peer_public_key: String,
    pub gre_key: Option<String>,
    pub tls: Option<perekat_peer_tls::EmbeddedIdentity>,
}
impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeIdentity(<redacted>)")
    }
}
impl Drop for NodeIdentity {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
        self.gre_key.zeroize();
    }
}
fn secret_hex(s: &str) -> io::Result<zeroize::Zeroizing<[u8; 32]>> {
    let mut key = zeroize::Zeroizing::new([0; 32]);
    hex::decode_to_slice(s, key.as_mut_slice())
        .map_err(|_| invalid("expected a private key with 64 hex digits"))?;
    if *key == [0; 32] {
        return Err(invalid("private key must be nonzero"));
    }
    Ok(key)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    bundle_paths: bool,
    #[serde(skip)]
    pub(crate) source_file: PathBuf,
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    pub(crate) fixed: [u8; 32],
    pub role: Role,
    pub identity: Option<NodeIdentity>,
    #[serde(default)]
    pub private_key_file: PathBuf,
    #[serde(default)]
    pub peer_public_key: String,
    pub failover: Option<failover::Backup>,
    pub tun: Tunnel,
    pub paths: Vec<NetworkPath>,
    #[serde(default = "default_floor")]
    pub floor_outer_mtu: u16,
    #[serde(default = "default_rekey_seconds")]
    pub rekey_seconds: u64,
    pub stats_file: Option<PathBuf>,
    pub dashboard_listen: Option<SocketAddr>,
    pub dashboard_history_file: Option<PathBuf>,
    #[serde(default)]
    pub dashboard_lan: bool,
    #[serde(default)]
    pub enable_ip_forward: bool,
    #[serde(default)]
    pub gateway_repair: bool,
    pub gateway: Option<perekat_gateway::GatewayConfig>,
    pub routing: Option<crate::routing::RoutingConfig>,
    pub socks: Option<crate::routing::SocksConfig>,
    pub dns: Option<perekat_dns::DnsConfig>,
    #[serde(default)]
    pub traffic: Traffic,
    #[serde(default)]
    pub split_tcp: Option<SplitTcpConfig>,
}

fn default_split_port() -> u16 {
    4443
}
fn default_origin_cc() -> String {
    "bbr".to_owned()
}
fn default_split_sock_buf() -> usize {
    4 * 1024 * 1024
}
fn default_split_lowat() -> usize {
    65536
}
fn default_split_stream_win() -> usize {
    8 * 1024 * 1024
}
fn default_split_total_mem() -> usize {
    64 * 1024 * 1024
}
fn default_split_scheduler() -> String {
    "auto".to_owned()
}
fn default_split_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitTcpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_split_port")]
    pub listen_port: u16,
    #[serde(default = "default_origin_cc")]
    pub origin_cc: String,
    #[serde(default = "default_split_sock_buf")]
    pub socket_buffer_bytes: usize,
    #[serde(default = "default_split_lowat")]
    pub notsent_lowat_bytes: usize,
    #[serde(default = "default_split_stream_win")]
    pub max_stream_window_bytes: usize,
    #[serde(default = "default_split_total_mem")]
    pub max_total_memory_bytes: usize,
    #[serde(default = "default_split_scheduler")]
    pub scheduler: String,
    #[serde(default = "default_split_true")]
    pub install_nft: bool,
}

impl Default for SplitTcpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_port: default_split_port(),
            origin_cc: default_origin_cc(),
            socket_buffer_bytes: default_split_sock_buf(),
            notsent_lowat_bytes: default_split_lowat(),
            max_stream_window_bytes: default_split_stream_win(),
            max_total_memory_bytes: default_split_total_mem(),
            scheduler: default_split_scheduler(),
            install_nft: true,
        }
    }
}

fn default_floor() -> u16 {
    1200
}
fn default_rekey_seconds() -> u64 {
    120
}
fn default_outer_mtu() -> u16 {
    1500
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    pub ipv6: Option<perekat_gateway::Ipv6>,
    pub name: String,
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Udp,
    Tls,
    Gre,
    Quic,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsPath {
    #[serde(default)]
    pub ca_file: PathBuf,
    #[serde(default)]
    pub cert_file: PathBuf,
    #[serde(default)]
    pub key_file: PathBuf,
    pub server_name: Option<String>,
    pub peer_cert_sha256: Option<String>,
    pub record_mtu: Option<u16>,
    #[serde(default)]
    pub connections: Option<u8>,
    pub min_connections: Option<u8>,
    #[serde(default)]
    pub syn_hedge: bool,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicPath {
    #[serde(default)]
    pub ca_file: PathBuf,
    #[serde(default)]
    pub cert_file: PathBuf,
    #[serde(default)]
    pub key_file: PathBuf,
    #[serde(default)]
    pub peer_cert_file: PathBuf,
    pub server_name: Option<String>,
    #[serde(default)]
    pub congestion_control: Option<String>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPath {
    pub wan_cost_ms: Option<u16>,
    pub name: String,
    #[serde(default)]
    pub gre_autopeer: bool,
    pub gre_key_file: Option<PathBuf>,
    #[serde(default)]
    pub transport: Transport,
    pub tls: Option<TlsPath>,
    pub quic: Option<QuicPath>,
    pub local: SocketAddr,
    pub peer: Option<SocketAddr>,
    #[serde(default)]
    pub interface: Option<String>,
    pub ifindex: Option<u32>,
    #[serde(default = "default_outer_mtu")]
    pub outer_mtu: u16,
}

impl NetworkPath {
    pub fn overhead(&self, udp_overhead: u16) -> u16 {
        let ip = if self.local.is_ipv4() { 20 } else { 40 };
        match self.transport {
            Transport::Gre => udp_overhead - 4 + perekat_linux_io::GRE_ENVELOPE_OVERHEAD as u16,
            // Single-crypto QUIC v1 DATAGRAM with 4-byte CID (1 + 4 + 4 + 16 + 3 = 28B on UDP).
            Transport::Quic => ip + 8 + 28,
            // Single-crypto mTLS 1.3 TCP stream with 2B length framing.
            Transport::Tls => ip + 4,
            Transport::Udp => udp_overhead,
        }
    }
    /// The path policy uses outer L3 accounting units; on TLS this expresses
    /// the bounded stream record ceiling without adding Noise overhead.
    pub fn policy_ceiling(&self, overhead: u16) -> u16 {
        let path_overhead = self.overhead(overhead);
        match &self.tls {
            Some(tls) => tls
                .record_mtu
                .map(|r| r.saturating_add(path_overhead))
                .unwrap_or(self.outer_mtu),
            None => self.outer_mtu,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Traffic {
    pub qos: Option<crate::qos::Settings>,
    /// Opt in to flow affinity across freshly proven transports for bulk TCP.
    #[serde(default)]
    pub multipath_tcp: bool,
    /// Apply exploratory weighting from passively observed receipt rates.
    #[serde(default)]
    pub multipath_rate_bias: bool,
    /// L3 multipath selection mode: "datagram-first" (default) keeps TCP/443 as
    /// hot standby to avoid L3 TCP-over-TCP; "balanced" spreads across all paths.
    #[serde(default)]
    pub multipath_mode: Option<String>,
    /// Include current TCP endpoint tuples and path IDs in private status output.
    #[serde(default)]
    pub flow_affinity_receipts: bool,
    #[serde(default)]
    pub destination_mtu: bool,
    #[serde(default)]
    pub compact_mtu: Option<bool>,
    #[serde(default)]
    pub compact_six: Option<bool>,
    /// Linux recvmmsg batches outer UDP receive only; the wire format is unchanged.
    #[serde(default)]
    pub batch_receive: Option<bool>,
    #[serde(default)]
    pub probe_repair: Option<bool>,
    #[serde(default)]
    pub tun_gso: Option<bool>,
    #[serde(default)]
    pub tun_gro: Option<bool>,
    #[serde(default)]
    pub batch_send: Option<bool>,
    /// Monitor alternate paths while carrying traffic. Optional classification
    /// rules can restrict early switching to explicitly selected packets.
    #[serde(default)]
    pub fast_roaming: Option<bool>,
    #[serde(default)]
    pub bulk_fec: Option<bool>,
    #[serde(default)]
    pub bulk_fec_dual: Option<bool>,
    #[serde(default)]
    pub bulk_arq: Option<bool>,
    #[serde(default)]
    pub arq_fec: Option<bool>,
    #[serde(default)]
    pub realtime_udp_ports: Vec<u16>,
    #[serde(default)]
    pub realtime_tcp_ports: Vec<u16>,
    pub outer_realtime_dscp: Option<u8>,
    #[serde(default)]
    pub realtime_dscp: Vec<u8>,
}

impl Traffic {
    // Recovery is negotiated per path. Unspecified child features follow the
    // parent, so one explicit opt-out disables the entire dependent subtree.
    pub fn fec_enabled(&self) -> bool {
        self.bulk_fec.unwrap_or(true)
    }
    pub fn dual_enabled(&self) -> bool {
        self.bulk_fec_dual.unwrap_or_else(|| self.fec_enabled())
    }
    pub fn arq_enabled(&self) -> bool {
        self.bulk_arq.unwrap_or_else(|| self.fec_enabled())
    }
    pub fn hybrid_enabled(&self) -> bool {
        self.arq_fec.unwrap_or_else(|| self.arq_enabled())
    }

    /// Unmarked installations use the general roaming policy automatically.
    /// Existing explicit classifiers keep their opt-in fast policy.
    pub fn roaming_enabled(&self) -> bool {
        self.fast_roaming
            .unwrap_or_else(|| self.multipath_tcp || self.shared_path())
    }
    pub fn shared_path(&self) -> bool {
        self.realtime_tcp_ports.is_empty()
            && self.realtime_udp_ports.is_empty()
            && self.realtime_dscp.is_empty()
    }
    pub fn multipath_datagram_first(&self) -> bool {
        self.multipath_mode.as_deref() != Some("balanced")
    }
}

/// Outcome of evaluating an interface poll / netlink event for a `path.interface` path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebindDecision {
    MarkDown,
    Rebind {
        new_ip: Ipv4Addr,
        new_ifindex: u32,
        effective_up: bool,
    },
    RecoverUp,
    Unchanged,
}

/// Resolve a path whose trailing components may not exist yet (for example,
/// an uncreated install bundle directory). Resolves existing prefixes and
/// symlinks while lexically collapsing `.` and `..` on non-existent tails.
pub(crate) fn resolve_future_path(path: &Path) -> io::Result<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut pending: VecDeque<OsString> = abs
        .components()
        .filter_map(|c| match c {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
            Component::ParentDir => Some(OsString::from("..")),
            Component::Normal(s) => Some(s.to_os_string()),
        })
        .collect();
    let mut cur = PathBuf::from("/");
    let mut hops = 0usize;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            if cur.exists() {
                if let Ok(canon) = cur.canonicalize() {
                    cur = canon;
                }
            }
            cur.pop();
            continue;
        }
        cur.push(&part);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                hops += 1;
                if hops > 40 {
                    return Err(invalid("stats_file symlink loop"));
                }
                let link = fs::read_link(&cur)?;
                if link.is_absolute() {
                    cur = PathBuf::from("/");
                } else {
                    cur.pop();
                }
                let mut parts = Vec::new();
                for c in link.components() {
                    match c {
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                        Component::ParentDir => parts.push(OsString::from("..")),
                        Component::Normal(s) => parts.push(s.to_os_string()),
                    }
                }
                for p in parts.into_iter().rev() {
                    pending.push_front(p);
                }
            }
        }
    }
    Ok(cur)
}

/// Check before each atomic replacement too. A missing output directory may
/// later appear as an alias of the directory containing an input file.
pub(crate) fn check_stats_target(target: &Path, inputs: &[PathBuf]) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let conflict = || invalid("stats_file aliases the configuration, executable or an input file");
    if inputs.iter().any(|input| input == target) {
        return Err(conflict());
    }
    if let Ok(resolved) = resolve_future_path(target) {
        if inputs.iter().any(|input| {
            *input == resolved
                || resolve_future_path(input).is_ok_and(|other| other == resolved)
        }) {
            return Err(conflict());
        }
    }
    let output = match fs::metadata(target) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // A protected file can briefly disappear while being edited.
            // Resolve the pinned output directory independently of the leaf.
            if let (Some(parent), Some(name)) = (target.parent(), target.file_name()) {
                let resolved = parent
                    .canonicalize()
                    .or_else(|err| match (parent.parent(), parent.file_name()) {
                        (Some(base), Some(leaf)) if err.kind() == io::ErrorKind::NotFound => {
                            base.canonicalize().map(|dir| dir.join(leaf))
                        }
                        _ => Err(err),
                    })
                    .map(|dir| dir.join(name));
                if resolved.is_ok_and(|path| inputs.contains(&path)) {
                    return Err(conflict());
                }
            }
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if output.is_file() && output.mode() & 0o111 != 0 {
        return Err(invalid("stats_file must not replace an executable file"));
    }
    for input in inputs {
        match fs::metadata(input) {
            Ok(meta) if (meta.dev(), meta.ino()) == (output.dev(), output.ino()) => {
                return Err(conflict());
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        let mut file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        let mut text = zeroize::Zeroizing::new(Vec::new());
        file.read_to_end(&mut text)?;
        let mut config: Self = serde_json::from_slice(&text).map_err(|e| invalid(e.to_string()))?;
        if config.identity.is_some()
            && (!metadata.is_file() || metadata.permissions().mode() & 0o077 != 0)
        {
            return Err(invalid(
                "a config with embedded private keys requires owner-only permissions (chmod 600)",
            ));
        }
        if config.bundle_paths || config.identity.is_some() {
            let dir = path.canonicalize()?.parent().unwrap().to_owned();
            let resolve = |p: &mut PathBuf| {
                if !p.as_os_str().is_empty() && p.is_relative() {
                    *p = dir.join(&*p);
                }
            };
            if config.identity.is_some() {
                if let Some(stats) = &mut config.stats_file {
                    resolve(stats);
                }
            }
            resolve(&mut config.private_key_file);
            if let Some(b) = &mut config.failover {
                resolve(&mut b.private_key_file);
            }
            for p in &mut config.paths {
                if let Some(k) = &mut p.gre_key_file {
                    resolve(k);
                }
                if let Some(t) = &mut p.tls {
                    for f in [&mut t.ca_file, &mut t.cert_file, &mut t.key_file] {
                        resolve(f);
                    }
                }
                if let Some(q) = &mut p.quic {
                    for f in [
                        &mut q.ca_file,
                        &mut q.cert_file,
                        &mut q.key_file,
                        &mut q.peer_cert_file,
                    ] {
                        resolve(f);
                    }
                }
            }
            if let Some(r) = &mut config.routing {
                for f in &mut r.direct_cidr_files {
                    resolve(f);
                }
            }
            for d in config.dns.iter_mut().chain(
                config
                    .routing
                    .iter_mut()
                    .filter_map(|r| r.direct_dns.as_mut()),
            ) {
                if let Some(https) = &mut d.doh {
                    if let Some(p) = &mut https.ca_file {
                        resolve(p);
                    }
                }
            }
        }
        if std::env::var_os("PEREKAT_MULTIPATH_TCP").as_deref() == Some(std::ffi::OsStr::new("1")) {
            config.traffic.multipath_tcp = true;
        }
        if let Some(r) = &mut config.routing {
            r.dual_stack = config.tun.ipv6.is_some();
        }
        config.validate()?;
        #[cfg(target_os = "linux")]
        {
            config.fixed = crate::runtime::reload::fixed(&text)?;
        }
        if config.failover.is_some() {
            config.swap_profile();
            config.validate()?;
            config.swap_profile();
        }
        config.source_file = path.to_owned();
        if let Some(file) = &config.dashboard_history_file {
            if let Err(e) = check_stats_target(file, &config.history_inputs()) {
                if e.kind() == io::ErrorKind::InvalidInput {
                    return Err(e);
                }
            }
        }
        if let Some(stats) = &config.stats_file {
            // Reject configuration conflicts here. Transient filesystem errors
            // belong to the writer, which retries without disrupting traffic.
            if let Err(e) = check_stats_target(stats, &config.stats_inputs()) {
                if e.kind() == io::ErrorKind::InvalidInput {
                    return Err(e);
                }
            }
        }
        Ok(config)
    }

    pub(crate) fn history_inputs(&self) -> Vec<PathBuf> {
        let mut inputs = self.protected_inputs();
        inputs.extend(self.stats_file.clone());
        inputs
    }

    pub(crate) fn stats_inputs(&self) -> Vec<PathBuf> {
        let mut inputs = self.protected_inputs();
        inputs.extend(self.dashboard_history_file.clone());
        inputs
    }

    fn protected_inputs(&self) -> Vec<PathBuf> {
        let mut inputs = Vec::new();
        // Keep both the configured name and its resolved destination, even
        // if a parent symlink changes while the gateway is running.
        let mut protect = |file: &Path| {
            if file.as_os_str().is_empty() {
                return;
            }
            inputs.push(file.to_owned());
            if let Ok(resolved) = file.canonicalize() {
                if resolved != file {
                    inputs.push(resolved);
                }
            }
        };
        if let Ok(binary) = std::env::current_exe() {
            protect(&binary);
        }
        // A systemd install can create this after the initial config check.
        protect(Path::new("/etc/systemd/system/perekat.service"));
        protect(&self.source_file);
        protect(&self.private_key_file);
        if let Some(b) = &self.failover {
            protect(&b.private_key_file);
        }
        for path in &self.paths {
            if let Some(key) = &path.gre_key_file {
                protect(key);
            }
            if let Some(tls) = &path.tls {
                protect(&tls.ca_file);
                protect(&tls.cert_file);
                protect(&tls.key_file);
            }
            if let Some(quic) = &path.quic {
                protect(&quic.ca_file);
                protect(&quic.cert_file);
                protect(&quic.key_file);
                protect(&quic.peer_cert_file);
            }
        }
        if let Some(routing) = &self.routing {
            for file in &routing.direct_cidr_files {
                protect(file);
            }
        }
        let direct = self.routing.as_ref().and_then(|r| r.direct_dns.as_ref());
        for dns in self.dns.iter().chain(direct) {
            if let Some(file) = dns.doh.as_ref().and_then(|doh| doh.ca_path()) {
                protect(file);
            }
        }
        inputs.sort_unstable();
        inputs.dedup();
        inputs
    }

    /// Resolve `paths[*].interface` into concrete local IPv4 addresses and interface
    /// indices at daemon startup (waiting briefly for DHCP on cold boot).
    pub fn resolve_path_interfaces(&mut self) -> io::Result<()> {
        let mut resolved_any = false;
        for p in &mut self.paths {
            let Some(iface) = p.interface.clone() else {
                continue;
            };
            if p.wan_cost_ms.is_some() {
                let found = perekat_linux_io::interface_ipv4(&iface)?;
                p.local
                    .set_ip(found.map_or(Ipv4Addr::UNSPECIFIED, |(ip, _)| ip).into());
                p.ifindex = found.map(|(_, index)| index);
                resolved_any = true;
                continue;
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            let (ip, ifindex) = loop {
                if let Some(found) = perekat_linux_io::interface_ipv4(&iface)? {
                    break found;
                }
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("no IPv4 address available on interface {iface}"),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            };
            p.local.set_ip(ip.into());
            p.ifindex = Some(ifindex);
            resolved_any = true;
        }
        if resolved_any {
            self.validate()?;
        }
        Ok(())
    }

    /// Validate a candidate IPv4 and `ifindex` before hot-rebinding `paths[idx]` at runtime.
    pub fn valid_rebind_ipv4(&self, idx: usize, new_ip: Ipv4Addr, new_ifindex: u32) -> bool {
        if idx >= self.paths.len()
            || new_ifindex == 0
            || new_ip.is_unspecified()
            || new_ip.is_multicast()
            || new_ip.is_broadcast()
            || new_ip == self.tun.local
            || new_ip == self.tun.peer
        {
            return false;
        }
        if self
            .routing
            .as_ref()
            .and_then(|r| r.direct_gateway)
            .is_some_and(|gw| gw == new_ip)
        {
            return false;
        }
        if let Some(b) = &self.failover {
            let addr = std::net::IpAddr::V4(new_ip);
            if new_ip.is_loopback()
                || !(1..224).contains(&new_ip.octets()[0])
                || b.peers.iter().any(|a| a.ip() == addr)
                || self
                    .paths
                    .iter()
                    .any(|p| p.peer.is_some_and(|a| a.ip() == addr))
            {
                return false;
            }
        }
        let p = &self.paths[idx];
        let new_local = SocketAddr::new(std::net::IpAddr::V4(new_ip), p.local.port());
        if p.peer.is_some_and(|remote| {
            remote.ip() == std::net::IpAddr::V4(new_ip) || remote == new_local
        }) {
            return false;
        }
        if p.transport == Transport::Gre {
            if !(1..224).contains(&new_ip.octets()[0]) || p.local.port() != 0 {
                return false;
            }
            for (j, other) in self.paths.iter().enumerate() {
                if j != idx
                    && other.transport == Transport::Gre
                    && other.local == new_local
                    && (other.peer == p.peer || other.gre_autopeer || p.gre_autopeer)
                    && (other.ifindex.is_none() || other.ifindex == Some(new_ifindex))
                {
                    return false;
                }
            }
        } else if new_local.port() != 0 {
            for (j, other) in self.paths.iter().enumerate() {
                if j == idx {
                    continue;
                }
                let same_iface = other.ifindex.is_none() || other.ifindex == Some(new_ifindex);
                if same_iface
                    && other.local == new_local
                    && (other.transport == p.transport
                        || (matches!(p.transport, Transport::Udp | Transport::Quic)
                            && matches!(other.transport, Transport::Udp | Transport::Quic)
                            && (p.transport == Transport::Quic
                                || other.transport == Transport::Quic)))
                {
                    return false;
                }
            }
        }
        true
    }

    /// Pure state transition for `rebind_changed_interfaces` so link-down is never
    /// cleared while physical carrier is absent or a DOWN event was just drained.
    pub fn decide_rebind(
        &self,
        idx: usize,
        current_ip: std::net::IpAddr,
        current_ifindex: Option<u32>,
        was_link_down: bool,
        observed: Option<(Ipv4Addr, u32, bool)>,
        saw_netlink_down: bool,
    ) -> RebindDecision {
        let Some((new_ip, new_ifindex, link_up)) = observed else {
            return RebindDecision::MarkDown;
        };
        if !self.valid_rebind_ipv4(idx, new_ip, new_ifindex) {
            return RebindDecision::MarkDown;
        }
        let effective_up = link_up && !saw_netlink_down;
        if current_ip != std::net::IpAddr::V4(new_ip) || current_ifindex != Some(new_ifindex) {
            return RebindDecision::Rebind {
                new_ip,
                new_ifindex,
                effective_up,
            };
        }
        if !effective_up {
            return RebindDecision::MarkDown;
        }
        if was_link_down {
            RebindDecision::RecoverUp
        } else {
            RebindDecision::Unchanged
        }
    }

    pub fn embedded_tls(&self) -> Option<&perekat_peer_tls::EmbeddedIdentity> {
        self.identity.as_ref()?.tls.as_ref()
    }

    pub fn local_identity(&self) -> crate::Result<perekat_secure_link::Identity> {
        let own = match &self.identity {
            Some(id) => perekat_secure_link::Identity::from_secret(*secret_hex(&id.private_key)?)?,
            None => crate::identity(&self.private_key_file)?,
        };
        if own.public_key() == self.key()? {
            return Err("peer key equals the local identity".into());
        }
        Ok(own)
    }
    pub fn gre_secret(
        &self,
        path: &NetworkPath,
        own: &perekat_secure_link::Identity,
    ) -> crate::Result<zeroize::Zeroizing<[u8; 32]>> {
        let key = match &self.identity {
            Some(id) => secret_hex(id.gre_key.as_deref().ok_or("missing identity.gre_key")?)?,
            None => crate::read_private_key(
                path.gre_key_file.as_deref().ok_or("missing gre_key_file")?,
            )?,
        };
        if *key == [0; 32] || *key == *zeroize::Zeroizing::new(own.secret_bytes()) {
            return Err("expected a distinct random GRE key".into());
        }
        Ok(key)
    }

    pub fn key(&self) -> io::Result<[u8; 32]> {
        let mut key = [0; 32];
        hex::decode_to_slice(
            self.identity
                .as_ref()
                .map_or(self.peer_public_key.as_str(), |id| &id.peer_public_key),
            &mut key,
        )
        .map_err(|_| invalid("peer_public_key must be 64 hex digits"))?;
        if key == [0; 32] {
            return Err(invalid("peer public key is zero"));
        }
        Ok(key)
    }

    pub fn largest_overhead(&self) -> u16 {
        self.paths
            .iter()
            .map(|p| p.overhead(self.overhead()))
            .max()
            .expect("validated nonempty paths")
    }
    #[cfg(target_os = "linux")]
    pub fn max_record_plain(&self) -> u16 {
        let udp = self.overhead();
        self.paths
            .iter()
            .map(|p| p.policy_ceiling(udp) - p.overhead(udp))
            .max()
            .expect("validated paths")
    }
    pub fn overhead(&self) -> u16 {
        let outer_ip = if self.paths[0].local.is_ipv4() {
            20
        } else {
            40
        };
        outer_ip + 8 + perekat_secure_link::DATA_OVERHEAD as u16
    }

    fn validate_tls_source(&self, files: &[&PathBuf]) -> io::Result<()> {
        if self.identity.is_some() {
            if self.embedded_tls().is_none() || files.iter().any(|f| !f.as_os_str().is_empty()) {
                return Err(invalid(
                    "TLS and QUIC paths in a standalone config use identity.tls",
                ));
            }
        } else if files.iter().any(|f| !f.is_absolute()) {
            return Err(invalid("TLS credential files must have absolute paths"));
        }
        Ok(())
    }
    fn validate(&self) -> io::Result<()> {
        self.key()?;
        if self.traffic.qos.is_some_and(|q| !q.valid()) {
            return Err(invalid("traffic.qos requires 2..100 ms target and 256 <= min <= initial <= max <= 10000000 kbps"));
        }
        if let Some(b) = &self.failover {
            b.validate(self)?;
        }
        if self.traffic.hybrid_enabled() && !self.traffic.arq_enabled() {
            return Err(invalid("arq_fec requires bulk_arq"));
        }
        if self.traffic.arq_enabled() && !self.traffic.fec_enabled() {
            return Err(invalid("bulk_arq requires bulk_fec"));
        }
        if self.traffic.dual_enabled() && !self.traffic.fec_enabled() {
            return Err(invalid("bulk_fec_dual requires bulk_fec"));
        }
        if !(5..=3600).contains(&self.rekey_seconds) {
            return Err(invalid("rekey_seconds must be 5 through 3600"));
        }
        crate::routing::validate(self)?;
        if self.dashboard_lan
            && (self.dashboard_listen.is_none()
                || !matches!(
                    self.gateway,
                    Some(perekat_gateway::GatewayConfig::Client { .. })
                ))
        {
            return Err(invalid(
                "dashboard_lan needs a client gateway and dashboard",
            ));
        }
        if let Some(file) = &self.dashboard_history_file {
            if self.dashboard_listen.is_none() || !file.is_absolute() || file.file_name().is_none()
            {
                return Err(invalid(
                    "dashboard_history_file needs a dashboard and absolute filename",
                ));
            }
        }
        if let Some(addr) = self.dashboard_listen {
            let lan_allowed = match (addr.ip(), &self.gateway) {
                (
                    std::net::IpAddr::V4(ip),
                    Some(perekat_gateway::GatewayConfig::Client { source_cidr, .. }),
                ) => ip.is_private() && source_cidr.contains(&ip),
                _ => false,
            };
            if self.role != Role::Client
                || (!addr.ip().is_loopback() && !lan_allowed)
                || addr.port() == 0
            {
                return Err(invalid(
                    "dashboard_listen requires a client, a loopback or client-gateway LAN IPv4 address, and a nonzero port",
                ));
            }
        }
        if let Some(dns) = &self.dns {
            dns.validate()?;
        }
        if self.paths.is_empty() || self.paths.len() > 8 {
            return Err(invalid("configure 1 to 8 paths"));
        }
        if self.tun.name.is_empty()
            || self.tun.name.len() > 15
            || self.tun.name == "lo"
            || !self.tun.name.as_bytes()[0].is_ascii_alphanumeric()
            || !self
                .tun
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err(invalid("invalid TUN interface name"));
        }
        if self.identity.is_some() {
            if !self.private_key_file.as_os_str().is_empty() || !self.peer_public_key.is_empty() {
                return Err(invalid("choose identity or legacy Noise key fields"));
            }
        } else if !self.private_key_file.is_absolute() {
            return Err(invalid("private_key_file must be absolute"));
        }
        if let Some(path) = &self.stats_file {
            if !path.is_absolute() || path == &self.private_key_file {
                return Err(invalid("stats_file must be a separate absolute path"));
            }
        }
        let own = self.tun.local;
        let peer = self.tun.peer;
        if self.gateway_repair && self.gateway.is_none() {
            return Err(invalid("gateway_repair needs a gateway"));
        }
        if let Some(v) = self.tun.ipv6 {
            v.validate(
                self.gateway
                    .as_ref()
                    .ok_or_else(|| invalid("tun.ipv6 requires gateway"))?,
            )?;
            if self.floor_outer_mtu < 1280 + self.largest_overhead() {
                return Err(invalid(
                    "IPv6 requires at least 1280 inner bytes on every path",
                ));
            }
        }
        if self.enable_ip_forward && self.gateway.is_none() {
            return Err(invalid("enable_ip_forward needs a gateway"));
        }
        if let Some(gw) = &self.gateway {
            use perekat_gateway::GatewayConfig;
            if !matches!(
                (self.role, gw),
                (Role::Client, GatewayConfig::Client { .. })
                    | (Role::Server, GatewayConfig::Server { .. })
            ) {
                return Err(invalid("gateway mode does not match endpoint role"));
            }
            gw.validate(&self.tun.name, own, peer)?;
        }
        if own == peer
            || [own, peer].iter().any(|a| {
                a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_loopback()
            })
        {
            return Err(invalid(
                "tun.local and tun.peer must be distinct unicast IPv4 addresses",
            ));
        }
        if self.floor_outer_mtu < 576 + self.largest_overhead() {
            return Err(invalid("probe floor leaves fewer than 576 inner bytes"));
        }
        let mut names = HashSet::new();
        let wan = self.paths.iter().any(|p| p.wan_cost_ms.is_some());
        if wan
            && (self.paths.len() < 2
                || self.paths.iter().any(|p| {
                    p.wan_cost_ms.is_none()
                        || p.transport != Transport::Udp
                        || p.interface.is_none()
                })
                || self.traffic.fast_roaming == Some(true))
        {
            return Err(invalid("WAN requires at least two UDP paths with interface and wan_cost_ms on every path and no fast_roaming"));
        }
        if wan
            && self.role == Role::Client
            && self
                .paths
                .iter()
                .map(|p| &p.interface)
                .collect::<HashSet<_>>()
                .len()
                < 2
        {
            return Err(invalid("WAN clients require distinct interfaces"));
        }
        if self.traffic.realtime_tcp_ports.contains(&0)
            || self.traffic.realtime_tcp_ports.len() > 256
            || (!wan && self.traffic.qos.is_none() && !self.traffic.realtime_tcp_ports.is_empty())
        {
            return Err(invalid(
                "realtime_tcp_ports requires WAN or QoS and up to 256 nonzero ports",
            ));
        }
        let mut sockets = HashSet::new();
        for (i, p) in self.paths.iter().enumerate() {
            if let Some(iface) = &p.interface {
                if iface.is_empty()
                    || iface.len() >= libc::IFNAMSIZ
                    || iface
                        .bytes()
                        .any(|b| b == 0 || b == b'/' || b.is_ascii_whitespace())
                {
                    return Err(invalid("invalid path interface name"));
                }
                if !p.local.is_ipv4() {
                    return Err(invalid(
                        "path.interface currently requires an IPv4 local endpoint",
                    ));
                }
            }
            let dynamic_ip = p.interface.is_some() && p.local.ip().is_unspecified();
            if p.name.is_empty()
                || !names.insert(&p.name)
                || (p.transport != Transport::Gre
                    && !sockets.insert((p.transport, p.local, p.ifindex, p.interface.as_deref())))
            {
                return Err(invalid(
                    "path names and local socket bindings must be unique",
                ));
            }
            if p.local.port() != 0
                && matches!(p.transport, Transport::Udp | Transport::Quic)
                && self.paths[..i].iter().any(|other| {
                    matches!(other.transport, Transport::Udp | Transport::Quic)
                        && (p.transport == Transport::Quic || other.transport == Transport::Quic)
                        && other.local == p.local
                        && (other.ifindex.is_none()
                            || p.ifindex.is_none()
                            || other.ifindex == p.ifindex)
                })
            {
                return Err(invalid(
                    "QUIC and Noise UDP require distinct socket bindings",
                ));
            }
            if p.gre_autopeer
                && !(self.role == Role::Server
                    && p.transport == Transport::Gre
                    && self.paths.iter().any(|p| {
                        matches!(p.transport, Transport::Quic | Transport::Tls) && p.local.is_ipv4()
                    }))
            {
                return Err(invalid("gre_autopeer needs a server GRE path and an authenticated IPv4 TLS/QUIC carrier"));
            }
            if let Some(id) = &self.identity {
                if p.gre_key_file.is_some()
                    || (p.transport == Transport::Gre && id.gre_key.is_none())
                {
                    return Err(invalid(
                        "GRE paths in a standalone config use identity.gre_key",
                    ));
                }
            } else if (p.transport == Transport::Gre) != p.gre_key_file.is_some() {
                return Err(invalid("gre_key_file is required exclusively for GRE"));
            }
            if p.gre_key_file.as_ref().is_some_and(|key| {
                !key.is_absolute()
                    || key == &self.private_key_file
                    || Some(key) == self.stats_file.as_ref()
            }) {
                return Err(invalid(
                    "gre_key_file must be absolute and separate from other keys and stats",
                ));
            }
            match (p.transport, &p.tls, &p.quic) {
                (Transport::Udp, None, None) => {}
                (Transport::Gre, None, None) => {
                    // Linux fans raw GRE ingress out to matching sockets. A
                    // pinned peer distinguishes peers on one device. If the
                    // pair is identical, only distinct explicit devices prove
                    // that their receive domains will be disjoint.
                    if self.paths[..i].iter().any(|old| {
                        old.transport == Transport::Gre
                            && old.local == p.local
                            && (old.peer == p.peer || old.gre_autopeer || p.gre_autopeer)
                            && (p.ifindex.is_none()
                                || old.ifindex.is_none()
                                || p.ifindex == old.ifindex)
                    }) {
                        return Err(invalid(
                            "duplicate GRE peer pair requires distinct explicit interfaces",
                        ));
                    }
                    let SocketAddr::V4(local) = p.local else {
                        return Err(invalid("native GRE requires IPv4"));
                    };
                    let unicast = |a: &std::net::Ipv4Addr| (1..224).contains(&a.octets()[0]);
                    if local.port() != 0
                        || (!dynamic_ip && !unicast(local.ip()))
                        || match p.peer {
                            Some(SocketAddr::V4(peer)) => {
                                peer.port() != 0
                                    || !unicast(peer.ip())
                                    || (!dynamic_ip && local.ip() == peer.ip())
                            }
                            Some(SocketAddr::V6(_)) => true,
                            None => !p.gre_autopeer,
                        }
                    {
                        return Err(invalid(
                            "native GRE requires distinct unicast IPv4 addresses with port zero",
                        ));
                    }
                }
                (Transport::Tls, Some(tls), None) => {
                    self.validate_tls_source(&[&tls.ca_file, &tls.cert_file, &tls.key_file])?;
                    if self.role == Role::Client
                        && tls.server_name.as_ref().is_none_or(|name| name.is_empty())
                    {
                        return Err(invalid("TLS clients require tls.server_name"));
                    }
                    if tls.peer_cert_sha256.as_ref().is_some_and(|pin| {
                        pin.len() != 64 || !pin.bytes().all(|v| v.is_ascii_hexdigit())
                    }) {
                        return Err(invalid("tls.peer_cert_sha256 must be a 32-byte hex digest"));
                    }
                    if tls.connections.is_some_and(|n| !(1..=4).contains(&n)) {
                        return Err(invalid("tls.connections must be 1 through 4"));
                    }
                    if tls.min_connections.is_some_and(|min| {
                        self.role != Role::Client
                            || p.local.port() != 0
                            || !(1..tls.connections.unwrap_or(1)).contains(&min)
                    }) {
                        return Err(invalid("tls.min_connections requires a client with local port 0 and 1 <= min_connections < connections"));
                    }
                    if tls.syn_hedge && (self.role != Role::Client || p.local.port() != 0) {
                        return Err(invalid("tls.syn_hedge requires a client with local port 0"));
                    }
                    if tls.alpn.as_ref().is_some_and(|list| {
                        !(1..=8).contains(&list.len())
                            || list.iter().any(|s| s.is_empty() || s.len() > 255)
                    }) {
                        return Err(invalid(
                            "alpn must contain 1 to 8 non-empty entries up to 255 bytes",
                        ));
                    }
                    if tls
                        .fingerprint
                        .as_deref()
                        .is_some_and(|f| !matches!(f, "firefox" | "rustls"))
                    {
                        return Err(invalid("tls.fingerprint must be \"firefox\" or \"rustls\""));
                    }
                    let path_overhead = p.overhead(self.overhead());
                    let ceiling = p.policy_ceiling(self.overhead());
                    let record = ceiling.saturating_sub(path_overhead);
                    if ceiling < self.floor_outer_mtu || !(576..=MAX_RECORD_MTU).contains(&record) {
                        return Err(invalid(
                            "tls.record_mtu must accommodate the probe floor and not exceed 9216",
                        ));
                    }
                    if self.stats_file.as_ref().is_some_and(|path| {
                        [&tls.ca_file, &tls.cert_file, &tls.key_file].contains(&path)
                    }) {
                        return Err(invalid("stats_file aliases a TLS credential"));
                    }
                }
                (Transport::Quic, None, Some(quic)) => {
                    if quic
                        .congestion_control
                        .as_deref()
                        .is_some_and(|cc| !matches!(cc, "bbr" | "cubic"))
                    {
                        return Err(invalid("quic.congestion_control must be bbr or cubic"));
                    }
                    if quic.alpn.as_ref().is_some_and(|list| {
                        !(1..=8).contains(&list.len())
                            || list.iter().any(|s| s.is_empty() || s.len() > 255)
                    }) {
                        return Err(invalid(
                            "alpn must contain 1 to 8 non-empty entries up to 255 bytes",
                        ));
                    }
                    let paths = [
                        &quic.ca_file,
                        &quic.cert_file,
                        &quic.key_file,
                        &quic.peer_cert_file,
                    ];
                    self.validate_tls_source(&paths)?;
                    if self
                        .stats_file
                        .as_ref()
                        .is_some_and(|path| paths.contains(&path))
                    {
                        return Err(invalid("stats_file aliases a QUIC credential"));
                    }
                    if self.role == Role::Client
                        && quic.server_name.as_ref().is_none_or(|name| {
                            name.is_empty() || name.parse::<std::net::IpAddr>().is_ok()
                        })
                    {
                        return Err(invalid(
                            "QUIC clients require a DNS name in quic.server_name",
                        ));
                    }
                    let udp_headers = if p.local.is_ipv4() { 28 } else { 48 };
                    if p.outer_mtu < 1200 + udp_headers {
                        return Err(invalid(
                            "QUIC v1 outer MTU must fit a 1200-byte UDP payload",
                        ));
                    }
                }
                _ => {
                    return Err(invalid(
                        "configure exactly the credential object for transport tls or quic",
                    ))
                }
            }
            if p.local.is_ipv4() != self.paths[0].local.is_ipv4()
                || p.peer
                    .is_some_and(|peer| peer.is_ipv4() != p.local.is_ipv4())
            {
                return Err(invalid(
                    "all endpoints in this config must share an outer address family",
                ));
            }
            if self.role == Role::Client && p.peer.is_none() {
                return Err(invalid("client paths require a peer address"));
            }
            let bad_ip = |a: std::net::IpAddr| {
                a.is_unspecified()
                    || a.is_multicast()
                    || a == std::net::IpAddr::V4(own)
                    || a == std::net::IpAddr::V4(peer)
            };
            if (!dynamic_ip && bad_ip(p.local.ip()))
                || (p.transport != Transport::Gre
                    && p.local.port() == 0
                    && self.role == Role::Server)
                || p.peer.is_some_and(|remote| {
                    (p.transport != Transport::Gre && remote.port() == 0)
                        || bad_ip(remote.ip())
                        || remote == p.local
                })
            {
                return Err(invalid("invalid or recursive underlay endpoint"));
            }
            if p.outer_mtu < self.floor_outer_mtu
                || p.outer_mtu > MAX_RECORD_MTU
                || p.ifindex == Some(0)
            {
                return Err(invalid(
                    "outer_mtu must be between floor_outer_mtu and 9216; ifindex must be positive",
                ));
            }
        }
        if self.traffic.outer_realtime_dscp.is_some_and(|n| n > 63)
            || self.traffic.realtime_dscp.iter().any(|&n| n > 63)
            || self.traffic.realtime_udp_ports.contains(&0)
        {
            return Err(invalid("invalid realtime DSCP or UDP port"));
        }
        if self
            .traffic
            .multipath_mode
            .as_deref()
            .is_some_and(|m| !matches!(m, "datagram-first" | "balanced"))
        {
            return Err(invalid(
                "traffic.multipath_mode must be datagram-first or balanced",
            ));
        }
        if let Some(st) = self.split_tcp.as_ref().filter(|s| s.enabled) {
            if st.listen_port < 1024 {
                return Err(invalid("split_tcp.listen_port must be >= 1024"));
            }
            if !matches!(st.origin_cc.as_str(), "bbr" | "cubic" | "auto") {
                return Err(invalid("split_tcp.origin_cc must be bbr, cubic, or auto"));
            }
            if !matches!(st.scheduler.as_str(), "auto" | "stripe" | "per_flow") {
                return Err(invalid(
                    "split_tcp.scheduler must be auto, stripe, or per_flow",
                ));
            }
            if st.max_stream_window_bytes < 256 * 1024
                || st.max_stream_window_bytes > u32::MAX as usize
                || st.max_total_memory_bytes < st.max_stream_window_bytes
                || st.socket_buffer_bytes < 64 * 1024
            {
                return Err(invalid("invalid split_tcp buffer or window limits"));
            }
            if self.gateway.is_none() {
                return Err(invalid("split_tcp requires gateway configuration"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod stats_target_tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt};

    struct Node(PathBuf);

    impl Node {
        fn new() -> Self {
            let mut suffix = [0; 8];
            getrandom::getrandom(&mut suffix).unwrap();
            let dir = std::env::temp_dir().join(format!("perekat-stats-{}", hex::encode(suffix)));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let node = Self(dir);
            for name in ["main.pem", "direct.pem", "first.txt", "second.txt"] {
                fs::write(node.0.join(name), "192.0.2.0/24\n").unwrap();
            }
            node
        }

        fn load(&self, stats: &Path) -> io::Result<Config> {
            let path = self.0.join("node.json");
            let json = json!({
                "role": "client", "stats_file": stats,
                "identity": {"private_key": "01".repeat(32), "peer_public_key": "02".repeat(32)},
                "tun": {"name": "pk0", "local": "10.77.0.1", "peer": "10.77.0.2"},
                "paths": [{"name": "udp", "local": "192.0.2.2:0", "peer": "203.0.113.1:443"}],
                "gateway": {"mode": "client", "lan_interface": "lan0",
                            "source_cidr": "192.168.1.0/24", "table_id": 48060, "rule_priority": 18060},
                "dns": {"upstream": "10.77.0.2:443",
                        "doh": {"hostname": "dns.example", "ca_file": "main.pem"}},
                "routing": {
                    "direct_cidr_files": ["first.txt", self.0.join("second.txt")],
                    "direct_dns": {"upstream": "192.0.2.53:443",
                                   "doh": {"hostname": "direct.example", "ca_file": self.0.join("direct.pem")}}
                }
            });
            let file = fs::File::options()
                .mode(0o600)
                .create(true)
                .truncate(true)
                .write(true)
                .open(&path)?;
            serde_json::to_writer(file, &json)?;
            Config::load(&path)
        }
    }

    impl Drop for Node {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn history_protects_bundled_profiles_and_file_aliases() {
        let node = Node::new();
        let path = node.0.join("node.json");
        node.load(Path::new("status.json")).unwrap();
        let mut cfg: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        cfg.as_object_mut().unwrap().remove("identity");
        cfg["bundle_paths"] = json!(true);
        cfg["private_key_file"] = json!("primary");
        cfg["peer_public_key"] = json!("02".repeat(32));
        cfg["failover"] = json!({"private_key_file":"backup", "peer_public_key":"03".repeat(32),
                                "peers":["203.0.113.2:443"]});
        cfg["dashboard_listen"] = json!("127.0.0.1:8787");
        cfg["stats_file"] = json!(node.0.join("status"));
        for name in ["primary", "backup"] {
            fs::write(node.0.join(name), "fixture").unwrap();
        }
        fs::hard_link(node.0.join("backup"), node.0.join("alias")).unwrap();
        for name in [
            "history",
            "node.json",
            "primary",
            "backup",
            "alias",
            "status",
            "main.pem",
        ] {
            cfg["dashboard_history_file"] = json!(node.0.join(name));
            fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
            let result = Config::load(&path);
            if name == "history" {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err().kind(),
                    io::ErrorKind::InvalidInput,
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn protects_config_cidr_files_and_both_dns_trust_stores() {
        let node = Node::new();
        node.load(Path::new("status.json")).unwrap();
        for name in [
            "node.json",
            "first.txt",
            "second.txt",
            "main.pem",
            "direct.pem",
        ] {
            let file = node.0.join(name);
            let hard = node.0.join(format!("{name}.hard"));
            let link = node.0.join(format!("{name}.link"));
            fs::hard_link(&file, &hard).unwrap();
            symlink(&file, &link).unwrap();
            for target in [Path::new(name), &file, &hard, &link] {
                let err = node.load(target).unwrap_err();
                assert!(
                    err.to_string().contains("stats_file aliases"),
                    "{target:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn protects_running_binary_and_rejects_any_regular_file_with_execute_bits() {
        let node = Node::new();
        let binary = std::env::current_exe().unwrap();
        let output = node.0.join("stats.json");
        fs::write(&output, "{}").unwrap();
        fs::set_permissions(&output, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = node.load(&output).unwrap();
        assert!(cfg.stats_inputs().contains(&binary));
        let service = Path::new("/etc/systemd/system/perekat.service");
        assert_eq!(
            node.load(service).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            node.load(&binary).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        for mode in [0o700, 0o610, 0o601] {
            fs::set_permissions(&output, fs::Permissions::from_mode(mode)).unwrap();
            let err = node.load(&output).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("executable"));
        }
        fs::set_permissions(&output, fs::Permissions::from_mode(0o600)).unwrap();
        node.load(&output).unwrap();
    }

    #[test]
    fn includes_only_the_effective_doh_ca_when_no_file_is_explicit() {
        let node = Node::new();
        let mut cfg = node.load(Path::new("status.json")).unwrap();
        let primary = cfg.dns.as_mut().unwrap().doh.as_mut().unwrap();
        primary.ca_file = None;
        let system_roots = primary.ca_path().unwrap().to_owned();
        assert!(cfg.stats_inputs().contains(&system_roots));
        cfg.dns.as_mut().unwrap().doh.as_mut().unwrap().ca_pem = Some("embedded".into());
        assert!(!cfg.stats_inputs().contains(&system_roots));
    }

    #[test]
    fn rechecks_an_output_directory_that_appears_after_startup() {
        let node = Node::new();
        let cfg = node.load(Path::new("late/second.txt")).unwrap();
        let inputs = cfg.stats_inputs();
        let target = cfg.stats_file.unwrap();
        let parent = target.parent().unwrap();
        symlink(&node.0, parent).unwrap();
        assert!(check_stats_target(&target, &inputs).is_err());
        let dir = fs::File::open(parent).unwrap();
        fs::remove_file(parent).unwrap();
        fs::create_dir(parent).unwrap();
        fs::write(&target, "{}").unwrap();
        check_stats_target(&target, &inputs).unwrap();
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let pinned = PathBuf::from(format!("/proc/self/fd/{}/second.txt", dir.as_raw_fd()));
            assert!(check_stats_target(&pinned, &inputs).is_err());
            fs::remove_file(node.0.join("second.txt")).unwrap();
            assert!(check_stats_target(&pinned, &inputs).is_err());
        }
        drop(dir);
    }
}

#[cfg(test)]
mod carrier_config_tests {
    use super::*;
    use serde_json::{json, Value};

    fn udp() -> Value {
        json!({"name":"datagram", "local":"192.0.2.2:443", "outer_mtu":1500})
    }

    fn stream() -> Value {
        json!({"name":"stream", "transport":"tls", "local":"192.0.2.2:443",
               "tls":{"ca_file":"/keys/ca.pem","cert_file":"/keys/leaf.pem","key_file":"/keys/tls.key"}})
    }

    fn config(paths: Vec<Value>) -> Config {
        serde_json::from_value(json!({"role":"server","private_key_file":"/keys/noise",
            "peer_public_key":"01".repeat(32),"paths":paths,
            "tun":{"name":"rt0","local":"10.7.0.1","peer":"10.7.0.2"}}))
        .unwrap()
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn split_window_must_fit_the_wire_field() {
        let mut c = config(vec![udp()]);
        c.gateway = Some(
            serde_json::from_value(json!({
                "mode":"server", "egress_interface":"egress0", "egress_source_ip":"192.0.2.1"
            }))
            .unwrap(),
        );
        c.split_tcp = Some(SplitTcpConfig {
            enabled: true,
            max_total_memory_bytes: 1 << 32,
            max_stream_window_bytes: u32::MAX as usize,
            ..Default::default()
        });
        c.validate().unwrap();
        c.split_tcp.as_mut().unwrap().max_stream_window_bytes += 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn ipv6_requires_a_gateway_and_physical_mtu() {
        let mut c = config(vec![udp()]);
        assert!(c.tun.ipv6.is_none());
        c.tun.ipv6 = Some(
            serde_json::from_value(json!({
                "local":"fd77::2","peer":"fd77::1","lan":"fd10::/64","egress":"2001:db8::1"
            }))
            .unwrap(),
        );
        c.floor_outer_mtu = 1280 + c.largest_overhead();
        assert!(c.validate().is_err());
        c.gateway = Some(
            serde_json::from_value(json!({
                "mode":"server","egress_interface":"wan","egress_source_ip":"192.0.2.2"
            }))
            .unwrap(),
        );
        c.validate().unwrap();
        c.floor_outer_mtu -= 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn dashboard_is_opt_in_and_local_to_the_client() {
        let mut c = config(vec![udp()]);
        assert!(c.dashboard_listen.is_none());
        c.dashboard_listen = Some("127.0.0.1:8787".parse().unwrap());
        assert!(c.validate().is_err());
        c.role = Role::Client;
        c.paths[0].peer = Some("192.0.2.1:443".parse().unwrap());
        c.validate().unwrap();
        c.dashboard_listen = Some("[::1]:8787".parse().unwrap());
        c.validate().unwrap();
        for addr in ["127.0.0.1:0", "0.0.0.0:8787", "[::]:8787", "192.0.2.1:80"] {
            c.dashboard_listen = Some(addr.parse().unwrap());
            assert!(c.validate().is_err());
        }
        // Client gateway may also bind dashboard_listen to its own private LAN IPv4 inside source_cidr.
        c.gateway = Some(perekat_gateway::GatewayConfig::Client {
            lan_interface: "eth1".into(),
            source_cidr: "192.168.1.0/24".parse().unwrap(),
            table_id: 48060,
            rule_priority: 18060,
        });
        c.dashboard_listen = Some("192.168.1.2:8787".parse().unwrap());
        c.validate().unwrap();
        // Outside source_cidr or wildcard remains rejected.
        c.dashboard_listen = Some("192.168.2.2:8787".parse().unwrap());
        assert!(c.validate().is_err());
        c.dashboard_listen = Some("0.0.0.0:8787".parse().unwrap());
        assert!(c.validate().is_err());
    }

    #[test]
    fn port_namespaces_and_record_budget() {
        let c = config(vec![udp(), stream()]);
        c.validate().unwrap();
        assert_eq!(c.paths[0].transport, Transport::Udp);
        assert_eq!(c.paths[0].policy_ceiling(c.overhead()), 1500);
        assert_eq!(
            c.paths[1].policy_ceiling(c.overhead()) - c.paths[1].overhead(c.overhead()),
            1476
        );
        let mut explicit = stream();
        explicit["tls"]["record_mtu"] = json!(1500);
        assert_eq!(config(vec![explicit]).paths[0].policy_ceiling(48), 1524);
        let mut another = stream();
        another["name"] = json!("also-stream");
        assert!(config(vec![stream(), another]).validate().is_err());
    }

    #[test]
    fn gre_has_fixed_ipv4_pair_and_its_own_header_budget() {
        let gre = json!({"name":"gre","transport":"gre","local":"192.0.2.2:0","peer":"192.0.2.1:0","gre_key_file":"/keys/gre"});
        let c = config(vec![udp(), gre.clone(), stream()]);
        c.validate().unwrap();
        assert_eq!(c.paths[0].overhead(c.overhead()), 48);
        assert_eq!(c.paths[1].overhead(c.overhead()), 44);
        assert_eq!(c.paths[2].overhead(c.overhead()), 24);
        assert_eq!(c.largest_overhead(), 48);
        assert_eq!(config(vec![gre.clone()]).largest_overhead(), 44);
        for value in [json!(null), json!("key.bin"), json!("/keys/noise")] {
            let mut p = gre.clone();
            p["gre_key_file"] = value;
            assert!(config(vec![p]).validate().is_err());
        }
        for value in [
            json!(null),
            json!("192.0.2.1:443"),
            json!("192.0.2.2:0"),
            json!("224.0.0.1:0"),
            json!("[2001:db8::1]:0"),
        ] {
            let mut p = gre.clone();
            p["peer"] = value;
            assert!(config(vec![p]).validate().is_err());
        }
    }

    #[test]
    fn gre_socket_identity_includes_both_ipv4_addresses_and_disjoint_devices() {
        let path = |label: &str, peer: &str, index: Option<u32>| json!({"name":label,"transport":"gre","local":"192.0.2.2:0","peer":peer,"ifindex":index,"gre_key_file":"/keys/gre"});
        for (a, b) in [
            (Some(5), None),
            (None, Some(5)),
            (None, None),
            (Some(5), Some(5)),
        ] {
            assert!(config(vec![
                path("one", "192.0.2.1:0", a),
                path("two", "192.0.2.1:0", b)
            ])
            .validate()
            .is_err());
        }
        assert!(config(vec![
            path("one", "192.0.2.1:0", Some(5)),
            path("two", "192.0.2.1:0", Some(7))
        ])
        .validate()
        .is_ok());
        for (a, b) in [(Some(5), Some(5)), (None, None), (Some(5), None)] {
            assert!(config(vec![
                path("one", "192.0.2.1:0", a),
                path("two", "192.0.2.3:0", b)
            ])
            .validate()
            .is_ok());
        }
        for prototype in [udp(), stream()] {
            let mut other = prototype.clone();
            other["name"] = json!("different-name");
            assert!(config(vec![prototype.clone(), other.clone()])
                .validate()
                .is_err());
            other["ifindex"] = json!(8);
            assert!(config(vec![prototype.clone(), other]).validate().is_ok());
        }
    }

    #[test]
    fn tls_identity_and_lengths_are_explicit() {
        let mut t = stream();
        t["tls"]["peer_cert_sha256"] = json!("incomplete");
        assert!(config(vec![t]).validate().is_err());
        for n in [100, 65535] {
            let mut t = stream();
            t["tls"]["record_mtu"] = json!(n);
            assert!(config(vec![t]).validate().is_err());
        }
        let mut t = stream();
        t["transport"] = json!("udp");
        assert!(config(vec![t]).validate().is_err());
        let mut t = stream();
        t.as_object_mut().unwrap().remove("tls");
        assert!(config(vec![t]).validate().is_err());
        let mut t = stream();
        t["peer"] = json!("192.0.2.1:443");
        t["local"] = json!("192.0.2.2:0");
        let mut c = config(vec![t]);
        c.role = Role::Client;
        assert!(c.validate().is_err());
        c.paths[0].tls.as_mut().unwrap().server_name = Some("perekat.test".to_owned());
        assert!(c.validate().is_ok());
    }

    #[test]
    fn adaptive_tls_requires_client_and_bounded_pool() {
        let mut path = stream();
        path["tls"]["connections"] = json!(4);
        path["tls"]["min_connections"] = json!(1);
        let mut c = config(vec![path]);
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("min_connections"));
        c.role = Role::Client;
        c.paths[0].peer = Some("192.0.2.1:443".parse().unwrap());
        c.paths[0].tls.as_mut().unwrap().server_name = Some("perekat.test".to_owned());
        assert!(c.validate().is_err());
        c.paths[0].local.set_port(0);
        c.validate().unwrap();
        for n in [0, 4, 5] {
            c.paths[0].tls.as_mut().unwrap().min_connections = Some(n);
            assert!(c.validate().is_err());
        }
    }

    #[test]
    fn syn_hedge_requires_an_ephemeral_client_port() {
        let server = config(vec![stream()]);
        assert!(!server.paths[0].tls.as_ref().unwrap().syn_hedge);
        server.validate().unwrap();

        let mut path = stream();
        path["tls"]["syn_hedge"] = json!(true);
        let mut c = config(vec![path]);
        assert!(c.validate().unwrap_err().to_string().contains("syn_hedge"));
        c.role = Role::Client;
        c.paths[0].peer = Some("192.0.2.1:443".parse().unwrap());
        c.paths[0].tls.as_mut().unwrap().server_name = Some("perekat.test".to_owned());
        assert!(c.validate().unwrap_err().to_string().contains("syn_hedge"));
        c.paths[0].local.set_port(0);
        c.validate().unwrap();
    }

    #[test]
    fn custom_alpn_validation_on_tls_and_quic() {
        let base_tls = stream();
        assert_eq!(
            config(vec![base_tls.clone()]).paths[0]
                .tls
                .as_ref()
                .unwrap()
                .alpn,
            None
        );

        let mut valid_tls = base_tls.clone();
        valid_tls["tls"]["alpn"] = json!(["h2", "http/1.1"]);
        config(vec![valid_tls]).validate().unwrap();

        for bad in [json!([]), json!([""])] {
            let mut p = base_tls.clone();
            p["tls"]["alpn"] = bad;
            assert!(config(vec![p]).validate().is_err());
        }

        let base_quic = json!({
            "name": "quic",
            "transport": "quic",
            "local": "192.0.2.2:443",
            "quic": {
                "ca_file": "/keys/ca.pem",
                "cert_file": "/keys/leaf.pem",
                "key_file": "/keys/quic.key",
                "peer_cert_file": "/keys/peer.pem"
            }
        });
        assert_eq!(
            config(vec![base_quic.clone()]).paths[0]
                .quic
                .as_ref()
                .unwrap()
                .alpn,
            None
        );

        let mut valid_quic = base_quic.clone();
        valid_quic["quic"]["alpn"] = json!(["h3"]);
        config(vec![valid_quic]).validate().unwrap();

        for bad in [json!([]), json!([""])] {
            let mut p = base_quic.clone();
            p["quic"]["alpn"] = bad;
            assert!(config(vec![p]).validate().is_err());
        }
    }
}

#[cfg(test)]
mod universal_defaults {
    use super::Traffic;
    #[test]
    fn offload_preferences_preserve_unmarked_roaming_and_support_opt_out() {
        for (json, gso, gro) in [
            ("{}", None, None),
            (r#"{"tun_gso":false}"#, Some(false), None),
            (
                r#"{"tun_gso":true,"tun_gro":false}"#,
                Some(true),
                Some(false),
            ),
        ] {
            let traffic: Traffic = serde_json::from_str(json).unwrap();
            assert_eq!((traffic.tun_gso, traffic.tun_gro), (gso, gro));
            assert!(traffic.shared_path() && traffic.roaming_enabled());
        }
    }

    #[test]
    fn recovery_defaults_inherit_explicit_parent_settings() {
        let auto = Traffic::default();
        assert!(
            auto.fec_enabled()
                && auto.dual_enabled()
                && auto.arq_enabled()
                && auto.hybrid_enabled()
        );
        let off: Traffic = serde_json::from_str(r#"{"bulk_fec":false}"#).unwrap();
        assert!(
            !off.fec_enabled()
                && !off.dual_enabled()
                && !off.arq_enabled()
                && !off.hybrid_enabled()
        );
        let parity: Traffic = serde_json::from_str(r#"{"bulk_arq":false}"#).unwrap();
        assert!(
            parity.fec_enabled()
                && parity.dual_enabled()
                && !parity.arq_enabled()
                && !parity.hybrid_enabled()
        );
    }

    #[test]
    fn plain_installation_and_explicit_overrides() {
        assert!(Traffic::default().roaming_enabled());
        for input in [r#"{}"#, r#"{"realtime_udp_ports":[],"realtime_dscp":[]}"#] {
            let t: Traffic = serde_json::from_str(input).unwrap();
            assert!(t.shared_path() && t.roaming_enabled());
        }
        let off: Traffic = serde_json::from_str(r#"{"fast_roaming":false}"#).unwrap();
        assert!(off.shared_path() && !off.roaming_enabled());
        let explicit: Traffic = serde_json::from_str(r#"{"realtime_udp_ports":[50000]}"#).unwrap();
        assert!(!explicit.shared_path() && !explicit.roaming_enabled());
    }

    #[test]
    fn path_interface_allows_unspecified_ipv4_and_rejects_bad_name() {
        let mut cfg = serde_json::json!({
            "role": "client",
            "private_key_file": "/etc/perekat/client.key",
            "peer_public_key": "0000000000000000000000000000000000000000000000000000000000000001",
            "tun": {"name": "pk0", "local": "10.77.0.1", "peer": "10.77.0.2"},
            "paths": [
                {
                    "name": "gre",
                    "transport": "gre",
                    "gre_key_file": "/etc/perekat/gre.key",
                    "interface": "lima0",
                    "local": "0.0.0.0:0",
                    "peer": "203.0.113.10:0"
                },
                {
                    "name": "tls443",
                    "transport": "tls",
                    "interface": "lima0",
                    "local": "0.0.0.0:0",
                    "peer": "203.0.113.10:443",
                    "tls": {
                        "ca_file": "/etc/perekat/ca.pem",
                        "cert_file": "/etc/perekat/client.pem",
                        "key_file": "/etc/perekat/client.key",
                        "server_name": "example.com"
                    }
                }
            ]
        });
        let valid: super::Config = serde_json::from_value(cfg.clone()).unwrap();
        assert!(valid.validate().is_ok());

        cfg["paths"][0]["interface"] = serde_json::json!("bad/if");
        let invalid: super::Config = serde_json::from_value(cfg).unwrap();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn rebind_decision_keeps_link_down_until_carrier_is_up_and_rejects_recursive_ips() {
        use std::net::Ipv4Addr;
        let raw = serde_json::json!({
            "role": "client",
            "private_key_file": "/etc/perekat/client.key",
            "peer_public_key": "0000000000000000000000000000000000000000000000000000000000000001",
            "tun": {"name": "pk0", "local": "10.77.0.1", "peer": "10.77.0.2"},
            "paths": [
                {
                    "name": "wan0",
                    "transport": "udp",
                    "interface": "eth0",
                    "local": "192.168.1.50:0",
                    "ifindex": 3,
                    "peer": "203.0.113.10:51820"
                }
            ]
        });
        let cfg: super::Config = serde_json::from_value(raw).unwrap();
        let cur_ip: std::net::IpAddr = "192.168.1.50".parse().unwrap();

        // Unchanged IP on a link whose carrier is still down MUST stay link_down.
        assert_eq!(
            cfg.decide_rebind(
                0,
                cur_ip,
                Some(3),
                true,
                Some((Ipv4Addr::new(192, 168, 1, 50), 3, false)),
                false,
            ),
            super::RebindDecision::MarkDown
        );
        // Same netlink batch saw a final DOWN even if getifaddrs raced with an UP.
        assert_eq!(
            cfg.decide_rebind(
                0,
                cur_ip,
                Some(3),
                true,
                Some((Ipv4Addr::new(192, 168, 1, 50), 3, true)),
                true,
            ),
            super::RebindDecision::MarkDown
        );
        // IP change while carrier is still down rebinds the socket with effective_up = false.
        assert_eq!(
            cfg.decide_rebind(
                0,
                cur_ip,
                Some(3),
                true,
                Some((Ipv4Addr::new(169, 254, 10, 20), 3, false)),
                false,
            ),
            super::RebindDecision::Rebind {
                new_ip: Ipv4Addr::new(169, 254, 10, 20),
                new_ifindex: 3,
                effective_up: false,
            }
        );
        // Once carrier is genuinely up and IP is unchanged, RecoverUp clears link_down.
        assert_eq!(
            cfg.decide_rebind(
                0,
                cur_ip,
                Some(3),
                true,
                Some((Ipv4Addr::new(192, 168, 1, 50), 3, true)),
                false,
            ),
            super::RebindDecision::RecoverUp
        );
        // Recursive TUN / peer IPs from a rogue DHCP server must be rejected.
        for bad in [
            Ipv4Addr::new(10, 77, 0, 1),
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(203, 0, 113, 10),
        ] {
            assert_eq!(
                cfg.decide_rebind(0, cur_ip, Some(3), false, Some((bad, 3, true)), false),
                super::RebindDecision::MarkDown
            );
        }
    }
}

#[cfg(test)]
#[path = "wan_tests.rs"]
mod wan_tests;
