mod devices;
mod hints;
#[cfg(target_os = "linux")]
mod netlink;
use crate::config::Config;
use hints::Hints;
use ipnet::Ipv4Net;
use perekat_dns::{DnsConfig, DnsPolicy, DnsView};
use perekat_gateway::{ClientPolicy, GatewayConfig};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    pub devices: Vec<devices::Device>,
    #[serde(skip)]
    pub dual_stack: bool,
    pub direct_cidrs: Vec<Ipv4Net>,
    pub direct_cidr_files: Vec<PathBuf>,
    pub direct_domains: Vec<String>,
    pub tunnel_domains: Vec<String>,
    pub direct_gateway: Option<Ipv4Addr>,
    pub direct_dns: Option<DnsConfig>,
    pub quic_queue: Option<u16>,
    #[serde(default = "suppress")]
    pub suppress_ipv6_hints: bool,
}
fn suppress() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocksConfig {
    pub direct: Option<SocketAddr>,
    pub tunnel: Option<SocketAddr>,
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn validate(cfg: &Config) -> io::Result<()> {
    let bad = |s| io::Error::new(io::ErrorKind::InvalidInput, s);
    if let Some(socks) = &cfg.socks {
        let binds: Vec<_> = [socks.direct, socks.tunnel].into_iter().flatten().collect();
        if binds.is_empty()
            || binds.iter().any(|a| !a.ip().is_loopback() || a.port() == 0)
            || socks.direct.is_some() && socks.direct == socks.tunnel
            || cfg.routing.is_none()
        {
            return Err(bad(
                "socks needs routing and distinct loopback listener addresses",
            ));
        }
    }
    if let Some(r) = &cfg.routing {
        let Some(GatewayConfig::Client { source_cidr, .. }) = cfg.gateway.as_ref() else {
            return Err(bad("routing requires a client gateway"));
        };
        if r.direct_gateway.is_some_and(|ip| {
            !source_cidr.contains(&ip)
                || ip == source_cidr.network()
                || ip == source_cidr.broadcast()
                || cfg.paths.iter().any(|p| p.local.ip() == ip)
        }) {
            return Err(bad(
                "direct_gateway must be a spare host address in source_cidr",
            ));
        }
        devices::validate(r, *source_cidr)?;
        for n in r.direct_domains.iter().chain(&r.tunnel_domains).chain(
            r.devices
                .iter()
                .flat_map(|d| d.direct_domains.iter().chain(&d.tunnel_domains)),
        ) {
            if !valid_name(n) {
                return Err(bad("expected a DNS suffix such as example.org"));
            }
        }
        if let Some(d) = &r.direct_dns {
            d.validate()?;
            if cfg.dns.is_none() {
                return Err(bad("direct_dns requires dns"));
            }
        }
        kernel_policy(cfg)?;
    }
    Ok(())
}

pub fn kernel_policy(cfg: &Config) -> io::Result<Option<ClientPolicy>> {
    let Some(r) = &cfg.routing else {
        return Ok(None);
    };
    Ok(Some(kernel_from_cidrs(cfg, r, &global_cidrs(r)?)))
}
#[cfg(target_os = "linux")]
fn domain_digest(r: &RoutingConfig) -> [u8; 32] {
    let devices: Vec<_> = r
        .devices
        .iter()
        .map(|d| (d.client, &d.direct_domains, &d.tunnel_domains))
        .collect();
    crate::runtime::reload::digest(
        &serde_json::to_vec(&(&r.direct_domains, &r.tunnel_domains, devices)).unwrap(),
    )
}

pub fn kernel_from_cidrs(cfg: &Config, r: &RoutingConfig, direct: &Vec<Ipv4Net>) -> ClientPolicy {
    ClientPolicy {
        #[cfg(target_os = "linux")]
        domain_digest: Some(domain_digest(r)),
        #[cfg(not(target_os = "linux"))]
        domain_digest: None,
        device_mode: !r.devices.is_empty(),
        devices: devices::rules(r),
        direct: Ipv4Net::aggregate(direct),
        peers: cfg
            .paths
            .iter()
            .filter_map(|p| p.peer)
            .chain(cfg.failover.iter().flat_map(|b| b.peers.iter().copied()))
            .filter_map(|peer| match peer.ip() {
                IpAddr::V4(ip) => Some(ip),
                _ => None,
            })
            .collect(),
        split_port: cfg
            .split_tcp
            .as_ref()
            .filter(|s| s.enabled && s.install_nft)
            .map(|s| s.listen_port),
        quic_queue: r.quic_queue,
        direct_gateway: r.direct_gateway,
    }
}

pub fn global_cidrs(r: &RoutingConfig) -> io::Result<Vec<Ipv4Net>> {
    let mut direct = r.direct_cidrs.clone();
    for file in &r.direct_cidr_files {
        for (line, value) in fs::read_to_string(file)?.lines().enumerate() {
            let value = value.split('#').next().unwrap_or("").trim();
            if !value.is_empty() {
                direct.push(value.parse().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}:{} invalid IPv4 CIDR", file.display(), line + 1),
                    )
                })?);
            }
        }
    }
    Ok(direct)
}

pub struct Policy {
    pub config: RoutingConfig,
    layers: Vec<devices::Layer>,
    rules: Vec<(Ipv4Net, Ipv4Net, bool)>,
    domains: HashMap<String, bool>,
    table: String,
    owner: Option<String>,
    // Serializes nft transactions and memory commits across DNS workers without
    // stalling Split-TCP accept readers on the single-threaded mux loop.
    nft_lock: Arc<Mutex<()>>,
    current: RwLock<Option<Arc<Policy>>>,
    pub global: Vec<Ipv4Net>,
    hints: Arc<RwLock<Hints>>,
}
impl Policy {
    pub fn latest(&self) -> Option<Arc<Self>> {
        self.current.read().unwrap().clone()
    }
    #[cfg(target_os = "linux")]
    pub fn replace(
        &self,
        mut next: Self,
        kernel: ClientPolicy,
        gateway: &mut perekat_gateway::Gateway,
    ) -> io::Result<()> {
        next.hints = self.hints.clone();
        next.nft_lock = self.nft_lock.clone();
        next.table = self.table.clone();
        next.owner = self.owner.clone();
        let _tx = self.nft_lock.lock().unwrap();
        gateway.reload_policy(kernel)?;
        self.hints.write().unwrap().clear_direct();
        *self.current.write().unwrap() = Some(Arc::new(next));
        Ok(())
    }
    pub fn new(config: RoutingConfig, tun: &str, owner: Option<String>) -> io::Result<Self> {
        let table = perekat_gateway::policy_table(tun);
        let mut hints = Hints::default();
        for (direct, set) in [(true, "dns_direct"), (false, "dns_tunnel")] {
            let started = Instant::now();
            let output = std::process::Command::new("nft")
                .args(["-j", "list", "set", "inet", &table, set])
                .output()?;
            if !output.status.success() {
                return Err(io::Error::other(
                    String::from_utf8_lossy(&output.stderr).into_owned(),
                ));
            }
            let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            let entries = json["nftables"]
                .as_array()
                .and_then(|rows| rows.iter().find_map(|r| r.get("set")))
                .ok_or_else(|| io::Error::other("missing policy set"))?;
            if let Some(token) = &owner {
                if entries["comment"] != format!("{token}.{set}") {
                    return Err(io::Error::other("foreign DNS set"));
                }
            }
            let now = Instant::now();
            for element in entries
                .get("elem")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                let value = &element["elem"];
                let pair: [Ipv4Addr; 2] = serde_json::from_value(value["val"]["concat"].clone())?;
                let seconds = value["expires"]
                    .as_u64()
                    .ok_or_else(|| io::Error::other("missing DNS expiry"))?;
                // nft reports whole seconds. Round tunnel holds up to avoid
                // weakening an existing tunnel decision when the TTL is refreshed.
                hints.insert(
                    (pair[0], pair[1], direct),
                    if direct { started } else { now }
                        + Duration::from_secs(seconds.min(u32::MAX as u64) + u64::from(!direct)),
                    false,
                )?;
            }
        }
        let mut policy = Self::offline(config);
        policy.owner = owner;
        policy.table = table;
        policy.hints = Arc::new(RwLock::new(hints));
        Ok(policy)
    }
    pub fn offline(config: RoutingConfig) -> Self {
        Self {
            layers: Self::layers(&config),
            rules: devices::rules(&config),
            domains: Self::index(&config.direct_domains, &config.tunnel_domains),
            config,
            owner: None,
            table: String::new(),
            nft_lock: Arc::default(),
            current: RwLock::default(),
            global: vec![],
            hints: Arc::default(),
        }
    }
    #[cfg(target_os = "linux")]
    pub fn reconcile_gateway(
        &self,
        gateway: &mut perekat_gateway::Gateway,
        intercept: bool,
    ) -> io::Result<&'static str> {
        let _tx = self
            .nft_lock
            .lock()
            .map_err(|_| io::Error::other("DNS policy lock"))?;
        let hints = self
            .hints
            .read()
            .map_err(|_| io::Error::other("DNS policy lock"))?;
        gateway.reconcile(&hints.snapshot(), intercept)
    }

    fn index(direct: &[String], tunnel: &[String]) -> HashMap<String, bool> {
        direct
            .iter()
            .map(|n| (n.to_ascii_lowercase(), true))
            .chain(tunnel.iter().map(|n| (n.to_ascii_lowercase(), false)))
            .collect()
    }
    pub fn direct_hint(&self, client: Ipv4Addr, ip: Ipv4Addr) -> bool {
        let Ok(_tx) = self.nft_lock.try_lock() else {
            return false;
        };
        if self.latest().is_some_and(|p| !p.layers.is_empty()) {
            return false;
        }
        let [tunnel, direct] = self.ttl(client, ip);
        tunnel == 0 && direct > 0 && !matches!(self.cidr(client, ip), Some((_, _, false)))
    }
}
impl DnsPolicy for Policy {
    fn select(&self, client: IpAddr, name: &str, qtype: u16) -> DnsView {
        if let Some(p) = self.latest() {
            return p.select(client, name, qtype);
        }
        if self.config.dual_stack && matches!(qtype, 28 | 64 | 65) {
            DnsView::Primary
        } else if self.config.suppress_ipv6_hints && matches!(qtype, 28 | 64 | 65) {
            DnsView::NoData
        } else if self.config.direct_dns.is_some()
            && match client.to_canonical() {
                IpAddr::V4(ip) => self.domain(ip, name).is_some_and(|m| m.2),
                IpAddr::V6(_) => self
                    .domain(Ipv4Addr::UNSPECIFIED, name)
                    .is_some_and(|m| m.2),
            }
        {
            DnsView::Secondary
        } else {
            DnsView::Primary
        }
    }
    fn observe(&self, client: IpAddr, name: &str, records: &[(Ipv4Addr, u32)]) -> io::Result<()> {
        if let Some(p) = self.latest() {
            return p.observe(client, name, records);
        }
        let Some(client) = (match client {
            IpAddr::V4(v) => Some(v),
            IpAddr::V6(v) => v.to_ipv4_mapped(),
        }) else {
            return Ok(());
        };
        let Some(direct) = self.domain(client, name).map(|m| m.2) else {
            return Ok(());
        };
        let set = if direct { "dns_direct" } else { "dns_tunnel" };
        let _tx = self
            .nft_lock
            .lock()
            .map_err(|_| io::Error::other("DNS policy lock"))?;
        let lock_error = |_| io::Error::other("DNS policy lock");
        #[cfg(target_os = "linux")]
        if let Some(token) = &self.owner {
            netlink::verify(&self.table, set, token)?;
        }
        let now = Instant::now();
        let filtered;
        let records = if direct && !self.layers.is_empty() {
            filtered = records
                .iter()
                .copied()
                .filter(|r| r.1 != 0)
                .collect::<Vec<_>>();
            &filtered[..]
        } else {
            records
        };
        let updates = self
            .hints
            .write()
            .map_err(lock_error)?
            .prepare(client, direct, records, now)?;
        if updates.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        netlink::commit(&self.table, set, client, &updates)?;
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.table, set);
            Err(io::Error::from(io::ErrorKind::Unsupported))?;
        }
        let mut hints = self.hints.write().map_err(lock_error)?;
        for (ip, ms) in updates {
            hints.insert((client, ip, direct), now + Duration::from_millis(ms), true)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linear(config: &RoutingConfig, name: &str) -> Option<bool> {
        if !name.is_ascii() {
            return None;
        }
        let n = name.trim_end_matches('.').to_ascii_lowercase();
        let longest = |rules: &[String]| {
            rules
                .iter()
                .filter(|suffix| {
                    n.len() >= suffix.len()
                        && n[n.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                        && (n.len() == suffix.len()
                            || n.as_bytes()[n.len() - suffix.len() - 1] == b'.')
                })
                .map(String::len)
                .max()
        };
        let direct = longest(&config.direct_domains);
        let tunnel = longest(&config.tunnel_domains);
        (direct.is_some() || tunnel.is_some()).then_some(direct > tunnel)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lease_tracks_device_domains_without_cidrs() {
        let mut r: RoutingConfig = serde_json::from_str(
            r#"{"devices":[{"client":"192.168.1.1","direct_domains":["a.test"]}]}"#,
        )
        .unwrap();
        let initial = domain_digest(&r);
        r.devices[0].client = "192.168.1.2/32".parse().unwrap();
        assert_ne!(initial, domain_digest(&r));
        let moved = domain_digest(&r);
        r.devices[0].direct_domains[0] = "b.test".into();
        assert_ne!(moved, domain_digest(&r));
    }

    #[test]
    fn dual_stack_aaaa_uses_primary() {
        let mut policy = Policy::offline(serde_json::from_str("{}").unwrap());
        let client = "192.168.10.2".parse().unwrap();
        assert!(matches!(
            policy.select(client, "example.test", 28),
            DnsView::NoData
        ));
        policy.config.dual_stack = true;
        assert!(matches!(
            policy.select(client, "example.test", 28),
            DnsView::Primary
        ));
    }

    #[test]
    fn indexed_domain_routes_match_the_linear_policy() {
        let config = RoutingConfig {
            direct_domains: [
                "Example.Org",
                "cdn.private.example.org",
                "Both.test",
                "DIRECT.test",
            ]
            .map(String::from)
            .to_vec(),
            tunnel_domains: ["PRIVATE.Example.org", "both.TEST", "Tunnel.test"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        let policy = Policy::offline(config);
        let client = Ipv4Addr::LOCALHOST;
        for suffix in policy
            .config
            .direct_domains
            .iter()
            .chain(&policy.config.tunnel_domains)
            .map(String::as_str)
            .chain(["missing.test", "", "."])
        {
            for prefix in ["", "sub.", "A.b.", "not", "é."] {
                for dot in ["", ".", ".."] {
                    let name = format!("{prefix}{suffix}{dot}");
                    assert_eq!(
                        policy.domain(client, &name).map(|m| m.2),
                        linear(&policy.config, &name),
                        "{name}"
                    );
                }
            }
        }
        assert_eq!(
            policy.domain(client, "a.Both.Test.").map(|m| m.2),
            Some(false)
        );
        assert!(policy.domain(client, "CDN.private.EXAMPLE.org").unwrap().2);
        assert_eq!(policy.domain(client, "notexample.org").map(|m| m.2), None);
    }
}

#[cfg(test)]
mod device_tests;
#[cfg(all(test, target_os = "linux"))]
mod netlink_tests;
