use crate::config::Config;
use ipnet::Ipv4Net;
use perekat_dns::{DnsConfig, DnsPolicy, DnsView};
use perekat_gateway::{ClientPolicy, GatewayConfig};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Mutex, RwLock},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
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
        for n in r.direct_domains.iter().chain(&r.tunnel_domains) {
            if n.is_empty()
                || n.len() > 253
                || !n.split('.').all(|s| {
                    !s.is_empty()
                        && s.len() <= 63
                        && !s.starts_with('-')
                        && !s.ends_with('-')
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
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
    Ok(Some(ClientPolicy {
        direct: Ipv4Net::aggregate(&direct),
        peers: cfg
            .paths
            .iter()
            .filter_map(|p| match p.peer?.ip() {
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
    }))
}

pub struct Policy {
    pub config: RoutingConfig,
    domains: HashMap<String, bool>,
    table: String,
    // Serializes nft transactions and memory commits across DNS workers without
    // stalling Split-TCP accept readers on the single-threaded mux loop.
    nft_lock: Mutex<()>,
    hints: RwLock<HashMap<(Ipv4Addr, Ipv4Addr, bool), Instant>>,
}
impl Policy {
    pub fn new(config: RoutingConfig, tun: &str) -> io::Result<Self> {
        let table = perekat_gateway::policy_table(tun);
        let mut hints = HashMap::new();
        for (direct, set) in [(true, "dns_direct"), (false, "dns_tunnel")] {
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
                    now + Duration::from_secs(seconds + u64::from(!direct)),
                );
            }
        }
        Ok(Self {
            domains: Self::domain_index(&config),
            config,
            table,
            nft_lock: Mutex::new(()),
            hints: RwLock::new(hints),
        })
    }
    pub fn direct_name(&self, name: &str) -> bool {
        self.domain_route(name) == Some(true)
    }
    fn domain_index(config: &RoutingConfig) -> HashMap<String, bool> {
        let mut domains =
            HashMap::with_capacity(config.direct_domains.len() + config.tunnel_domains.len());
        // A tunnel rule wins a tie, including across different spellings.
        for (rules, direct) in [
            (&config.direct_domains, true),
            (&config.tunnel_domains, false),
        ] {
            for suffix in rules {
                domains.insert(suffix.to_ascii_lowercase(), direct);
            }
        }
        domains
    }
    fn domain_route(&self, name: &str) -> Option<bool> {
        if self.domains.is_empty() || !name.is_ascii() {
            return None;
        }
        // DNS already supplies lowercase names. Only mixed-case SNI needs a copy.
        let name = name.trim_end_matches('.');
        let folded = name
            .bytes()
            .any(|b| b.is_ascii_uppercase())
            .then(|| name.to_ascii_lowercase());
        let mut suffix = folded.as_deref().unwrap_or(name);
        loop {
            if let Some(&direct) = self.domains.get(suffix) {
                return Some(direct);
            }
            // Removing one whole label at a time gives the longest match first.
            suffix = suffix.split_once('.')?.1;
        }
    }
    pub fn direct_hint(&self, client: Ipv4Addr, ip: Ipv4Addr) -> bool {
        let h = self.hints.read().unwrap();
        let live = |direct| {
            h.get(&(client, ip, direct))
                .is_some_and(|t| *t > Instant::now())
        };
        live(true) && !live(false)
    }
}
impl DnsPolicy for Policy {
    fn select(&self, _: IpAddr, name: &str, qtype: u16) -> DnsView {
        if self.config.suppress_ipv6_hints && matches!(qtype, 28 | 64 | 65) {
            DnsView::NoData
        } else if self.config.direct_dns.is_some() && self.direct_name(name) {
            DnsView::Secondary
        } else {
            DnsView::Primary
        }
    }
    fn observe(&self, client: IpAddr, name: &str, records: &[(Ipv4Addr, u32)]) -> io::Result<()> {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let Some(client) = (match client {
            IpAddr::V4(v) => Some(v),
            IpAddr::V6(v) => v.to_ipv4_mapped(),
        }) else {
            return Ok(());
        };
        let Some(direct) = self.domain_route(name) else {
            return Ok(());
        };
        let set = if direct { "dns_direct" } else { "dns_tunnel" };
        let _tx = self
            .nft_lock
            .lock()
            .map_err(|_| io::Error::other("DNS policy lock"))?;
        let now = Instant::now();
        let updates = {
            let mut hints = self
                .hints
                .write()
                .map_err(|_| io::Error::other("DNS policy lock"))?;
            hints.retain(|_, t| *t > now);
            let mut updates = BTreeMap::new();
            for &(ip, ttl) in records {
                let ttl = Duration::from_secs(u64::from(ttl.max(1)));
                let expiry = now + ttl;
                let cached = hints.get(&(client, ip, direct)).copied().unwrap_or(now);
                let end = updates.entry(ip).or_insert(cached);
                *end = (*end).max(expiry);
            }
            let new_keys = updates
                .keys()
                .filter(|ip| !hints.contains_key(&(client, **ip, direct)))
                .count();
            if hints.len() + new_keys > 65536 {
                return Err(io::Error::other("DNS policy set full"));
            }
            updates
        };
        let mut script = String::new();
        for (ip, expiry) in &updates {
            let ms = expiry.saturating_duration_since(now).as_millis();
            script+=&format!("destroy element inet {} {set} {{ {client} . {ip} }}\nadd element inet {} {set} {{ {client} . {ip} timeout {ms}ms }}\n",self.table,self.table);
        }
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let write = child.stdin.take().unwrap().write_all(script.as_bytes());
        let out = child.wait_with_output()?;
        write?;
        if !out.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        let mut hints = self
            .hints
            .write()
            .map_err(|_| io::Error::other("DNS policy lock"))?;
        for (ip, expiry) in updates {
            hints.insert((client, ip, direct), expiry);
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
        let policy = Policy {
            domains: Policy::domain_index(&config),
            config,
            table: String::new(),
            nft_lock: Mutex::new(()),
            hints: RwLock::new(HashMap::new()),
        };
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
                        policy.domain_route(&name),
                        linear(&policy.config, &name),
                        "{name}"
                    );
                }
            }
        }
        assert_eq!(policy.domain_route("a.Both.Test."), Some(false));
        assert!(policy.direct_name("CDN.private.EXAMPLE.org"));
        assert_eq!(policy.domain_route("notexample.org"), None);
    }
}
