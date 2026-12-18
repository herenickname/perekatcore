//! Read-only forecasts. Never resolve a name or expose whole rule lists.
use crate::{
    config::Config,
    routing::{self, Policy},
    Result,
};
use ipnet::Ipv4Net;
use perekat_dns::{DnsPolicy, DnsView};
use perekat_gateway::GatewayConfig;
use serde_json::{json, Value};
use std::{net::Ipv4Addr, path::Path, sync::Arc};

pub const USAGE: &str = "perekatd explain DOMAIN_OR_IP --client IPv4 --config FILE [--json]";

pub struct Diagnostics {
    policy: Arc<Policy>,
    lan: Ipv4Net,
    global: Vec<Ipv4Net>,
    peers: Vec<Ipv4Addr>,
    dns: bool,
    live: bool,
    transports: Vec<String>,
    tls: bool,
}
impl Diagnostics {
    pub fn new(cfg: &Config, policy: Arc<Policy>, live: bool) -> Result<Self> {
        let Some(GatewayConfig::Client { source_cidr, .. }) = &cfg.gateway else {
            return Err("client gateway required".into());
        };
        let global = routing::global_cidrs(&policy.config)?;
        Ok(Self {
            policy,
            global,
            lan: *source_cidr,
            peers: cfg
                .paths
                .iter()
                .filter_map(|p| p.peer)
                .chain(cfg.failover.iter().flat_map(|b| b.peers.iter().copied()))
                .filter_map(|peer| match peer.ip() {
                    std::net::IpAddr::V4(ip) => Some(ip),
                    _ => None,
                })
                .collect(),
            dns: cfg.dns.is_some(),
            live,
            transports: cfg
                .paths
                .iter()
                .map(|p| format!("{:?}", p.transport).to_ascii_lowercase())
                .collect(),
            tls: cfg
                .split_tcp
                .as_ref()
                .is_some_and(|s| s.enabled && s.install_nft),
        })
    }
    pub fn explain(&self, client: Ipv4Addr, target: &str) -> Result<Value> {
        if !self.lan.contains(&client) {
            return Err("client outside source_cidr".into());
        }
        let latest = self.policy.latest();
        let p = latest.as_ref().unwrap_or(&self.policy);
        let global = latest.as_ref().map_or(&self.global, |p| &p.global);
        let mut out = json!({"kind":"forecast","client":client,"configured_transports":self.transports,
            "tls_sni":self.tls,"quic_sni":p.config.quic_queue.is_some(),"dns":"n/a"});
        let (route, reason) = if let Ok(ip) = target.parse::<Ipv4Addr>() {
            let [tunnel, direct] = p.ttl(client, ip);
            if self.live {
                out["observed_ttl_seconds"] = json!({"direct":direct,"tunnel":tunnel});
            }
            if self.peers.contains(&ip) {
                ("direct", "peer")
            } else if ip.octets()[0] == 198 && matches!(ip.octets()[1], 18 | 19) {
                ("drop", "reserved")
            } else if tunnel > 0 {
                ("tunnel", "dns_tunnel")
            } else if let Some((src, dst, direct)) = p.cidr(client, ip) {
                out["source"] = json!(src);
                out["cidr"] = json!(dst);
                (action(direct), "device CIDR")
            } else if direct > 0 {
                ("direct", "dns_direct")
            } else if let Some((i, net)) = global
                .iter()
                .enumerate()
                .filter(|(_, net)| net.contains(&ip))
                .max_by_key(|(_, net)| net.prefix_len())
            {
                out["cidr"] = json!(net);
                (
                    "direct",
                    if i < p.config.direct_cidrs.len() {
                        "direct_cidrs"
                    } else {
                        "direct_cidr_files"
                    },
                )
            } else {
                ("tunnel", "default before SNI")
            }
        } else {
            let name = target.strip_suffix('.').unwrap_or(target);
            if !routing::valid_name(name) || name.bytes().all(|c| c == b'.' || c.is_ascii_digit()) {
                return Err("expected DNS name or IPv4".into());
            }
            out["dns"] = json!(if !self.dns {
                "disabled"
            } else if matches!(p.select(client.into(), name, 1), DnsView::Secondary) {
                "direct"
            } else {
                "tunnel"
            });
            if let Some((src, suffix, direct)) = p.domain(client, name) {
                out["source"] = json!(src.map_or("global".into(), |s| s.to_string()));
                out["suffix"] = json!(suffix);
                (action(direct), "domain")
            } else {
                ("tunnel", "default before IP lookup")
            }
        };
        out["route"] = json!(route);
        out["reason"] = json!(reason);
        Ok(out)
    }
}
fn action(direct: bool) -> &'static str {
    if direct {
        "direct"
    } else {
        "tunnel"
    }
}

pub fn command(args: &[String]) -> Result<()> {
    let (target, rest) = args.split_first().ok_or(USAGE)?;
    let (mut client, mut file, mut json_mode) = (None, None, false);
    let mut args = rest.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--client" if client.is_none() => {
                client = Some(args.next().ok_or(USAGE)?.parse::<Ipv4Addr>()?)
            }
            "--config" if file.is_none() => file = Some(Path::new(args.next().ok_or(USAGE)?)),
            "--json" if !json_mode => json_mode = true,
            _ => return Err(USAGE.into()),
        }
    }
    let client = client.ok_or(USAGE)?;
    let file = file.ok_or(USAGE)?;
    let cfg = Config::load(file)?;
    let r = cfg.routing.clone().ok_or("routing required")?;
    let (policy, live) = match Policy::new(r.clone(), &cfg.tun.name, None) {
        Ok(p) => (p, true),
        Err(_) => (Policy::offline(r), false),
    };
    let mut v = Diagnostics::new(&cfg, Arc::new(policy), live)?.explain(client, target)?;
    if let Ok((snapshot, age)) = crate::status::read_snapshot::<Value>(file) {
        if snapshot["running"] == true
            && snapshot["authenticated"] == true
            && age.as_secs() < 10
            && snapshot["policy_table"] == perekat_gateway::policy_table(&cfg.tun.name)
        {
            if let Some(paths) = snapshot["paths"]
                .as_array()
                .filter(|paths| paths.len() == cfg.paths.len())
            {
                v["observed_ready"] = json!(paths
                    .iter()
                    .zip(&cfg.paths)
                    .filter(|(p, c)| p["transport_ready"] == true
                        && p["link_down"] == false
                        && p["inner_mtu"].is_number()
                        && p["name"] == c.name)
                    .map(|(_, c)| format!("{:?}", c.transport).to_ascii_lowercase())
                    .collect::<Vec<_>>());
            }
        }
    }
    if json_mode {
        println!("{v}");
    } else {
        println!(
            "Прогноз для нового соединения {client} → {target}  {} ({})",
            v["route"], v["reason"]
        );
        for key in [
            "source",
            "suffix",
            "cidr",
            "dns",
            "configured_transports",
            "tls_sni",
            "quic_sni",
            "observed_ready",
            "observed_ttl_seconds",
        ] {
            if let Some(value) = v.get(key) {
                println!("{key} = {value}");
            }
        }
        println!("Без разрешения имён и проверки conntrack. Поля observed — наблюдения.");
    }
    Ok(())
}
