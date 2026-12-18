//! Health-gated client TCP NAT interception (`table ip perekat_split_tcp`).
//! Completely independent from `perekat-gateway`'s `pkgw_*` table so gateway
//! routing/snapshot guards remain intact and L3 UDP/ICMP traffic flows untouched.
use crate::config::{Config, Role};
use perekat_gateway::GatewayConfig;
use std::collections::BTreeSet;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TABLE_NAME: &str = "perekat_split_tcp";
const DOWN_GRACE: Duration = Duration::from_secs(2);

const RESERVED_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

fn is_in_reserved_cidr(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..32).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 224
}

pub fn build_nft_script(cfg: &Config, listen_port: u16, delete_existing: bool) -> Option<String> {
    if cfg.role != Role::Client {
        return None;
    }
    let Some(GatewayConfig::Client {
        lan_interface,
        source_cidr,
        ..
    }) = &cfg.gateway
    else {
        return None;
    };

    let mut extra_hosts = BTreeSet::new();
    for ip in [cfg.tun.local, cfg.tun.peer] {
        if !is_in_reserved_cidr(ip) && !source_cidr.contains(&ip) {
            extra_hosts.insert(ip);
        }
    }
    for p in &cfg.paths {
        if let std::net::IpAddr::V4(v4) = p.local.ip() {
            if !is_in_reserved_cidr(v4) && !source_cidr.contains(&v4) {
                extra_hosts.insert(v4);
            }
        }
        if let Some(peer) = p.peer {
            if let std::net::IpAddr::V4(v4) = peer.ip() {
                if !is_in_reserved_cidr(v4) && !source_cidr.contains(&v4) {
                    extra_hosts.insert(v4);
                }
            }
        }
    }

    if let Some(b) = &cfg.failover {
        for peer in &b.peers {
            if let std::net::IpAddr::V4(ip) = peer.ip() {
                if !is_in_reserved_cidr(ip) && !source_cidr.contains(&ip) {
                    extra_hosts.insert(ip);
                }
            }
        }
    }
    let mut s = String::new();
    if delete_existing {
        s.push_str(&format!("delete table ip {TABLE_NAME}\n"));
    }
    s.push_str(&format!("create table ip {TABLE_NAME}\n"));
    s.push_str(&format!(
        "add chain ip {TABLE_NAME} prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}\n"
    ));
    s.push_str(&format!(
        "add rule ip {TABLE_NAME} prerouting iifname != \"{lan_interface}\" return\n"
    ));
    s.push_str(&format!(
        "add rule ip {TABLE_NAME} prerouting ip saddr != {source_cidr} return\n"
    ));
    s.push_str(&format!(
        "add rule ip {TABLE_NAME} prerouting ip daddr {{ {} }} return\n",
        RESERVED_CIDRS.join(", ")
    ));
    if cfg.routing.is_some() {
        s.push_str(&format!(
            "add rule ip {TABLE_NAME} prerouting meta mark {} return\n",
            perekat_gateway::DIRECT
        ));
    }
    if !is_in_reserved_cidr(source_cidr.network()) {
        s.push_str(&format!(
            "add rule ip {TABLE_NAME} prerouting ip daddr {source_cidr} return\n"
        ));
    }
    if !extra_hosts.is_empty() {
        let hosts: Vec<String> = extra_hosts.into_iter().map(|ip| ip.to_string()).collect();
        s.push_str(&format!(
            "add rule ip {TABLE_NAME} prerouting ip daddr {{ {} }} return\n",
            hosts.join(", ")
        ));
    }
    s.push_str(&format!(
        "add rule ip {TABLE_NAME} prerouting tcp dport != 0 redirect to :{listen_port}\n"
    ));
    Some(s)
}

fn table_exists() -> bool {
    let Ok(out) = Command::new("nft")
        .args(["-j", "list", "tables"])
        .env("LC_ALL", "C")
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return false;
    };
    val["nftables"].as_array().is_some_and(|rows| {
        rows.iter()
            .any(|r| r["table"]["family"] == "ip" && r["table"]["name"] == TABLE_NAME)
    })
}

fn run_nft(script: &str) -> std::io::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ));
    }
    Ok(())
}

pub struct SplitTcpNft {
    script_create: Option<String>,
    policy_table: Option<String>,
    listen_port: u16,
    enabled: bool,
    monitored: bool,
    installed: bool,
    down_since: Option<Instant>,
}

impl SplitTcpNft {
    pub fn new(cfg: &Config, listen_port: u16, enabled: bool) -> Self {
        let active = enabled && cfg_is_client(cfg);
        let policy_table = cfg
            .routing
            .as_ref()
            .map(|_| perekat_gateway::policy_table(&cfg.tun.name));
        let script_create = if active && policy_table.is_none() {
            build_nft_script(cfg, listen_port, false)
        } else {
            None
        };
        Self {
            script_create,
            policy_table,
            listen_port,
            enabled: active,
            monitored: cfg.gateway_repair && cfg.routing.is_some(),
            installed: false,
            down_since: None,
        }
    }

    pub fn refresh_config(&mut self, cfg: &Config) {
        if !self.enabled || self.policy_table.is_some() {
            return;
        }
        let next = build_nft_script(cfg, self.listen_port, false);
        if next == self.script_create {
            return;
        }
        self.script_create = next;
        if self.installed {
            if let Some(base) = &self.script_create {
                let script = if table_exists() {
                    format!("delete table ip {TABLE_NAME}\n{base}")
                } else {
                    base.clone()
                };
                if let Err(e) = run_nft(&script) {
                    eprintln!("perekat split-tcp nft refresh warning: {e}");
                }
            }
        }
    }

    pub fn policy_active(&self) -> bool {
        self.monitored && self.installed
    }

    pub fn sync(&mut self, any_path_healthy: bool, now: Instant) {
        if !self.enabled {
            return;
        }
        if any_path_healthy {
            self.down_since = None;
            if self.monitored {
                self.installed = true;
            } else if !self.installed {
                if let Some(table) = &self.policy_table {
                    match run_nft(&format!("add element inet {table} intercept {{ tcp }}\n")) {
                        Ok(()) => self.installed = true,
                        Err(e) => eprintln!("perekat split-tcp enable: {e}"),
                    }
                } else if let Some(base) = &self.script_create {
                    let script = if table_exists() {
                        format!("delete table ip {TABLE_NAME}\n{base}")
                    } else {
                        base.clone()
                    };
                    if let Err(e) = run_nft(&script) {
                        eprintln!("perekat split-tcp nft install warning: {e}");
                    } else {
                        self.installed = true;
                    }
                }
            }
        } else {
            let since = *self.down_since.get_or_insert(now);
            if self.installed && now.saturating_duration_since(since) >= DOWN_GRACE {
                self.uninstall();
            }
        }
    }

    pub fn uninstall(&mut self) {
        if !self.enabled {
            return;
        }
        if self.monitored {
            self.installed = false;
            return;
        }
        if let Some(t) = &self.policy_table {
            if !self.installed {
                return;
            }
            if let Err(e) = run_nft(&format!("destroy element inet {t} intercept {{ tcp }}\n")) {
                eprintln!("perekat split-tcp disable: {e}");
                return;
            }
        } else if self.installed || table_exists() {
            let _ = run_nft(&format!("delete table ip {TABLE_NAME}\n"));
        }
        self.installed = false;
    }
}

fn cfg_is_client(cfg: &Config) -> bool {
    cfg.role == Role::Client && matches!(cfg.gateway, Some(GatewayConfig::Client { .. }))
}

impl Drop for SplitTcpNft {
    fn drop(&mut self) {
        if self.enabled {
            self.uninstall();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn script_separates_reserved_cidrs_from_nonoverlapping_tun_and_peer_ips() {
        let cfg: Config = serde_json::from_value(json!({
            "role": "client",
            "private_key_file": "/keys/client.key",
            "peer_public_key": "01".repeat(32),
            "tun": {"name": "rt0", "local": "10.123.71.1", "peer": "10.123.71.2"},
            "paths": [
                {"name": "gre", "transport": "gre", "local": "100.64.71.2:0", "peer": "203.0.113.71:0", "gre_key_file": "/keys/gre.key"}
            ],
            "gateway": {
                "mode": "client",
                "lan_interface": "lan0",
                "source_cidr": "192.0.2.0/24",
                "table_id": 47109,
                "rule_priority": 17811
            }
        }))
        .unwrap();
        let script = build_nft_script(&cfg, 4443, false).unwrap();
        assert!(script.contains("create table ip perekat_split_tcp"));
        assert!(script.contains("iifname != \"lan0\" return"));
        assert!(script.contains("ip daddr 192.0.2.0/24 return"));
        assert!(script.contains("ip daddr { 203.0.113.71 } return"));
        // 10.123.71.1 and 100.64.71.2 are already in 10.0.0.0/8 and 100.64.0.0/10 so must NOT cause set interval overlap
        assert!(!script.contains("10.123.71.1"));
        assert!(!script.contains("100.64.71.2"));
        assert!(script.contains("tcp dport != 0 redirect to :4443"));
    }
}
