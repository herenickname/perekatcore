//! Linux IPv4 LAN forwarding with source NAT and an owned policy routing table.
mod ipv6;
use ipnet::Ipv4Net;
pub use ipv6::Ipv6;
use serde::{Deserialize, Serialize};
use std::{io, net::Ipv4Addr};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum GatewayConfig {
    Client {
        lan_interface: String,
        source_cidr: Ipv4Net,
        table_id: u32,
        rule_priority: u32,
    },
    Server {
        egress_interface: String,
        egress_source_ip: Ipv4Addr,
        #[serde(
            default,
            alias = "bittorrent_warp",
            skip_serializing_if = "Option::is_none"
        )]
        bittorrent: Option<BitTorrentConfig>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BitTorrentConfig {
    pub interface: String,
    #[serde(default = "bittorrent_table")]
    pub table_id: u32,
    #[serde(default = "bittorrent_priority")]
    pub rule_priority: u32,
    #[serde(default = "bittorrent_queue")]
    pub queue: u16,
    #[serde(default = "bittorrent_tcp_port")]
    pub tcp_port: u16,
}

fn bittorrent_table() -> u32 {
    48061
}
fn bittorrent_priority() -> u32 {
    18061
}
fn bittorrent_queue() -> u16 {
    481
}
fn bittorrent_tcp_port() -> u16 {
    48061
}

fn valid_policy_ids(table: u32, priority: u32) -> bool {
    (256..=2_147_483_647).contains(&table) && (1..32766).contains(&priority)
}

fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
fn interface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s != "lo"
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}
fn unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_loopback()
        && ip.octets()[0] != 0
        && ip.octets()[0] < 224
}
impl GatewayConfig {
    pub fn validate(&self, tun: &str, local: Ipv4Addr, peer: Ipv4Addr) -> io::Result<()> {
        if !interface(tun) || !unicast(local) || !unicast(peer) || local == peer {
            return Err(invalid("invalid tunnel identity for gateway"));
        }
        match self {
            Self::Client {
                lan_interface,
                source_cidr,
                table_id,
                rule_priority,
            } => {
                if !interface(lan_interface) || lan_interface == tun {
                    return Err(invalid("distinct LAN interface required"));
                }
                if !valid_policy_ids(*table_id, *rule_priority) {
                    return Err(invalid(
                        "use a non-system routing table and rule priority 1..32765",
                    ));
                }
                if source_cidr.addr() != source_cidr.network()
                    || !unicast(source_cidr.network())
                    || source_cidr.contains(&local)
                    || source_cidr.contains(&peer)
                {
                    return Err(invalid(
                        "expected a canonical LAN source CIDR disjoint from both tunnel addresses",
                    ));
                }
            }
            Self::Server {
                egress_interface,
                egress_source_ip,
                bittorrent,
            } => {
                if !interface(egress_interface)
                    || egress_interface == tun
                    || !unicast(*egress_source_ip)
                    || *egress_source_ip == local
                    || *egress_source_ip == peer
                {
                    return Err(invalid(
                        "distinct egress interface and unicast egress source IP required",
                    ));
                }
                if let Some(egress) = bittorrent {
                    if !interface(&egress.interface)
                        || egress.interface == tun
                        || egress.interface == *egress_interface
                        || egress.tcp_port == 0
                        || !valid_policy_ids(egress.table_id, egress.rule_priority)
                    {
                        return Err(invalid("bittorrent requires a distinct interface, nonzero TCP port, non-system routing table and priority 1..32765"));
                    }
                }
            }
        }
        Ok(())
    }
    pub fn bittorrent(&self) -> Option<&BitTorrentConfig> {
        match self {
            Self::Server { bittorrent, .. } => bittorrent.as_ref(),
            Self::Client { .. } => None,
        }
    }
    #[cfg(target_os = "linux")]
    fn physical(&self) -> &str {
        match self {
            Self::Client { lan_interface, .. } => lan_interface,
            Self::Server {
                egress_interface, ..
            } => egress_interface,
        }
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Gateway;

#[cfg(not(target_os = "linux"))]
pub struct Gateway;
#[cfg(not(target_os = "linux"))]
impl Gateway {
    pub fn apply(_: &GatewayConfig, _: &str, _: Ipv4Addr, _: Ipv4Addr) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "gateway requires Linux",
        ))
    }
    pub fn apply_on_link(
        _: &GatewayConfig,
        _: &str,
        _: u32,
        _: Ipv4Addr,
        _: Ipv4Addr,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "gateway requires Linux",
        ))
    }
    pub fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
    pub fn bittorrent_ifindex(&self) -> Option<u32> {
        None
    }
    pub fn restore_bittorrent_route(&self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_role_shapes_before_touching_linux() {
        let c:GatewayConfig=serde_json::from_str(r#"{"mode":"client","source_cidr":"192.168.66.0/24","lan_interface":"lan0","table_id":48060,"rule_priority":18060}"#).unwrap();
        let ips = (
            "198.18.66.1".parse().unwrap(),
            "198.18.66.2".parse().unwrap(),
        );
        assert!(c.validate("rs0", ips.0, ips.1).is_ok());
        assert!(c.validate("lan0", ips.0, ips.1).is_err());
        assert!(c
            .validate("rs0", "192.168.66.1".parse().unwrap(), ips.1)
            .is_err());
        assert!(serde_json::from_str::<GatewayConfig>(r#"{"mode":"server","egress_interface":"wan0","egress_source_ip":"192.0.2.1","lan_interface":"bad"}"#).is_err());
    }

    #[test]
    fn reads_legacy_bittorrent_key_and_serializes_the_current_name() {
        let legacy = serde_json::json!({"mode":"server","egress_interface":"wan0","egress_source_ip":"192.0.2.1","bittorrent_warp":{"interface":"vpn0"}});
        let parsed: GatewayConfig = serde_json::from_value(legacy).unwrap();
        let encoded = serde_json::to_value(&parsed).unwrap();
        assert_eq!(encoded["bittorrent"]["interface"], "vpn0");
        assert!(encoded.get("bittorrent_warp").is_none());
    }

    #[test]
    fn validates_bittorrent_interfaces_and_routing_resources() {
        let valid = serde_json::json!({"mode":"server","egress_interface":"wan0","egress_source_ip":"192.0.2.1","bittorrent":{"interface":"vpn0"}});
        let check = |value| {
            let cfg: GatewayConfig = serde_json::from_value(value).unwrap();
            cfg.validate(
                "pk0",
                Ipv4Addr::new(10, 77, 0, 1),
                Ipv4Addr::new(10, 77, 0, 2),
            )
        };
        assert!(check(valid.clone()).is_ok());
        for (field, value) in [
            ("interface", serde_json::json!("pk0")),
            ("interface", serde_json::json!("wan0")),
            ("interface", serde_json::json!("lo")),
            ("tcp_port", serde_json::json!(0)),
            ("table_id", serde_json::json!(254)),
            ("rule_priority", serde_json::json!(32766)),
        ] {
            let mut cfg = valid.clone();
            cfg["bittorrent"][field] = value;
            assert!(check(cfg).is_err());
        }
    }
}

/// Reserved packet/connection marks for managed client routing.
pub const DIRECT: u32 = 0x504b01;
pub const TUNNEL: u32 = 0x504b02;
/// Reserved packet/socket and conntrack mark for the server BitTorrent egress.
pub const BITTORRENT: u32 = 0x504b03;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientPolicy {
    /// Detect a changed grant policy after a crash without persisting names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_digest: Option<[u8; 32]>,
    #[serde(default)]
    pub device_mode: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<(Ipv4Net, Ipv4Net, bool)>,
    pub direct: Vec<Ipv4Net>,
    pub peers: Vec<Ipv4Addr>,
    pub quic_queue: Option<u16>,
    #[serde(default)]
    pub split_port: Option<u16>,
    pub direct_gateway: Option<Ipv4Addr>,
}
pub fn policy_table(tun: &str) -> String {
    let mut name = String::from("pkgw_");
    use std::fmt::Write;
    for byte in tun.bytes() {
        write!(name, "{byte:02x}").unwrap();
    }
    name
}
