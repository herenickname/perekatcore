use super::{invalid, GatewayConfig};
use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use std::{io, net::Ipv6Addr};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ipv6 {
    pub local: Ipv6Addr,
    pub peer: Ipv6Addr,
    pub lan: Ipv6Net,
    pub egress: Option<Ipv6Addr>,
}

fn global(a: Ipv6Addr) -> bool {
    a.octets()[0] >> 5 == 1
}
fn unicast(a: Ipv6Addr) -> bool {
    global(a) || a.octets()[0] & 0xfe == 0xfc
}

impl Ipv6 {
    pub fn validate(self, gw: &GatewayConfig) -> io::Result<()> {
        if self.local == self.peer
            || !unicast(self.local)
            || !unicast(self.peer)
            || !(48..=128).contains(&self.lan.prefix_len())
            || self.lan.addr() != self.lan.network()
            || !unicast(self.lan.addr())
            || self.lan.contains(&self.local)
            || self.lan.contains(&self.peer)
            || self.egress.is_some() != matches!(gw, GatewayConfig::Server { .. })
            || self.egress.is_some_and(|a| {
                !global(a) || self.lan.contains(&a) || [self.local, self.peer].contains(&a)
            })
        {
            return Err(invalid(
                "invalid IPv6 endpoints, LAN prefix or server egress",
            ));
        }
        Ok(())
    }

    /// The client prefix is routed intact. Only the server performs SNAT.
    pub fn allowed(self, p: &[u8], from_lan: bool) -> bool {
        if p.len() < 40
            || p[0] >> 4 != 6
            || 40 + usize::from(u16::from_be_bytes([p[4], p[5]])) != p.len()
            || !matches!(p[6], 6 | 17 | 58)
        {
            return false;
        }
        let addr = |i| Ipv6Addr::from(<[u8; 16]>::try_from(&p[i..i + 16]).unwrap());
        let (src, dst) = (addr(8), addr(24));
        let (lan, service) = if from_lan { (src, dst) } else { (dst, src) };
        self.lan.contains(&lan)
            && global(service)
            && !self.lan.contains(&service)
            && ![self.local, self.peer].contains(&service)
            && self.egress != Some(service)
            && match p[6] {
                58 => p.len() >= 48 && matches!(p[40], 1..=4 | 128 | 129),
                6 => p.len() >= 60,
                _ => p.len() >= 48,
            }
    }
}
