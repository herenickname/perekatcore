use super::*;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    #[serde(deserialize_with = "source")]
    pub client: Ipv4Net,
    #[serde(default)]
    pub direct_domains: Vec<String>,
    #[serde(default)]
    pub tunnel_domains: Vec<String>,
    #[serde(default)]
    pub direct_cidrs: Vec<Ipv4Net>,
    #[serde(default)]
    pub tunnel_cidrs: Vec<Ipv4Net>,
}

fn source<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Ipv4Net, D::Error> {
    let s = String::deserialize(d)?;
    s.parse::<Ipv4Addr>()
        .map(Ipv4Net::from)
        .or_else(|_| s.parse())
        .map_err(serde::de::Error::custom)
}

pub(super) fn validate(r: &RoutingConfig, lan: Ipv4Net) -> io::Result<()> {
    let mut seen = std::collections::HashSet::new();
    if r.devices.len() > 256
        || r.devices
            .iter()
            .map(|d| d.direct_cidrs.len() + d.tunnel_cidrs.len())
            .sum::<usize>()
            > 1024
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many device policies or CIDRs",
        ));
    }
    for d in &r.devices {
        if d.client != d.client.trunc() || !lan.contains(&d.client) || !seen.insert(d.client) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected unique canonical client IP/prefix inside source_cidr",
            ));
        }
    }
    Ok(())
}

// The kernel and userspace consume the same first-match list.
pub(super) fn rules(r: &RoutingConfig) -> Vec<(Ipv4Net, Ipv4Net, bool)> {
    let mut rows = Vec::new();
    for d in &r.devices {
        for (nets, direct) in [(&d.tunnel_cidrs, false), (&d.direct_cidrs, true)] {
            rows.extend(nets.iter().map(|net| (d.client, net.trunc(), direct)));
        }
    }
    rows.sort_by_key(|(src, dst, direct)| (32 - src.prefix_len(), 32 - dst.prefix_len(), *direct));
    rows
}

pub(super) struct Layer {
    source: Ipv4Net,
    domains: HashMap<String, bool>,
}
impl Policy {
    pub(super) fn layers(r: &RoutingConfig) -> Vec<Layer> {
        let mut layers: Vec<_> = r
            .devices
            .iter()
            .map(|d| Layer {
                source: d.client,
                domains: Self::index(&d.direct_domains, &d.tunnel_domains),
            })
            .collect();
        layers.sort_by_key(|l| 32 - l.source.prefix_len());
        layers
    }
    pub(crate) fn domain(
        &self,
        client: Ipv4Addr,
        name: &str,
    ) -> Option<(Option<Ipv4Net>, &str, bool)> {
        if !name.is_ascii() {
            return None;
        }
        let name = name.trim_end_matches('.');
        let folded = name
            .bytes()
            .any(|b| b.is_ascii_uppercase())
            .then(|| name.to_ascii_lowercase());
        let name = folded.as_deref().unwrap_or(name);
        self.layers
            .iter()
            .filter(|l| l.source.contains(&client))
            .map(|l| (Some(l.source), &l.domains))
            .chain([(None, &self.domains)])
            .find_map(|(source, map)| {
                if map.is_empty() {
                    return None;
                }
                let mut suffix = name;
                loop {
                    if let Some((key, &direct)) = map.get_key_value(suffix) {
                        return Some((source, key.as_str(), direct));
                    }
                    suffix = suffix.split_once('.')?.1;
                }
            })
    }
    pub(crate) fn cidr(&self, client: Ipv4Addr, ip: Ipv4Addr) -> Option<(Ipv4Net, Ipv4Net, bool)> {
        self.rules
            .iter()
            .copied()
            .find(|(src, dst, _)| src.contains(&client) && dst.contains(&ip))
    }
    pub(crate) fn ttl(&self, client: Ipv4Addr, ip: Ipv4Addr) -> [u64; 2] {
        let h = self.hints.read().unwrap();
        let now = Instant::now();
        [false, true].map(|direct| {
            h.get(&(client, ip, direct)).map_or(0, |t| {
                t.saturating_duration_since(now)
                    .as_nanos()
                    .div_ceil(1_000_000_000) as u64
            })
        })
    }
    pub fn inspect_tls(&self) -> bool {
        !self.config.direct_domains.is_empty()
            || self
                .config
                .devices
                .iter()
                .any(|d| !d.direct_domains.is_empty())
    }
    pub fn direct_sni(&self, client: Ipv4Addr, ip: Ipv4Addr, name: &str) -> bool {
        // Acquire before selecting a generation so a pending TLS ClientHello
        // cannot authorize against a policy retired during classification.
        let Ok(_tx) = self.nft_lock.try_lock() else {
            return false;
        };
        let latest = self.latest();
        let p = latest.as_deref().unwrap_or(self);
        if !p.domain(client, name).is_some_and(|m| m.2) {
            return false;
        }
        if p.layers.is_empty() && latest.is_none() {
            return true;
        }
        valid_name(name.trim_end_matches('.'))
            && p.ttl(client, ip)[0] == 0
            && !matches!(p.cidr(client, ip), Some((_, _, false)))
    }
}
