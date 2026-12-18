use super::*;
use perekat_secure_link::Identity;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub identity: Option<NodeIdentity>,
    #[serde(default)]
    pub private_key_file: PathBuf,
    #[serde(default)]
    peer_public_key: String,
    pub peers: Vec<SocketAddr>,
}

impl Backup {
    fn pin(&self) -> io::Result<[u8; 32]> {
        let mut key = [0; 32];
        hex::decode_to_slice(
            self.identity
                .as_ref()
                .map_or(&self.peer_public_key, |id| &id.peer_public_key),
            &mut key,
        )
        .map_err(|_| invalid("invalid failover peer_public_key"))?;
        Ok(key)
    }

    pub(super) fn validate(&self, c: &Config) -> io::Result<()> {
        let embedded = self.identity.is_some();
        if c.role != Role::Client
            || c.paths.len() != self.peers.len()
            || c.identity.is_some() != embedded
            || (embedded
                && (!self.private_key_file.as_os_str().is_empty()
                    || !self.peer_public_key.is_empty()))
            || (!embedded
                && (!self.private_key_file.is_absolute()
                    || self.private_key_file == c.private_key_file
                    || Some(&self.private_key_file) == c.stats_file.as_ref()))
            || self.pin()? == [0; 32]
            || self.pin()? == c.key()?
        {
            return Err(invalid(
                "failover requires a separate client key, server pin and one endpoint per path",
            ));
        }
        if c.paths
            .iter()
            .any(|p| matches!(p.transport, Transport::Tls | Transport::Quic))
        {
            let (Some(a), Some(b)) = (
                c.embedded_tls(),
                self.identity.as_ref().and_then(|i| i.tls.as_ref()),
            ) else {
                return Err(invalid("failover carriers require embedded identities"));
            };
            use perekat_peer_tls::PeerCredentials;
            let (a, b) = (a.material()?, b.material()?);
            if a.peer == b.peer
                || a.key.secret_der() == b.key.secret_der()
                || a.chain[0] == b.chain[0]
                || a.chain[0] == b.peer
                || b.chain[0] == a.peer
            {
                return Err(invalid("use separate TLS identities and pins"));
            }
        }
        if c.paths.iter().any(|p| p.transport == Transport::Gre) {
            let gre = |id: &Option<NodeIdentity>| {
                secret_hex(
                    id.as_ref()
                        .and_then(|i| i.gre_key.as_deref())
                        .unwrap_or_default(),
                )
            };
            if *gre(&c.identity)? == *gre(&self.identity)? {
                return Err(invalid("use separate GRE keys"));
            }
        }
        let external = |addr: SocketAddr| {
            let SocketAddr::V4(a) = addr else {
                return false;
            };
            let ip = *a.ip();
            (1..224).contains(&ip.octets()[0])
                && !ip.is_loopback()
                && ip != c.tun.local
                && ip != c.tun.peer
        };
        for (p, backup) in c.paths.iter().zip(&self.peers) {
            if p.local.port() != 0
                || p.interface.as_ref() == Some(&c.tun.name)
                || !(external(p.local) || (p.interface.is_some() && p.local.ip().is_unspecified()))
                || !p.peer.is_some_and(external)
                || p.tls.as_ref().is_some_and(|t| t.peer_cert_sha256.is_some())
                || !external(*backup)
                || (backup.port() == 0) != (p.transport == Transport::Gre)
                || c.paths.iter().any(|q| {
                    q.peer
                        .is_some_and(|a| a.ip() == backup.ip() || a.ip() == p.local.ip())
                        || q.local.ip() == backup.ip()
                })
            {
                return Err(invalid(
                    "failover requires IPv4, local port 0, embedded carrier pins and disjoint external server IPs",
                ));
            }
        }
        Ok(())
    }

    pub fn credentials(&self, c: &Config, own: &Identity) -> crate::Result<(Identity, [u8; 32])> {
        let id = match &self.identity {
            Some(i) => Identity::from_secret(*secret_hex(&i.private_key)?)?,
            None => crate::identity(&self.private_key_file)?,
        };
        let pin = self.pin()?;
        let keys = [own.public_key(), c.key()?, id.public_key(), pin];
        if keys.into_iter().collect::<HashSet<_>>().len() != 4 {
            return Err("failover requires four distinct identities".into());
        }
        // Use the protocol's own DH validation before installing any routes.
        perekat_secure_link::ClientHandshake::start(&id, pin)?;
        perekat_secure_link::ClientHandshake::start(own, c.key()?)?;
        Ok((id, pin))
    }
}

impl Config {
    pub fn swap_profile(&mut self) {
        let b = self.failover.as_mut().expect("validated backup");
        std::mem::swap(&mut self.identity, &mut b.identity);
        std::mem::swap(&mut self.private_key_file, &mut b.private_key_file);
        std::mem::swap(&mut self.peer_public_key, &mut b.peer_public_key);
        for (path, peer) in self.paths.iter_mut().zip(&mut b.peers) {
            std::mem::swap(path.peer.as_mut().unwrap(), peer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> Config {
        serde_json::from_value(json!({
            "role":"client","private_key_file":"/keys/a","peer_public_key":"01".repeat(32),
            "tun":{"name":"pk0","local":"10.77.0.1","peer":"10.77.0.2"},
            "paths":[{"name":"wan","local":"192.0.2.1:0","peer":"192.0.2.2:7000"}],
            "failover":{"private_key_file":"/keys/b","peer_public_key":"02".repeat(32),
                        "peers":["192.0.2.3:7000"]}
        }))
        .unwrap()
    }

    #[test]
    fn backup_key_is_protected_from_stats() {
        let mut c = config();
        c.validate().unwrap();
        assert!(c.stats_inputs().contains(&PathBuf::from("/keys/b")));
        c.stats_file = Some("/keys/b".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn reject_shared_identity_and_pin() {
        let mut c = config();
        c.failover.as_mut().unwrap().peer_public_key = c.peer_public_key.clone();
        assert!(c.validate().is_err());
        let mut c = config();
        c.failover.as_mut().unwrap().private_key_file = c.private_key_file.clone();
        assert!(c.validate().is_err());
    }

    #[test]
    fn reject_ambiguous_or_recursive_destinations() {
        for addr in [
            "192.0.2.2:7001",
            "192.0.2.1:7000",
            "10.77.0.2:7000",
            "127.0.0.1:7000",
            "192.0.2.3:0",
        ] {
            let mut c = config();
            c.failover.as_mut().unwrap().peers[0] = addr.parse().unwrap();
            assert!(c.validate().is_err(), "{addr}");
        }
        let mut c = config();
        c.failover.as_mut().unwrap().peers.clear();
        assert!(c.validate().is_err());
        let mut c = config();
        c.role = Role::Server;
        assert!(c.validate().is_err());
    }
}
