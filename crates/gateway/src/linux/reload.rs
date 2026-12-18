use super::*;

impl Gateway {
    /// Caller holds the gateway and DNS transaction locks, in that order.
    pub fn reload_policy(&mut self, next: ClientPolicy) -> io::Result<()> {
        self.check_namespace()?;
        let l = &mut self.lease;
        if !self.active
            || !l.spec.compatible(&next)
            || current_index(&l.spec.tun, true)? != l.tun_index
            || current_index(l.spec.cfg.physical(), false)? != l.physical_index
        {
            return Err(conflict("gateway changed"));
        }
        if l.policy_route(true).is_some() {
            let v6 = l.inspect_routing(true)?;
            if !v6.black || !v6.rule || !v6.default_dev {
                return Err(conflict("IPv6 protection incomplete"));
            }
        }
        let route = l.inspect_routing(false)?;
        if !route.black
            || !route.rule
            || !route.default_dev
            || l.checked_guards(false)?.iter().any(|(_, present)| !present)
        {
            return Err(conflict("gateway protection incomplete"));
        }
        let (handle, _) = l.nft_table()?.ok_or_else(|| conflict("gateway missing"))?;
        l.pending = Some(next.clone());
        let saved = self.store.save(l);
        l.pending = None;
        saved?;
        let old = l.spec.policy.replace(next);
        let script = l.rebind(handle, true);
        if let Err(e) = command("nft", &["-f", "-"], Some(&script)) {
            l.spec.policy = old;
            let _ = self.store.save(l);
            return Err(e);
        }
        // The atomic kernel commit is the point of no return. The durable
        // pending record covers failed readback or a crash before final save.
        l.nft_snapshot = None;
        l.nft_snapshot = l.nft_table().ok().flatten().map(|(_, rows)| rows);
        self.snapshot_dirty = l.nft_snapshot.is_none() || self.store.save(l).is_err();
        Ok(())
    }
}
impl Spec {
    pub(super) fn compatible(&self, next: &ClientPolicy) -> bool {
        self.policy.as_ref().is_some_and(|p| {
            p.peers == next.peers
                && p.split_port == next.split_port
                && p.direct_gateway == next.direct_gateway
                && p.quic_queue == next.quic_queue
        })
    }
}
impl Lease {
    pub(super) fn rebind(&self, handle: u64, live: bool) -> String {
        let t = table_name(&self.spec.tun);
        let mut script = self.program(Some(handle), live);
        script += &format!("flush set inet {t} dns_direct\nflush set inet {t} direct4\n");
        let p = self.spec.policy.as_ref().unwrap();
        if !p.direct.is_empty() {
            let nets = p
                .direct
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            script += &format!("add element inet {t} direct4 {{ {nets} }}\n");
        }
        script
    }
}
