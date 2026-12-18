use super::*;
use std::{collections::HashSet, time::Instant};

type Key = (Ipv4Addr, Ipv4Addr, bool);

#[derive(Default)]
pub(super) struct Dynamic {
    keys: HashSet<Key>,
    intercept: bool,
}
impl Dynamic {
    pub(super) fn read(&mut self, set: &serde_json::Map<String, Value>) -> io::Result<()> {
        for elem in set
            .get("elem")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if set["name"] == "intercept" {
                self.intercept = true;
                continue;
            }
            let pair: [Ipv4Addr; 2] =
                serde_json::from_value(elem["elem"]["val"]["concat"].clone())?;
            self.keys
                .insert((pair[0], pair[1], set["name"] == "dns_direct"));
        }
        Ok(())
    }
}

// Permit deletions only. Handles, comments, order and expressions of every
// survivor (including the table itself) must still match the saved generation.
pub(super) fn subset(saved: &[Value], rows: &[Value]) -> bool {
    let mut iter = saved.iter();
    rows.iter().all(|row| {
        iter.any(|old| {
            if old == row {
                return true;
            }
            // A flushed static set loses only its elements. Do not accept changes
            // to the definition, owner, handle, or replacement contents.
            if old.pointer("/set/elem").is_some()
                && row.get("set").is_some()
                && row.pointer("/set/elem").is_none()
            {
                let mut empty = old.clone();
                empty["set"].as_object_mut().unwrap().remove("elem");
                return &empty == row;
            }
            false
        })
    })
}

pub(super) struct Guard {
    family: &'static str,
    expected: Value,
    args: Vec<String>,
}
impl Guard {
    fn apply(&self, add: bool) -> io::Result<()> {
        let mut args = vec![self.family, "rule", if add { "add" } else { "del" }];
        args.extend(self.args.iter().map(String::as_str));
        ip(&args)
    }
}
impl Lease {
    fn guard_plan(&self) -> io::Result<Vec<Guard>> {
        use serde_json::json;
        let base = self.policy_route(false).map_or(18061, |p| p.priority);
        if base > 32762 {
            return Err(invalid("gateway_repair needs three priorities before main"));
        }
        let mut guards = Vec::new();
        // Install denies first. An unmarked packet cannot fall through to main
        // after a ruleset flush, even if its conntrack NAT mapping survived.
        for offset in [3, 2, 1] {
            let priority = base + offset;
            let mut args = format!("priority {priority} protocol 222");
            let mut expected = json!({"priority":priority,"protocol":"222","src":"all"});
            if offset != 2 {
                let iface = match &self.spec.cfg {
                    GatewayConfig::Client {
                        lan_interface,
                        source_cidr,
                        ..
                    } => {
                        if offset == 1 && self.spec.policy.is_none() {
                            continue;
                        }
                        args += &format!(" from {source_cidr}");
                        expected["src"] = json!(source_cidr.network());
                        if source_cidr.prefix_len() != 32 {
                            expected["srclen"] = json!(source_cidr.prefix_len());
                        }
                        lan_interface
                    }
                    GatewayConfig::Server { .. } => &self.spec.tun,
                };
                args += &format!(" iif {iface}");
                expected["iif"] = json!(iface);
            }
            if offset != 3 {
                let mark = if offset == 1 {
                    DIRECT
                } else {
                    let Some(PolicyRoute {
                        selector: RuleSelector::Mark(mark),
                        ..
                    }) = self.policy_route(false)
                    else {
                        continue;
                    };
                    mark
                };
                args += &format!(" fwmark {mark}");
                expected["fwmark"] = json!(format!("0x{mark:x}"));
            }
            if offset == 1 {
                args += " lookup main";
                expected["table"] = json!("254");
            } else {
                args += " prohibit";
                expected["action"] = json!("8");
            }
            // The server also requires a firewall permit before forwarding IPv6
            // from TUN. BitTorrent (offset 2) is IPv4 only.
            if offset != 2 && self.spec.v6.is_some_and(|v| v.egress.is_some()) {
                guards.push(Guard {
                    family: "-6",
                    expected: expected.clone(),
                    args: args.split_whitespace().map(str::to_owned).collect(),
                });
            }
            guards.push(Guard {
                family: "-4",
                expected,
                args: args.split_whitespace().map(str::to_owned).collect(),
            });
        }
        if self.spec.policy.is_some() || self.policy_route(true).is_some() {
            let priority = base + 3;
            let iface = self.spec.cfg.physical();
            guards.push(Guard{
                family:"-6",
                expected:json!({"priority":priority,"protocol":"222","src":"all","iif":iface,"action":"8"}),
                args:format!("priority {priority} protocol 222 iif {iface} prohibit").split_whitespace().map(str::to_owned).collect(),
            });
        }
        Ok(guards)
    }
    pub(super) fn checked_guards(&self, fresh: bool) -> io::Result<Vec<(Guard, bool)>> {
        if !self.spec.repair {
            return Ok(Vec::new());
        }
        let rules = json("ip", &["-4", "-j", "-N", "rule", "show"])?;
        let v6 = if self.spec.policy.is_some() || self.spec.v6.is_some() {
            json("ip", &["-6", "-j", "-N", "rule", "show"])?
        } else {
            Value::Null
        };
        self.guard_plan()?
            .into_iter()
            .map(|g| {
                let rows = list(if g.family == "-6" { &v6 } else { &rules })?;
                let mut at = rows
                    .iter()
                    .filter(|r| r["priority"] == g.expected["priority"]);
                let present = if let Some(row) = at.next() {
                    if fresh || row != &g.expected || at.next().is_some() {
                        return Err(conflict("gateway guard priority occupied"));
                    }
                    true
                } else {
                    false
                };
                Ok((g, present))
            })
            .collect()
    }
    pub(super) fn guards(&self, install: bool, fresh: bool) -> io::Result<bool> {
        let wan = match &self.spec.cfg {
            GatewayConfig::Server {
                egress_interface,
                egress_source_ip,
                ..
            } if install && self.spec.repair => {
                require_address(egress_interface, *egress_source_ip)
            }
            _ => Ok(()),
        };
        let mut changed = false;
        for (g, present) in self.checked_guards(fresh)? {
            if wan.is_err() && g.expected.get("table").is_some() {
                // Suppress the direct permit until the explicitly pinned WAN returns.
                if present {
                    g.apply(false)?
                }
            } else if install && !present {
                g.apply(true)?;
                changed = true
            }
        }
        wan?;
        Ok(changed)
    }
    pub(super) fn remove_guards(&self) -> io::Result<()> {
        for (g, present) in self.checked_guards(false)?.into_iter().rev() {
            if present {
                g.apply(false)?
            }
        }
        Ok(())
    }
    pub(super) fn rebuild(&self, handle: Option<u64>, full: bool) -> String {
        if let Some(h) = handle.filter(|_| full) {
            format!(
                "delete table {} handle {h}\n{}",
                self.family(),
                self.nft_program(None)
            )
        } else {
            self.nft_program(handle)
        }
    }
}

impl Gateway {
    pub fn dns_owner(&self) -> Option<String> {
        (self.active && self.lease.spec.repair && self.lease.spec.policy.is_some())
            .then(|| self.lease.token.clone())
    }

    /// Caller serializes DNS writes and supplies absolute monotonic deadlines.
    pub fn reconcile(
        &mut self,
        hints: &std::collections::HashMap<Key, Instant>,
        intercept: bool,
    ) -> io::Result<&'static str> {
        if !self.active || !self.lease.spec.repair {
            return Err(invalid("repair inactive"));
        }
        self.check_namespace()?;
        let l = &mut self.lease;
        if current_index(&l.spec.tun, true)? != l.tun_index
            || current_index(l.spec.cfg.physical(), false)? != l.physical_index
        {
            return Err(conflict("gateway interface replaced"));
        }
        let mut changed = l.guards(true, false)?;
        require_address(&l.spec.tun, l.spec.local)?;
        let route = l.inspect_routing(false)?;
        let route6 = l.inspect_routing(true)?;
        for (six, state) in [(false, &route), (true, &route6)] {
            if l.policy_route(six).is_none() {
                continue;
            }
            if !state.black {
                l.route(six, true, true)?;
                changed = true;
            }
            if !state.rule {
                l.rule(six, true)?;
                changed = true;
            }
        }
        let mut dynamic = Dynamic::default();
        let table = l.read_table(true, &mut dynamic)?;
        let link = match bittorrent_link(&l.spec.cfg) {
            Ok(link) => link,
            Err(error) => {
                if route.default_dev {
                    l.route(false, false, false)?
                }
                return Err(error);
            }
        };
        if link.map(|b| b.ifindex) != l.bittorrent_link.map(|b| b.ifindex) {
            return Err(conflict("egress replaced"));
        }
        if let GatewayConfig::Server {
            egress_source_ip, ..
        } = &l.spec.cfg
        {
            if link
                .is_some_and(|b| [l.spec.local, l.spec.peer, *egress_source_ip].contains(&b.source))
            {
                return Err(conflict("invalid egress address"));
            }
        }
        let rebound = link != l.bittorrent_link;
        let rebuild = rebound
            || table
                .as_ref()
                .is_none_or(|(_, rows)| l.nft_snapshot.as_ref().is_some_and(|saved| saved != rows));
        if rebound && route.default_dev {
            l.route(false, false, false)?
        }
        let old = l.bittorrent_link;
        l.bittorrent_link = link;
        let mut script = if rebuild {
            l.rebuild(table.as_ref().map(|(h, _)| *h), true)
        } else {
            String::new()
        };
        if rebuild {
            dynamic = Dynamic::default()
        }
        if rebuild {
            // Journal before committing, just like startup. If killed after nft
            // commits, the owner and member tokens can recover the new handles.
            let snapshot = l.nft_snapshot.take();
            let saved = self.store.save(l);
            l.nft_snapshot = snapshot;
            if let Err(e) = saved {
                l.bittorrent_link = old;
                return Err(e);
            }
            self.snapshot_dirty = true;
        }
        let mut dns = false;
        if let Some(policy) = &l.spec.policy {
            let t = table_name(&l.spec.tun);
            if policy.split_port.is_some() && dynamic.intercept != intercept {
                let op = if intercept { "add" } else { "destroy" };
                script += &format!("{op} element inet {t} intercept {{ tcp }}\n");
            }
            for (&(client, addr, direct), deadline) in hints {
                if dynamic.keys.contains(&(client, addr, direct)) {
                    continue;
                }
                let ms = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis();
                if ms == 0 {
                    continue;
                }
                let set = if direct { "dns_direct" } else { "dns_tunnel" };
                script +=
                    &format!("add element inet {t} {set} {{ {client} . {addr} timeout {ms}ms }}\n");
                dns = true;
            }
        }
        if !script.is_empty() {
            if let Err(e) = command("nft", &["-f", "-"], Some(&script)) {
                l.bittorrent_link = old;
                return Err(e);
            }
            changed = true;
            if rebuild {
                l.nft_snapshot = None
            }
        }
        if l.nft_snapshot.is_none() {
            let (_, snapshot) = l
                .nft_table()?
                .ok_or_else(|| bad("missing repaired table"))?;
            l.nft_snapshot = Some(snapshot);
            self.snapshot_dirty = true;
        }
        if self.snapshot_dirty {
            self.store.save(l)?;
            self.snapshot_dirty = false;
        }
        for (six, state) in [(false, route), (true, route6)] {
            if l.policy_route(six).is_none() {
                continue;
            }
            if !state.default_dev || (!six && rebound) {
                l.route(six, true, false)?;
                changed = true;
            }
            if changed {
                let verified = l.inspect_routing(six)?;
                if !verified.black || !verified.rule || !verified.default_dev {
                    return Err(bad("incomplete gateway route repair"));
                }
            }
        }
        Ok(if rebound {
            "egress_changed"
        } else if rebuild {
            "firewall_restored"
        } else if dns {
            "dns_restored"
        } else if changed {
            "repaired"
        } else {
            "healthy"
        })
    }
}
