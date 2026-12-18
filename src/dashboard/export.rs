use super::*;
use std::fmt::Write;

impl History {
    pub(super) fn query(&self, query: http::Query) -> Vec<u8> {
        match query {
            http::Query::Live(since) => self.reply(since),
            http::Query::Level(i) => {
                serde_json::to_vec(&(self.started_ms, &self.archive.levels[i])).unwrap()
            }
            http::Query::Report => {
                #[derive(Serialize)]
                struct Report<'a> {
                    version: u8,
                    history: &'a archive::Archive,
                    devices: &'a Option<lan::Devices>,
                }
                serde_json::to_vec(&Report {
                    version: 1,
                    history: &self.archive,
                    devices: &self.devices,
                })
                .unwrap()
            }
            http::Query::Metrics => self.metrics().into_bytes(),
        }
    }

    fn fresh(&self) -> bool {
        self.points
            .back()
            .is_some_and(|p| self.started.elapsed().as_millis() <= p.t as u128 + 3000)
    }

    pub(super) fn diagnostic_snapshot(&self) -> Option<&Snapshot> {
        self.latest
            .as_ref()
            .filter(|s| self.fresh() && s.running && s.authenticated)
    }

    fn metrics(&self) -> String {
        let mut out = String::new();
        let fresh = self.fresh();
        writeln!(
            out,
            "# TYPE perekat_snapshot_fresh gauge\nperekat_snapshot_fresh {}",
            u8::from(fresh)
        )
        .unwrap();
        let Some(s) = &self.latest else { return out };
        for (name, kind, n) in [
            ("running", "gauge", u64::from(s.running)),
            ("authenticated", "gauge", u64::from(s.authenticated)),
            ("fast_switches_total", "counter", s.fast_switches),
            (
                "received_bytes_total",
                "counter",
                s.counters.inner_bytes_received,
            ),
            ("sent_bytes_total", "counter", s.counters.inner_bytes_sent),
        ] {
            writeln!(out, "# TYPE perekat_{name} {kind}\nperekat_{name} {n}").unwrap();
        }
        if let Some(r) = &s.gateway_repair {
            for (name, value) in [
                ("checks_total", r.checks),
                ("repairs_total", r.repairs),
                ("failures_total", r.failures),
                ("conflicts_total", r.conflicts),
                ("consecutive_failures", r.consecutive_failures.into()),
            ] {
                writeln!(out, "perekat_gateway_{name} {value}").unwrap();
            }
        }
        if let Some(m) = &s.destination_mtu {
            for (name, value) in [
                ("entries", m.entries),
                ("accepted", m.accepted),
                ("rejected", m.rejected),
            ] {
                writeln!(out, "perekat_destination_mtu_{name} {value}").unwrap();
            }
        }
        for (i, p) in s.paths.iter().take(8).enumerate() {
            let mut metric = |name: &str, value: u64| {
                writeln!(out, "perekat_path_{name}{{path=\"{i}\"}} {value}").unwrap();
            };
            if let Some(cost) = p.wan_cost_ms {
                metric("wan_cost_ms", cost.into());
            }
            if let Some(q) = &p.qos {
                metric("qos_rate_kbps", q.rate_kbps);
                metric("qos_queue_delay_us", q.queue_delay_us);
                metric("qos_queued_bytes", q.queued_bytes);
                metric("qos_drops_total", q.drops);
                metric("qos_cuts_total", q.cuts);
                metric("qos_split_deferrals_total", q.split_deferrals);
            }
            if let Some(tls) = &p.tls {
                if let (Some(target), Some(online)) =
                    (tls.target_connections, tls.online_connections)
                {
                    metric("tls_target", target);
                    metric("tls_online", online);
                }
            }
        }
        if let Some(f) = s.failover {
            for (name, kind, n) in [
                ("backup_selected", "gauge", u64::from(f.backup_active)),
                ("unavailable", "gauge", u64::from(f.unavailable)),
                ("probing", "gauge", u64::from(f.probing)),
                ("switches_total", "counter", f.switches),
                ("timeouts_total", "counter", f.timeouts),
                ("rejected_total", "counter", f.rejected),
                ("attempts_total", "counter", f.attempts),
            ] {
                writeln!(
                    out,
                    "# TYPE perekat_failover_{name} {kind}\nperekat_failover_{name} {n}"
                )
                .unwrap();
            }
        }
        for (name, kind) in [
            ("ready", "gauge"),
            ("rtt_seconds", "gauge"),
            ("jitter_seconds", "gauge"),
            ("probe_loss_ratio", "gauge"),
            ("received_bytes_total", "counter"),
            ("sent_bytes_total", "counter"),
        ] {
            writeln!(out, "# TYPE perekat_path_{name} {kind}").unwrap();
            for (i, p) in s.paths.iter().take(8).enumerate() {
                let value = match name {
                    "ready" => Some(u8::from(archive::state(p, false) == 0).to_string()),
                    "rtt_seconds" => p.srtt_us.map(|v| (v as f64 / 1e6).to_string()),
                    "jitter_seconds" => p.jitter_us.map(|v| (v as f64 / 1e6).to_string()),
                    "probe_loss_ratio" => p
                        .probe_loss_per_mille
                        .map(|v| (v as f64 / 1000.).to_string()),
                    "received_bytes_total" => Some(p.inner_rx_bytes.to_string()),
                    _ => Some(p.inner_tx_bytes.to_string()),
                };
                if let Some(v) = value {
                    writeln!(out, "perekat_path_{name}{{path=\"{i}\"}} {v}").unwrap();
                }
            }
        }
        out
    }
}
