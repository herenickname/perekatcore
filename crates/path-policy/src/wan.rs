//! Optional WAN policy. Keep administrative costs outside epoch-scoped Path.
use super::*;

impl Policy {
    pub fn set_wan_cost(&mut self, id: PathId, cost_ms: u16) {
        self.wan.insert(id, cost_ms);
    }

    pub fn wan_reason(&self, class: TrafficClass) -> Option<&'static str> {
        if self.wan.is_empty() {
            return None;
        }
        let sel = match class {
            TrafficClass::Bulk => &self.bulk,
            TrafficClass::Realtime => &self.realtime,
        };
        Some(if sel.active.is_none() {
            "no_round_trip_proof"
        } else if sel.challenger.is_some() {
            "hysteresis"
        } else if class == TrafficClass::Bulk {
            "lowest_cost_then_latency"
        } else {
            "latency_jitter_loss_plus_cost"
        })
    }

    pub(super) fn select_wan(&mut self, class: TrafficClass, now: Instant) -> Option<Route> {
        let c = &self.cfg;
        let costs = &self.wan;
        let rank = |p: &Path| {
            let cost = costs[&p.key.id];
            let latency = p.latency_cost(now, c);
            match class {
                TrafficClass::Bulk => (cost, latency, p.key.id),
                TrafficClass::Realtime => {
                    (0, latency.saturating_add(u64::from(cost) * 1000), p.key.id)
                }
            }
        };
        let sel = match class {
            TrafficClass::Bulk => &mut self.bulk,
            TrafficClass::Realtime => &mut self.realtime,
        };
        let eligible = |p: &Path| costs.contains_key(&p.key.id) && p.route(now, c).is_some();
        let Some(best) = self
            .paths
            .values()
            .filter(|p| eligible(p))
            .min_by_key(|p| rank(p))
        else {
            *sel = Selection::default();
            return None;
        };
        if let Some(old) = sel
            .active
            .and_then(|k| self.paths.get(&k.id).filter(|p| p.key == k && eligible(p)))
        {
            let (tier, score, _) = rank(best);
            let (prev, baseline, _) = rank(old);
            if tier == prev && score.saturating_add(2000) >= baseline {
                sel.challenger = None;
                return old.route(now, c);
            }
            if !sel.challenger.is_some_and(|(key, _)| key == best.key) {
                sel.challenger = Some((best.key, now));
            }
            let hold = if class == TrafficClass::Bulk {
                c.bulk_hold
            } else {
                c.realtime_hold
            };
            if now.saturating_duration_since(sel.challenger?.1) < hold
                || now.saturating_duration_since(sel.since?) < c.min_dwell
            {
                return old.route(now, c);
            }
        }
        *sel = Selection {
            active: Some(best.key),
            since: Some(now),
            challenger: None,
        };
        best.route(now, c)
    }
}
