//! Tunnel-wide gaps between authenticated size-probe acknowledgments. These
//! timestamps measure control traffic, not the duration of a user's read stall.
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

const GAP: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Starting,
    Online,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub struct Status {
    pub state: State,
    pub interruptions: u64,
    pub current_gap_ms: Option<u64>,
    pub last_gap_ms: Option<u64>,
    pub longest_gap_ms: Option<u64>,
    pub recovered_path: Option<u8>,
    pub last_ack_age_ms: Option<u64>,
}

#[derive(Default)]
pub struct Monitor {
    last_ack: Option<Instant>,
    status: Status,
}

impl Monitor {
    /// Limit accelerated transport recovery to a short period following
    /// a previously proven route. Never accelerate cold startup or an
    /// indefinitely unreachable peer.
    pub fn recovery_window(&self, now: Instant) -> bool {
        self.last_ack.is_some_and(|at| {
            (Duration::from_millis(1500)..Duration::from_secs(15))
                .contains(&now.saturating_duration_since(at))
        })
    }

    pub fn tick(&mut self, now: Instant) -> bool {
        if self.status.state != State::Online
            || !self
                .last_ack
                .is_some_and(|at| now.saturating_duration_since(at) >= GAP)
        {
            return false;
        }
        self.status.state = State::Unconfirmed;
        self.status.interruptions = self.status.interruptions.saturating_add(1);
        true
    }

    /// Only call after the policy accepted the token on the current binding.
    /// Return true on a state change, including the first successful probe.
    pub fn acknowledge(&mut self, path: u8, now: Instant) -> bool {
        // Account for gaps entirely between two timer ticks, too.
        self.tick(now);
        let changed = self.status.state != State::Online;
        if let Some(at) = self.last_ack {
            if now < at {
                return false;
            }
            if self.status.state == State::Unconfirmed {
                let gap = now.duration_since(at).as_millis() as u64;
                self.status.last_gap_ms = Some(gap);
                self.status.longest_gap_ms = self.status.longest_gap_ms.max(Some(gap));
                self.status.recovered_path = Some(path);
            }
        }
        self.status.state = State::Online;
        self.last_ack = Some(now);
        changed
    }

    pub fn status(&self, now: Instant) -> Status {
        let mut status = self.status;
        status.last_ack_age_ms = self
            .last_ack
            .map(|at| now.saturating_duration_since(at).as_millis() as u64);
        if status.state == State::Unconfirmed {
            status.current_gap_ms = status.last_ack_age_ms;
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_is_bounded_and_stops_on_the_first_fresh_receipt() {
        let t = Instant::now();
        let mut monitor = Monitor::default();
        assert!(!monitor.recovery_window(t + Duration::from_secs(3)));
        monitor.acknowledge(0, t);
        assert!(!monitor.recovery_window(t + Duration::from_secs(1)));
        assert!(monitor.recovery_window(t + Duration::from_secs(2)));
        assert!(!monitor.recovery_window(t + Duration::from_secs(15)));
        monitor.acknowledge(1, t + Duration::from_secs(16));
        assert!(!monitor.recovery_window(t + Duration::from_secs(16)));
    }

    #[test]
    fn startup_is_not_an_outage_and_one_live_path_is_enough() {
        let mut monitor = Monitor::default();
        let t = Instant::now();
        assert!(!monitor.tick(t));
        assert_eq!(monitor.status(t).state, State::Starting);
        assert_eq!(monitor.status(t).last_ack_age_ms, None);
        assert!(monitor.acknowledge(2, t));
        assert!(!monitor.acknowledge(1, t + GAP / 2));
        assert!(!monitor.tick(t + GAP));
        assert_eq!(monitor.status(t + GAP).interruptions, 0);
        assert!(monitor.tick(t + GAP * 2));
        assert!(!monitor.tick(t + GAP * 3));
        let ongoing = monitor.status(t + GAP * 3);
        assert_eq!(ongoing.current_gap_ms, Some(1250));
        assert_eq!(ongoing.interruptions, 1);
        assert!(monitor.acknowledge(0, t + GAP * 4));
        let restored = monitor.status(t + GAP * 4);
        assert_eq!(restored.recovered_path, Some(0));
        assert_eq!(restored.last_gap_ms, Some(1750));
        assert_eq!(restored.current_gap_ms, None);
        assert_eq!(restored.last_ack_age_ms, Some(0));
        assert!(monitor.acknowledge(1, t + GAP * 5));
        let latest = monitor.status(t + GAP * 5);
        assert_eq!(latest.interruptions, 2);
        assert_eq!(latest.last_gap_ms, Some(500));
        assert_eq!(latest.longest_gap_ms, Some(1750));
    }
}
