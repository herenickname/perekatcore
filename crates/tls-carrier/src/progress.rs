//! Per-connection delivery evidence from the Linux TCP sender. A writable
//! socket, outgoing TLS records and incoming data do not prove ACK progress.
use std::{
    mem::{offset_of, size_of},
    net::TcpStream,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

pub(crate) const INTERVAL: Duration = Duration::from_millis(25);
// Leave time to reroute before the first Split-TCP stream repair at 400 ms.
const MIN_WAIT: Duration = Duration::from_millis(300);
// Rolling retransmission-rate window for ECMP degradation detection.
const QUALITY_WINDOW: Duration = Duration::from_secs(1);
const MIN_QUALITY_SEGS: u32 = 12;
pub(crate) const DEGRADED_RETRANS_PM: u16 = 50;
const HEALTHY_RETRANS_PM: u16 = 25;
const ECMP_DEGRADE_HOLD: Duration = Duration::from_secs(6);

#[derive(Clone, Copy, Default)]
pub(super) struct Sample {
    pub rtt_us: u32,
    pub unacked: u32,
    pub not_sent: u32,
    acked: u64,
    retransmits: u8,
    total_retrans: u32,
    segs_out: Option<u32>,
    window: Option<u32>,
}

impl Sample {
    pub fn read(tcp: &TcpStream) -> Option<Self> {
        // SAFETY: tcp_info consists of integer fields. Zero-initialize the
        // tail on older kernels and validate the returned size before use.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                tcp.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&mut info as *mut libc::tcp_info).cast(),
                &mut len,
            )
        };
        let n = len as usize;
        if rc != 0 || n < offset_of!(libc::tcp_info, tcpi_notsent_bytes) + size_of::<u32>() {
            return None;
        }
        let has_window = n >= offset_of!(libc::tcp_info, tcpi_snd_wnd) + size_of::<u32>();
        let has_segs_out = n >= offset_of!(libc::tcp_info, tcpi_segs_out) + size_of::<u32>();
        Some(Self {
            rtt_us: info.tcpi_rtt,
            unacked: info.tcpi_unacked,
            not_sent: info.tcpi_notsent_bytes,
            acked: info.tcpi_bytes_acked,
            total_retrans: info.tcpi_total_retrans,
            retransmits: info.tcpi_retransmits,
            segs_out: has_segs_out.then_some(info.tcpi_segs_out),
            window: has_window.then_some(info.tcpi_snd_wnd),
        })
    }
}

#[derive(Default)]
pub(super) struct Watch {
    last: Option<(Instant, Sample)>,
    pending: Option<Instant>,
    retransmitted: bool,
    q_at: Option<Instant>,
    q_acked: u64,
    q_segs_out: u32,
    q_retrans: u32,
    ewma_retrans_pm: u16,
    degraded_since: Option<Instant>,
}

pub(super) struct Observation {
    pub advanced: bool,
    pub wait: Duration,
    pub delayed_since: Option<Instant>,
    pub stalled: bool,
    pub retrans_per_mille: u16,
    pub score_us: u32,
    pub ecmp_degraded: bool,
}

impl Watch {
    fn update_quality(&mut self, now: Instant, sample: Sample) {
        let Some(prev_at) = self.q_at else {
            self.q_at = Some(now);
            self.q_acked = sample.acked;
            self.q_segs_out = sample.segs_out.unwrap_or(0);
            self.q_retrans = sample.total_retrans;
            return;
        };
        if now.saturating_duration_since(prev_at) < QUALITY_WINDOW {
            return;
        }
        let d_retrans = sample.total_retrans.saturating_sub(self.q_retrans);
        let d_segs = match sample.segs_out {
            Some(segs) => segs.saturating_sub(self.q_segs_out),
            None => (sample.acked.saturating_sub(self.q_acked) / 1200)
                .min(u64::from(u32::MAX)) as u32,
        };
        self.q_at = Some(now);
        self.q_acked = sample.acked;
        self.q_segs_out = sample.segs_out.unwrap_or(0);
        self.q_retrans = sample.total_retrans;

        if d_segs < MIN_QUALITY_SEGS {
            self.ewma_retrans_pm = self.ewma_retrans_pm * 3 / 4;
            if self.ewma_retrans_pm < 5 {
                self.ewma_retrans_pm = 0;
            }
        } else {
            let rate = ((u64::from(d_retrans) * 1000) / u64::from(d_segs)).min(1000) as u16;
            if rate == 0 {
                self.ewma_retrans_pm /= 2;
                if self.ewma_retrans_pm < 5 {
                    self.ewma_retrans_pm = 0;
                }
            } else if self.ewma_retrans_pm == 0 {
                self.ewma_retrans_pm = rate;
            } else {
                self.ewma_retrans_pm =
                    ((u32::from(self.ewma_retrans_pm) * 2 + u32::from(rate)) / 3) as u16;
            }
        }

        if self.ewma_retrans_pm >= DEGRADED_RETRANS_PM {
            self.degraded_since.get_or_insert(now);
        } else if self.ewma_retrans_pm < HEALTHY_RETRANS_PM {
            self.degraded_since = None;
        }
    }

    pub fn observe(&mut self, now: Instant, sample: Sample) -> Observation {
        self.update_quality(now, sample);
        let prev = self.last.replace((now, sample));
        let recent = prev.filter(|(at, _)| now.saturating_duration_since(*at) < MIN_WAIT / 2);
        let advanced = recent.is_some_and(|(_, p)| sample.acked > p.acked);
        let contiguous = recent.is_some_and(|(_, p)| sample.acked == p.acked);
        // Local output failures can leave all data in the write queue, with
        // no segment on the wire and thus no TCP retransmission to observe.
        let queued = sample.not_sent > 0 && sample.unacked == 0;
        let pending = (queued || sample.unacked != 0) && sample.window != Some(0);
        if !contiguous || !pending {
            self.pending = None;
            self.retransmitted = false;
        }
        if pending {
            if self.pending.is_some() {
                self.retransmitted |=
                    prev.is_some_and(|(_, p)| sample.total_retrans != p.total_retrans);
            }
            self.pending.get_or_insert(now);
            self.retransmitted |= sample.retransmits > 0;
        }
        let wait = self
            .pending
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        let rtt = Duration::from_micros(u64::from(sample.rtt_us));
        let defer_after = Duration::from_millis(200).max(3 * rtt);
        let threshold = MIN_WAIT.max(4 * rtt);
        let wait_us = (wait.as_micros().min(u128::from(u32::MAX))) as u32;
        let score_us = sample
            .rtt_us
            .saturating_add(u32::from(self.ewma_retrans_pm).saturating_mul(250))
            .saturating_add(wait_us);
        let ecmp_degraded = self
            .degraded_since
            .is_some_and(|at| now.saturating_duration_since(at) >= ECMP_DEGRADE_HOLD);
        Observation {
            advanced,
            wait,
            delayed_since: self
                .pending
                .filter(|_| wait >= defer_after && sample.window.is_some()),
            stalled: wait >= threshold && (self.retransmitted || queued) && sample.window.is_some(),
            retrans_per_mille: self.ewma_retrans_pm,
            score_us,
            ecmp_degraded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flight() -> Sample {
        Sample {
            unacked: 1,
            acked: 50,
            rtt_us: 30_000,
            window: Some(20000),
            ..Sample::default()
        }
    }

    #[test]
    fn only_a_stalled_flight_with_a_retry_trips_the_timer() {
        let mut watch = Watch::default();
        let start = Instant::now();
        let mut s = flight();
        for i in 0..=12 {
            if i == 9 {
                s.total_retrans += 1;
            }
            let observation = watch.observe(start + INTERVAL * i, s);
            assert_eq!(observation.stalled, i == 12);
        }
        s.acked += 1;
        let fresh = watch.observe(start + INTERVAL * 13, s);
        assert!(fresh.advanced);
        assert_eq!(fresh.wait, Duration::ZERO);
        for i in 14..40 {
            assert!(!watch.observe(start + INTERVAL * i, s).stalled);
        }
    }

    #[test]
    fn a_local_send_backlog_can_stall_without_a_segment_in_flight() {
        let start = Instant::now();
        let s = Sample {
            unacked: 0,
            not_sent: 4096,
            ..flight()
        };
        let mut watch = Watch::default();
        for i in 0..=12 {
            let obs = watch.observe(start + INTERVAL * i, s);
            assert_eq!(obs.delayed_since.is_some(), i >= 8);
            assert_eq!(obs.stalled, i >= 12);
        }
        let zero = Sample {
            window: Some(0),
            ..s
        };
        assert!(!watch.observe(start + INTERVAL * 13, zero).stalled);
        assert!(watch
            .observe(start + INTERVAL * 14, s)
            .delayed_since
            .is_none());
    }

    #[test]
    fn idle_flow_control_and_sampling_gaps_are_not_stalls() {
        let start = Instant::now();
        let retry = Sample {
            retransmits: 1,
            ..flight()
        };
        for s in [
            Sample {
                unacked: 0,
                ..retry
            },
            Sample {
                window: Some(0),
                ..retry
            },
            Sample {
                window: None,
                ..retry
            },
            Sample {
                rtt_us: 200_000,
                ..retry
            },
            flight(),
        ] {
            let mut watch = Watch::default();
            for i in 0..24 {
                assert!(!watch.observe(start + INTERVAL * i, s).stalled);
            }
            let after_gap = watch.observe(
                start + Duration::from_secs(2),
                Sample {
                    acked: retry.acked + 100,
                    ..retry
                },
            );
            assert!(!after_gap.advanced);
            assert!(!after_gap.stalled);
            assert_eq!(after_gap.wait, Duration::ZERO);
        }
    }

    #[test]
    fn sustained_high_retrans_flags_ecmp_degraded_and_recovers_when_clean() {
        let mut watch = Watch::default();
        let mut now = Instant::now();
        let mut s = Sample {
            rtt_us: 55_000,
            acked: 0,
            total_retrans: 0,
            segs_out: Some(0),
            window: Some(65535),
            ..Sample::default()
        };
        watch.observe(now, s);

        // 12% retransmissions for 7 seconds (does NOT stall, just degrades throughput).
        let mut saw_degraded = false;
        for sec in 1..=8 {
            now += Duration::from_secs(1);
            s.acked += 120_000;
            s.segs_out = Some(sec * 100);
            s.total_retrans += 12;
            let obs = watch.observe(now, s);
            assert!(!obs.stalled);
            assert!(obs.retrans_per_mille >= 100);
            if sec >= 7 {
                assert!(obs.ecmp_degraded);
                saw_degraded = true;
            }
        }
        assert!(saw_degraded);

        // Clean traffic decays retrans rate back to 0 and clears ecmp_degraded.
        for _ in 0..8 {
            now += Duration::from_secs(1);
            s.acked += 120_000;
            s.segs_out = s.segs_out.map(|v| v + 100);
            let obs = watch.observe(now, s);
            if obs.retrans_per_mille < HEALTHY_RETRANS_PM {
                assert!(!obs.ecmp_degraded);
            }
        }
        let final_obs = watch.observe(now + Duration::from_secs(1), s);
        assert!(!final_obs.ecmp_degraded);
    }
}
