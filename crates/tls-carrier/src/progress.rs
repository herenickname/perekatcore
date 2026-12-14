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

#[derive(Clone, Copy, Default)]
pub(super) struct Sample {
    pub rtt_us: u32,
    pub unacked: u32,
    pub not_sent: u32,
    acked: u64,
    retransmits: u8,
    total_retrans: u32,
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
        Some(Self {
            rtt_us: info.tcpi_rtt,
            unacked: info.tcpi_unacked,
            not_sent: info.tcpi_notsent_bytes,
            acked: info.tcpi_bytes_acked,
            total_retrans: info.tcpi_total_retrans,
            retransmits: info.tcpi_retransmits,
            window: has_window.then_some(info.tcpi_snd_wnd),
        })
    }
}

#[derive(Default)]
pub(super) struct Watch {
    last: Option<(Instant, Sample)>,
    pending: Option<Instant>,
    retransmitted: bool,
}

pub(super) struct Observation {
    pub advanced: bool,
    pub wait: Duration,
    pub delayed_since: Option<Instant>,
    pub stalled: bool,
}

impl Watch {
    pub fn observe(&mut self, now: Instant, sample: Sample) -> Observation {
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
        Observation {
            advanced,
            wait,
            delayed_since: self
                .pending
                .filter(|_| wait >= defer_after && sample.window.is_some()),
            stalled: wait >= threshold && (self.retransmitted || queued) && sample.window.is_some(),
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
}
