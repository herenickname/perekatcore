//! Numeric allowlist shared by persistence and the downloadable report.
use super::*;
use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::Path as FilePath};

const STEPS: [u64; 3] = [10_000, 180_000, 900_000];
const LIMITS: [usize; 3] = [361, 481, 673];

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Archive {
    pub levels: [VecDeque<Bucket>; 3],
}
#[derive(Default, Serialize, Deserialize)]
pub(super) struct Bucket {
    t: u64,
    end: u64,
    gap: bool,
    switches: u64,
    #[serde(default)]
    repairs: u64,
    #[serde(default)]
    repair_failures: u64,
    #[serde(default)]
    server_switches: u64,
    #[serde(default)]
    unavailable_ms: u64,
    #[serde(default)]
    backup_ms: u64,
    #[serde(default)]
    server_timeouts: u64,
    probe_gaps: u64,
    probe_gap_ms: u64,
    realtime: Option<PathId>,
    observed: u64,
    bytes: [u64; 2],
    paths: Vec<Channel>,
}
#[derive(Default, Serialize, Deserialize)]
struct Channel {
    bytes: [u64; 2],
    // sum and number of valid observations
    rtt: [u64; 2],
    jitter: [u64; 2],
    loss: [u64; 2],
    #[serde(default)]
    qos_rate: [u64; 2],
    #[serde(default)]
    qos_delay: [u64; 2],
    // ready, link down, transport unavailable, no usable MTU, probes pending
    state: [u64; 5],
}

pub(super) fn state(p: &Path, pending: bool) -> usize {
    if p.link_down {
        1
    } else if !p.transport_ready {
        2
    } else if p.inner_mtu.is_none() {
        3
    } else if pending {
        4
    } else {
        0
    }
}
fn add(pair: &mut [u64; 2], value: Option<u64>) {
    if let Some(n) = value {
        pair[0] = pair[0].saturating_add(n);
        pair[1] = pair[1].saturating_add(1);
    }
}
fn traffic(bytes: &mut [u64; 2], a: [u64; 2], b: [u64; 2]) {
    for i in 0..2 {
        bytes[i] = bytes[i].saturating_add(b[i].saturating_sub(a[i]));
    }
}
fn server_switches(a: &Snapshot, b: &Snapshot) -> u64 {
    b.failover
        .unwrap_or_default()
        .switches
        .saturating_sub(a.failover.unwrap_or_default().switches)
}
pub(super) fn switches(a: &Snapshot, b: &Snapshot) -> u64 {
    b.fast_switches
        .saturating_sub(a.fast_switches)
        .max(server_switches(a, b))
        .max(u64::from(
            a.bulk_path != b.bulk_path || a.realtime_path != b.realtime_path,
        ))
}
impl Archive {
    pub fn record(&mut self, time: u64, previous: Option<(&Snapshot, u64)>, s: &Snapshot) {
        let valid = previous.filter(|(old, dt)| *dt <= 3000 && old.paths.len() == s.paths.len());
        for (i, q) in self.levels.iter_mut().enumerate() {
            let step = STEPS[i];
            let t = time / step * step;
            if q.back().is_none_or(|b| b.t != t) {
                q.push_back(Bucket {
                    t,
                    paths: s.paths.iter().map(|_| Channel::default()).collect(),
                    ..Default::default()
                });
            }
            while q.len() > LIMITS[i]
                || q.front()
                    .is_some_and(|b| t.saturating_sub(b.t) >= step * LIMITS[i] as u64)
            {
                q.pop_front();
            }
            let b = q.back_mut().unwrap();
            b.end = time;
            b.realtime = s.realtime_path;
            if let Some((a, _)) = previous {
                if let (Some(x), Some(y)) = (&a.gateway_repair, &s.gateway_repair) {
                    b.repairs = b
                        .repairs
                        .saturating_add(y.repairs.saturating_sub(x.repairs));
                    b.repair_failures = b
                        .repair_failures
                        .saturating_add(y.failures.saturating_sub(x.failures));
                }
                b.server_switches = b.server_switches.saturating_add(server_switches(a, s));
                if let (Some(x), Some(y)) = (a.failover, s.failover) {
                    b.server_timeouts = b
                        .server_timeouts
                        .saturating_add(y.timeouts.saturating_sub(x.timeouts));
                }
                b.switches = b.switches.saturating_add(switches(a, s));
                if let (Some(before), Some(after)) = (a.reachability, s.reachability) {
                    let completed = |r: ProbeStatus| {
                        r.interruptions
                            .saturating_sub(u64::from(matches!(r.state, Reachability::Unconfirmed)))
                    };
                    let gaps = completed(after).saturating_sub(completed(before));
                    if gaps > 0 {
                        b.probe_gaps = b.probe_gaps.saturating_add(gaps);
                        b.probe_gap_ms = b
                            .probe_gap_ms
                            .saturating_add(after.last_gap_ms.unwrap_or_default());
                    }
                }
            }
            let Some((old, dt)) = valid else {
                b.gap = true;
                continue;
            };
            if let Some(f) = old.failover {
                if f.unavailable {
                    b.unavailable_ms += dt;
                } else if f.backup_active {
                    b.backup_ms += dt;
                }
            }
            if dt == 0 {
                continue;
            }
            b.observed = b.observed.saturating_add(dt);
            traffic(
                &mut b.bytes,
                [
                    old.counters.inner_bytes_received,
                    old.counters.inner_bytes_sent,
                ],
                [s.counters.inner_bytes_received, s.counters.inner_bytes_sent],
            );
            let pending = old
                .reachability
                .is_some_and(|r| matches!(r.state, Reachability::Unconfirmed));
            for ((c, a), p) in b.paths.iter_mut().zip(&old.paths).zip(&s.paths) {
                traffic(
                    &mut c.bytes,
                    [a.inner_rx_bytes, a.inner_tx_bytes],
                    [p.inner_rx_bytes, p.inner_tx_bytes],
                );
                let reason = state(a, pending);
                c.state[reason] = c.state[reason].saturating_add(dt);
                if reason == 0 {
                    if let Some(q) = &a.qos {
                        add(&mut c.qos_rate, Some(q.rate_kbps));
                        add(&mut c.qos_delay, Some(q.queue_delay_us));
                    }
                    add(&mut c.rtt, a.srtt_us);
                    add(&mut c.jitter, a.jitter_us);
                    add(&mut c.loss, a.probe_loss_per_mille.map(u64::from));
                }
            }
        }
    }

    pub fn load(file: &FilePath, key: u64, count: usize, now: u64) -> io::Result<Self> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(file)?;
        let bad = || io::Error::other("invalid panel history");
        let limit = 8 << 20;
        if !f.metadata()?.is_file() || f.metadata()?.len() > limit {
            return Err(bad());
        }
        let mut bytes = Vec::new();
        f.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(bad());
        }
        let (version, id, mut archive): (u8, u64, Self) = serde_json::from_slice(&bytes)?;
        if version != 1 || key != id {
            return Err(bad());
        }
        for (i, q) in archive.levels.iter_mut().enumerate() {
            let step = STEPS[i];
            let mut last = None;
            if q.len() > LIMITS[i] {
                return Err(bad());
            }
            for b in q.iter() {
                if b.paths.len() != count
                    || b.t % step != 0
                    || b.end / step * step != b.t
                    || b.end > now
                    || last.is_some_and(|t| t >= b.t)
                    || b.observed > step + 3000
                    || b.unavailable_ms.saturating_add(b.backup_ms) > b.observed
                    || b.realtime.is_some_and(|p| usize::from(p) >= count)
                    || b.paths.iter().any(|c| {
                        c.state.iter().map(|&v| u128::from(v)).sum::<u128>()
                            != u128::from(b.observed)
                    })
                {
                    return Err(bad());
                }
                last = Some(b.t);
            }
            q.retain(|b| now.saturating_sub(b.end) <= step * LIMITS[i] as u64);
        }
        Ok(archive)
    }
}

pub(super) struct Store {
    writer: crate::stats_writer::StatsWriter,
    key: u64,
    saved: Option<Instant>,
}

impl Store {
    pub fn open(
        h: &mut History,
        file: std::path::PathBuf,
        inputs: Vec<std::path::PathBuf>,
        key: u64,
        count: usize,
    ) -> io::Result<Self> {
        match Archive::load(&file, key, count, h.started_ms) {
            Ok(a) => h.archive = a,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let writer = crate::stats_writer::StatsWriter::start(file, inputs)?;
        Ok(Self {
            writer,
            key,
            saved: None,
        })
    }

    pub fn update(&mut self, h: &mut History, now: Instant, running: bool) {
        // StatsWriter's freshness threshold is for live stats. Here a
        // successful snapshot remains current for the full checkpoint period.
        h.disk = Some(match self.writer.status(Instant::now()).state {
            State::Late => State::Ok,
            state => state,
        });
        if !running
            || self
                .saved
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(60))
        {
            let snapshot = serde_json::to_value((1, self.key, &h.archive)).unwrap();
            self.writer.publish(Arc::new(snapshot), running);
            self.saved = Some(now);
        }
    }
}
