//! Optional file output. The engine and the live dashboard never wait for disk I/O.
use crate::config::check_stats_target;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

const RETRY: Duration = Duration::from_secs(1);
const LATE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum State {
    Starting,
    Ok,
    Failed,
    Late,
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug)]
pub(crate) struct Export {
    pub state: State,
    pub failures: u64,
    pub last_success_age_ms: Option<u64>,
}

struct Snapshot {
    seq: u64,
    value: Arc<Value>,
    captured: SystemTime,
    at: Instant,
    final_write: bool,
}

#[derive(Default)]
struct Mailbox {
    pending: Option<Snapshot>,
    next_seq: u64,
    closing: bool,
    failures: u64,
    failed: bool,
    last_success: Option<Instant>,
}

type Shared = Arc<(Mutex<Mailbox>, Condvar)>;

pub(crate) struct StatsWriter {
    shared: Shared,
    finished_seq: Arc<AtomicU64>,
    started: Instant,
    finished: mpsc::Receiver<()>,
}

impl StatsWriter {
    pub fn start(path: PathBuf, inputs: Vec<PathBuf>) -> io::Result<Self> {
        Self::spawn(move |snapshot| write_atomic(&path, &inputs, snapshot))
    }

    fn spawn(
        write: impl FnMut(&Snapshot) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        Self::spawn_with_retry(RETRY, write)
    }

    fn spawn_with_retry(
        retry: Duration,
        mut write: impl FnMut(&Snapshot) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let shared = Shared::default();
        let mailbox = shared.clone();
        let finished_seq = Arc::new(AtomicU64::new(0));
        let worker_seq = finished_seq.clone();
        let (done, finished) = mpsc::channel();
        thread::Builder::new()
            .name("perekat-stats".into())
            .spawn(move || {
                let (lock, ready) = &*mailbox;
                let mut retry_at = Instant::now();
                loop {
                    // Keep the latest snapshot across retry backoff without
                    // dropping it. Never hold the lock over a write,
                    // serialization, or logging.
                    let snapshot = {
                        let mut state = lock.lock().unwrap();
                        loop {
                            match state.pending.as_ref() {
                                None if state.closing => break None,
                                None => {
                                    state = ready.wait(state).unwrap();
                                }
                                Some(s) if s.final_write => {
                                    break state.pending.take();
                                }
                                Some(_) => {
                                    let now = Instant::now();
                                    if now >= retry_at {
                                        break state.pending.take();
                                    }
                                    if state.closing {
                                        break None;
                                    }
                                    let (guard, _) = ready
                                        .wait_timeout(state, retry_at.saturating_duration_since(now))
                                        .unwrap();
                                    state = guard;
                                }
                            }
                        }
                    };
                    let Some(snapshot) = snapshot else {
                        break;
                    };
                    let result = write(&snapshot);
                    let mut state = lock.lock().unwrap();
                    let was_failed = state.failed;
                    state.failed = result.is_err();
                    let seq = snapshot.seq;
                    if result.is_ok() {
                        state.last_success = Some(snapshot.at);
                    } else {
                        state.failures = state.failures.saturating_add(1);
                        retry_at = Instant::now() + retry;
                        if !snapshot.final_write && !state.closing && state.pending.is_none() {
                            state.pending = Some(snapshot);
                        }
                    }
                    drop(state);
                    worker_seq.fetch_max(seq, Ordering::Release);
                    match result {
                        Err(e) if !was_failed => eprintln!("stats_file write failed: {e}"),
                        Ok(()) if was_failed => eprintln!("stats_file writes restored"),
                        _ => {}
                    }
                }
                let _ = done.send(());
            })?;
        Ok(Self {
            shared,
            finished_seq,
            started: Instant::now(),
            finished,
        })
    }

    pub fn is_settled(&self, seq: u64) -> bool {
        self.finished_seq.load(Ordering::Acquire) >= seq
    }

    pub fn status(&self, now: Instant) -> Export {
        let state = self.shared.0.lock().unwrap();
        let age = state
            .last_success
            .map(|at| now.saturating_duration_since(at));
        Export {
            state: if state.failed {
                State::Failed
            } else if age.unwrap_or_else(|| now.saturating_duration_since(self.started)) > LATE {
                State::Late
            } else if age.is_some() {
                State::Ok
            } else {
                State::Starting
            },
            failures: state.failures,
            last_success_age_ms: age.map(|d| d.as_millis() as u64),
        }
    }

    pub fn publish(&self, value: Arc<Value>, running: bool) -> u64 {
        let (lock, ready) = &*self.shared;
        let mut state = lock.lock().unwrap();
        state.next_seq = state.next_seq.saturating_add(1);
        let seq = state.next_seq;
        let snapshot = Snapshot {
            seq,
            value,
            captured: SystemTime::now(),
            at: Instant::now(),
            final_write: !running,
        };
        let old = state.pending.replace(snapshot);
        drop(state);
        ready.notify_one();
        drop(old);
        seq
    }
}

impl Drop for StatsWriter {
    fn drop(&mut self) {
        let (lock, ready) = &*self.shared;
        lock.lock().unwrap().closing = true;
        ready.notify_one();
        // Drain the final running=false snapshot on a healthy disk, but never
        // hold shutdown indefinitely on a stuck filesystem.
        if self.finished.recv_timeout(Duration::from_secs(1)).is_err() {
            eprintln!("stats_file worker did not finish during shutdown");
        }
    }
}

fn write_atomic(path: &Path, inputs: &[PathBuf], snapshot: &Snapshot) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("stats filename required"))?;
    // Pin the destination directory across create/check/rename, even if a
    // newly mounted directory or a changed symlink replaces the original path.
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(path.parent().unwrap())?;
    let dir = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let target = dir.join(name);
    match fs::symlink_metadata(&target) {
        Ok(meta) if !meta.is_file() => {
            return Err(io::Error::other("stats_file must be a regular file"));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut nonce = [0; 12];
    getrandom::getrandom(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = dir.join(format!(".perekat-{}.tmp", hex::encode(nonce)));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        let mut bytes = serde_json::to_vec(snapshot.value.as_ref())?;
        bytes.push(b'\n');
        f.write_all(&bytes)?;
        // A delayed write must not make an old sample look fresh to health.
        f.set_modified(snapshot.captured)?;
        drop(f);
        check_stats_target(&target, inputs)?;
        fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn slow_sink_coalesces_updates_and_drains_final_snapshot() {
        let (seen, output) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        let writer = StatsWriter::spawn(move |s| {
            let item = s.value.as_u64().unwrap();
            seen.send((item, s.final_write)).unwrap();
            if item == 1 {
                wait.recv_timeout(Duration::from_secs(3)).unwrap();
            }
            Ok(())
        })
        .unwrap();
        let timeout = Duration::from_secs(2);
        writer.publish(Arc::new(json!(1)), true);
        assert_eq!(output.recv_timeout(timeout).unwrap(), (1, false));
        // No arbitrary sleep: the writer is inside the simulated I/O call.
        for n in 2..100 {
            writer.publish(Arc::new(json!(n)), true);
        }
        assert_eq!(writer.status(Instant::now() + LATE).state, State::Late);
        writer.publish(Arc::new(json!(100)), false);
        resume.send(()).unwrap();
        drop(writer);
        assert_eq!(output.into_iter().collect::<Vec<_>>(), [(100, true)]);
    }

    #[test]
    fn a_final_write_bypasses_the_failure_backoff() {
        let (tx, rx) = mpsc::channel();
        let writer = StatsWriter::spawn(move |s| {
            tx.send(s.final_write).unwrap();
            if !s.final_write {
                return Err(io::Error::other("write failed"));
            }
            Ok(())
        })
        .unwrap();
        writer.publish(Arc::new(Value::Null), true);
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap());
        writer.publish(Arc::new(Value::Null), false);
        drop(writer);
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), [true]);
    }

    #[test]
    fn failed_write_retains_latest_snapshot_and_retries_after_backoff() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let fail = Arc::new(AtomicBool::new(true));
        let fail_c = fail.clone();
        let (tx, rx) = mpsc::channel();
        let writer = StatsWriter::spawn_with_retry(Duration::from_millis(40), move |s| {
            let item = s.value.as_u64().unwrap();
            let should_fail = fail_c.load(Ordering::Acquire);
            tx.send((item, should_fail)).unwrap();
            if should_fail {
                return Err(io::Error::other("disk unavailable"));
            }
            Ok(())
        })
        .unwrap();

        let seq1 = writer.publish(Arc::new(json!(1)), true);
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), (1, true));
        let until = Instant::now() + Duration::from_secs(1);
        while !writer.is_settled(seq1) {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(writer.status(Instant::now()).state, State::Failed);

        // Publish fresher snapshots during the retry backoff window, then restore disk.
        writer.publish(Arc::new(json!(2)), true);
        let seq3 = writer.publish(Arc::new(json!(3)), true);
        fail.store(false, Ordering::Release);

        // Without any further publish, the latest snapshot (3) must be written once backoff expires.
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), (3, false));
        let until = Instant::now() + Duration::from_secs(1);
        while !writer.is_settled(seq3) {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(2));
        }
        let st = writer.status(Instant::now());
        assert_eq!(st.state, State::Ok);
        assert_eq!(st.failures, 1);
    }

    #[test]
    fn private_snapshot_keeps_capture_time_and_never_replaces_inputs() {
        let mut nonce = [0; 12];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(hex::encode(nonce));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("stats.json");
        let input = dir.join("routes");
        let captured = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let sample = Snapshot {
            seq: 1,
            value: Arc::new(json!({"running": true})),
            at: Instant::now(),
            captured,
            final_write: false,
        };
        write_atomic(&target, &[], &sample).unwrap();
        let metadata = fs::metadata(&target).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.modified().unwrap(), captured);
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"running\":true}\n");
        // A regular output accepted at startup can become an executable
        // between publications. Preserve its contents and permissions.
        fs::write(&target, b"executable").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(write_atomic(&target, &[], &sample).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"executable");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&target, &[], &sample).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"running\":true}\n");
        fs::remove_file(&target).unwrap();
        fs::write(&input, "192.0.2.0/24").unwrap();
        fs::hard_link(&input, &target).unwrap();
        assert!(write_atomic(&target, &[input], &sample).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "192.0.2.0/24");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
