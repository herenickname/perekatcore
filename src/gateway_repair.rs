//! The worker is the sole owner of the monitored lease. No subprocess, DNS
//! transaction lock or unbounded queue on the engine thread.
use crate::routing::Policy;
use perekat_gateway::Gateway;
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};

#[derive(Default, Clone, serde::Serialize)]
pub struct Stats {
    checks: u64,
    repairs: u64,
    failures: u64,
    conflicts: u64,
    consecutive_failures: u32,
    last_event: &'static str,
}

impl Stats {
    fn record(&mut self, result: io::Result<&'static str>) -> Duration {
        self.checks += 1;
        match result {
            Ok(event) => {
                if event != "healthy" {
                    self.repairs += 1;
                    self.last_event = event
                } else if self.consecutive_failures != 0 || self.last_event.is_empty() {
                    self.last_event = "healthy"
                }
                self.consecutive_failures = 0;
                Duration::from_secs(2)
            }
            Err(e) => {
                self.failures += 1;
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.last_event = if e.kind() == io::ErrorKind::AlreadyExists {
                    self.conflicts += 1;
                    "conflict"
                } else {
                    "check_failed"
                };
                Duration::from_secs(1 << self.consecutive_failures.min(4))
            }
        }
    }
}

pub struct Worker {
    stop: Option<mpsc::SyncSender<()>>,
    join: Option<thread::JoinHandle<()>>,
    pub gateway: Arc<Mutex<Gateway>>,
    intercept: Arc<AtomicBool>,
    stats: Arc<Mutex<Stats>>,
}
impl Worker {
    pub fn start(gw: Gateway, policy: Option<Arc<Policy>>) -> io::Result<Self> {
        let (stop, rx) = mpsc::sync_channel(1);
        let stats = Arc::new(Mutex::new(Stats::default()));
        let shared = stats.clone();
        let intercept = Arc::new(AtomicBool::new(false));
        let requested = intercept.clone();
        let gateway = Arc::new(Mutex::new(gw));
        let worker = gateway.clone();
        let join = thread::Builder::new()
            .name("gateway-repair".into())
            .spawn(move || {
                let mut delay = Duration::ZERO;
                while !matches!(
                    rx.recv_timeout(delay),
                    Err(mpsc::RecvTimeoutError::Disconnected)
                ) {
                    let mut gw = worker.lock().unwrap();
                    let active = requested.load(Ordering::Relaxed);
                    let result = match &policy {
                        Some(p) => p.reconcile_gateway(&mut gw, active),
                        None => gw.reconcile(&Default::default(), false),
                    };
                    delay = shared.lock().unwrap().record(result);
                }
            })?;
        Ok(Self {
            stop: Some(stop),
            join: Some(join),
            gateway,
            stats,
            intercept,
        })
    }
    pub fn intercept(&self, active: bool) {
        if self.intercept.swap(active, Ordering::Relaxed) != active {
            if let Some(wake) = &self.stop {
                let _ = wake.try_send(());
            }
        }
    }
    pub fn stats(&self) -> Stats {
        self.stats.lock().unwrap().clone()
    }
    pub fn close(&mut self) -> io::Result<()> {
        self.stop.take();
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| io::Error::other("gateway repair stopped unexpectedly"))?;
            self.gateway.lock().unwrap().close()?;
        }
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backoff_is_capped_and_resets() {
        let mut stats = Stats::default();
        for secs in [2, 4, 8, 16, 16] {
            assert_eq!(
                stats.record(Err(io::ErrorKind::AlreadyExists.into())),
                Duration::from_secs(secs)
            );
        }
        assert_eq!(stats.conflicts, 5);
        assert_eq!(
            stats.record(Ok("firewall_restored")),
            Duration::from_secs(2)
        );
        assert_eq!(stats.consecutive_failures, 0);
        assert_eq!(stats.repairs, 1);
    }
}

#[cfg(test)]
#[test]
#[ignore = "root in disposable mount and network namespaces only"]
fn worker_dns_and_shutdown() {
    use perekat_dns::DnsPolicy;
    use std::{os::unix::fs::MetadataExt, process::Command};
    let parent: u64 = std::env::var("RTGW_PARENT_NET").unwrap().parse().unwrap();
    assert_ne!(
        std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino(),
        parent
    );
    let run = |cmd: &str| {
        let mut words = cmd.split_whitespace();
        let out = Command::new(words.next().unwrap())
            .args(words)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{cmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run("sysctl -qw net.ipv4.ip_forward=1");
    run("ip link add lan0 type dummy");
    run("ip link set lan0 up");
    run("ip tuntap add dev tun0 mode tun");
    run("ip addr add 198.18.66.1/32 peer 198.18.66.2/32 dev tun0");
    run("ip link set tun0 up");
    let idx = run("ip -o link show tun0")
        .split(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let cfg=serde_json::from_str(r#"{"mode":"client","lan_interface":"lan0","source_cidr":"192.168.66.0/24","table_id":48060,"rule_priority":18060}"#).unwrap();
    let gateway = Gateway::apply_dual(
        &cfg,
        "tun0",
        idx,
        "198.18.66.1".parse().unwrap(),
        "198.18.66.2".parse().unwrap(),
        Some(perekat_gateway::ClientPolicy {
            domain_digest: None,
            device_mode: false,
            devices: vec![],
            direct: vec![],
            peers: vec![],
            split_port: Some(48000),
            quic_queue: None,
            direct_gateway: None,
        }),
        true,
        None,
        false,
    )
    .unwrap();
    let policy = Arc::new(
        Policy::new(
            crate::routing::RoutingConfig {
                tunnel_domains: vec!["test.invalid".into()],
                ..Default::default()
            },
            "tun0",
            gateway.dns_owner(),
        )
        .unwrap(),
    );
    policy
        .observe(
            "192.168.66.2".parse().unwrap(),
            "test.invalid",
            &[("203.0.113.8".parse().unwrap(), 30)],
        )
        .unwrap();
    let mut worker = Worker::start(gateway, Some(policy)).unwrap();
    worker.intercept(true);
    for _ in 0..50 {
        if worker.stats().checks > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    run("nft flush ruleset");
    for _ in 0..60 {
        if worker.stats().last_event == "firewall_restored" {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(worker.stats().last_event, "firewall_restored");
    assert!(run("nft list set inet pkgw_74756e30 dns_tunnel").contains("203.0.113.8"));
    assert!(run("nft list set inet pkgw_74756e30 intercept").contains("tcp"));
    worker.close().unwrap();
    assert!(!run("nft list tables").contains("pkgw_"));
    assert!(!run("ip rule show").contains("1806"));
}
