use super::*;
use crate::routing::{self, Policy as Routes};
use perekat_gateway::Gateway;
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    io::{Read, Write},
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr as Address, UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{mpsc, Mutex},
    thread,
};

pub fn fixed(bytes: &[u8]) -> io::Result<[u8; 32]> {
    let mut value: serde_json::Value = serde_json::from_slice(bytes)?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("stats_file");
    }
    for (section, keys) in [
        (
            "routing",
            concat!(
                "devices direct_domains tunnel_domains direct_cidrs ",
                "direct_cidr_files direct_dns suppress_ipv6_hints"
            ),
        ),
        (
            "traffic",
            concat!(
                "multipath_tcp multipath_rate_bias multipath_mode ",
                "flow_affinity_receipts fast_roaming bulk_fec bulk_fec_dual bulk_arq ",
                "arq_fec realtime_udp_ports realtime_dscp outer_realtime_dscp"
            ),
        ),
        ("split_tcp", "scheduler"),
        ("dns", "upstream doh cache_ttl_secs timeout_ms"),
    ] {
        if let Some(obj) = value.get_mut(section).and_then(|v| v.as_object_mut()) {
            for key in keys.split_whitespace() {
                obj.remove(key);
            }
            if section == "traffic" && obj.is_empty() {
                value.as_object_mut().unwrap().remove(section);
            }
        }
    }
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&value)?);
    fn wipe(v: &mut serde_json::Value) {
        use zeroize::Zeroize;
        match v {
            serde_json::Value::Object(map) => map.values_mut().for_each(wipe),
            serde_json::Value::Array(items) => items.iter_mut().for_each(wipe),
            serde_json::Value::String(s) => s.zeroize(),
            _ => {}
        }
    }
    wipe(&mut value);
    Ok(digest(&bytes))
}
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    suite
        .tls13()
        .unwrap()
        .common
        .hash_provider
        .hash(bytes)
        .as_ref()
        .try_into()
        .unwrap()
}

fn address(path: &Path) -> io::Result<Address> {
    let mut hash = DefaultHasher::new();
    path.canonicalize()?.hash(&mut hash);
    Address::from_abstract_name(
        format!(
            "perekat.reload.{}.{:x}",
            unsafe { libc::geteuid() },
            hash.finish()
        )
        .as_bytes(),
    )
}
fn authorize(s: &UnixStream) -> io::Result<()> {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: peer is writable for exactly len bytes.
    if unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
        || len as usize != std::mem::size_of_val(&peer)
        || peer.uid != unsafe { libc::geteuid() }
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.set_write_timeout(Some(Duration::from_secs(2)))
}
pub fn request(path: &Path) -> Result<()> {
    let mut s = UnixStream::connect_addr(&address(path)?)?;
    authorize(&s)?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.write_all(b"reload\n")?;
    let mut reply = String::new();
    s.take(128).read_to_string(&mut reply)?;
    match reply.as_str() {
        "ok" => {
            println!("reloaded");
            Ok(())
        }
        "restart" => Err("immutable configuration or identity changed, restart required".into()),
        "invalid" => Err("reload rejected during validation".into()),
        "failed" => Err("reload rejected by DNS or gateway".into()),
        _ => Err("reload result unknown".into()),
    }
}

fn credentials(cfg: &Config) -> io::Result<Vec<[u8; 32]>> {
    let mut files = Vec::new();
    if let Some(b) = &cfg.failover {
        files.push(&b.private_key_file);
    }
    for path in &cfg.paths {
        files.extend(path.gre_key_file.iter());
        if let Some(t) = &path.tls {
            files.extend([&t.ca_file, &t.cert_file, &t.key_file]);
        }
        if let Some(q) = &path.quic {
            files.extend([&q.ca_file, &q.cert_file, &q.key_file, &q.peer_cert_file]);
        }
    }
    files
        .into_iter()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|file| {
            let data = zeroize::Zeroizing::new(fs::read(file)?);
            Ok(digest(&data))
        })
        .collect()
}

type Mode = (bool, bool, bool, bool);
fn mode(t: &crate::config::Traffic) -> Mode {
    (
        t.fec_enabled(),
        t.dual_enabled(),
        t.arq_enabled(),
        t.hybrid_enabled(),
    )
}

struct Context {
    credentials: Vec<[u8; 32]>,
    mode: Mode,
    path: PathBuf,
    fixed: [u8; 32],
    public: [u8; 32],
    gateway: Option<Arc<Mutex<Gateway>>>,
    routes: Option<Arc<Routes>>,
    dns: Option<perekat_dns::LiveDns>,
    limit: usize,
    stats: Option<PathBuf>,
    inputs: Vec<PathBuf>,
}
type Retired = (
    Option<Option<crate::stats_writer::StatsWriter>>,
    Config,
    Option<FecState>,
    Option<Box<ArqState>>,
    ParityBuffers,
);
struct Update {
    writer: Option<Option<crate::stats_writer::StatsWriter>>,
    config: Config,
    fec: Option<FecState>,
    arq: Option<Box<ArqState>>,
    parity: ParityBuffers,
    ack: mpsc::Sender<Box<Retired>>,
}
impl Context {
    fn execute(&mut self, tx: &mpsc::Sender<Box<Update>>) -> &'static str {
        let Ok(mut cfg) = Config::load(&self.path) else {
            return "invalid";
        };
        if cfg.fixed != self.fixed {
            return "restart";
        }
        let Ok(identity) = crate::validate_runtime(&mut cfg) else {
            return "invalid";
        };
        if identity.public_key() != self.public
            || credentials(&cfg).ok().as_ref() != Some(&self.credentials)
        {
            return "restart";
        }
        let Ok(prepared) = self.prepare(&cfg) else {
            return "invalid";
        };
        let inputs = cfg.stats_inputs();
        let stats = cfg.stats_file.clone();
        let writer = if self.stats != stats || inputs != self.inputs {
            if let Some(path) = &stats {
                if crate::config::check_stats_target(path, &inputs).is_err()
                    || crate::config::check_stats_target(path, &self.inputs).is_err()
                {
                    return "invalid";
                }
                if self.stats != stats
                    && (path.file_name().is_none()
                        || !path
                            .parent()
                            .is_some_and(|p| p.as_os_str().is_empty() || p.is_dir())
                        || fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()))
                {
                    return "invalid";
                }
                let Ok(writer) =
                    crate::stats_writer::StatsWriter::start(path.clone(), inputs.clone())
                else {
                    return "failed";
                };
                Some(Some(writer))
            } else {
                Some(None)
            }
        } else {
            None
        };
        let (ack, rx) = mpsc::channel();
        let limit = self.limit;
        let t = &cfg.traffic;
        let next_mode = mode(t);
        let changed = self.mode != next_mode;
        let fec = (changed && t.fec_enabled()).then(|| FecState::new(limit));
        let arq = (changed && t.arq_enabled())
            .then(|| Box::new(ArqState::new(limit, t.hybrid_enabled())));
        let parity = ParityBuffers {
            p: vec![0; if fec.is_some() { limit } else { 0 }],
            q: vec![
                0;
                if changed && t.dual_enabled() {
                    limit
                } else {
                    0
                }
            ],
        };
        let commit = || {
            if let Some((next, kernel)) = prepared {
                let mut gw = self.gateway.as_ref().unwrap().lock().unwrap();
                self.routes
                    .as_ref()
                    .unwrap()
                    .replace(next, kernel, &mut gw)?;
            }
            Ok(())
        };
        let result = if let Some(dns) = &self.dns {
            let mut primary = cfg.dns.clone().unwrap();
            let mut secondary = cfg.routing.as_ref().and_then(|r| r.direct_dns.clone());
            if self.routes.is_some() {
                primary.interface = Some(cfg.tun.name.clone());
                primary.mark = Some(perekat_gateway::TUNNEL);
                if let Some(d) = &mut secondary {
                    d.mark = None;
                    if d.interface.is_none() {
                        let Ok(egress) = crate::proxy::Egress::new(&cfg) else {
                            return "invalid";
                        };
                        d.interface = Some(egress.wan);
                    }
                }
            }
            dns.replace(&primary, secondary.as_ref(), commit)
        } else {
            commit()
        };
        if result.is_err() {
            return "failed";
        }
        if tx
            .send(Box::new(Update {
                writer,
                config: cfg,
                fec,
                arq,
                parity,
                ack,
            }))
            .is_err()
            || rx.recv().is_err()
        {
            return "stopping";
        }
        self.mode = next_mode;
        self.stats = stats;
        self.inputs = inputs;
        "ok"
    }
    fn prepare(&self, cfg: &Config) -> io::Result<Option<(Routes, perekat_gateway::ClientPolicy)>> {
        let Some(r) = &cfg.routing else {
            return Ok(None);
        };
        let mut next = Routes::offline(r.clone());
        next.global = routing::global_cidrs(r)?;
        let kernel = routing::kernel_from_cidrs(cfg, r, &next.global);
        Ok(Some((next, kernel)))
    }
}
pub struct Control {
    rx: Option<mpsc::Receiver<Box<Update>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}
impl Control {
    pub(super) fn start(e: &mut Engine, limit: usize) -> io::Result<Self> {
        let path = e.cfg.source_file.canonicalize()?;
        let listener = UnixListener::bind_addr(&address(&path)?)?;
        listener.set_nonblocking(true)?;
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let quit = stop.clone();
        let gateway = e.routing.as_ref().map(|_| match &e.gateway_repair {
            Some(w) => w.gateway.clone(),
            None => e.client_gateway.as_ref().unwrap().clone(),
        });
        let mut context = Context {
            credentials: credentials(&e.cfg)?,
            mode: mode(&e.cfg.traffic),
            stats: e.cfg.stats_file.clone(),
            inputs: e.cfg.stats_inputs(),
            path,
            fixed: e.cfg.fixed,
            public: e.identity.public_key(),
            gateway,
            routes: e.routing.clone(),
            dns: e.dns.as_ref().map(|d| d.live()),
            limit,
        };
        let join = thread::Builder::new()
            .name("reload".into())
            .spawn(move || {
                while !quit.load(Ordering::Acquire) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    };
                    let mut buf = [0; 7];
                    if authorize(&stream).is_ok()
                        && stream.read_exact(&mut buf).is_ok()
                        && &buf == b"reload\n"
                    {
                        let reply = context.execute(&tx);
                        let _ = stream.write_all(reply.as_bytes());
                    }
                }
            })?;
        Ok(Self {
            rx: Some(rx),
            stop,
            join: Some(join),
        })
    }
    pub(super) fn apply(&self, e: &mut Engine, parity: &mut ParityBuffers) {
        let Ok(mut update) = self.rx.as_ref().unwrap().try_recv() else {
            return;
        };
        let t = &update.config.traffic;
        if mode(t) != mode(&e.cfg.traffic) {
            std::mem::swap(&mut e.fec, &mut update.fec);
            std::mem::swap(&mut e.arq, &mut update.arq);
            std::mem::swap(parity, &mut update.parity);
            for p in &mut e.sockets {
                p.fec_peer = None;
                p.dual_fec_peer = None;
                p.arq_peer = None;
                p.hybrid_peer = None;
            }
        }
        e.fast_roaming =
            e.cfg.paths[0].wan_cost_ms.is_none() && t.roaming_enabled() && e.sockets.len() > 1;
        e.shared_path = e.fast_roaming && t.shared_path();
        e.policy.set_roaming(e.fast_roaming, e.shared_path);
        if e.shared_path != e.migration.is_some() {
            e.migration = e.shared_path.then(crate::migration::Migration::new);
        }
        e.health_dscp = if e.shared_path {
            None
        } else {
            t.outer_realtime_dscp
        };
        if let (Some(st), Some(split)) = (&e.split_tcp, &update.config.split_tcp) {
            st.shared_paths.scheduler_update.store(
                match split.scheduler.as_str() {
                    "stripe" => 2,
                    "per_flow" => 3,
                    _ => 1,
                },
                Ordering::Release,
            );
        }
        if let Some(writer) = &mut update.writer {
            std::mem::swap(&mut e.stats_writer, writer);
        }
        std::mem::swap(&mut e.cfg.stats_file, &mut update.config.stats_file);
        std::mem::swap(&mut e.cfg.traffic, &mut update.config.traffic);
        std::mem::swap(&mut e.cfg.routing, &mut update.config.routing);
        std::mem::swap(&mut e.cfg.dns, &mut update.config.dns);
        std::mem::swap(&mut e.cfg.split_tcp, &mut update.config.split_tcp);
        let _ = update.ack.send(Box::new((
            update.writer,
            update.config,
            update.fec,
            update.arq,
            update.parity,
        )));
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.rx.take();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_mutable_fields_are_ignored() {
        let baseline = fixed(br#"{"routing":{},"dns":{"listen":"127.0.0.1:53"}}"#).unwrap();
        assert_eq!(baseline, fixed(br#"{"traffic":{"bulk_fec":false},"dns":{"listen":"127.0.0.1:53","upstream":"192.0.2.1:53"},"routing":{"devices":[]}}"#).unwrap());
        for other in [
            r#"{"routing":{},"dns":{"listen":"127.0.0.1:54"}}"#,
            r#"{"routing":{"quic_queue":1},"dns":{"listen":"127.0.0.1:53"}}"#,
            r#"{"routing":{},"dns":{"listen":"127.0.0.1:53"},"traffic":{"batch_send":false}}"#,
            r#"{"routing":{},"dns":{"listen":"127.0.0.1:53"},"identity":{"peer_public_key":"changed"}}"#,
        ] {
            assert_ne!(baseline, fixed(other.as_bytes()).unwrap());
        }
    }
}
