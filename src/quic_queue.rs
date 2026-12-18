use crate::{
    packet::{udp_prefix, UdpFlow},
    quic_sni::{Flight, Found},
    routing::Policy,
};
use nfq::{Message, Queue, Verdict};
use std::{
    collections::HashMap,
    io,
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
const MAX_FLOWS: usize = 64;
const MAX_PACKETS: usize = 6;
const ASSEMBLY: Duration = Duration::from_millis(40);
struct Pending {
    started: Instant,
    flight: Flight,
    packets: Vec<Message>,
}
impl Pending {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            flight: Flight::default(),
            packets: Vec::new(),
        }
    }
}
fn check_verdict_result(res: io::Result<()>) -> io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        // A packet held during fragment assembly (up to 40 ms) may already have
        // expired or its ingress/egress device may have disappeared.
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(err) => Err(err),
    }
}
fn send(queue: &mut Queue, mut msg: Message, direct: bool) -> io::Result<()> {
    msg.set_nfmark(if direct {
        perekat_gateway::DIRECT
    } else {
        perekat_gateway::TUNNEL
    });
    msg.set_verdict(Verdict::Accept);
    check_verdict_result(queue.verdict(msg))
}
pub struct Worker {
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}
impl Worker {
    pub fn finished(&self) -> bool {
        self.join
            .as_ref()
            .is_some_and(thread::JoinHandle::is_finished)
    }
    pub fn start(policy: &Arc<Policy>) -> io::Result<Option<Self>> {
        let Some(id) = policy.config.quic_queue else {
            return Ok(None);
        };
        let mut q = Queue::open()?;
        q.bind(id)?;
        q.set_queue_max_len(id, 512)?;
        q.set_copy_range(id, 65535)?;
        q.set_fail_open(id, false)?;
        q.set_recv_enobufs(false)?;
        q.set_nonblocking(true);
        let stop = Arc::new(AtomicBool::new(false));
        let (quit, p) = (stop.clone(), policy.clone());
        let join = thread::Builder::new()
            .name("perekat-quic-sni".into())
            .spawn(move || {
                if let Err(e) = run(q, &p, &quit) {
                    eprintln!("QUIC classifier: {e}");
                }
            })?;
        Ok(Some(Self {
            stop,
            join: Some(join),
        }))
    }
}
fn run(mut q: Queue, policy: &Policy, stop: &AtomicBool) -> io::Result<()> {
    let mut pending = HashMap::<UdpFlow, Pending>::new();
    // The kernel can enqueue more than one datagram before a verdict has
    // installed the conntrack mark. Apply one decision to those queued copies.
    let mut recent = HashMap::<UdpFlow, (bool, Instant)>::new();
    while !stop.load(Ordering::Acquire) {
        recent.retain(|_, (_, t)| t.elapsed() < Duration::from_millis(250));
        let expired: Vec<_> = pending
            .iter()
            .filter(|(_, p)| p.started.elapsed() >= ASSEMBLY)
            .map(|(f, _)| *f)
            .collect();
        for flow in expired {
            if let Some(p) = pending.remove(&flow) {
                let route = false;
                for msg in p.packets {
                    send(&mut q, msg, route)?;
                }
                if recent.len() < 1024 {
                    recent.insert(flow, (route, Instant::now()));
                }
            }
        }
        let msg = match q.recv() {
            Ok(msg) => msg,
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    || e.raw_os_error() == Some(libc::ENOBUFS) =>
            {
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut fd = libc::pollfd {
                    fd: q.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let wait = pending
                    .values()
                    .map(|p| {
                        ASSEMBLY
                            .saturating_sub(p.started.elapsed())
                            .as_millis()
                            .max(1) as i32
                    })
                    .min()
                    .unwrap_or(50)
                    .min(50);
                let n = unsafe { libc::poll(&mut fd, 1, wait) };
                if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    return Err(io::Error::last_os_error());
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let Some((flow, body)) = udp_prefix(msg.get_payload(), msg.get_payload().len()) else {
            send(&mut q, msg, false)?;
            continue;
        };
        if let Some((route, _)) = recent.get(&flow) {
            send(&mut q, msg, *route)?;
            continue;
        }
        let mut p = pending.remove(&flow).unwrap_or_else(Pending::new);
        let mut found = p.flight.inspect(body);
        if !p.packets.is_empty() && found == Found::Ordinary {
            found = Found::Partial;
        }
        p.packets.push(msg);
        if found == Found::Partial
            && p.packets.len() < MAX_PACKETS
            && pending.len() < MAX_FLOWS
            && p.started.elapsed() < ASSEMBLY
        {
            pending.insert(flow, p);
            continue;
        }
        let route = matches!(found, Found::Name(ref name) if policy.direct_sni(flow.client(),flow.destination(),name));
        for msg in p.packets {
            send(&mut q, msg, route)?;
        }
        if recent.len() < 1024 {
            recent.insert(flow, (route, Instant::now()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_enoent_is_ignored_while_other_errors_propagate() {
        assert!(check_verdict_result(Ok(())).is_ok());
        assert!(check_verdict_result(Err(io::Error::from_raw_os_error(libc::ENOENT))).is_ok());
        let err = check_verdict_result(Err(io::Error::from_raw_os_error(libc::EBADF))).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }
}
