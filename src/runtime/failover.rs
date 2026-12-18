//! An inactive peer gets only handshake and reachability traffic. It cannot
//! reach Engine::inbound, even during rekey or when the active peer is down.
use super::*;

const DOWN: Duration = Duration::from_secs(2);
const HOLD: Duration = Duration::from_secs(5);
const ROUND: Duration = Duration::from_millis(500);
const LIMIT: Duration = Duration::from_secs(8);

#[derive(Default, Serialize)]
pub(super) struct Stats {
    backup_active: bool,
    unavailable: bool,
    probing: bool,
    attempts: u64,
    timeouts: u64,
    switches: u64,
    rejected: u64,
}

struct Trial {
    attempt: Attempt,
    ready: bool,
    token: Option<[u8; 16]>,
    confirmed: bool,
    streak: u8,
}

impl Trial {
    fn receive(
        &mut self,
        path: &PathSocket,
        src: SocketAddr,
        bytes: &[u8],
        plain: &mut [u8],
        out: &mut [u8],
        now: Instant,
    ) -> bool {
        match &mut self.attempt.exchange {
            Exchange::Hello(h, _) => {
                if wire_kind(bytes).ok() != Some(WireKind::ServerHello) {
                    return false;
                }
                let Ok((session, finish)) = h.finish(bytes) else {
                    return false;
                };
                self.attempt.exchange = Exchange::Finish(session, finish);
                self.attempt.next_send = now;
            }
            Exchange::Finish(s, _) => {
                // TLS/QUIC carry ordinary control records directly over mTLS.
                // READY must still prove the independent Noise identity.
                if path.has_carrier() && bytes.len() == ACK_SIZE && bytes.first() == Some(&ACK) {
                    if self.token.is_some_and(|t| bytes[1..17] == t)
                        && now <= self.attempt.next_send
                    {
                        self.confirmed = true;
                    }
                    return true;
                }
                if path.has_carrier() && bytes.len() != 1 + perekat_secure_link::DATA_OVERHEAD {
                    // Ignore ordinary carrier traffic from the inactive peer.
                    return true;
                }
                let Ok(n) = s.open(bytes, plain) else {
                    return false;
                };
                match &plain[..n] {
                    [READY] => self.ready = true,
                    [ADDRESS_CHALLENGE, ..] if n == 17 => {
                        plain[0] = ADDRESS_ACK;
                        if let Ok(len) = s.seal(&plain[..n], out) {
                            let _ = path.send_to(&out[..len], src);
                        }
                    }
                    [ACK, ..]
                        if n == ACK_SIZE
                            && self.token.is_some_and(|t| plain[1..17] == t)
                            && now <= self.attempt.next_send =>
                    {
                        self.confirmed = true
                    }
                    _ => {}
                }
            }
        }
        true
    }

    fn send(
        &mut self,
        paths: &[PathSocket],
        floor: u16,
        now: Instant,
        plain: &mut [u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.attempt.next_send = now + ROUND;
        self.confirmed = false;
        if self.ready {
            let mut token = [0; 16];
            getrandom::getrandom(&mut token).map_err(|e| io::Error::other(e.to_string()))?;
            self.token = Some(token);
        }
        for path in paths {
            let Some(peer) = path.binding.remote() else {
                continue;
            };
            if path.link_down {
                continue;
            }
            match &mut self.attempt.exchange {
                Exchange::Hello(_, hello) => {
                    let _ = path.send_to(hello, peer);
                }
                Exchange::Finish(s, finish) => {
                    let msg = if let Some(token) = self.token {
                        let n = usize::from(floor - path.overhead);
                        plain[..n].fill(0);
                        plain[0] = PROBE;
                        plain[1..17].copy_from_slice(&token);
                        plain[17..19].copy_from_slice(&floor.to_be_bytes());
                        &plain[..n]
                    } else {
                        let _ = path.send_to(finish, peer);
                        &[READY_REQUEST][..]
                    };
                    if path.has_carrier() && self.ready {
                        let _ = path.send_to(msg, peer);
                        continue;
                    }
                    let n = s.seal(msg, out)?;
                    let _ = path.send_to(&out[..n], peer);
                }
            }
        }
        Ok(())
    }
}

pub(super) struct Standby {
    identity: Identity,
    pin: [u8; 32],
    sockets: Vec<PathSocket>,
    wire: Vec<u8>,
    gre: Vec<u8>,
    frames: Vec<RingFrame>,
    trial: Option<Trial>,
    last_good: Instant,
    retry: Instant,
    failures: u32,
    pub stats: Stats,
}

impl Standby {
    pub fn new(cfg: &mut Config, own: &Identity) -> Result<Option<Self>> {
        let Some(b) = &cfg.failover else {
            return Ok(None);
        };
        let (identity, pin) = b.credentials(cfg, own)?;
        // Bind before TUN creation. Both destination sets must use the WAN.
        for p in &mut cfg.paths {
            if p.wan_cost_ms.is_some() && p.ifindex.is_none() {
                continue;
            }
            p.ifindex = Some(perekat_linux_io::resolve_bound_ifindex(
                p.local.ip(),
                p.ifindex,
            )?);
        }
        cfg.swap_profile();
        let mut gre_bindings = std::collections::HashSet::new();
        let sockets = cfg
            .paths
            .iter()
            .map(|p| open_path_socket(cfg, p, &identity, Some(&mut gre_bindings)))
            .collect::<Result<Vec<_>>>();
        cfg.swap_profile();
        let now = Instant::now();
        Ok(Some(Self {
            identity,
            pin,
            sockets: sockets?,
            wire: vec![0; u16::MAX as usize],
            gre: Vec::new(),
            frames: Vec::with_capacity(32),
            trial: None,
            last_good: now,
            retry: now,
            failures: 0,
            stats: Stats::default(),
        }))
    }

    pub fn rebind(&mut self, cfg: &mut Config, i: usize) -> Result<()> {
        cfg.swap_profile();
        let fresh = open_path_socket(cfg, &cfg.paths[i], &self.identity, None);
        cfg.swap_profile();
        self.sockets[i] = fresh?;
        self.trial = None;
        self.stats.probing = false;
        Ok(())
    }

    // Poll a bounded burst on the existing probe timer. Idle transports
    // drain without forwarding payloads or creating Noise handshakes.
    fn drain(&mut self, e: &Engine, now: Instant, plain: &mut [u8], out: &mut [u8]) {
        for (path, active) in self.sockets.iter_mut().zip(&e.sockets) {
            path.link_down = active.link_down;
            if let Some(carrier) = &mut path.carrier {
                carrier.update_generation();
            }
            let Some(peer) = path.binding.remote() else {
                continue;
            };
            let mut accept = |bytes: &[u8]| {
                if let Some(t) = &mut self.trial {
                    if !path.link_down && !t.receive(path, peer, bytes, plain, out, now) {
                        self.stats.rejected += 1;
                    }
                }
            };
            if let Some(ring) = path.socket.ring() {
                ring.pop_batch(&mut self.frames, 32);
                for frame in self.frames.drain(..) {
                    if path
                        .carrier
                        .as_ref()
                        .is_some_and(|c| c.matches_generation(frame.generation))
                    {
                        accept(&frame.data);
                    }
                    ring.recycle(frame.data);
                }
            } else {
                for _ in 0..32 {
                    let Ok((size, src)) = path.socket.recv_from(&mut self.wire) else {
                        break;
                    };
                    if src != peer {
                        continue;
                    }
                    let bytes = &self.wire[..size];
                    if let PathIo::Gre(g) = &path.socket {
                        if let Some(inner) = g.open_payload(bytes, src, &mut self.gre) {
                            accept(inner)
                        }
                    } else {
                        accept(bytes)
                    }
                }
            }
        }
    }

    fn step(
        &mut self,
        e: &mut Engine,
        now: Instant,
        plain: &mut [u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.drain(e, now, plain, out);
        if e.sockets.iter().enumerate().any(|(i, p)| {
            !p.link_down
                && e.policy
                    .key(i as PathId)
                    .and_then(|k| e.policy.route(k, now))
                    .is_some()
        }) {
            self.last_good = now;
        }
        let down = now.duration_since(self.last_good) >= DOWN;
        if !down {
            self.stats.unavailable = false;
        }
        if !down && !self.stats.backup_active {
            self.trial = None;
            self.stats.probing = false;
            return Ok(());
        }
        if now < self.retry {
            return Ok(());
        }
        if self.trial.is_none() {
            // A rebooted active VPS may have lost its session. Give it a
            // chance to recover even if the other VPS is also unreachable.
            if down && e.session.is_some() && e.pending.is_none() {
                e.rekey_requested = true;
            }
            let (h, hello) = ClientHandshake::start(&self.identity, self.pin)?;
            self.trial = Some(Trial {
                attempt: Attempt {
                    exchange: Exchange::Hello(Box::new(h), hello),
                    started: now,
                    next_send: now,
                },
                ready: false,
                token: None,
                confirmed: false,
                streak: 0,
            });
            self.stats.attempts += 1;
            self.stats.probing = true;
        }
        let t = self.trial.as_mut().unwrap();
        if now.duration_since(t.attempt.started) >= LIMIT {
            self.trial = None;
            self.stats.probing = false;
            self.stats.timeouts += 1;
            self.stats.unavailable = down;
            self.failures = (self.failures + 1).min(4);
            self.retry = now + Duration::from_secs(1 << self.failures);
            return Ok(());
        }
        if now < t.attempt.next_send {
            return Ok(());
        }
        t.streak = if t.confirmed && now.duration_since(t.attempt.next_send) < ROUND {
            t.streak + 1
        } else {
            0
        };
        let required = if down { 1 } else { 6 };
        if t.streak < required {
            return t.send(&self.sockets, e.cfg.floor_outer_mtu, now, plain, out);
        }
        let Exchange::Finish(session, _) = self.trial.take().unwrap().attempt.exchange else {
            unreachable!()
        };
        // The previous loop drained FQ, GRO and TX batches. Keep the kernel
        // policy and TUN alive, but never enter the same-peer rekey branch.
        e.session = None;
        e.prev_session = None;
        e.pending = None;
        e.reachability = Default::default();
        e.flow_affinity = Default::default();
        e.pressure = Default::default();
        e.pmtu_feedback_count = 0;
        e.pmtu_feedback_window = now;
        for controller in &mut e.qos {
            controller.clear_peer(now);
        }
        if let Some(cache) = &mut e.destination_mtu {
            cache.clear_peer();
        }
        std::mem::swap(&mut e.identity, &mut self.identity);
        std::mem::swap(&mut e.peer_key, &mut self.pin);
        e.cfg.swap_profile();
        std::mem::swap(&mut e.sockets, &mut self.sockets);
        // Dashboard path IDs describe logical paths across both profiles.
        for (s, old) in e.sockets.iter_mut().zip(&mut self.sockets) {
            s.inner_tx = old.inner_tx;
            s.inner_rx = old.inner_rx;
            s.split_tx_bytes = old.split_tx_bytes;
            s.split_rx_bytes = old.split_rx_bytes;
            s.health_sends = Default::default();
            s.segment_retry = None;
        }
        e.activate(session, 0, e.cfg.paths[0].peer.unwrap(), now)?;
        self.stats.backup_active = !self.stats.backup_active;
        self.stats.switches += 1;
        self.stats.unavailable = false;
        self.stats.probing = false;
        self.failures = 0;
        self.last_good = now;
        self.retry = now + HOLD;
        Ok(())
    }
}

impl Engine {
    pub(super) fn check_failover(
        &mut self,
        now: Instant,
        plain: &mut [u8],
        out: &mut [u8],
    ) -> Result<()> {
        if let Some(mut standby) = self.standby.take() {
            standby.step(self, now, plain, out)?;
            self.standby = Some(standby);
        }
        Ok(())
    }
}
