//! One bounded worker job per in-flight UDP question and resolver view.
//! Waiting clients hold only an address, transaction ID and deadline.
use super::{enqueue, exchange, wire, Answer, Client, DeliveryCheck, Job, Routed, State};
use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    sync::{atomic::Ordering, mpsc::SyncSender, Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_CLIENTS: usize = 64;

struct Recipient {
    addr: SocketAddr,
    id: [u8; 2],
    end: Instant,
}

#[derive(Default)]
pub(super) struct Pending(Mutex<HashMap<Vec<u8>, Vec<Recipient>>>);

impl Pending {
    fn take(&self, key: &[u8]) -> Vec<Recipient> {
        self.0.lock().unwrap().remove(key).unwrap_or_default()
    }
}

pub(super) struct Batch {
    routed: Arc<Routed>,
    request: Vec<u8>,
    first: SocketAddr,
    socket: Arc<UdpSocket>,
    tx: Option<SyncSender<Job>>,
}

pub(super) struct Private {
    routed: Arc<Routed>,
    request: Vec<u8>,
    addr: SocketAddr,
    end: Instant,
    socket: Arc<UdpSocket>,
}

pub(super) fn admit(
    root: &Arc<State>,
    tx: &SyncSender<Job>,
    request: &[u8],
    addr: SocketAddr,
    socket: &Arc<UdpSocket>,
) -> bool {
    let accepted = Instant::now();
    let full = root.jobs.load(Ordering::Acquire) >= root.config.max_in_flight;
    // A single question and empty OPT fit easily. Large packets and
    // configurations without a cache keep their worker-side parsing path.
    if request.len() > 512
        || (root.config.cache_ttl_secs == 0
            && root
                .secondary
                .as_ref()
                .is_none_or(|s| s.config.cache_ttl_secs == 0))
    {
        return !full
            && enqueue(
                root,
                tx,
                Client::Udp(request.to_vec(), addr, socket.clone()),
                accepted,
            );
    }
    let routed = match Routed::prepare(request, root, addr.ip()) {
        Ok(r) => r,
        Err(reply) => {
            if !full {
                let _ = socket.send_to(&reply, addr);
            }
            return !full;
        }
    };
    let state = routed.state(root);
    let shared = routed.query.cacheable && state.config.cache_ttl_secs != 0;
    let submit = || {
        let job = Batch {
            routed: Arc::new(routed),
            request: request.to_vec(),
            first: addr,
            socket: socket.clone(),
            tx: shared.then(|| tx.clone()),
        };
        enqueue(root, tx, Client::Batch(Box::new(job)), accepted)
    };
    if !shared {
        return !full && submit();
    }

    // Exclude only the transaction ID. Every other byte (including case,
    // flags, EDNS version and size) must match. Each view has its own table.
    let key = &request[2..];
    let id = [request[0], request[1]];
    let mut pending = state.pending.0.lock().unwrap();
    if let Some(clients) = pending.get_mut(key) {
        // A retransmitted datagram from the same socket only needs one reply.
        if !clients.iter().any(|c| c.addr == addr && c.id == id) {
            if clients.len() >= MAX_CLIENTS {
                return false;
            }
            clients.push(Recipient {
                addr,
                id,
                end: accepted + state.timeout(),
            });
        }
        state.counters.coalesced.fetch_add(1, Ordering::Relaxed);
        state.counters.queries.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    // try_send cannot block. A worker finishing a cache hit will take this
    // same lock, so it cannot miss registration or remove a future group.
    if !submit() {
        return false;
    }
    pending.insert(
        key.to_vec(),
        vec![Recipient {
            addr,
            id,
            end: accepted + state.timeout(),
        }],
    );
    true
}

impl Batch {
    pub fn handle(mut self, root: &Arc<State>, end: Instant) {
        let tx = self.tx.take();
        let state = self.routed.state(root);
        let query = &self.routed.query;
        state.counters.queries.fetch_add(1, Ordering::Relaxed);
        let mut answer = exchange(&mut self.request, false, state, end, query);
        // The reply is validated and the cache updated before detaching the
        // group. Never hold its lock across policy hooks, I/O or client sends.
        let clients = if query.cacheable && state.config.cache_ttl_secs != 0 {
            state.pending.take(&self.request[2..])
        } else {
            Vec::new()
        };
        let share = clients.len() <= 1 || wire::shareable_reply(&answer.bytes);
        // Bound slow policy callbacks over the whole batch. A stale reply
        // after an upstream timeout still gets a short delivery allowance,
        // like the bounded write of a TCP failure response.
        let grace = Instant::now() + state.timeout().min(Duration::from_millis(200));
        let mut check = self.routed.delivery_check(root, &answer.bytes);
        send_reply(
            root,
            state,
            &self.socket,
            query,
            self.first,
            &answer.bytes,
            answer.stale,
            &mut check,
        );
        if share {
            drop(tx);
            for client in clients.into_iter().skip(1) {
                if root.stop.load(Ordering::Acquire) {
                    break;
                }
                if Instant::now() >= client.end.max(grace) {
                    self.request[..2].copy_from_slice(&client.id);
                    let failure = wire::local_reply(&self.request, Some(query), 2, false);
                    let _ = self.socket.send_to(&failure, client.addr);
                } else {
                    answer.bytes[..2].copy_from_slice(&client.id);
                    send_reply(
                        root,
                        state,
                        &self.socket,
                        query,
                        client.addr,
                        &answer.bytes,
                        answer.stale,
                        &mut check,
                    );
                }
            }
            return;
        }
        // An upstream may add client-specific metadata even when the query had
        // no EDNS options. Never copy it to a waiter; fan out private retries
        // across idle worker slots within max_in_flight, falling back locally
        // only when all slots are busy.
        let mut local = Vec::new();
        for client in clients.into_iter().skip(1) {
            if root.stop.load(Ordering::Acquire) {
                break;
            }
            if Instant::now() >= client.end {
                self.request[..2].copy_from_slice(&client.id);
                let failure = wire::local_reply(&self.request, Some(query), 2, false);
                let _ = self.socket.send_to(&failure, client.addr);
                continue;
            }
            if let Some(sender) = &tx {
                let mut req = self.request.clone();
                req[..2].copy_from_slice(&client.id);
                let private = Private {
                    routed: self.routed.clone(),
                    request: req,
                    addr: client.addr,
                    end: client.end,
                    socket: self.socket.clone(),
                };
                if enqueue(
                    root,
                    sender,
                    Client::Private(Box::new(private)),
                    Instant::now(),
                ) {
                    continue;
                }
            }
            local.push(client);
        }
        drop(tx);
        for client in local {
            if root.stop.load(Ordering::Acquire) {
                break;
            }
            self.request[..2].copy_from_slice(&client.id);
            let private = Private {
                routed: self.routed.clone(),
                request: self.request.clone(),
                addr: client.addr,
                end: client.end,
                socket: self.socket.clone(),
            };
            private.handle(root);
        }
    }
}

impl Private {
    pub fn handle(mut self, root: &State) {
        if root.stop.load(Ordering::Acquire) {
            return;
        }
        let state = self.routed.state(root);
        let query = &self.routed.query;
        let answer = if Instant::now() < self.end {
            exchange(&mut self.request, false, state, self.end, query)
        } else {
            Answer::new(wire::local_reply(&self.request, Some(query), 2, false))
        };
        let mut check = self.routed.delivery_check(root, &answer.bytes);
        send_reply(
            root,
            state,
            &self.socket,
            query,
            self.addr,
            &answer.bytes,
            answer.stale,
            &mut check,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn send_reply(
    root: &State,
    state: &State,
    socket: &UdpSocket,
    query: &wire::Query,
    addr: SocketAddr,
    packet: &[u8],
    stale: bool,
    check: &mut DeliveryCheck<'_>,
) {
    if root.stop.load(Ordering::Acquire) {
        return;
    }
    // Every LAN client needs its own routing decision installed before
    // delivery. A failure for one recipient must not affect its peers.
    let failure;
    let approved = check.allow(addr.ip());
    let reply = if approved {
        packet
    } else {
        failure = wire::local_reply(packet, Some(query), 2, false);
        &failure
    };
    if !root.stop.load(Ordering::Acquire) {
        if approved && stale {
            state.counters.stale_replies.fetch_add(1, Ordering::Relaxed);
        }
        let _ = socket.send_to(reply, addr);
    }
}
