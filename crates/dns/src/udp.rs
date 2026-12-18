//! One bounded worker job per in-flight UDP question and resolver view.
//! Waiting clients hold only an address, transaction ID and deadline.
use super::{enqueue, exchange, wire, Client, Job, Routed, State};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, UdpSocket},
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
    routed: Routed,
    request: Vec<u8>,
    first: SocketAddr,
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
            routed,
            request: request.to_vec(),
            first: addr,
            socket: socket.clone(),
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
    pub fn handle(mut self, root: &State, end: Instant) {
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
        let check = self.routed.delivery_check(root, &answer.bytes);
        self.send(root, self.first, &answer.bytes, &check);
        for client in clients.into_iter().skip(1) {
            if root.stop.load(Ordering::Acquire) {
                break;
            }
            if Instant::now() >= client.end.max(grace) {
                self.request[..2].copy_from_slice(&client.id);
                let failure = wire::local_reply(&self.request, Some(query), 2, false);
                let _ = self.socket.send_to(&failure, client.addr);
            } else if share {
                answer.bytes[..2].copy_from_slice(&client.id);
                if answer.stale {
                    state.counters.stale_replies.fetch_add(1, Ordering::Relaxed);
                }
                self.send(root, client.addr, &answer.bytes, &check);
            } else {
                // An upstream may add client-specific metadata even when
                // the query had no EDNS options. Never copy it to a waiter.
                self.request[..2].copy_from_slice(&client.id);
                let private = if Instant::now() < client.end {
                    exchange(&mut self.request, false, state, client.end, query).bytes
                } else {
                    wire::local_reply(&self.request, Some(query), 2, false)
                };
                let check = self.routed.delivery_check(root, &private);
                self.send(root, client.addr, &private, &check);
            }
        }
    }

    fn send(&self, root: &State, addr: SocketAddr, packet: &[u8], check: &impl Fn(IpAddr) -> bool) {
        if root.stop.load(Ordering::Acquire) {
            return;
        }
        // Every LAN client needs its own routing decision installed before
        // delivery. A failure for one recipient must not affect its peers.
        let failure;
        let reply = if check(addr.ip()) {
            packet
        } else {
            failure = wire::local_reply(packet, Some(&self.routed.query), 2, false);
            &failure
        };
        if !root.stop.load(Ordering::Acquire) {
            let _ = self.socket.send_to(reply, addr);
        }
    }
}
