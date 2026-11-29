//! Point-to-point Noise KK datagrams with one sequence space per direction across all paths.
//!
//! Both peers pin the other's static public key. A responder returns a candidate
//! session only after key confirmation for its fresh ephemeral response. The owner
//! keeps its active session until it decides to install this confirmed replacement.
use snow::{
    params::DHChoice,
    resolvers::{CryptoResolver, DefaultResolver, FallbackResolver, RingResolver},
    Builder, HandshakeState, StatelessTransportState,
};
use std::{
    collections::VecDeque,
    fmt,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const TAG_LEN: usize = 16;
pub const DATA_OVERHEAD: usize = 4 + TAG_LEN;
pub const MAX_WIRE: usize = 65_507; // maximum IPv4 UDP payload
pub const MAX_PLAINTEXT: usize = MAX_WIRE - DATA_OVERHEAD;
pub const REPLAY_WINDOW: usize = 65_536;
/// Largest retained FEC group history. Delayed AEAD-protected originals may
/// still arrive beyond this stricter synthetic-recovery horizon.
pub const FEC_HISTORY: usize = 1024;
const _: () = assert!(FEC_HISTORY <= REPLAY_WINDOW);
pub const RECORD_LIMIT: u32 = 1 << 24;
pub const BYTE_LIMIT: u64 = 1 << 36;

const SUITE: &str = "Noise_KK_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"perekat/secure-link/v1";
const CLIENT_HELLO: u32 = 0xffff_fffd;
const SERVER_HELLO: u32 = 0xffff_fffe;
const FINISH: u32 = 0xffff_ffff;
const HELLO_SIZE: usize = 4 + 32 + TAG_LEN;
const CONFIRMATION: &[u8] = b"pk-finish-v1";
const FINISH_SIZE: usize = 4 + CONFIRMATION.len() + TAG_LEN;
const MAX_PENDING: usize = 4;
const HANDSHAKE_LIFETIME: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireKind {
    ClientHello,
    ServerHello,
    Finish,
    Data,
}

/// Ownership at a packet sink. A positive short write can be ambiguous, so
/// that record must be retired without claiming successful application delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery<T = ()> {
    Complete(T),
    NotAccepted,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidIdentity,
    InvalidPacket,
    OutputTooSmall,
    Authentication,
    Replay,
    RekeyRequired,
    HandshakeExpired,
    HandshakeComplete,
    Crypto,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidIdentity => "invalid local identity or pinned peer key",
            Self::InvalidPacket => "invalid perekat-secure-link datagram",
            Self::OutputTooSmall => "perekat-secure-link output buffer too small",
            Self::Authentication => "perekat-secure-link authentication failed",
            Self::Replay => "duplicate or out-of-window perekat-secure-link record",
            Self::RekeyRequired => "perekat-secure-link key usage limit reached",
            Self::HandshakeExpired => "perekat-secure-link handshake expired",
            Self::HandshakeComplete => "perekat-secure-link handshake already completed",
            Self::Crypto => "Noise initialization or encryption failed",
        })
    }
}
impl std::error::Error for Error {}

/// Validate the public record syntax. No result from this function is an authentication claim.
pub fn wire_kind(wire: &[u8]) -> Result<WireKind, Error> {
    let sequence = number(wire)?;
    match sequence {
        CLIENT_HELLO if wire.len() == HELLO_SIZE => Ok(WireKind::ClientHello),
        SERVER_HELLO if wire.len() == HELLO_SIZE => Ok(WireKind::ServerHello),
        FINISH if wire.len() == FINISH_SIZE => Ok(WireKind::Finish),
        1..=RECORD_LIMIT if (DATA_OVERHEAD + 1..=MAX_WIRE).contains(&wire.len()) => {
            Ok(WireKind::Data)
        }
        _ => Err(Error::InvalidPacket),
    }
}
fn number(wire: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        wire.get(..4)
            .ok_or(Error::InvalidPacket)?
            .try_into()
            .map_err(|_| Error::InvalidPacket)?,
    ))
}

// snow's X25519 provider returns the exchange result. Require contributory DH
// for every static and ephemeral exchange while retaining the library's
// standard algorithms, KK transcript, key schedule, and ring AEAD backend.
struct CheckedDh(Box<dyn snow::types::Dh>);
impl snow::types::Dh for CheckedDh {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn pub_len(&self) -> usize {
        self.0.pub_len()
    }
    fn priv_len(&self) -> usize {
        self.0.priv_len()
    }
    fn set(&mut self, k: &[u8]) {
        self.0.set(k)
    }
    fn generate(&mut self, r: &mut dyn snow::types::Random) -> Result<(), snow::Error> {
        self.0.generate(r)
    }
    fn pubkey(&self) -> &[u8] {
        self.0.pubkey()
    }
    fn privkey(&self) -> &[u8] {
        self.0.privkey()
    }
    fn dh(&self, k: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        self.0.dh(k, out)?;
        if bool::from(out[..32].ct_eq(&[0u8; 32])) {
            return Err(snow::Error::Dh);
        }
        Ok(())
    }
}
struct Resolver(FallbackResolver);
impl Resolver {
    fn new() -> Self {
        Self(FallbackResolver::new(
            Box::new(RingResolver),
            Box::new(DefaultResolver),
        ))
    }
}
impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
        self.0.resolve_rng()
    }
    fn resolve_dh(&self, k: &DHChoice) -> Option<Box<dyn snow::types::Dh>> {
        self.0
            .resolve_dh(k)
            .map(|d| Box::new(CheckedDh(d)) as Box<dyn snow::types::Dh>)
    }
    fn resolve_hash(&self, k: &snow::params::HashChoice) -> Option<Box<dyn snow::types::Hash>> {
        self.0.resolve_hash(k)
    }
    fn resolve_cipher(
        &self,
        k: &snow::params::CipherChoice,
    ) -> Option<Box<dyn snow::types::Cipher>> {
        self.0.resolve_cipher(k)
    }
}

fn builder<'a>() -> Result<Builder<'a>, Error> {
    Ok(Builder::with_resolver(
        SUITE.parse().map_err(|_| Error::Crypto)?,
        Box::new(Resolver::new()),
    ))
}

/// Long-lived local static key, independent of any connection or path.
pub struct Identity {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}
impl Identity {
    pub fn generate() -> Result<Self, Error> {
        let mut pair = builder()?.generate_keypair().map_err(|_| Error::Crypto)?;
        let secret = Zeroizing::new(
            pair.private
                .as_slice()
                .try_into()
                .map_err(|_| Error::Crypto)?,
        );
        pair.private.zeroize();
        Ok(Self {
            secret,
            public: pair
                .public
                .as_slice()
                .try_into()
                .map_err(|_| Error::Crypto)?,
        })
    }
    pub fn from_secret(secret: [u8; 32]) -> Result<Self, Error> {
        let secret = Zeroizing::new(secret);
        if bool::from(secret.ct_eq(&[0u8; 32])) {
            return Err(Error::InvalidIdentity);
        }
        let mut dh = DefaultResolver
            .resolve_dh(&DHChoice::Curve25519)
            .ok_or(Error::Crypto)?;
        dh.set(secret.as_ref());
        Ok(Self {
            secret,
            public: dh.pubkey().try_into().map_err(|_| Error::Crypto)?,
        })
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }
    /// Explicit export for configuration; the caller owns its copy.
    pub fn secret_bytes(&self) -> [u8; 32] {
        *self.secret
    }
    fn validate_peer(&self, peer: &[u8; 32]) -> Result<(), Error> {
        if peer == &self.public {
            return Err(Error::InvalidIdentity);
        }
        let mut dh = Resolver::new()
            .resolve_dh(&DHChoice::Curve25519)
            .ok_or(Error::Crypto)?;
        dh.set(self.secret.as_ref());
        let mut shared = Zeroizing::new([0u8; 32]);
        dh.dh(peer, shared.as_mut())
            .map_err(|_| Error::InvalidIdentity)
    }
    fn handshake<'a>(&'a self, peer: &'a [u8; 32]) -> Result<Builder<'a>, Error> {
        builder()?
            .prologue(PROLOGUE)
            .and_then(|b| b.local_private_key(self.secret.as_ref()))
            .and_then(|b| b.remote_public_key(peer))
            .map_err(|_| Error::Crypto)
    }
}

fn hello(h: &mut HandshakeState, tag: u32) -> Result<[u8; HELLO_SIZE], Error> {
    let mut out = [0; HELLO_SIZE];
    out[..4].copy_from_slice(&tag.to_be_bytes());
    let n = h
        .write_message(&[], &mut out[4..])
        .map_err(|_| Error::Crypto)?;
    if n != HELLO_SIZE - 4 {
        return Err(Error::Crypto);
    }
    Ok(out)
}
fn read_hello(h: &mut HandshakeState, wire: &[u8], kind: WireKind) -> Result<(), Error> {
    if wire_kind(wire)? != kind {
        return Err(Error::InvalidPacket);
    }
    let n = h
        .read_message(&wire[4..], &mut [])
        .map_err(|_| Error::Authentication)?;
    if n != 0 {
        return Err(Error::Authentication);
    }
    Ok(())
}

pub struct ClientHandshake {
    state: Option<HandshakeState>,
    created: Instant,
}
impl ClientHandshake {
    pub fn start(identity: &Identity, peer: [u8; 32]) -> Result<(Self, Vec<u8>), Error> {
        identity.validate_peer(&peer)?;
        let mut h = identity
            .handshake(&peer)?
            .build_initiator()
            .map_err(|_| Error::Crypto)?;
        let wire = hello(&mut h, CLIENT_HELLO)?;
        Ok((
            Self {
                state: Some(h),
                created: Instant::now(),
            },
            wire.to_vec(),
        ))
    }
    /// Save and retransmit the returned FINISH verbatim until an authenticated
    /// READY / packet from the new responder session is observed.
    pub fn finish(&mut self, wire: &[u8]) -> Result<(Session, Vec<u8>), Error> {
        if self.created.elapsed() >= HANDSHAKE_LIFETIME {
            return Err(Error::HandshakeExpired);
        }
        read_hello(
            self.state.as_mut().ok_or(Error::HandshakeComplete)?,
            wire,
            WireKind::ServerHello,
        )?;
        let h = self.state.take().ok_or(Error::HandshakeComplete)?;
        let noise = h
            .into_stateless_transport_mode()
            .map_err(|_| Error::Crypto)?;
        let mut finish = vec![0; FINISH_SIZE];
        finish[..4].copy_from_slice(&FINISH.to_be_bytes());
        let n = noise
            .write_message(0, CONFIRMATION, &mut finish[4..])
            .map_err(|_| Error::Crypto)?;
        if n != FINISH_SIZE - 4 {
            return Err(Error::Crypto);
        }
        Ok((Session::new(noise), finish))
    }
}

struct Pending {
    hello: [u8; HELLO_SIZE],
    reply: [u8; HELLO_SIZE],
    noise: StatelessTransportState,
    created: Instant,
}
struct Confirmed {
    hello: [u8; HELLO_SIZE],
    reply: [u8; HELLO_SIZE],
    finish: [u8; FINISH_SIZE],
}

pub struct ServerHandshake {
    identity: Identity,
    peer: [u8; 32],
    pending: VecDeque<Pending>,
    confirmed: Option<Confirmed>,
}
impl ServerHandshake {
    pub fn new(identity: &Identity, peer: [u8; 32]) -> Result<Self, Error> {
        identity.validate_peer(&peer)?;
        let local = Identity {
            secret: Zeroizing::new(*identity.secret),
            public: identity.public,
        };
        Ok(Self {
            identity: local,
            peer,
            pending: VecDeque::with_capacity(MAX_PENDING),
            confirmed: None,
        })
    }
    pub fn accept(&mut self, wire: &[u8]) -> Result<Vec<u8>, Error> {
        if wire_kind(wire)? != WireKind::ClientHello {
            return Err(Error::InvalidPacket);
        }
        self.pending
            .retain(|p| p.created.elapsed() < HANDSHAKE_LIFETIME);
        if let Some(p) = self
            .confirmed
            .as_ref()
            .filter(|p| p.hello.as_slice() == wire)
        {
            return Ok(p.reply.to_vec());
        }
        if let Some(p) = self.pending.iter().find(|p| p.hello.as_slice() == wire) {
            return Ok(p.reply.to_vec());
        }
        let mut h = self
            .identity
            .handshake(&self.peer)?
            .build_responder()
            .map_err(|_| Error::Crypto)?;
        read_hello(&mut h, wire, WireKind::ClientHello)?;
        let reply = hello(&mut h, SERVER_HELLO)?;
        let noise = h
            .into_stateless_transport_mode()
            .map_err(|_| Error::Crypto)?;
        // An unauthenticated datagram cannot evict an outstanding candidate.
        if self.pending.len() == MAX_PENDING {
            self.pending.pop_front();
        }
        self.pending.push_back(Pending {
            hello: wire.try_into().map_err(|_| Error::InvalidPacket)?,
            reply,
            noise,
            created: Instant::now(),
        });
        Ok(reply.to_vec())
    }
    /// Only Some is a commit. Duplicate FINISH returns None; retain the
    /// existing session and its counters. No pending request survives a commit.
    pub fn confirm(&mut self, wire: &[u8]) -> Result<Option<Session>, Error> {
        if wire_kind(wire)? != WireKind::Finish {
            return Err(Error::InvalidPacket);
        }
        if self
            .confirmed
            .as_ref()
            .is_some_and(|p| p.finish.as_slice() == wire)
        {
            return Ok(None);
        }
        self.pending
            .retain(|p| p.created.elapsed() < HANDSHAKE_LIFETIME);
        let mut plain = [0; CONFIRMATION.len() + TAG_LEN];
        let pos = self
            .pending
            .iter()
            .position(|p| {
                p.noise.read_message(0, &wire[4..], &mut plain) == Ok(CONFIRMATION.len())
                    && &plain[..CONFIRMATION.len()] == CONFIRMATION
            })
            .ok_or(Error::Authentication)?;
        let accepted = self.pending.remove(pos).ok_or(Error::Authentication)?;
        self.pending.clear();
        self.confirmed = Some(Confirmed {
            hello: accepted.hello,
            reply: accepted.reply,
            finish: wire.try_into().map_err(|_| Error::InvalidPacket)?,
        });
        Ok(Some(Session::new(accepted.noise)))
    }
}

// An unaligned interval of 65,536 record numbers can span 1,025 blocks.
// The extra entry gives both partial boundary blocks distinct slots.
const BLOCK_WIDTH: u32 = u64::BITS;
const REPLAY_BLOCKS: usize = REPLAY_WINDOW.div_ceil(BLOCK_WIDTH as usize) + 1;

#[derive(Clone, Copy, Default)]
struct ReplayBlock {
    tag: u32,
    seen: u64,
}

struct Replay {
    largest: u32,
    blocks: Box<[ReplayBlock; REPLAY_BLOCKS]>,
}
impl Replay {
    fn new() -> Self {
        Self {
            largest: 0,
            blocks: Box::new([ReplayBlock::default(); REPLAY_BLOCKS]),
        }
    }
    fn permits(&self, n: u32) -> bool {
        if n == 0 || self.largest.saturating_sub(n) >= REPLAY_WINDOW as u32 {
            return false;
        }
        let tag = n / BLOCK_WIDTH;
        let block = &self.blocks[tag as usize % REPLAY_BLOCKS];
        block.tag != tag || block.seen & (1_u64 << (n % BLOCK_WIDTH)) == 0
    }
    // Only called after successful authentication and application of the session limits.
    // New tags retire a single slot even when a peer jumps many entire windows.
    fn commit(&mut self, n: u32) {
        let tag = n / BLOCK_WIDTH;
        let block = &mut self.blocks[tag as usize % REPLAY_BLOCKS];
        let bit = 1_u64 << (n % BLOCK_WIDTH);
        if block.tag == tag {
            block.seen |= bit;
        } else {
            *block = ReplayBlock { tag, seen: bit };
        }
        self.largest = self.largest.max(n);
    }
}

pub struct Session {
    noise: StatelessTransportState,
    next: u32,
    tx_bytes: u64,
    rx_bytes: u64,
    received: Replay,
}
impl Session {
    fn new(noise: StatelessTransportState) -> Self {
        Self {
            noise,
            next: 1,
            tx_bytes: 0,
            rx_bytes: 0,
            received: Replay::new(),
        }
    }
    /// Classify the clear sequence number of an already rejected record for
    /// diagnostics. Records below the replay window are rejected before AEAD.
    pub fn outside_receive_window(&self, seq: u32) -> bool {
        self.received.largest.saturating_sub(seq) >= REPLAY_WINDOW as u32
    }
    pub fn latest_sealed(&self) -> u32 {
        self.next.saturating_sub(1)
    }
    pub fn largest_received(&self) -> u32 {
        self.received.largest
    }
    /// Commit an earlier record reconstructed from authenticated parity and
    /// authenticated data in this session. The caller must validate the FEC
    /// proof, binding and recovered inner packet before calling this method.
    /// Only the last FEC_HISTORY records are eligible for synthetic recovery.
    /// An unobserved future number can never advance the replay window here.
    pub fn claim_recovered(&mut self, seq: u32, len: usize) -> Result<(), Error> {
        if seq >= self.received.largest
            || self.received.largest - seq >= FEC_HISTORY as u32
            || !self.received.permits(seq)
        {
            return Err(Error::Replay);
        }
        if !(1..=MAX_PLAINTEXT).contains(&len) {
            return Err(Error::InvalidPacket);
        }
        if self.rx_bytes + len as u64 > BYTE_LIMIT {
            return Err(Error::RekeyRequired);
        }
        self.rx_bytes += len as u64;
        self.received.commit(seq);
        Ok(())
    }

    /// Proactive rotation with headroom. Complete a fresh KK exchange; never
    /// reset a counter or restore this transport state from persistent storage.
    pub fn needs_rekey(&self) -> bool {
        self.next > RECORD_LIMIT - RECORD_LIMIT / 8
            || self.received.largest >= RECORD_LIMIT - RECORD_LIMIT / 8
            || self.tx_bytes >= BYTE_LIMIT - BYTE_LIMIT / 8
            || self.rx_bytes >= BYTE_LIMIT - BYTE_LIMIT / 8
    }
    pub fn seal(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::InvalidPacket);
        }
        if out.len() < plaintext.len() + DATA_OVERHEAD {
            return Err(Error::OutputTooSmall);
        }
        if self.next > RECORD_LIMIT || self.tx_bytes + plaintext.len() as u64 > BYTE_LIMIT {
            return Err(Error::RekeyRequired);
        }
        let seq = self.next;
        // Consume the nonce before calling the provider, including error paths.
        self.next += 1;
        self.tx_bytes += plaintext.len() as u64;
        out[..4].copy_from_slice(&seq.to_be_bytes());
        let n = self
            .noise
            .write_message(u64::from(seq), plaintext, &mut out[4..])
            .map_err(|_| Error::Crypto)?;
        Ok(4 + n)
    }
    /// Supply plaintext length + TAG_LEN bytes. snow/ring then opens in the
    /// caller's reusable buffer; only the first returned n bytes are plaintext.
    pub fn open(&mut self, wire: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.open_checked(wire, out, |_| true)
    }

    /// A nested data record is eligible only after its authenticated payload
    /// passes the caller's type and access checks. A rejected record must not
    /// consume its original number or advance key-usage accounting.
    pub fn open_checked(
        &mut self,
        wire: &[u8],
        out: &mut [u8],
        accepts: impl FnOnce(&[u8]) -> bool,
    ) -> Result<usize, Error> {
        let (seq, n) = self.authorized(wire, out, accepts)?;
        self.commit_receive(seq, n);
        Ok(n)
    }

    /// Authenticate and authorize the record and check key usage before
    /// making exactly one offer to the packet sink. Definite failure leaves
    /// its nonce available to the original; ambiguous ownership retires it.
    pub fn open_for_delivery(
        &mut self,
        wire: &[u8],
        out: &mut [u8],
        accepts: impl FnOnce(&[u8]) -> bool,
        submit: impl FnOnce(&[u8]) -> Delivery,
    ) -> Result<Delivery<usize>, Error> {
        let (seq, n) = self.authorized(wire, out, accepts)?;
        match submit(&out[..n]) {
            Delivery::Complete(()) => {
                self.commit_receive(seq, n);
                Ok(Delivery::Complete(n))
            }
            Delivery::NotAccepted => {
                out[..wire.len() - 4].fill(0);
                Ok(Delivery::NotAccepted)
            }
            Delivery::Ambiguous => {
                self.commit_receive(seq, n);
                out[..wire.len() - 4].fill(0);
                Ok(Delivery::Ambiguous)
            }
        }
    }

    fn authorized(
        &mut self,
        wire: &[u8],
        out: &mut [u8],
        accepts: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(u32, usize), Error> {
        if wire_kind(wire)? != WireKind::Data {
            return Err(Error::InvalidPacket);
        }
        let seq = number(wire)?;
        if !self.received.permits(seq) {
            return Err(Error::Replay);
        }
        let body = &wire[4..];
        if out.len() < body.len() {
            return Err(Error::OutputTooSmall);
        }
        let target = &mut out[..body.len()];
        let n = match self.noise.read_message(u64::from(seq), body, target) {
            Ok(n) => n,
            Err(_) => {
                target.fill(0);
                return Err(Error::Authentication);
            }
        };
        if !accepts(&target[..n]) {
            target.fill(0);
            return Err(Error::InvalidPacket);
        }
        if self.rx_bytes + n as u64 > BYTE_LIMIT {
            target.fill(0);
            return Err(Error::RekeyRequired);
        }
        Ok((seq, n))
    }

    fn commit_receive(&mut self, seq: u32, n: usize) {
        self.received.commit(seq);
        self.rx_bytes += n as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identities() -> (Identity, Identity) {
        (
            Identity::from_secret([3; 32]).unwrap(),
            Identity::from_secret([5; 32]).unwrap(),
        )
    }
    fn establish(client: &Identity, server: &Identity) -> (Session, Session) {
        let (mut c, h) = ClientHandshake::start(client, server.public_key()).unwrap();
        let mut s = ServerHandshake::new(server, client.public_key()).unwrap();
        let reply = s.accept(&h).unwrap();
        let (initiator, f) = c.finish(&reply).unwrap();
        (initiator, s.confirm(&f).unwrap().unwrap())
    }
    fn data(s: &mut Session, p: &[u8]) -> Vec<u8> {
        let mut wire = vec![0; p.len() + DATA_OVERHEAD];
        let n = s.seal(p, &mut wire).unwrap();
        assert_eq!(n, wire.len());
        wire
    }
    fn read(s: &mut Session, wire: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0; wire.len() - 4];
        let n = s.open(wire, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    #[test]
    fn duplicate_and_reordered_datagrams_use_one_session_on_both_paths() {
        let (a, b) = identities();
        let (mut c, mut s) = establish(&a, &b);
        let first = data(&mut c, b"path A");
        let second = data(&mut c, b"path B");
        assert_eq!(number(&first), Ok(1));
        assert_eq!(number(&second), Ok(2));
        assert_eq!(read(&mut s, &second).unwrap(), b"path B");
        assert_eq!(read(&mut s, &first).unwrap(), b"path A");
        assert_eq!(read(&mut s, &second), Err(Error::Replay));
        let reverse = data(&mut s, b"reply");
        assert_eq!(number(&reverse), Ok(1));
        assert_eq!(read(&mut c, &reverse).unwrap(), b"reply");
        assert_eq!(read(&mut c, &second), Err(Error::Authentication));
    }

    #[test]
    fn recovery_claim_is_once_and_only_for_an_existing_gap() {
        let (a, b) = identities();
        let (mut sender, mut receiver) = establish(&a, &b);
        let delayed = data(&mut sender, b"delayed");
        let later = data(&mut sender, b"observed");
        assert_eq!(receiver.claim_recovered(1, 7), Err(Error::Replay));
        read(&mut receiver, &later).unwrap();
        assert_eq!(receiver.largest_received(), 2);
        assert_eq!(receiver.claim_recovered(1, 0), Err(Error::InvalidPacket));
        receiver.claim_recovered(1, 7).unwrap();
        assert_eq!(receiver.claim_recovered(1, 7), Err(Error::Replay));
        assert_eq!(read(&mut receiver, &delayed), Err(Error::Replay));
        assert_eq!(receiver.claim_recovered(2, 1), Err(Error::Replay));
        assert_eq!(receiver.claim_recovered(100, 1), Err(Error::Replay));
        assert_eq!(receiver.largest_received(), 2);
    }

    #[test]
    fn unauthenticated_number_and_ciphertext_cannot_advance_or_consume_window() {
        let (a, b) = identities();
        let (mut c, mut s) = establish(&a, &b);
        let a = data(&mut c, b"first");
        let b = data(&mut c, b"next");
        let mut forged = b.clone();
        forged[..4].copy_from_slice(&RECORD_LIMIT.to_be_bytes());
        let mut out = [0x55; 64];
        assert_eq!(s.open(&forged, &mut out), Err(Error::Authentication));
        assert!(out[..forged.len() - 4].iter().all(|b| *b == 0));
        assert!(!s.needs_rekey());
        let mut bad = b.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(read(&mut s, &bad), Err(Error::Authentication));
        assert_eq!(read(&mut s, &b).unwrap(), b"next");
        assert_eq!(read(&mut s, &a).unwrap(), b"first");
    }

    #[test]
    fn replay_window_retains_exact_boundary_and_never_revives_an_old_number() {
        let mut w = Replay::new();
        w.commit(1);
        w.commit(REPLAY_WINDOW as u32);
        assert!(!w.permits(1));
        assert!(w.permits(2));
        w.commit(REPLAY_WINDOW as u32 + 2);
        assert!(!w.permits(1));
        assert!(!w.permits(2));
        assert!(w.permits(3));
        w.commit(3);
        assert!(!w.permits(3));
        w.commit(600_000);
        assert!(!w.permits(3));
        assert!(w.permits(599_999));
    }

    #[test]
    fn same_packet_domains_have_exact_overhead_and_buffer_failure_does_not_consume_nonce() {
        let (a, b) = identities();
        let (mut c, mut s) = establish(&a, &b);
        assert_eq!(c.seal(&[], &mut [0; 100]), Err(Error::InvalidPacket));
        assert_eq!(c.seal(&[1; 64], &mut [0; 64]), Err(Error::OutputTooSmall));
        let wire = data(&mut c, &[0x45; 1452]);
        assert_eq!(wire.len() + 20 + 8, 1500);
        assert_eq!(wire_kind(&wire), Ok(WireKind::Data));
        assert_eq!(number(&wire), Ok(1));
        assert_eq!(s.open(&wire, &mut [0; 1452]), Err(Error::OutputTooSmall));
        assert_eq!(read(&mut s, &wire).unwrap(), vec![0x45; 1452]);
        let jumbo = vec![0x5a; MAX_PLAINTEXT];
        let wire = data(&mut c, &jumbo);
        assert_eq!(wire.len(), MAX_WIRE);
        assert_eq!(read(&mut s, &wire).unwrap(), jumbo);
        assert_eq!(
            c.seal(&vec![0; MAX_PLAINTEXT + 1], &mut vec![0; MAX_WIRE + 1]),
            Err(Error::InvalidPacket)
        );
        assert_eq!(wire_kind(&[0; 32]), Err(Error::InvalidPacket));
    }

    #[test]
    fn wrong_peer_reflection_and_corrupt_replies_do_not_consume_a_valid_handshake() {
        let (a, b) = identities();
        let bad = Identity::from_secret([8; 32]).unwrap();
        assert!(ServerHandshake::new(&a, a.public_key()).is_err());
        assert!(ServerHandshake::new(&a, [0; 32]).is_err());
        let mut low_order = [0; 32];
        low_order[0] = 1;
        assert!(ServerHandshake::new(&a, low_order).is_err());
        let (mut c, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let mut wrong = ServerHandshake::new(&b, bad.public_key()).unwrap();
        assert!(matches!(wrong.accept(&hello), Err(Error::Authentication)));
        let mut srv = ServerHandshake::new(&b, a.public_key()).unwrap();
        let reply = srv.accept(&hello).unwrap();
        assert_eq!(srv.accept(&hello).unwrap(), reply);
        assert!(matches!(c.finish(&hello), Err(Error::InvalidPacket)));
        let mut malformed = reply.clone();
        *malformed.last_mut().unwrap() ^= 1;
        assert!(matches!(c.finish(&malformed), Err(Error::Authentication)));
        let (_, f) = c.finish(&reply).unwrap();
        assert!(matches!(c.finish(&reply), Err(Error::HandshakeComplete)));
        let mut fake = f.clone();
        *fake.last_mut().unwrap() ^= 1;
        assert!(matches!(srv.confirm(&fake), Err(Error::Authentication)));
        assert!(srv.confirm(&f).unwrap().is_some());
        assert!(srv.confirm(&f).unwrap().is_none());
    }

    #[test]
    fn delayed_confirm_cannot_displace_new_session_including_across_responder_restart() {
        let (a, b) = identities();
        let mut server = ServerHandshake::new(&b, a.public_key()).unwrap();
        let (mut old, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let (_, old_finish) = old.finish(&server.accept(&hello).unwrap()).unwrap();
        let (mut newer, h2) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let (mut client, new_finish) = newer.finish(&server.accept(&h2).unwrap()).unwrap();
        let mut live = server.confirm(&new_finish).unwrap().unwrap();
        assert!(matches!(
            server.confirm(&old_finish),
            Err(Error::Authentication)
        ));
        // Even an authenticated old init creates a fresh responder ephemeral.
        server.accept(&hello).unwrap();
        assert!(matches!(
            server.confirm(&old_finish),
            Err(Error::Authentication)
        ));
        assert!(server.confirm(&new_finish).unwrap().is_none());
        assert_eq!(
            read(&mut live, &data(&mut client, b"current")).unwrap(),
            b"current"
        );
        let mut reboot = ServerHandshake::new(&b, a.public_key()).unwrap();
        reboot.accept(&h2).unwrap();
        assert!(matches!(
            reboot.confirm(&new_finish),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn expired_and_unauthenticated_candidates_cannot_evict_a_live_proof() {
        let (a, b) = identities();
        let mut server = ServerHandshake::new(&b, a.public_key()).unwrap();
        let (mut client, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let reply = server.accept(&hello).unwrap();
        let (_, f) = client.finish(&reply).unwrap();
        for i in 1..=MAX_PENDING + 2 {
            let mut bad = hello.clone();
            bad[4] ^= i as u8;
            assert!(matches!(server.accept(&bad), Err(Error::Authentication)));
        }
        assert_eq!(server.pending.len(), 1);
        assert!(server.confirm(&f).unwrap().is_some());
        let (mut c, h) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let reply = server.accept(&h).unwrap();
        c.created = Instant::now() - HANDSHAKE_LIFETIME;
        assert!(matches!(c.finish(&reply), Err(Error::HandshakeExpired)));
        server.pending[0].created = Instant::now() - HANDSHAKE_LIFETIME;
        let again = server.accept(&h).unwrap();
        assert_ne!(reply, again);
        for _ in 0..MAX_PENDING + 1 {
            let (_, h) = ClientHandshake::start(&a, b.public_key()).unwrap();
            server.accept(&h).unwrap();
        }
        assert_eq!(server.pending.len(), MAX_PENDING);
    }

    #[test]
    fn near_key_limits_require_a_fresh_handshake_not_a_counter_reset() {
        let (a, b) = identities();
        let (mut c, mut s) = establish(&a, &b);
        c.next = RECORD_LIMIT;
        assert!(c.needs_rekey());
        let last = data(&mut c, b"last record");
        assert_eq!(number(&last), Ok(RECORD_LIMIT));
        assert_eq!(read(&mut s, &last).unwrap(), b"last record");
        assert!(s.needs_rekey());
        assert_eq!(c.seal(b"x", &mut [0; 32]), Err(Error::RekeyRequired));
        let (mut c, mut s) = establish(&a, &b);
        c.tx_bytes = BYTE_LIMIT - 1;
        assert!(c.needs_rekey());
        assert_eq!(c.seal(b"xx", &mut [0; 32]), Err(Error::RekeyRequired));
        let last = data(&mut c, b"x");
        s.rx_bytes = BYTE_LIMIT - 1;
        assert_eq!(read(&mut s, &last).unwrap(), b"x");
        assert_eq!(c.seal(b"x", &mut [0; 32]), Err(Error::RekeyRequired));
    }

    #[test]
    fn authenticated_receive_byte_limit_and_old_key_never_publish_plaintext() {
        let (a, b) = identities();
        let (mut sender, mut receiver) = establish(&a, &b);
        let wire = data(&mut sender, b"oversized for the remaining key budget");
        receiver.rx_bytes = BYTE_LIMIT - 1;
        let mut out = vec![0xa5; wire.len() - 4];
        assert_eq!(receiver.open(&wire, &mut out), Err(Error::RekeyRequired));
        assert!(out.iter().all(|v| *v == 0));
        assert_eq!(receiver.received.largest, 0);
        let (mut fresh, mut peer) = establish(&a, &b);
        assert_eq!(peer.open(&wire, &mut out), Err(Error::Authentication));
        assert_eq!(
            read(&mut peer, &data(&mut fresh, b"fresh key")).unwrap(),
            b"fresh key"
        );
    }

    #[test]
    fn unmodified_snow_peer_can_verify_the_noise_transcript_and_transport_payload() {
        let (a, b) = identities();
        let pin = a.public_key();
        let (mut client, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
        let mut plain_snow = Builder::new(SUITE.parse().unwrap())
            .prologue(PROLOGUE)
            .unwrap()
            .local_private_key(b.secret.as_ref())
            .unwrap()
            .remote_public_key(&pin)
            .unwrap()
            .build_responder()
            .unwrap();
        assert_eq!(plain_snow.read_message(&hello[4..], &mut []).unwrap(), 0);
        let mut reply = [0; HELLO_SIZE];
        reply[..4].copy_from_slice(&SERVER_HELLO.to_be_bytes());
        assert_eq!(
            plain_snow.write_message(&[], &mut reply[4..]).unwrap(),
            HELLO_SIZE - 4
        );
        let (mut session, finish) = client.finish(&reply).unwrap();
        let reference = plain_snow.into_stateless_transport_mode().unwrap();
        let mut p = [0u8; 100];
        let n = reference.read_message(0, &finish[4..], &mut p).unwrap();
        assert_eq!(&p[..n], CONFIRMATION);
        let wire = data(&mut session, b"one");
        let n = reference.read_message(1, &wire[4..], &mut p).unwrap();
        assert_eq!(&p[..n], b"one");
    }
    #[test]
    fn repair_sink_commits_only_complete_or_ambiguous_writes() {
        use Delivery::*;
        let (alice, bob) = identities();
        let (mut tx, mut rx) = establish(&alice, &bob);
        let mut out = [0; 256];
        let lost = data(&mut tx, b"late primary");
        let n = b"late primary".len();
        let calls = std::cell::Cell::new(0);
        let sink = |p: &[u8]| {
            assert_eq!(p, b"late primary");
            calls.set(calls.get() + 1);
            NotAccepted
        };
        assert_eq!(
            rx.open_for_delivery(&lost, &mut out, |_| true, sink),
            Ok(NotAccepted)
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(rx.rx_bytes, 0);
        assert_eq!(rx.largest_received(), 0);
        assert_eq!(&out[..lost.len() - 4], vec![0; lost.len() - 4]);
        assert_eq!(rx.open(&lost, &mut out), Ok(n));
        assert_eq!(&out[..n], b"late primary");
        assert_eq!(
            rx.open_for_delivery(&lost, &mut out, |_| true, |_| panic!("already accepted")),
            Err(Error::Replay)
        );

        let copy = data(&mut tx, b"delivered once");
        assert_eq!(
            rx.open_for_delivery(&copy, &mut out, |_| true, |_| Complete(())),
            Ok(Complete(14))
        );
        assert_eq!(rx.open(&copy, &mut out), Err(Error::Replay));
        assert_eq!(rx.rx_bytes, (n + 14) as u64);

        let unknown = data(&mut tx, b"short sink");
        assert_eq!(
            rx.open_for_delivery(&unknown, &mut out, |_| true, |_| Ambiguous),
            Ok(Ambiguous)
        );
        assert_eq!(rx.open(&unknown, &mut out), Err(Error::Replay));
        assert_eq!(rx.rx_bytes, (n + 14 + 10) as u64);
    }

    #[test]
    fn repair_sink_never_runs_on_auth_acl_key_limit_or_framing_failure() {
        let (alice, bob) = identities();
        let (mut tx, mut rx) = establish(&alice, &bob);
        let mut out = [0; 128];
        let good = data(&mut tx, b"wire tested");
        let mut corrupt = good.clone();
        corrupt[7] ^= 1;
        let forbidden = |_: &[u8]| -> Delivery { panic!("sink called without full authorization") };
        assert_eq!(
            rx.open_for_delivery(&corrupt, &mut out, |_| true, forbidden),
            Err(Error::Authentication)
        );
        assert_eq!(
            rx.open_for_delivery(&good, &mut out, |_| false, forbidden),
            Err(Error::InvalidPacket)
        );
        assert_eq!(
            rx.open_for_delivery(&good[..DATA_OVERHEAD], &mut out, |_| true, forbidden),
            Err(Error::InvalidPacket)
        );
        assert_eq!(
            rx.open_for_delivery(&good, &mut out[..1], |_| true, forbidden),
            Err(Error::OutputTooSmall)
        );
        assert_eq!(rx.largest_received(), 0);
        assert_eq!(rx.rx_bytes, 0);
        rx.rx_bytes = BYTE_LIMIT - 1;
        assert_eq!(
            rx.open_for_delivery(&good, &mut out, |_| true, forbidden),
            Err(Error::RekeyRequired)
        );
        assert_eq!(rx.rx_bytes, BYTE_LIMIT - 1);
        assert_eq!(rx.largest_received(), 0);
    }
}

#[cfg(test)]
mod replay_tests;
