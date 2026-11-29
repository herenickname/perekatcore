use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Candidate {
    addr: SocketAddr,
    token: [u8; 16],
    created: Instant,
    last_sent: Instant,
}

/// Per-socket return-routability proof for a server behind a public UDP port.
/// Fixed peer addresses never participate in discovery. An authenticated IP
/// record from a new tuple cannot itself select a return address.
pub struct Binding {
    configured: Option<SocketAddr>,
    learned: Option<SocketAddr>,
    candidate: Option<Candidate>,
    window: Instant,
    attempts: u8,
}
impl Binding {
    pub fn new(configured: Option<SocketAddr>, now: Instant) -> Self {
        Self {
            configured,
            learned: None,
            candidate: None,
            window: now,
            attempts: 0,
        }
    }
    pub fn remote(&self) -> Option<SocketAddr> {
        self.configured.or(self.learned)
    }
    pub fn clear_session(&mut self) {
        self.learned = None;
        self.candidate = None;
    }
    pub fn may_receive(&mut self, addr: SocketAddr, now: Instant) -> bool {
        if self.remote() == Some(addr) {
            return true;
        }
        if self.configured.is_some()
            || addr.port() == 0
            || addr.ip().is_unspecified()
            || addr.ip().is_multicast()
        {
            return false;
        }
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.attempts = 0;
        }
        if self.attempts >= 32 {
            return false;
        }
        self.attempts += 1;
        true
    }
    pub fn challenge(&mut self, addr: SocketAddr, now: Instant) -> Option<[u8; 16]> {
        if self.configured.is_some() || self.learned == Some(addr) {
            return None;
        }
        if let Some(c) = &mut self.candidate {
            if now.duration_since(c.created) < Duration::from_secs(2) {
                if c.addr != addr || now.duration_since(c.last_sent) < Duration::from_millis(150) {
                    return None;
                }
                c.last_sent = now;
                return Some(c.token);
            }
        }
        let mut token = [0; 16];
        getrandom::getrandom(&mut token).ok()?;
        self.candidate = Some(Candidate {
            addr,
            token,
            created: now,
            last_sent: now,
        });
        Some(token)
    }
    pub fn confirm(&mut self, addr: SocketAddr, token: &[u8], now: Instant) -> bool {
        let Some(c) = self.candidate else {
            return false;
        };
        if self.configured.is_some()
            || addr != c.addr
            || now.duration_since(c.created) >= Duration::from_secs(2)
            || c.token.as_slice() != token
        {
            return false;
        }
        self.learned = Some(addr);
        self.candidate = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tuple_and_session_are_part_of_return_proof() {
        let now = Instant::now();
        let a = "127.0.0.1:4000".parse().unwrap();
        let b = "127.0.0.1:4001".parse().unwrap();
        let mut path = Binding::new(None, now);
        let token = path.challenge(a, now).unwrap();
        assert!(!path.confirm(b, &token, now));
        assert_eq!(path.remote(), None);
        assert!(path.confirm(a, &token, now));
        assert_eq!(path.remote(), Some(a));
        let other = path.challenge(b, now).unwrap();
        assert_eq!(path.remote(), Some(a));
        path.clear_session();
        assert!(!path.confirm(b, &other, now));
        assert_eq!(path.remote(), None);
        let mut fixed = Binding::new(Some(a), now);
        assert!(fixed.challenge(b, now).is_none());
        assert!(!fixed.may_receive(b, now));
    }
}
