//! In-process bounded frame rings with wake coalescing and buffer recycling.
//! Replaces loopback UDP sockets between the daemon event loop and async/sync workers.
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub const DEFAULT_RING_CAPACITY: usize = 1024;
pub const DEFAULT_MAX_BYTES: usize = 4 * 1024 * 1024;
const POOL_LIMIT: usize = 512;

/// Coalesced wake target signaled when an empty queue receives data or
/// when a near-full queue drains below high-water mark.
pub trait WakerSignal: Send + Sync {
    fn wake(&self);
}

/// Nonblocking kernel event notification descriptor usable in poll(2) / epoll(7).
pub struct EventFd {
    fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    write_fd: OwnedFd,
}

impl EventFd {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd: unsafe { OwnedFd::from_raw_fd(raw) },
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut fds = [-1 as libc::c_int; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            for &fd in &fds {
                unsafe {
                    let flags = libc::fcntl(fd, libc::F_GETFL);
                    if flags >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                    }
                    let cflags = libc::fcntl(fd, libc::F_GETFD);
                    if cflags >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFD, cflags | libc::FD_CLOEXEC);
                    }
                }
            }
            Ok(Self {
                fd: unsafe { OwnedFd::from_raw_fd(fds[0]) },
                write_fd: unsafe { OwnedFd::from_raw_fd(fds[1]) },
            })
        }
    }

    #[inline]
    pub fn signal(&self) {
        #[cfg(target_os = "linux")]
        {
            let v: u64 = 1;
            let _ = unsafe { libc::write(self.fd.as_raw_fd(), (&v as *const u64).cast(), 8) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let v: u8 = 1;
            let _ = unsafe { libc::write(self.write_fd.as_raw_fd(), (&v as *const u8).cast(), 1) };
        }
    }

    #[inline]
    pub fn drain(&self) {
        #[cfg(target_os = "linux")]
        {
            let mut v: u64 = 0;
            loop {
                let n = unsafe { libc::read(self.fd.as_raw_fd(), (&mut v as *mut u64).cast(), 8) };
                if n <= 0 {
                    break;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut buf = [0u8; 64];
            loop {
                let n =
                    unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
            }
        }
    }
}

impl AsFd for EventFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for EventFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl WakerSignal for EventFd {
    fn wake(&self) {
        self.signal();
    }
}

pub struct RingFrame {
    pub generation: u64,
    pub data: Vec<u8>,
}

struct QueueInner {
    frames: VecDeque<RingFrame>,
    pool: Vec<Vec<u8>>,
    bytes: usize,
    max_frames: usize,
    max_bytes: usize,
    wake_sent: bool,
    closed: bool,
}

impl QueueInner {
    fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            frames: VecDeque::with_capacity(max_frames.min(1024)),
            pool: Vec::with_capacity(POOL_LIMIT),
            bytes: 0,
            max_frames,
            max_bytes,
            wake_sent: false,
            closed: false,
        }
    }

    fn take_buf(&mut self, len: usize) -> Vec<u8> {
        let mut buf = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(len.max(2048)));
        buf.clear();
        if buf.capacity() < len {
            buf.reserve(len - buf.capacity());
        }
        buf
    }

    fn recycle_buf(&mut self, mut buf: Vec<u8>) {
        if self.pool.len() < POOL_LIMIT && buf.capacity() <= 8192 {
            buf.clear();
            self.pool.push(buf);
        }
    }
}

struct HalfRing {
    state: Mutex<QueueInner>,
    depth: AtomicUsize,
    bytes: AtomicUsize,
    dropped_backpressure: AtomicU64,
    dropped_generation: AtomicU64,
    rx_wake: Arc<dyn WakerSignal>,
    rx_fd: Option<Arc<EventFd>>,
    tx_space_wake: Mutex<Option<Arc<dyn WakerSignal>>>,
}

impl HalfRing {
    fn new(
        max_frames: usize,
        max_bytes: usize,
        rx_wake: Arc<dyn WakerSignal>,
        rx_fd: Option<Arc<EventFd>>,
    ) -> Self {
        Self {
            state: Mutex::new(QueueInner::new(max_frames, max_bytes)),
            depth: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            dropped_backpressure: AtomicU64::new(0),
            dropped_generation: AtomicU64::new(0),
            rx_wake,
            rx_fd,
            tx_space_wake: Mutex::new(None),
        }
    }

    fn push(&self, generation: u64, data: &[u8]) -> io::Result<()> {
        let need_wake;
        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "ring closed"));
            }
            if inner.frames.len() >= inner.max_frames
                || (inner.bytes + data.len() > inner.max_bytes && !inner.frames.is_empty())
            {
                self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let mut buf = inner.take_buf(data.len());
            buf.extend_from_slice(data);
            inner.bytes += buf.len();
            inner.frames.push_back(RingFrame {
                generation,
                data: buf,
            });
            self.depth.store(inner.frames.len(), Ordering::Release);
            self.bytes.store(inner.bytes, Ordering::Release);
            need_wake = !inner.wake_sent;
            if need_wake {
                inner.wake_sent = true;
            }
        }
        if need_wake {
            self.rx_wake.wake();
        }
        Ok(())
    }

    fn push_owned(&self, frame: RingFrame) -> Result<(), RingFrame> {
        let need_wake;
        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed
                || inner.frames.len() >= inner.max_frames
                || (inner.bytes + frame.data.len() > inner.max_bytes && !inner.frames.is_empty())
            {
                self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
                return Err(frame);
            }
            inner.bytes += frame.data.len();
            inner.frames.push_back(frame);
            self.depth.store(inner.frames.len(), Ordering::Release);
            self.bytes.store(inner.bytes, Ordering::Release);
            need_wake = !inner.wake_sent;
            if need_wake {
                inner.wake_sent = true;
            }
        }
        if need_wake {
            self.rx_wake.wake();
        }
        Ok(())
    }

    fn pop_batch(&self, out: &mut Vec<RingFrame>, limit: usize) -> usize {
        let was_high;
        let drained;
        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            was_high = inner.frames.len() >= inner.max_frames.saturating_mul(3) / 4
                || inner.bytes >= inner.max_bytes.saturating_mul(3) / 4;
            let count = limit.min(inner.frames.len());
            for _ in 0..count {
                if let Some(frame) = inner.frames.pop_front() {
                    inner.bytes -= frame.data.len();
                    out.push(frame);
                }
            }
            drained = count;
            if inner.frames.is_empty() {
                if let Some(fd) = &self.rx_fd {
                    fd.drain();
                }
                inner.wake_sent = false;
            } else {
                inner.wake_sent = true;
            }
            self.depth.store(inner.frames.len(), Ordering::Release);
            self.bytes.store(inner.bytes, Ordering::Release);
        }
        if drained > 0 && was_high {
            if let Some(w) = self
                .tx_space_wake
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                w.wake();
            }
        }
        drained
    }

    fn recycle(&self, mut buf: Vec<u8>) {
        buf.clear();
        if let Ok(mut inner) = self.state.lock() {
            inner.recycle_buf(buf);
        }
    }

    fn drain_discard(&self, keep_generation: Option<u64>) -> usize {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut dropped = 0usize;
        if let Some(keep) = keep_generation {
            let mut keep_frames = VecDeque::new();
            let mut keep_bytes = 0usize;
            while let Some(f) = inner.frames.pop_front() {
                if f.generation == keep {
                    keep_bytes += f.data.len();
                    keep_frames.push_back(f);
                } else {
                    dropped += 1;
                    inner.recycle_buf(f.data);
                }
            }
            inner.frames = keep_frames;
            inner.bytes = keep_bytes;
        } else {
            while let Some(f) = inner.frames.pop_front() {
                dropped += 1;
                inner.recycle_buf(f.data);
            }
            inner.bytes = 0;
        }
        if dropped > 0 {
            self.dropped_generation
                .fetch_add(dropped as u64, Ordering::Relaxed);
        }
        if inner.frames.is_empty() {
            if let Some(fd) = &self.rx_fd {
                fd.drain();
            }
            inner.wake_sent = false;
        }
        self.depth.store(inner.frames.len(), Ordering::Release);
        self.bytes.store(inner.bytes, Ordering::Release);
        dropped
    }

    fn close(&self) {
        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            inner.closed = true;
        }
        self.rx_wake.wake();
        if let Some(w) = self
            .tx_space_wake
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            w.wake();
        }
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }
}

/// Engine-facing endpoint polled with wait_readable() on its EventFd.
#[derive(Clone)]
pub struct RingEndpoint {
    tx: Arc<HalfRing>,
    rx: Arc<HalfRing>,
    rx_fd: Arc<EventFd>,
}

/// Worker-facing endpoint supporting both synchronous EventFd polling and custom WakerSignals.
#[derive(Clone)]
pub struct PeerRingEndpoint {
    tx: Arc<HalfRing>,
    rx: Arc<HalfRing>,
    rx_fd: Option<Arc<EventFd>>,
}

pub struct RingBridge;

impl RingBridge {
    /// Build a bidirectional bridge where the Engine side owns an EventFd and the peer
    /// side uses `peer_rx_wake` (or another EventFd via `new_eventfd_pair()`).
    pub fn new(
        max_frames: usize,
        max_bytes: usize,
        peer_rx_wake: Arc<dyn WakerSignal>,
    ) -> io::Result<(RingEndpoint, PeerRingEndpoint)> {
        let engine_rx_fd = Arc::new(EventFd::new()?);
        let to_peer = Arc::new(HalfRing::new(max_frames, max_bytes, peer_rx_wake, None));
        let to_engine = Arc::new(HalfRing::new(
            max_frames,
            max_bytes,
            engine_rx_fd.clone() as Arc<dyn WakerSignal>,
            Some(engine_rx_fd.clone()),
        ));
        Ok((
            RingEndpoint {
                tx: to_peer.clone(),
                rx: to_engine.clone(),
                rx_fd: engine_rx_fd,
            },
            PeerRingEndpoint {
                tx: to_engine,
                rx: to_peer,
                rx_fd: None,
            },
        ))
    }

    pub fn new_eventfd_pair(
        max_frames: usize,
        max_bytes: usize,
    ) -> io::Result<(RingEndpoint, PeerRingEndpoint)> {
        let peer_rx_fd = Arc::new(EventFd::new()?);
        let engine_rx_fd = Arc::new(EventFd::new()?);
        let to_peer = Arc::new(HalfRing::new(
            max_frames,
            max_bytes,
            peer_rx_fd.clone() as Arc<dyn WakerSignal>,
            Some(peer_rx_fd.clone()),
        ));
        let to_engine = Arc::new(HalfRing::new(
            max_frames,
            max_bytes,
            engine_rx_fd.clone() as Arc<dyn WakerSignal>,
            Some(engine_rx_fd.clone()),
        ));
        Ok((
            RingEndpoint {
                tx: to_peer.clone(),
                rx: to_engine.clone(),
                rx_fd: engine_rx_fd,
            },
            PeerRingEndpoint {
                tx: to_engine,
                rx: to_peer,
                rx_fd: Some(peer_rx_fd),
            },
        ))
    }

    /// Build a pooled bridge: `count` independent TX queues (each with its own EventFd)
    /// feeding into one shared RX queue (single EventFd) on the Engine side.
    pub fn new_pooled_eventfd(
        count: usize,
        max_frames: usize,
        max_bytes: usize,
    ) -> io::Result<(Vec<RingEndpoint>, Vec<PeerRingEndpoint>)> {
        let count = count.max(1);
        let engine_rx_fd = Arc::new(EventFd::new()?);
        let to_engine = Arc::new(HalfRing::new(
            max_frames * count.min(4),
            max_bytes * count.min(4),
            engine_rx_fd.clone() as Arc<dyn WakerSignal>,
            Some(engine_rx_fd.clone()),
        ));
        let mut engine_eps = Vec::with_capacity(count);
        let mut peer_eps = Vec::with_capacity(count);
        for _ in 0..count {
            let peer_rx_fd = Arc::new(EventFd::new()?);
            let to_peer = Arc::new(HalfRing::new(
                max_frames,
                max_bytes,
                peer_rx_fd.clone() as Arc<dyn WakerSignal>,
                Some(peer_rx_fd.clone()),
            ));
            engine_eps.push(RingEndpoint {
                tx: to_peer.clone(),
                rx: to_engine.clone(),
                rx_fd: engine_rx_fd.clone(),
            });
            peer_eps.push(PeerRingEndpoint {
                tx: to_engine.clone(),
                rx: to_peer,
                rx_fd: Some(peer_rx_fd),
            });
        }
        Ok((engine_eps, peer_eps))
    }
}

impl RingEndpoint {
    #[inline]
    pub fn send(&self, generation: u64, data: &[u8]) -> io::Result<()> {
        self.tx.push(generation, data)
    }

    #[inline]
    pub fn send_owned(&self, frame: RingFrame) -> Result<(), RingFrame> {
        self.tx.push_owned(frame)
    }

    #[inline]
    pub fn pop_batch(&self, out: &mut Vec<RingFrame>, limit: usize) -> usize {
        self.rx.pop_batch(out, limit)
    }

    #[inline]
    pub fn recycle(&self, buf: Vec<u8>) {
        self.rx.recycle(buf);
    }

    #[inline]
    pub fn tx_depth(&self) -> usize {
        self.tx.depth.load(Ordering::Acquire)
    }

    #[inline]
    pub fn tx_bytes(&self) -> usize {
        self.tx.bytes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn rx_depth(&self) -> usize {
        self.rx.depth.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.tx.close();
        self.rx.close();
    }
}

impl AsFd for RingEndpoint {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.rx_fd.as_fd()
    }
}

impl AsRawFd for RingEndpoint {
    fn as_raw_fd(&self) -> RawFd {
        self.rx_fd.as_raw_fd()
    }
}

impl PeerRingEndpoint {
    /// Wake the engine after a transport state change even if there is no
    /// payload yet. The normal empty pop drains the eventfd notification.
    pub fn notify_engine(&self) {
        self.tx.rx_wake.wake();
    }

    #[inline]
    pub fn send(&self, generation: u64, data: &[u8]) -> io::Result<()> {
        self.tx.push(generation, data)
    }

    #[inline]
    pub fn send_owned(&self, frame: RingFrame) -> Result<(), RingFrame> {
        self.tx.push_owned(frame)
    }

    #[inline]
    pub fn pop_batch(&self, out: &mut Vec<RingFrame>, limit: usize) -> usize {
        self.rx.pop_batch(out, limit)
    }

    #[inline]
    pub fn recycle(&self, buf: Vec<u8>) {
        self.rx.recycle(buf);
    }

    pub fn set_rx_space_wake(&self, wake: Arc<dyn WakerSignal>) {
        *self
            .rx
            .tx_space_wake
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(wake);
    }

    pub fn discard_except_generation(&self, generation: Option<u64>) -> usize {
        self.rx.drain_discard(generation)
    }

    #[inline]
    pub fn rx_depth(&self) -> usize {
        self.rx.depth.load(Ordering::Acquire)
    }

    #[inline]
    pub fn rx_fd(&self) -> Option<RawFd> {
        self.rx_fd.as_ref().map(|f| f.as_raw_fd())
    }

    pub fn close(&self) {
        self.tx.close();
        self.rx.close();
    }

    pub fn is_closed(&self) -> bool {
        self.rx.is_closed() && self.tx.is_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait_readable;
    use std::time::Duration;

    #[test]
    fn carrier_wakeup_is_drained_even_without_payload() {
        let (eng, peer) = RingBridge::new_eventfd_pair(4, 1024).unwrap();
        let mut ready = [false];
        let mut out = Vec::new();
        peer.notify_engine();
        wait_readable(&[eng.as_fd()], &mut ready, Duration::ZERO).unwrap();
        assert!(ready[0]);
        assert_eq!(eng.pop_batch(&mut out, 4), 0);
        wait_readable(&[eng.as_fd()], &mut ready, Duration::ZERO).unwrap();
        assert!(!ready[0]);
        peer.send(3, b"record").unwrap();
        wait_readable(&[eng.as_fd()], &mut ready, Duration::ZERO).unwrap();
        assert!(ready[0]);
        assert_eq!(eng.pop_batch(&mut out, 4), 1);
        assert_eq!(out[0].data, b"record");
    }

    #[test]
    fn roundtrip_batch_recycle_and_backpressure() {
        let (eng, peer) = RingBridge::new_eventfd_pair(4, 1024).unwrap();
        assert_eq!(eng.tx_depth(), 0);
        for i in 0..4u8 {
            eng.send(7, &[i; 64]).unwrap();
        }
        assert_eq!(eng.tx_depth(), 4);
        assert_eq!(
            eng.send(7, &[9; 64]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let mut batch = Vec::new();
        assert_eq!(peer.pop_batch(&mut batch, 8), 4);
        for (i, frame) in batch.drain(..).enumerate() {
            assert_eq!(frame.generation, 7);
            assert_eq!(frame.data, vec![i as u8; 64]);
            peer.recycle(frame.data);
        }
        assert_eq!(eng.tx_depth(), 0);

        peer.send(9, b"pong").unwrap();
        let mut eng_rx = Vec::new();
        assert_eq!(eng.pop_batch(&mut eng_rx, 8), 1);
        assert_eq!(eng_rx[0].generation, 9);
        assert_eq!(eng_rx[0].data, b"pong");
        eng.recycle(eng_rx.pop().unwrap().data);
    }

    #[test]
    fn generation_discard_filters_stale_frames() {
        let (eng, peer) = RingBridge::new_eventfd_pair(16, 4096).unwrap();
        eng.send(1, b"old-1").unwrap();
        eng.send(1, b"old-2").unwrap();
        eng.send(2, b"new-1").unwrap();
        assert_eq!(peer.discard_except_generation(Some(2)), 2);
        let mut out = Vec::new();
        assert_eq!(peer.pop_batch(&mut out, 8), 1);
        assert_eq!(out[0].data, b"new-1");
    }

    #[test]
    fn partial_pop_leaves_eventfd_readable_until_empty() {
        let (eng, peer) = RingBridge::new_eventfd_pair(16, 4096).unwrap();
        for i in 0..4u8 {
            peer.send(1, &[i; 32]).unwrap();
        }
        let mut ready = [false];
        wait_readable(&[eng.as_fd()], &mut ready, Duration::ZERO).unwrap();
        assert!(ready[0]);

        let mut out = Vec::new();
        assert_eq!(eng.pop_batch(&mut out, 2), 2);
        out.clear();

        // Two frames remain, so EventFd must remain readable without blocking.
        ready = [false];
        wait_readable(&[eng.as_fd()], &mut ready, Duration::ZERO).unwrap();
        assert!(ready[0]);

        assert_eq!(eng.pop_batch(&mut out, 2), 2);
        out.clear();

        // Queue is now empty, so EventFd must have been drained cleanly.
        ready = [false];
        wait_readable(&[eng.as_fd()], &mut ready, Duration::ZERO).unwrap();
        assert!(!ready[0]);
    }
}
