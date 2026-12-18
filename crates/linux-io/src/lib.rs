//! Nonblocking single-packet Linux I/O. Dropping the exclusive, nonpersistent
//! TUN descriptor removes the link, its address, and its attached peer route.
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::time::{Duration, Instant};

/// 0-byte outer GRE header protection (`ring::aead::quic::HeaderProtectionKey`).
pub const GRE_ENVELOPE_OVERHEAD: usize = 0;

pub mod gre_lane;
pub use gre_lane::GRE_LANE_OVERHEAD;

#[cfg(any(target_os = "linux", test))]
mod gre_seal;

pub mod ring_bridge;
pub use ring_bridge::{EventFd, PeerRingEndpoint, RingBridge, RingEndpoint, RingFrame, WakerSignal};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::gre::GreSocket;

#[cfg(target_os = "linux")]
mod udp_batch;
#[cfg(target_os = "linux")]
pub use udp_batch::{BatchPacketError, UdpBatch, UDP_BATCH_SIZE};

mod tun_gro;
mod tun_gso;
pub use tun_gro::{GroStage, TunGro, TunGroTable, GRO_TABLE_SLOTS};
pub use tun_gso::TunGsoStats;

pub const MAX_PACKET_SIZE: usize = u16::MAX as usize;
pub const MAX_POLL_FDS: usize = 12;

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub mtu: u16,
}

pub struct Tun {
    file: File,
    gso: Option<std::sync::Mutex<tun_gso::Reader>>,
    name: String,
    ifindex: u32,
    mtu: u16,
    #[cfg(target_os = "linux")]
    control: linux::LinkControl,
}

impl Tun {
    pub fn create(config: &TunConfig) -> io::Result<Self> {
        Self::create_requested(config, Some(false))
    }

    /// Prefer an offloaded queue. Unsupported kernel features select a plain TUN.
    pub fn create_auto(config: &TunConfig) -> io::Result<Self> {
        Self::create_requested(config, None)
    }

    /// Require the requested mode; useful for testing specific kernel features.
    pub fn create_with_gso(config: &TunConfig, enabled: bool) -> io::Result<Self> {
        Self::create_requested(config, Some(enabled))
    }

    pub fn gso_enabled(&self) -> bool {
        self.gso.is_some()
    }

    fn create_requested(config: &TunConfig, enabled: Option<bool>) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::create_tun(config, enabled)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (config, enabled);
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn ifindex(&self) -> u32 {
        self.ifindex
    }
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn set_mtu(&mut self, mtu: u16) -> io::Result<()> {
        if mtu < 68 {
            return Err(invalid("IPv4 link MTU must be at least 68"));
        }
        #[cfg(target_os = "linux")]
        {
            self.control.check(&self.file, &self.name, self.ifindex)?;
            self.control.set_link(self.ifindex, mtu, false)?;
            self.mtu = mtu;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// One IPv4 packet. A short destination is rejected before consuming it.
    pub fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(g) = &self.gso {
            return g
                .lock()
                .map_err(|_| io::Error::other("TUN reader poisoned"))?
                .read(&self.file, buffer, self.mtu);
        }
        read_ipv4(&self.file, buffer, self.mtu)
    }
    /// The daemon owns the TUN in a single event loop; avoid locking this reader.
    pub fn read_owned(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        self.read_owned_with_limit(buffer, self.mtu)
    }

    /// Read a complete queued IPv4 datagram for the router's DF/PMTU decision.
    /// A MAX_PACKET_SIZE buffer accommodates every ordinary IPv4 packet.
    /// TCP offload aggregates are still segmented at the current link MTU.
    pub fn read_for_routing(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        if buffer.len() < usize::from(self.mtu) {
            return Err(invalid("TUN receive buffer shorter than interface MTU"));
        }
        let limit = buffer.len().min(MAX_PACKET_SIZE) as u16;
        self.read_owned_with_limit(buffer, limit)
    }

    fn read_owned_with_limit(
        &mut self,
        buffer: &mut [u8],
        plain_limit: u16,
    ) -> io::Result<Option<usize>> {
        if let Some(g) = &mut self.gso {
            return g
                .get_mut()
                .map_err(|_| io::Error::other("TUN reader poisoned"))?
                .read_once(&self.file, buffer, self.mtu, plain_limit);
        }
        read_ipv4(&self.file, buffer, plain_limit).map(Some)
    }
    /// Plain queues only. Bound each call to one record, including invalid input.
    pub fn read_dual(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        if self.gso.is_some() || buffer.len() <= usize::from(self.mtu) {
            return Err(invalid(
                "dual TUN requires plain queue and truncation headroom",
            ));
        }
        let n = retry(|| (&self.file).read(buffer))?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok((n <= usize::from(self.mtu)).then_some(n))
    }
    pub fn write_ipv6(&self, p: &[u8]) -> io::Result<()> {
        if self.gso.is_some()
            || p.len() < 40
            || p[0] >> 4 != 6
            || p.len() != 40 + usize::from(u16::from_be_bytes([p[4], p[5]]))
        {
            return Err(invalid("invalid plain IPv6 packet"));
        }
        if packet_write_status(retry(|| (&self.file).write(p))?, p.len())? {
            Ok(())
        } else {
            Err(short_tun_write())
        }
    }
    pub fn gso_pending(&mut self) -> bool {
        self.gso
            .as_mut()
            .and_then(|g| g.get_mut().ok())
            .is_some_and(|g| g.pending())
    }
    pub fn gso_stats(&mut self) -> Option<TunGsoStats> {
        self.gso.as_mut()?.get_mut().ok().map(|g| g.stats)
    }

    /// Exactly one write to the TUN queue. Each write is a distinct IP packet.
    pub fn write_gro(&self, pack: &TunGro) -> io::Result<bool> {
        if self.gso.is_none() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        pack.submit(&self.file)
    }
    pub fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
        if self.write_packet_status(packet)? {
            Ok(())
        } else {
            Err(short_tun_write())
        }
    }

    /// Complete write (true), ambiguous positive short write (false), or no
    /// bytes accepted (error, including a zero-length kernel return).
    pub fn write_packet_status(&self, packet: &[u8]) -> io::Result<bool> {
        // TUN MTU constrains what this host may emit on its current route.
        // The peer can have a larger independently proved transmit path.
        validate_ipv4(packet, u16::MAX)?;
        let (sent, expected) = if self.gso.is_some() {
            let head = [0u8; tun_gso::VNET];
            let iov = [io::IoSlice::new(&head), io::IoSlice::new(packet)];
            (
                retry(|| (&self.file).write_vectored(&iov))?,
                packet.len() + head.len(),
            )
        } else {
            (retry(|| (&self.file).write(packet))?, packet.len())
        };
        packet_write_status(sent, expected)
    }
}

fn short_tun_write() -> io::Error {
    io::Error::new(io::ErrorKind::WriteZero, "short TUN packet write")
}
fn packet_write_status(accepted: usize, expected: usize) -> io::Result<bool> {
    if accepted == 0 {
        return Err(short_tun_write());
    }
    Ok(accepted == expected)
}

// Fallback is confined to opening the exclusive queue and its offload ioctls.
// Address assignment and netlink route programming run once, afterwards.
#[cfg(any(target_os = "linux", test))]
fn open_tun_queue<T>(
    requested: Option<bool>,
    mut open: impl FnMut(bool) -> io::Result<T>,
) -> io::Result<(T, bool)> {
    let gso = requested.unwrap_or(true);
    match open(gso) {
        Ok(queue) => Ok((queue, gso)),
        Err(err)
            if requested.is_none()
                && (err.kind() == io::ErrorKind::Unsupported
                    || matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP)
                    )) =>
        {
            open(false).map(|queue| (queue, false))
        }
        Err(err) => Err(err),
    }
}

impl AsFd for Tun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}
impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

fn read_ipv4(mut file: &File, buffer: &mut [u8], mtu: u16) -> io::Result<usize> {
    let capacity = buffer.len().min(MAX_PACKET_SIZE);
    if capacity < usize::from(mtu) {
        return Err(invalid("TUN receive buffer shorter than interface MTU"));
    }
    loop {
        // A final iovec distinguishes a full record from an oversized record
        // whose clipped prefix happens to declare exactly the buffer size.
        let mut extra = [0u8; 1];
        let mut iov = [
            io::IoSliceMut::new(&mut buffer[..capacity]),
            io::IoSliceMut::new(&mut extra),
        ];
        let n = retry(|| file.read_vectored(&mut iov))?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        // A Linux link may emit IPv6 neighbour discovery before its first
        // IPv4 packet. Do not manufacture WouldBlock for a nonempty queue.
        if buffer[0] >> 4 == 6 {
            continue;
        }
        if n >= 20 && buffer[0] >> 4 == 4 {
            let declared = usize::from(u16::from_be_bytes([buffer[2], buffer[3]]));
            // A record may already be queued when set_mtu lowers the ceiling.
            // The TUN fd can truncate such a record if the caller uses a
            // smaller buffer. Never transmit a prefix, or kill the tunnel on
            // a valid packet queued under its old MTU.
            if declared > usize::from(mtu) && (n == declared || (n >= capacity && n <= declared)) {
                continue;
            }
        }
        if n > capacity {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated TUN record"));
        }
        validate_ipv4(&buffer[..n], mtu)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        return Ok(n);
    }
}

fn validate_ipv4(packet: &[u8], mtu: u16) -> io::Result<()> {
    if packet.len() < 20 || packet.len() > usize::from(mtu) || packet[0] >> 4 != 4 {
        return Err(invalid("invalid IPv4 packet or MTU"));
    }
    let header = usize::from(packet[0] & 15) * 4;
    if header < 20
        || header > packet.len()
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
    {
        return Err(invalid("inconsistent IPv4 header or total length"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct UdpConfig {
    pub local: SocketAddr,
    pub ifindex: Option<u32>,
    /// Zero selects the kernel default. Linux can cap a requested buffer.
    pub recv_buffer: usize,
    pub send_buffer: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketBuffers {
    /// Actual values returned by Linux (including kernel accounting overhead).
    pub recv_buffer: usize,
    pub send_buffer: usize,
}

pub struct BoundUdp {
    socket: UdpSocket,
    buffers: SocketBuffers,
}

impl BoundUdp {
    pub fn bind(config: &UdpConfig) -> io::Result<Self> {
        Self::bind_inner(config, false)
    }

    /// Request the configured receive budget for an internal loopback bridge.
    /// An unprivileged process still receives the normal kernel-capped socket.
    pub fn bind_loopback_bridge(config: &UdpConfig) -> io::Result<Self> {
        if !config.local.ip().is_loopback() {
            return Err(invalid("carrier bridge must bind a loopback address"));
        }
        Self::bind_inner(config, true)
    }

    fn bind_inner(config: &UdpConfig, private_bridge: bool) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::bind_udp(config, private_bridge)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (config, private_bridge);
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    pub fn buffers(&self) -> SocketBuffers {
        self.buffers
    }
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }
    pub fn into_socket(self) -> UdpSocket {
        self.socket
    }
}

impl AsFd for BoundUdp {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}
impl AsRawFd for BoundUdp {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

/// Maximum ordinary UDP datagrams submitted in one nonblocking syscall.
pub const TX_BATCH: usize = 32;

#[cfg(target_os = "linux")]
pub fn send_batch_to(socket: &UdpSocket, records: &[&[u8]], dst: SocketAddr) -> io::Result<usize> {
    if records.is_empty() || records.len() > TX_BATCH {
        return Err(invalid("invalid UDP send batch size"));
    }
    linux::send_batch(socket, records, dst)
}

/// Submit already sealed datagrams as one UDP_SEGMENT message.
/// Requires 2..=TX_BATCH records where all prefixes equal `records[0].len()`
/// and the final record is non-empty and at most `records[0].len()`.
/// No syscall is made for incompatible batches. A successful write reports
/// bytes, so callers can distinguish full acceptance from an ambiguous result.
#[cfg(target_os = "linux")]
pub fn send_segmented_to(
    socket: &UdpSocket,
    records: &[&[u8]],
    dst: SocketAddr,
) -> io::Result<Option<usize>> {
    if !(2..=TX_BATCH).contains(&records.len()) {
        return Ok(None);
    }
    let size = records[0].len();
    let total: usize = records.iter().map(|r| r.len()).sum();
    let last = records[records.len() - 1].len();
    if size == 0
        || size > u16::MAX as usize
        || total > 65_507
        || last == 0
        || last > size
        || !records[..records.len() - 1]
            .iter()
            .all(|record| record.len() == size)
    {
        return Ok(None);
    }
    linux::send_segmented(socket, records, dst, size as u16).map(Some)
}

/// Send one UDP datagram with its own six-bit DSCP value. The socket's
/// configured ECN bits are preserved. Other sends using this socket are
/// unaffected, including concurrent ordinary send_to calls.
pub fn send_with_dscp(
    socket: &UdpSocket,
    data: &[u8],
    dst: SocketAddr,
    dscp: u8,
) -> io::Result<usize> {
    if dscp > 63 {
        return Err(invalid("DSCP must fit in six bits"));
    }
    #[cfg(target_os = "linux")]
    {
        linux::send_dscp(socket, data, dst, dscp)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, data, dst);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Wait for data, a read-side error, or a hang-up. Timeout leaves all entries
/// false. Descriptors remain borrowed throughout the syscall.
pub fn wait_readable(
    fds: &[BorrowedFd<'_>],
    ready: &mut [bool],
    timeout: Duration,
) -> io::Result<()> {
    if fds.len() > MAX_POLL_FDS || fds.len() != ready.len() {
        return Err(invalid(
            "poll input/output size mismatch or too many descriptors",
        ));
    }
    ready.fill(false);
    let mut slots = [libc::pollfd {
        fd: -1,
        events: libc::POLLIN,
        revents: 0,
    }; MAX_POLL_FDS];
    for (slot, fd) in slots.iter_mut().zip(fds) {
        slot.fd = fd.as_raw_fd();
    }
    let start = Instant::now();
    loop {
        let left = timeout.saturating_sub(start.elapsed());
        let millis = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: slots is initialized and fds.len() never exceeds its length.
        let n = unsafe { libc::poll(slots.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
        match n.cmp(&0) {
            std::cmp::Ordering::Less => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
            std::cmp::Ordering::Greater => {
                for (slot, readable) in slots.iter().zip(ready.iter_mut()) {
                    if slot.revents & libc::POLLNVAL != 0 {
                        return Err(io::Error::from_raw_os_error(libc::EBADF));
                    }
                    *readable = slot.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0;
                }
                return Ok(());
            }
            std::cmp::Ordering::Equal => {}
        }
        if start.elapsed() >= timeout {
            return Ok(());
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn retry<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Determine which interface owns a configured local address. An unspecified
/// address has no unique owner. Multiple actual owners are an explicit error.
pub fn local_ifindex(ip: IpAddr) -> io::Result<Option<u32>> {
    #[cfg(target_os = "linux")]
    {
        linux::local_index(ip)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ip;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Verify `ip` against an explicit `ifindex` when provided (allowing duplicate
/// addresses on other interfaces), or resolve the unique owning interface.
pub fn resolve_bound_ifindex(ip: IpAddr, explicit_ifindex: Option<u32>) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        linux::resolve_bound_index(ip, explicit_ifindex)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ip, explicit_ifindex);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Resolve a named interface to its current index and optionally verify that
/// `required_ip` is assigned to that specific interface.
pub fn resolve_named_ifindex(name: &str, required_ip: Option<IpAddr>) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        linux::resolve_named_index(name, required_ip)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (name, required_ip);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Active IPv4 address, kernel interface index, and operational carrier state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceIpv4 {
    pub ip: Ipv4Addr,
    pub ifindex: u32,
    pub link_up: bool,
}

#[cfg(target_os = "linux")]
const LINUX_IFF_LOWER_UP: u32 = libc::IFF_LOWER_UP as u32;
#[cfg(not(target_os = "linux"))]
const LINUX_IFF_LOWER_UP: u32 = 0x1_0000;

/// Check whether Linux `ifaddrs.ifa_flags` / `ifinfomsg.ifi_flags` report an
/// administratively UP interface with active carrier and operational state.
pub const fn flags_link_up(ifa_flags: u32) -> bool {
    const REQUIRED: u32 =
        (libc::IFF_UP as u32) | (libc::IFF_RUNNING as u32) | LINUX_IFF_LOWER_UP;
    (ifa_flags & REQUIRED) == REQUIRED
}

/// Query whether interface `ifindex` currently has administrative UP + carrier.
pub fn ifindex_link_up(ifindex: u32) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        linux::ifindex_link_up(ifindex)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ifindex;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Resolve the active IPv4 address, interface index, and operational link state of `name`.
pub fn interface_ipv4_state(name: &str) -> io::Result<Option<InterfaceIpv4>> {
    #[cfg(target_os = "linux")]
    {
        linux::interface_ipv4_state(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Resolve the active IPv4 address and interface index assigned to `name`.
pub fn interface_ipv4(name: &str) -> io::Result<Option<(Ipv4Addr, u32)>> {
    Ok(interface_ipv4_state(name)?.map(|found| (found.ip, found.ifindex)))
}

/// Netlink event observed by [`LinkMonitor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    Link { ifindex: u32, up: bool },
    AddrChange { ifindex: u32 },
}

/// Subscriber to kernel interface link and IPv4 address changes in the current network namespace.
pub struct LinkMonitor {
    fd: std::os::fd::OwnedFd,
    #[cfg(target_os = "linux")]
    buffer: Vec<u8>,
}
impl LinkMonitor {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::link_monitor()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    /// Drain complete kernel datagrams until EAGAIN. An up notification is a
    /// hint to re-probe. Authentication and fresh path proof remain the owner's
    /// responsibility. ENOBUFS means events were lost; discard stale evidence.
    pub fn drain(&mut self, mut callback: impl FnMut(u32, bool)) -> io::Result<()> {
        self.drain_events(|event| {
            if let LinkEvent::Link { ifindex, up } = event {
                callback(ifindex, up);
            }
        })
    }
    /// Drain both link-state (`RTM_NEWLINK`/`RTM_DELLINK`) and IPv4 address
    /// (`RTM_NEWADDR`/`RTM_DELADDR`) netlink notifications.
    pub fn drain_events(&mut self, callback: impl FnMut(LinkEvent)) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            linux::drain_links(self.fd.as_raw_fd(), &mut self.buffer, callback)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = callback;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}
impl AsFd for LinkMonitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
impl AsRawFd for LinkMonitor {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn single_tun_write_distinguishes_zero_and_positive_short_acceptance() {
        for header in [0, 10] {
            let expected = header + 61;
            assert!(packet_write_status(expected, expected).unwrap());
            assert_eq!(
                packet_write_status(0, expected).unwrap_err().kind(),
                io::ErrorKind::WriteZero
            );
            for n in [1, 9, expected - 1] {
                assert!(!packet_write_status(n, expected).unwrap());
            }
        }
    }
    #[test]
    fn auto_tun_downgrades_only_an_unsupported_exclusive_queue() {
        for err in [libc::EINVAL, libc::ENOTTY, libc::EOPNOTSUPP] {
            let mut attempted = vec![];
            let (fd_marker, actual) = open_tun_queue(None, |enabled| {
                attempted.push(enabled);
                if enabled {
                    Err(io::Error::from_raw_os_error(err))
                } else {
                    Ok(5)
                }
            })
            .unwrap();
            assert_eq!((fd_marker, actual), (5, false));
            assert_eq!(attempted, [true, false]);
        }
        for err in [
            libc::EBUSY,
            libc::EPERM,
            libc::EEXIST,
            libc::ENOENT,
            libc::EIO,
        ] {
            let mut attempted = vec![];
            let result = open_tun_queue::<()>(None, |enabled| {
                attempted.push(enabled);
                Err(io::Error::from_raw_os_error(err))
            });
            assert_eq!(result.unwrap_err().raw_os_error(), Some(err));
            assert_eq!(attempted, [true]);
        }
    }

    #[test]
    fn explicit_queue_modes_do_not_retry_and_auto_prefers_supported_offload() {
        for requested in [Some(false), Some(true), None] {
            let mut attempts = vec![];
            let (_, actual) = open_tun_queue(requested, |enabled| {
                attempts.push(enabled);
                Ok(())
            })
            .unwrap();
            assert_eq!(attempts, [requested.unwrap_or(true)]);
            assert_eq!(actual, requested.unwrap_or(true));
        }
        let mut attempts = vec![];
        let strict = open_tun_queue::<()>(Some(true), |enabled| {
            attempts.push(enabled);
            Err(io::ErrorKind::Unsupported.into())
        });
        assert_eq!(strict.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(attempts, [true]);
    }

    #[test]
    fn injection_requires_a_complete_ipv4_header_with_a_valid_total_length() {
        let mut full = vec![0; 1452];
        full[0] = 0x45;
        full[2..4].copy_from_slice(&1452u16.to_be_bytes());
        assert!(validate_ipv4(&full, u16::MAX).is_ok());
        for (version_ihl, len) in [(0x65, 1452u16), (0x44, 1452), (0x45, 1400), (0x45, 0)] {
            full[0] = version_ihl;
            full[2..4].copy_from_slice(&len.to_be_bytes());
            assert!(validate_ipv4(&full, u16::MAX).is_err());
        }
        assert!(validate_ipv4(&vec![0; MAX_PACKET_SIZE + 1], u16::MAX).is_err());
    }

    #[test]
    fn read_after_mtu_shrink_discards_whole_or_truncated_old_record() -> io::Result<()> {
        for capacity in [1232, 1280, MAX_PACKET_SIZE] {
            let (writer, reader) = UnixDatagram::pair()?;
            reader.set_nonblocking(true)?;
            let reader = File::from(OwnedFd::from(reader));
            let mut old = vec![0xa5; 1452];
            old[0] = 0x45;
            old[2..4].copy_from_slice(&1452u16.to_be_bytes());
            let mut new = vec![0x5a; 1200];
            new[0] = 0x45;
            new[2..4].copy_from_slice(&1200u16.to_be_bytes());
            writer.send(&old)?;
            writer.send(&new)?;
            let mut receive = vec![0; capacity];
            let len = read_ipv4(&reader, &mut receive, 1232)?;
            assert_eq!(&receive[..len], new);
            assert_eq!(
                read_ipv4(&reader, &mut receive, 1232).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn router_plain_read_keeps_full_ipv4_and_rejects_clipped_prefix() -> io::Result<()> {
        let (writer, reader) = UnixDatagram::pair()?;
        reader.set_nonblocking(true)?;
        let reader = File::from(OwnedFd::from(reader));
        let mut ip = vec![0xa5; MAX_PACKET_SIZE];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut out = vec![0; MAX_PACKET_SIZE];

        writer.send(&ip)?;
        assert_eq!(read_ipv4(&reader, &mut out, u16::MAX)?, MAX_PACKET_SIZE);
        assert_eq!(out, ip);

        // The extra byte proves the caller's exact-size prefix is truncated.
        ip.push(1);
        writer.send(&ip)?;
        assert_eq!(read_ipv4(&reader, &mut out, u16::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidData);
        writer.send(&ip[..1400])?;
        assert_eq!(read_ipv4(&reader, &mut out, u16::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidData);
        Ok(())
    }

    #[test]
    fn flags_link_up_requires_admin_up_running_and_lower_up() {
        let up = libc::IFF_UP as u32;
        let running = libc::IFF_RUNNING as u32;
        let lower_up = LINUX_IFF_LOWER_UP;
        assert!(!flags_link_up(0));
        assert!(!flags_link_up(up));
        assert!(!flags_link_up(up | running));
        assert!(!flags_link_up(up | lower_up));
        assert!(!flags_link_up(running | lower_up));
        assert!(flags_link_up(up | running | lower_up));
        assert!(flags_link_up(up | running | lower_up | (libc::IFF_POINTOPOINT as u32)));
    }
}
