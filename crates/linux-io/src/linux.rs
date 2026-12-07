pub(super) mod gre;
use super::*;
use std::ffi::{CStr, CString};
use std::fs::OpenOptions;
use std::mem::{self, size_of};
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

fn checked(n: i32) -> io::Result<i32> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}
fn socket(domain: i32, typ: i32, protocol: i32) -> io::Result<OwnedFd> {
    // SAFETY: socket returns a new descriptor; OwnedFd closes it on every exit path.
    let raw = checked(unsafe { libc::socket(domain, typ | libc::SOCK_CLOEXEC, protocol) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}
fn set_option<T>(fd: RawFd, level: i32, key: i32, value: &T) -> io::Result<()> {
    // SAFETY: value points to an initialized object of exactly this size.
    checked(unsafe {
        libc::setsockopt(
            fd,
            level,
            key,
            (value as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    })?;
    Ok(())
}
fn int_option(fd: RawFd, level: i32, key: i32) -> io::Result<i32> {
    let mut value = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    // SAFETY: getsockopt has a writable int and matching length.
    checked(unsafe {
        libc::getsockopt(fd, level, key, (&mut value as *mut i32).cast(), &mut len)
    })?;
    if len as usize != size_of::<i32>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected socket option length",
        ));
    }
    Ok(value)
}
fn require_option(fd: RawFd, level: i32, key: i32, value: i32) -> io::Result<()> {
    set_option(fd, level, key, &value)?;
    if int_option(fd, level, key)? != value {
        return Err(io::Error::other("socket option readback differs"));
    }
    Ok(())
}
fn valid_name(name: &str) -> io::Result<CString> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(invalid("invalid explicit Linux interface name"));
    }
    CString::new(name).map_err(|_| invalid("invalid Linux interface name"))
}
fn name_to_index(name: &CStr) -> io::Result<u32> {
    // SAFETY: name is a terminated interface name.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(index)
    }
}
fn namespace() -> io::Result<(u64, u64)> {
    let ns = std::fs::metadata("/proc/thread-self/ns/net")?;
    Ok((ns.dev(), ns.ino()))
}

// Look up address ownership only at configuration time. A socket bound to an
// interface must not adopt an address assigned to another interface.
fn visit_address(ip: IpAddr, mut visit: impl FnMut(u32) -> bool) -> io::Result<()> {
    let mut list = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes a linked list until freeifaddrs below.
    checked(unsafe { libc::getifaddrs(&mut list) })?;
    let mut cursor = list;
    while !cursor.is_null() {
        let entry = unsafe { &*cursor };
        if !entry.ifa_addr.is_null() && !entry.ifa_name.is_null() {
            let family = unsafe { (*entry.ifa_addr).sa_family } as i32;
            let address = match family {
                // SAFETY: sa_family determines the matching sockaddr layout.
                libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                    unsafe {
                        (*entry.ifa_addr.cast::<libc::sockaddr_in>())
                            .sin_addr
                            .s_addr
                    }
                    .to_ne_bytes(),
                ))),
                libc::AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(unsafe {
                    (*entry.ifa_addr.cast::<libc::sockaddr_in6>())
                        .sin6_addr
                        .s6_addr
                }))),
                _ => None,
            };
            if address == Some(ip) {
                let i = unsafe { libc::if_nametoindex(entry.ifa_name) };
                if i != 0 && visit(i) {
                    break;
                }
            }
        }
        cursor = entry.ifa_next;
    }
    unsafe { libc::freeifaddrs(list) };
    Ok(())
}

fn assigned(ip: IpAddr, ifindex: Option<u32>) -> io::Result<bool> {
    let mut found = false;
    visit_address(ip, |i| {
        found = ifindex.is_none_or(|expected| expected == i);
        found
    })?;
    Ok(found)
}

pub(super) fn local_index(ip: IpAddr) -> io::Result<Option<u32>> {
    if ip.is_unspecified() {
        return Ok(None);
    }
    let mut owner = None;
    let mut ambiguous = false;
    visit_address(ip, |i| {
        if owner.is_some_and(|previous| previous != i) {
            ambiguous = true;
            return true;
        }
        owner = Some(i);
        false
    })?;
    if ambiguous {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "local address has multiple interfaces",
        ));
    }
    Ok(owner)
}

pub(super) fn resolve_bound_index(ip: IpAddr, explicit_ifindex: Option<u32>) -> io::Result<u32> {
    if let Some(index) = explicit_ifindex {
        if index == 0 || index > i32::MAX as u32 {
            return Err(invalid("interface index out of range"));
        }
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        if !ip.is_unspecified() && !assigned(ip, Some(index))? {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(index)
    } else {
        local_index(ip)?.ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))
    }
}

pub(super) fn resolve_named_index(name: &str, required_ip: Option<IpAddr>) -> io::Result<u32> {
    let valid = valid_name(name)?;
    let index = name_to_index(&valid)?;
    if let Some(ip) = required_ip {
        if !ip.is_unspecified() && !assigned(ip, Some(index))? {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
    }
    Ok(index)
}
fn with_address<T>(
    address: SocketAddr,
    implicit_scope: Option<u32>,
    operation: impl FnOnce(*const libc::sockaddr, libc::socklen_t) -> io::Result<T>,
) -> io::Result<T> {
    match address {
        SocketAddr::V4(addr) => {
            let value = libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: addr.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(addr.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            operation(
                (&value as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as _,
            )
        }
        SocketAddr::V6(addr) => {
            let scope = if addr.scope_id() == 0 && addr.ip().is_unicast_link_local() {
                implicit_scope.unwrap_or(0)
            } else {
                addr.scope_id()
            };
            let value = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as _,
                sin6_port: addr.port().to_be(),
                sin6_flowinfo: addr.flowinfo().to_be(),
                sin6_addr: libc::in6_addr {
                    s6_addr: addr.ip().octets(),
                },
                sin6_scope_id: scope,
            };
            operation(
                (&value as *const libc::sockaddr_in6).cast(),
                size_of::<libc::sockaddr_in6>() as _,
            )
        }
    }
}

pub(super) fn send_batch(
    socket: &UdpSocket,
    records: &[&[u8]],
    dst: SocketAddr,
) -> io::Result<usize> {
    with_address(dst, None, |addr, addr_len| {
        // Null pointers and zero lengths form empty iovecs and message headers.
        let mut iov: [libc::iovec; super::TX_BATCH] = unsafe { mem::zeroed() };
        let mut msg: [libc::mmsghdr; super::TX_BATCH] = unsafe { mem::zeroed() };
        for (i, data) in records.iter().enumerate() {
            iov[i].iov_base = data.as_ptr().cast_mut().cast();
            iov[i].iov_len = data.len();
            let header = &mut msg[i].msg_hdr;
            header.msg_name = addr.cast_mut().cast();
            header.msg_namelen = addr_len;
            header.msg_iov = &mut iov[i];
            header.msg_iovlen = 1;
        }
        // The arrays, borrowed record slices and address live throughout this
        // synchronous call. Each header is a distinct atomic UDP datagram.
        retry(|| {
            let n = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    msg.as_mut_ptr(),
                    records.len() as _,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        })
    })
}

pub(super) fn send_segmented(
    socket: &UdpSocket,
    records: &[&[u8]],
    dst: SocketAddr,
    segment_size: u16,
) -> io::Result<usize> {
    with_address(dst, None, |addr, addr_len| {
        // SAFETY: a zeroed msghdr and iovecs describe empty buffers. Each
        // referenced record and the aligned ancillary buffer outlive sendmsg.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        let mut iov: [libc::iovec; super::TX_BATCH] = unsafe { mem::zeroed() };
        let mut control = [0usize; 8];
        for (part, data) in iov.iter_mut().zip(records) {
            part.iov_base = data.as_ptr().cast_mut().cast();
            part.iov_len = data.len();
        }
        msg.msg_name = addr.cast_mut().cast();
        msg.msg_namelen = addr_len;
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = records.len();
        msg.msg_control = control.as_mut_ptr().cast();
        let size = size_of::<u16>() as u32;
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(size) } as _;
        assert!(msg.msg_controllen <= mem::size_of_val(&control));
        // SAFETY: msg_control is aligned for cmsghdr, zeroed and CMSG_SPACE
        // bytes long. UDP_SEGMENT accepts a native-endian two-byte argument.
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::IPPROTO_UDP;
            (*header).cmsg_type = libc::UDP_SEGMENT;
            (*header).cmsg_len = libc::CMSG_LEN(size) as _;
            libc::CMSG_DATA(header)
                .cast::<u16>()
                .write_unaligned(segment_size);
        }
        retry(|| {
            let n = unsafe {
                libc::sendmsg(
                    socket.as_raw_fd(),
                    &msg,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        })
    })
}

pub(super) fn send_dscp(
    socket: &UdpSocket,
    data: &[u8],
    dst: SocketAddr,
    dscp: u8,
) -> io::Result<usize> {
    let fd = socket.as_raw_fd();
    let (level, key) = if dst.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_TOS)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    };
    let traffic_class = (i32::from(dscp) << 2) | (int_option(fd, level, key)? & 3);
    with_address(dst, None, |addr, addr_len| {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        // cmsghdr requires native-word alignment. Both pointers live through
        // the synchronous syscall; sendmsg does not modify the data iovec.
        let mut ancillary = [0usize; 8];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = addr.cast_mut().cast();
        msg.msg_namelen = addr_len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ancillary.as_mut_ptr().cast();
        let size = size_of::<libc::c_int>() as u32;
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(size) } as _;
        assert!(msg.msg_controllen <= size_of::<[usize; 8]>());
        // SAFETY: msg_control is aligned, initialized and CMSG_SPACE bytes long.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = level;
            (*c).cmsg_type = key;
            (*c).cmsg_len = libc::CMSG_LEN(size) as _;
            libc::CMSG_DATA(c)
                .cast::<i32>()
                .write_unaligned(traffic_class);
        }
        retry(|| {
            let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        })
    })
}

pub(super) fn bind_udp(cfg: &UdpConfig, private_bridge: bool) -> io::Result<BoundUdp> {
    if let Some(i) = cfg.ifindex {
        if i == 0 || i > i32::MAX as u32 {
            return Err(invalid("interface index out of range"));
        }
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        // SAFETY: if_indextoname writes at most IFNAMSIZ bytes.
        if unsafe { libc::if_indextoname(i, name.as_mut_ptr()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        if let SocketAddr::V6(v) = cfg.local {
            if v.scope_id() != 0 && v.scope_id() != i {
                return Err(invalid("IPv6 scope and interface index differ"));
            }
        }
        if !cfg.local.ip().is_unspecified() && !assigned(cfg.local.ip(), Some(i))? {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
    }
    let af = if cfg.local.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = socket(
        af,
        libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
        libc::IPPROTO_UDP,
    )?;
    let raw = fd.as_raw_fd();
    if af == libc::AF_INET {
        require_option(
            raw,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        )?;
    } else {
        require_option(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
        require_option(
            raw,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DO,
        )?;
    }
    if !private_bridge {
        const UDP_GRO: libc::c_int = 104;
        let _ = set_option(raw, libc::IPPROTO_UDP, UDP_GRO, &1i32);
    }
    if let Some(i) = cfg.ifindex {
        require_option(raw, libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX, i as i32)?;
    }
    for (key, n) in [
        (libc::SO_RCVBUF, cfg.recv_buffer),
        (libc::SO_SNDBUF, cfg.send_buffer),
    ] {
        if n != 0 {
            set_option(
                raw,
                libc::SOL_SOCKET,
                key,
                &i32::try_from(n).map_err(|_| invalid("socket buffer exceeds Linux int"))?,
            )?;
        }
    }
    with_address(cfg.local, cfg.ifindex, |addr, len| {
        // SAFETY: with_address keeps the initialized sockaddr live for bind.
        checked(unsafe { libc::bind(raw, addr, len) }).map(|_| ())
    })?;
    let mut recv_buffer = int_option(raw, libc::SOL_SOCKET, libc::SO_RCVBUF)? as usize;
    // Linux reports twice the requested size, including accounting overhead.
    // Try the per-socket privileged override only for the internal bridge.
    if private_bridge && recv_buffer / 2 < cfg.recv_buffer {
        let requested = i32::try_from(cfg.recv_buffer)
            .map_err(|_| invalid("socket buffer exceeds Linux int"))?;
        if set_option(raw, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &requested).is_ok() {
            recv_buffer = int_option(raw, libc::SOL_SOCKET, libc::SO_RCVBUF)? as usize;
        }
    }
    let buffers = SocketBuffers {
        recv_buffer,
        send_buffer: int_option(raw, libc::SOL_SOCKET, libc::SO_SNDBUF)? as usize,
    };
    Ok(BoundUdp {
        socket: UdpSocket::from(fd),
        buffers,
    })
}

/// This control socket remains in the namespace that owns the captured TUN fd.
/// Every mutation targets its numeric ifindex. Adding a route is exclusive.
pub(super) struct LinkControl {
    fd: OwnedFd,
    seq: u32,
    ns: (u64, u64),
}

impl LinkControl {
    fn new() -> io::Result<Self> {
        let fd = socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE)?;
        let timeout = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        set_option(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout,
        )?;
        // SAFETY: zero is valid for sockaddr_nl; pid/groups both zero select the kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as _;
        checked(unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&kernel as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as _,
            )
        })?;
        Ok(Self {
            fd,
            seq: 0,
            ns: namespace()?,
        })
    }
    pub(super) fn check(&self, file: &File, name: &str, index: u32) -> io::Result<()> {
        if namespace()? != self.ns {
            return Err(io::Error::other("TUN namespace differs"));
        }
        // SAFETY: TUNGETIFF writes a Linux ifreq to our initialized storage.
        let mut req: libc::ifreq = unsafe { mem::zeroed() };
        checked(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETIFF as _, &mut req) })?;
        // c_char signedness differs by architecture. These are the bytes of
        // exactly the initialized ifr_name array, with no unchecked C string.
        let bytes = unsafe {
            std::slice::from_raw_parts(req.ifr_name.as_ptr().cast::<u8>(), req.ifr_name.len())
        };
        let captured = CStr::from_bytes_until_nul(bytes)
            .map_err(|_| io::Error::other("unterminated TUN name"))?;
        if captured.to_bytes() != name.as_bytes()
            || name_to_index(captured)? != index
            || unsafe { req.ifr_ifru.ifru_flags } & (libc::IFF_TUN | libc::IFF_NO_PI) as i16
                != (libc::IFF_TUN | libc::IFF_NO_PI) as i16
        {
            return Err(io::Error::other(
                "TUN descriptor, name or interface index differs",
            ));
        }
        Ok(())
    }
    pub(super) fn set_link(&mut self, index: u32, mtu: u16, bring_up: bool) -> io::Result<()> {
        // Linux ifinfomsg: family, pad, type, index, flags, change-mask.
        let mut payload = vec![0; 4];
        payload.extend(index.to_ne_bytes());
        let up = if bring_up { libc::IFF_UP as u32 } else { 0 };
        payload.extend(up.to_ne_bytes());
        payload.extend(up.to_ne_bytes());
        attribute(&mut payload, libc::IFLA_MTU, &u32::from(mtu).to_ne_bytes());
        self.request(libc::RTM_NEWLINK, 0, &payload)
    }
    fn address(&mut self, index: u32, local: Ipv4Addr) -> io::Result<()> {
        let mut payload = vec![libc::AF_INET as u8, 32, 0, libc::RT_SCOPE_UNIVERSE];
        payload.extend(index.to_ne_bytes());
        attribute(&mut payload, libc::IFA_LOCAL, &local.octets());
        attribute(&mut payload, libc::IFA_ADDRESS, &local.octets());
        attribute(
            &mut payload,
            libc::IFA_FLAGS,
            &libc::IFA_F_NOPREFIXROUTE.to_ne_bytes(),
        );
        self.request(
            libc::RTM_NEWADDR,
            (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16,
            &payload,
        )
    }
    fn peer_route(&mut self, index: u32, local: Ipv4Addr, peer: Ipv4Addr) -> io::Result<()> {
        let mut msg = vec![
            libc::AF_INET as u8,
            32,
            0,
            0,
            libc::RT_TABLE_MAIN,
            libc::RTPROT_STATIC,
            libc::RT_SCOPE_LINK,
            libc::RTN_UNICAST,
        ];
        msg.extend(0u32.to_ne_bytes());
        attribute(&mut msg, libc::RTA_DST, &peer.octets());
        attribute(&mut msg, libc::RTA_OIF, &index.to_ne_bytes());
        attribute(&mut msg, libc::RTA_PREFSRC, &local.octets());
        self.request(
            libc::RTM_NEWROUTE,
            (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16,
            &msg,
        )
    }
    fn request(&mut self, kind: u16, flags: u16, payload: &[u8]) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let mut msg = Vec::with_capacity(16 + payload.len());
        msg.extend(((16 + payload.len()) as u32).to_ne_bytes());
        msg.extend(kind.to_ne_bytes());
        msg.extend((flags | (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes());
        msg.extend(self.seq.to_ne_bytes());
        msg.extend(0u32.to_ne_bytes());
        msg.extend(payload);
        let n = retry(|| {
            // SAFETY: msg remains live for the synchronous send.
            let n = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        })?;
        if n != msg.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let mut ack = [0u8; 4096];
        loop {
            let n = retry(|| {
                let count = unsafe {
                    libc::recv(self.fd.as_raw_fd(), ack.as_mut_ptr().cast(), ack.len(), 0)
                };
                if count < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(count as usize)
                }
            })?;
            if n < 20 {
                return Err(io::Error::other("short routing acknowledgement"));
            }
            if ack[8..12] != self.seq.to_ne_bytes() {
                continue;
            }
            if ack[4..6] != (libc::NLMSG_ERROR as u16).to_ne_bytes() {
                return Err(io::Error::other("unexpected routing acknowledgement"));
            }
            let e = i32::from_ne_bytes(ack[16..20].try_into().unwrap());
            return if e == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(-e))
            };
        }
    }
}

fn attribute(target: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let n = 4 + value.len();
    target.extend((n as u16).to_ne_bytes());
    target.extend(kind.to_ne_bytes());
    target.extend(value);
    target.resize(target.len() + (4 - n % 4) % 4, 0);
}

// The descriptor is nonpersistent. Returning an error here drops only this
// exclusive queue, before its address, link properties or routes are installed.
fn create_queue(name: &CStr, gso: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    // SAFETY: TUNSETIFF reads flags/name from initialized ifreq storage.
    let mut req: libc::ifreq = unsafe { mem::zeroed() };
    for (a, b) in req.ifr_name.iter_mut().zip(name.to_bytes()) {
        *a = *b as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN
        | libc::IFF_NO_PI
        | libc::IFF_TUN_EXCL
        | if gso { libc::IFF_VNET_HDR } else { 0 }) as _;
    checked(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut req) })?;
    if gso {
        let fd = file.as_raw_fd();
        let size = super::tun_gso::VNET as libc::c_int;
        let mut actual = 0i32;
        // SAFETY: these size requests take valid int pointers; TUNSETOFFLOAD takes
        // the options by value. This is a newly created, exclusively held TUN.
        checked(unsafe { libc::ioctl(fd, libc::TUNSETVNETHDRSZ as _, &size) })?;
        checked(unsafe { libc::ioctl(fd, libc::TUNGETVNETHDRSZ as _, &mut actual) })?;
        checked(unsafe { libc::ioctl(fd, libc::TUNGETIFF as _, &mut req) })?;
        if actual != size || unsafe { req.ifr_ifru.ifru_flags } & libc::IFF_VNET_HDR as i16 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel did not confirm 10-byte TUN vnet header",
            ));
        }
        checked(unsafe {
            libc::ioctl(
                fd,
                libc::TUNSETOFFLOAD as _,
                libc::TUN_F_CSUM | libc::TUN_F_TSO4,
            )
        })?;
    }
    Ok(file)
}

pub(super) fn create_tun(cfg: &TunConfig, requested: Option<bool>) -> io::Result<Tun> {
    let name = valid_name(&cfg.name)?;
    if cfg.local == cfg.peer
        || [cfg.local, cfg.peer]
            .iter()
            .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
        || cfg.mtu < 68
    {
        return Err(invalid(
            "TUN requires two distinct unicast IPv4 endpoints and MTU >= 68",
        ));
    }
    if assigned(IpAddr::V4(cfg.local), None)? || assigned(IpAddr::V4(cfg.peer), None)? {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "inner IPv4 address already assigned locally",
        ));
    }
    let mut control = LinkControl::new()?;
    let (file, gso) = open_tun_queue(requested, |enabled| create_queue(&name, enabled))?;
    let index = name_to_index(&name)?;
    control.check(&file, &cfg.name, index)?;
    control.set_link(index, cfg.mtu, true)?;
    control.check(&file, &cfg.name, index)?;
    control.address(index, cfg.local)?;
    control.check(&file, &cfg.name, index)?;
    control.peer_route(index, cfg.local, cfg.peer)?;
    Ok(Tun {
        gso: gso.then(|| std::sync::Mutex::new(super::tun_gso::Reader::new())),
        file,
        name: cfg.name.clone(),
        ifindex: index,
        mtu: cfg.mtu,
        control,
    })
}

pub(super) fn ifindex_link_up(target: u32) -> io::Result<bool> {
    if target == 0 {
        return Ok(false);
    }
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = Guard(head);
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() {
            continue;
        }
        if unsafe { libc::if_nametoindex(ifa.ifa_name) } == target {
            return Ok(super::flags_link_up(ifa.ifa_flags));
        }
    }
    Ok(false)
}

pub(super) fn interface_ipv4_state(name: &str) -> io::Result<Option<super::InterfaceIpv4>> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if ifindex == 0 {
        return Ok(None);
    }
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = Guard(head);
    let mut fallback = None;
    let mut link_up = false;
    let mut saw_iface = false;
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() {
            continue;
        }
        let ifname = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
        if ifname.to_bytes() != name.as_bytes() {
            continue;
        }
        if !saw_iface {
            link_up = super::flags_link_up(ifa.ifa_flags);
            saw_iface = true;
        }
        if ifa.ifa_addr.is_null() || unsafe { (*ifa.ifa_addr).sa_family as i32 } != libc::AF_INET {
            continue;
        }
        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            continue;
        }
        if !ip.is_loopback() && !ip.is_link_local() {
            return Ok(Some(super::InterfaceIpv4 {
                ip,
                ifindex,
                link_up: super::flags_link_up(ifa.ifa_flags),
            }));
        }
        fallback.get_or_insert((ip, super::flags_link_up(ifa.ifa_flags)));
    }
    let _ = link_up;
    Ok(fallback.map(|(ip, up)| super::InterfaceIpv4 {
        ip,
        ifindex,
        link_up: up,
    }))
}

pub(super) fn link_monitor() -> io::Result<LinkMonitor> {
    let fd = socket(
        libc::AF_NETLINK,
        libc::SOCK_RAW | libc::SOCK_NONBLOCK,
        libc::NETLINK_ROUTE,
    )?;
    // SAFETY: bind a zero-initialized Linux sockaddr_nl. The kernel assigns the
    // listener's port ID and subscribes it to link and IPv4 address multicast groups.
    let mut local: libc::sockaddr_nl = unsafe { mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as _;
    local.nl_groups = (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR) as u32;
    checked(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&local as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as _,
        )
    })?;
    Ok(LinkMonitor {
        fd,
        buffer: vec![0; 65536],
    })
}

fn attr_state(data: &[u8], change: u16) -> io::Result<Option<(u32, bool)>> {
    if data.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short ifinfomsg",
        ));
    }
    let i = i32::from_ne_bytes(data[4..8].try_into().unwrap());
    if i <= 0 {
        return Ok(None);
    }
    let idx = i as u32;
    if change == libc::RTM_DELLINK {
        return Ok(Some((idx, false)));
    }
    let flags = u32::from_ne_bytes(data[8..12].try_into().unwrap());
    if flags & libc::IFF_UP as u32 == 0 {
        return Ok(Some((idx, false)));
    }
    let mut operational = None;
    let mut carrier = None;
    let mut offset = 16;
    while offset + 4 <= data.len() {
        let n = u16::from_ne_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
        if n < 4 || n > data.len() - offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed link attribute",
            ));
        }
        let kind = u16::from_ne_bytes(data[offset + 2..offset + 4].try_into().unwrap()) & 0x3fff;
        if (kind == libc::IFLA_OPERSTATE || kind == libc::IFLA_CARRIER) && n >= 5 {
            if kind == libc::IFLA_OPERSTATE {
                operational = Some(data[offset + 4]);
            } else {
                carrier = Some(data[offset + 4]);
            }
        }
        offset += (n + 3) & !3;
    }
    // IF_OPER_NOTPRESENT, DOWN, LOWERLAYERDOWN are definite negatives.
    // IF_OPER_UNKNOWN, common on tunnel devices, does not itself imply failure.
    if carrier == Some(0) || matches!(operational, Some(1..=3)) {
        return Ok(Some((idx, false)));
    }
    if flags & libc::IFF_LOWER_UP as u32 != 0 {
        return Ok(Some((idx, true)));
    }
    Ok(None)
}

pub(super) fn drain_links(
    raw: RawFd,
    buffer: &mut [u8],
    mut callback: impl FnMut(crate::LinkEvent),
) -> io::Result<()> {
    loop {
        // SAFETY: kernel writes into the mutable slice and returns the sender's
        // actual sockaddr_nl separately from the untrusted message header.
        let mut source: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                raw,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                (&mut source as *mut libc::sockaddr_nl).cast(),
                &mut len,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock => return Ok(()),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(e),
            }
        }
        if len as usize != size_of::<libc::sockaddr_nl>()
            || source.nl_family as i32 != libc::AF_NETLINK
            || source.nl_pid != 0
        {
            continue;
        }
        let n = n as usize;
        if n > buffer.len() {
            return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
        }
        let mut pos = 0;
        while pos + 16 <= n {
            let bytes = &buffer[pos..n];
            let length = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
            if length < 16 || length > bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed link event",
                ));
            }
            let change = u16::from_ne_bytes(bytes[4..6].try_into().unwrap());
            if change == libc::RTM_NEWLINK || change == libc::RTM_DELLINK {
                if let Some((index, up)) = attr_state(&bytes[16..length], change)? {
                    callback(crate::LinkEvent::Link { ifindex: index, up });
                }
            } else if (change == libc::RTM_NEWADDR || change == libc::RTM_DELADDR)
                && length >= 24
            {
                let ifindex = u32::from_ne_bytes(bytes[20..24].try_into().unwrap());
                if ifindex > 0 {
                    callback(crate::LinkEvent::AddrChange { ifindex });
                }
            } else if change == libc::NLMSG_OVERRUN as u16 {
                return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
            }
            pos += (length + 3) & !3;
        }
    }
}

#[cfg(test)]
mod monitor_tests {
    use super::*;
    #[test]
    fn unknown_status_without_negative_evidence_does_not_declare_down() {
        let mut message = vec![0; 16];
        message[4..8].copy_from_slice(&7i32.to_ne_bytes());
        message[8..12].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        attribute(&mut message, libc::IFLA_OPERSTATE, &[0]);
        assert_eq!(attr_state(&message, libc::RTM_NEWLINK).unwrap(), None);
        attribute(&mut message, libc::IFLA_CARRIER, &[0]);
        assert_eq!(
            attr_state(&message, libc::RTM_NEWLINK).unwrap(),
            Some((7, false))
        );
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    #[test]
    fn batch_preserves_boundaries_and_returns_only_accepted_prefix() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = UdpSocket::bind(bind).unwrap();
            let socket = UdpSocket::bind(bind).unwrap();
            receiver.set_nonblocking(true).unwrap();
            let addr = receiver.local_addr().unwrap();
            let payloads: [&[u8]; 3] = [b"one", b"two individual messages", b"three"];
            assert_eq!(send_batch_to(&socket, &payloads, addr).unwrap(), 3);
            let mut buf = [0u8; 64];
            for p in payloads {
                let (n, _) = receiver.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..n], p);
            }
            let oversized = vec![0; 65536];
            let partial: [&[u8]; 3] = [b"first", &oversized, b"last"];
            assert_eq!(send_batch_to(&socket, &partial, addr).unwrap(), 1);
            assert_eq!(receiver.recv_from(&mut buf).unwrap().0, 5);
            assert_eq!(&buf[..5], b"first");
            assert_eq!(
                receiver.recv_from(&mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert!(send_batch_to(&socket, &[], addr).is_err());
        }
    }
}
