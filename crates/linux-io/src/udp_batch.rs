//! A nonblocking receive batch that owns all kernel write destinations.
//! An item borrows its payload until the next receive. Each syscall borrows
//! fresh disjoint slots; no kernel pointer is used across calls.
use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    os::fd::AsRawFd,
};

pub const UDP_BATCH_SIZE: usize = 32;
const UDP_GRO: libc::c_int = 104;
const CTRL_WORDS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchPacketError {
    Truncated,
    InvalidSource,
}

struct Headers {
    msgs: [libc::mmsghdr; UDP_BATCH_SIZE],
    addrs: [libc::sockaddr_storage; UDP_BATCH_SIZE],
    vecs: [libc::iovec; UDP_BATCH_SIZE],
    ctrls: [[usize; CTRL_WORDS]; UDP_BATCH_SIZE],
}

pub struct UdpBatch {
    bytes: Box<[u8]>,
    headers: Box<Headers>,
    gro_sizes: [u16; UDP_BATCH_SIZE],
    stride: usize,
    received: usize,
}
impl UdpBatch {
    pub fn new(stride: usize) -> io::Result<Self> {
        if !(1..=65535).contains(&stride) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UDP batch slot size",
            ));
        }
        // sockaddr_storage and all the mmsghdr integer / raw-pointer fields
        // admit an all-zero C initializer. Populate each pointer before use.
        let headers = Box::new(unsafe { zeroed::<Headers>() });
        Ok(Self {
            bytes: vec![0; stride * UDP_BATCH_SIZE].into_boxed_slice(),
            headers,
            gro_sizes: [0; UDP_BATCH_SIZE],
            stride,
            received: 0,
        })
    }
    /// Receives currently available datagrams; never waits to fill all slots.
    pub fn receive(&mut self, socket: &UdpSocket, slots: usize) -> io::Result<usize> {
        self.receive_fd(socket.as_raw_fd(), slots)
    }
    pub fn receive_socket(
        &mut self,
        socket: std::os::fd::BorrowedFd<'_>,
        slots: usize,
    ) -> io::Result<usize> {
        self.receive_fd(socket.as_raw_fd(), slots)
    }
    fn receive_fd(&mut self, fd: std::os::fd::RawFd, slots: usize) -> io::Result<usize> {
        self.received = 0;
        if !(1..=UDP_BATCH_SIZE).contains(&slots) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UDP receive batch size",
            ));
        }
        let Headers {
            msgs,
            addrs,
            vecs,
            ctrls,
        } = self.headers.as_mut();
        for (i, payload) in self
            .bytes
            .chunks_exact_mut(self.stride)
            .take(slots)
            .enumerate()
        {
            vecs[i].iov_base = payload.as_mut_ptr().cast();
            vecs[i].iov_len = payload.len();
            let msg = &mut msgs[i];
            msg.msg_len = 0;
            msg.msg_hdr.msg_flags = 0;
            msg.msg_hdr.msg_name = std::ptr::addr_of_mut!(addrs[i]).cast();
            msg.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
            msg.msg_hdr.msg_iov = std::ptr::addr_of_mut!(vecs[i]);
            msg.msg_hdr.msg_iovlen = 1;
            msg.msg_hdr.msg_control = ctrls[i].as_mut_ptr().cast();
            msg.msg_hdr.msg_controllen = size_of::<[usize; CTRL_WORDS]>() as _;
        }
        // The kernel may write only the selected descriptors, their distinct
        // address slots and iov_len bytes in each nonoverlapping payload slot.
        // No packet or address slice can be live across this mutable borrow.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                slots as _,
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n == 0 || n > slots {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid recvmmsg result",
            ));
        }
        for i in 0..n {
            self.gro_sizes[i] = parse_udp_gro(&self.headers.msgs[i].msg_hdr);
        }
        self.received = n;
        Ok(n)
    }
    pub fn packets(&self) -> BatchPackets<'_> {
        BatchPackets {
            batch: self,
            slot: 0,
            offset: 0,
        }
    }
}

pub struct BatchPackets<'a> {
    batch: &'a UdpBatch,
    slot: usize,
    offset: usize,
}

impl<'a> Iterator for BatchPackets<'a> {
    type Item = Result<(&'a [u8], SocketAddr), BatchPacketError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.slot < self.batch.received {
            let i = self.slot;
            let m = &self.batch.headers.msgs[i];
            let n = m.msg_len as usize;
            if m.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 || n > self.batch.stride {
                self.slot += 1;
                self.offset = 0;
                return Some(Err(BatchPacketError::Truncated));
            }
            let addr = match source_address(&self.batch.headers.addrs[i], m.msg_hdr.msg_namelen as usize)
            {
                Ok(addr) => addr,
                Err(e) => {
                    self.slot += 1;
                    self.offset = 0;
                    return Some(Err(e));
                }
            };
            let base = i * self.batch.stride;
            let gro = usize::from(self.batch.gro_sizes[i]);
            if gro > 0 && n > gro {
                if self.offset < n {
                    let end = (self.offset + gro).min(n);
                    let slice = &self.batch.bytes[base + self.offset..base + end];
                    self.offset = end;
                    if self.offset >= n {
                        self.slot += 1;
                        self.offset = 0;
                    }
                    return Some(Ok((slice, addr)));
                }
                self.slot += 1;
                self.offset = 0;
            } else {
                self.slot += 1;
                self.offset = 0;
                return Some(Ok((&self.batch.bytes[base..base + n], addr)));
            }
        }
        None
    }
}

fn parse_udp_gro(hdr: &libc::msghdr) -> u16 {
    if hdr.msg_control.is_null() || hdr.msg_controllen == 0 {
        return 0;
    }
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    while !cmsg.is_null() {
        let header = unsafe { &*cmsg };
        if header.cmsg_level == libc::IPPROTO_UDP && header.cmsg_type == UDP_GRO {
            let need4 = unsafe { libc::CMSG_LEN(size_of::<i32>() as u32) } as usize;
            let need2 = unsafe { libc::CMSG_LEN(size_of::<u16>() as u32) } as usize;
            let clen = header.cmsg_len as usize;
            if clen >= need4 {
                let v = unsafe { libc::CMSG_DATA(cmsg).cast::<i32>().read_unaligned() };
                return u16::try_from(v).unwrap_or(0);
            } else if clen >= need2 {
                return unsafe { libc::CMSG_DATA(cmsg).cast::<u16>().read_unaligned() };
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
    }
    0
}
fn source_address(
    storage: &libc::sockaddr_storage,
    len: usize,
) -> Result<SocketAddr, BatchPacketError> {
    if len > size_of::<libc::sockaddr_storage>() {
        return Err(BatchPacketError::InvalidSource);
    }
    // sockaddr_storage is aligned for both types. Zero initialization and
    // the kernel's returned size ensure every field we read is initialized.
    match i32::from(storage.ss_family) {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            let a = unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
            Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(a.sin_port),
            )))
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            let a = unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
            // Match std/SocketAddrV6 / this crate's sendto representation.
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                a.sin6_flowinfo,
                a.sin6_scope_id,
            )))
        }
        _ => Err(BatchPacketError::InvalidSource),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn burst(network: &str) {
        let rx = UdpSocket::bind(network).unwrap(); // even a blocking fd must not block
        let a = UdpSocket::bind(network).unwrap();
        let b = UdpSocket::bind(network).unwrap();
        let to = rx.local_addr().unwrap();
        let mut batch = UdpBatch::new(1500).unwrap();
        let now = Instant::now();
        assert_eq!(
            batch.receive(&rx, 8).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(now.elapsed() < Duration::from_millis(200));
        a.send_to(&[1; 45], to).unwrap();
        assert_eq!(batch.receive(&rx, 8).unwrap(), 1); // returns before filling seven remaining slots
        let first = batch.packets().next().unwrap().unwrap();
        assert_eq!(first.0, &[1; 45]);
        assert_eq!(first.1, a.local_addr().unwrap());
        for i in 0..11 {
            let tx = if i % 2 == 0 { &a } else { &b };
            tx.send_to(&[i; 200], to).unwrap();
        }
        assert_eq!(batch.receive(&rx, 8).unwrap(), 8);
        for (i, item) in batch.packets().enumerate() {
            let (p, src) = item.unwrap();
            assert_eq!(p, &[i as u8; 200]);
            assert_eq!(
                src,
                if i % 2 == 0 {
                    a.local_addr().unwrap()
                } else {
                    b.local_addr().unwrap()
                }
            );
        }
        assert_eq!(batch.receive(&rx, 2).unwrap(), 2); // fairness remainder only
        assert_eq!(
            batch.packets().map(|v| v.unwrap().0[0]).collect::<Vec<_>>(),
            vec![8, 9]
        );
        assert_eq!(batch.receive(&rx, 8).unwrap(), 1);
        assert_eq!(batch.packets().next().unwrap().unwrap().0[0], 10);
        assert!(batch.receive(&rx, 8).is_err());
        assert_eq!(batch.packets().count(), 0);
    }
    #[test]
    fn linux_batch_ipv4_nonblocking_sources_and_fairness() {
        burst("127.0.0.1:0")
    }
    #[test]
    fn linux_batch_ipv6_nonblocking_sources_and_fairness() {
        burst("[::1]:0")
    }
    #[test]
    fn linux_batch_truncation_cannot_enter_next_slot_or_survive_error() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = rx.local_addr().unwrap();
        let mut batch = UdpBatch::new(1252).unwrap();
        for n in [1252, 1253, 2500, 4, 0] {
            tx.send_to(&vec![n as u8; n], addr).unwrap();
        }
        assert_eq!(batch.receive(&rx, 8).unwrap(), 5);
        let result: Vec<_> = batch.packets().map(|p| p.map(|(p, _)| p.len())).collect();
        assert_eq!(
            result,
            vec![
                Ok(1252),
                Err(BatchPacketError::Truncated),
                Err(BatchPacketError::Truncated),
                Ok(4),
                Ok(0)
            ]
        );
        assert!(batch.receive(&rx, UDP_BATCH_SIZE + 1).is_err());
        assert_eq!(batch.packets().count(), 0);
        let mut batch = UdpBatch::new(1472).unwrap();
        tx.send_to(&[9; 1472], addr).unwrap();
        assert_eq!(batch.receive(&rx, 1).unwrap(), 1);
        assert_eq!(batch.packets().next().unwrap().unwrap().0, &[9; 1472]);
    }
    #[test]
    fn linux_batch_ipv6_scope_and_address_length() {
        let mut s = unsafe { zeroed::<libc::sockaddr_storage>() };
        let a = unsafe { &mut *std::ptr::addr_of_mut!(s).cast::<libc::sockaddr_in6>() };
        a.sin6_family = libc::AF_INET6 as _;
        a.sin6_addr.s6_addr = "fe80::1234".parse::<Ipv6Addr>().unwrap().octets();
        a.sin6_port = 50123u16.to_be();
        a.sin6_scope_id = 42;
        a.sin6_flowinfo = 7;
        assert_eq!(
            source_address(&s, size_of::<libc::sockaddr_in6>()).unwrap(),
            SocketAddr::V6(SocketAddrV6::new(
                "fe80::1234".parse().unwrap(),
                50123,
                7,
                42
            ))
        );
        assert_eq!(source_address(&s, 2), Err(BatchPacketError::InvalidSource));
    }
}
