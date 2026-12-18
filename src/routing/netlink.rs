//! Linux nfnetlink.h and nf_tables.h. Headers use native endian, nft data
//! uses network order. One private socket per batch isolates late replies.
use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};
const NFT: u16 = 10;
const NEW: u16 = NFT << 8 | 12;
const DESTROY: u16 = NFT << 8 | 30;
const NEST: u16 = 1 << 15;
const ACK: u16 = 4;

#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    seq: u32,
}
impl Batch {
    fn message(&mut self, kind: u16, flags: u16, body: impl FnOnce(&mut Self)) {
        let start = self.bytes.len();
        self.seq += 1;
        self.bytes.extend(0u32.to_ne_bytes());
        self.bytes.extend(kind.to_ne_bytes());
        self.bytes.extend((flags | 1).to_ne_bytes()); // REQUEST
        self.bytes.extend(self.seq.to_ne_bytes());
        self.bytes.extend(0u32.to_ne_bytes());
        // nfgenmsg: NFPROTO_INET for operations, subsystem id for batch markers.
        self.bytes.extend(if kind < 256 {
            [0, 0, 0, NFT as u8]
        } else {
            [1, 0, 0, 0]
        });
        body(self);
        let len = (self.bytes.len() - start) as u32;
        self.bytes[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    }
    fn attr(&mut self, kind: u16, body: impl FnOnce(&mut Self)) {
        let start = self.bytes.len();
        self.bytes.extend(0u16.to_ne_bytes());
        self.bytes.extend(kind.to_ne_bytes());
        body(self);
        let len = u16::try_from(self.bytes.len() - start).unwrap();
        self.bytes[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
    }
    fn elements(
        &mut self,
        kind: u16,
        table: &str,
        set: &str,
        client: Ipv4Addr,
        items: &[(Ipv4Addr, u64)],
    ) {
        let flags = if kind == NEW {
            ACK | 0x400 | 0x200
        } else {
            ACK
        }; // CREATE | EXCL
        self.message(kind, flags, |m| {
            m.attr(1, |a| a.bytes.extend(table.bytes().chain([0])));
            m.attr(2, |a| a.bytes.extend(set.bytes().chain([0])));
            m.attr(NEST | 3, |list| {
                for &(ip, ms) in items {
                    list.attr(NEST | 1, |elem| {
                        elem.attr(NEST | 1, |key| {
                            key.attr(1, |data| {
                                data.bytes.extend(client.octets());
                                data.bytes.extend(ip.octets());
                            })
                        });
                        if kind == NEW {
                            elem.attr(4, |a| a.bytes.extend(ms.to_be_bytes()));
                        }
                    });
                }
            });
        });
    }
}

pub(super) fn commit(
    table: &str,
    set: &str,
    client: Ipv4Addr,
    items: &[(Ipv4Addr, u64)],
) -> io::Result<()> {
    if table.len() > 255 || set.len() > 255 || items.len() > 4096 {
        return Err(io::Error::other("oversized nft batch"));
    }
    let mut batch = Batch::default();
    batch.message(16, 0, |_| {});
    // Even the larger NEW entries (32 bytes) fit a u16 nested attribute.
    for chunk in items.chunks(1500) {
        batch.elements(DESTROY, table, set, client, chunk);
        batch.elements(NEW, table, set, client, chunk);
    }
    batch.message(17, ACK, |_| {});
    transact(&batch, None)
}

pub(super) fn ack(packet: &[u8], expected: u32) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid nft acknowledgement");
    if packet.len() < 36
        || u32::from_ne_bytes(packet[..4].try_into().unwrap()) as usize != packet.len()
        || packet[4..6] != 2u16.to_ne_bytes()
    {
        return Err(bad());
    }
    let code = i32::from_ne_bytes(packet[16..20].try_into().unwrap());
    if code < 0 {
        return Err(io::Error::from_raw_os_error(
            code.checked_neg().ok_or_else(bad)?,
        ));
    }
    if code != 0
        || packet[8..12] != expected.to_ne_bytes()
        || packet[28..32] != expected.to_ne_bytes()
    {
        return Err(bad());
    }
    Ok(())
}

// NFT_MSG_GETSET returns NFT_MSG_NEWSET. nft encodes the set comment as
// NFTNL_UDATA_SET_COMMENT (7) inside NFTA_SET_USERDATA (13).
pub(super) fn verify(table: &str, set: &str, owner: &str) -> io::Result<()> {
    let mut query = Batch::default();
    query.message(NFT << 8 | 10, 0, |m| {
        m.attr(1, |a| a.bytes.extend(table.bytes().chain([0])));
        m.attr(2, |a| a.bytes.extend(set.bytes().chain([0])));
    });
    transact(&query, Some(&format!("{owner}.{set}\0")))
}
fn verify_reply(packet: &[u8], expected: &str) -> io::Result<()> {
    let bad = || io::Error::other("missing or foreign DNS set");
    if packet.len() < 20
        || packet[..4] != (packet.len() as u32).to_ne_bytes()
        || packet[4..6] != (NFT << 8 | 9).to_ne_bytes()
        || packet[8..12] != 1u32.to_ne_bytes()
        || packet[16] != 1
    {
        return Err(bad());
    }
    let mut attrs = &packet[20..];
    while attrs.len() >= 4 {
        let n = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        if n < 4 || n > attrs.len() {
            return Err(bad());
        }
        if attrs[2..4] == 13u16.to_ne_bytes() {
            let mut data = &attrs[4..n];
            while data.len() >= 2 {
                let end = 2 + data[1] as usize;
                if end > data.len() {
                    return Err(bad());
                }
                if data[0] == 7 && &data[2..end] == expected.as_bytes() {
                    return Ok(());
                }
                data = &data[end..];
            }
        }
        attrs = attrs.get(n.next_multiple_of(4)..).ok_or_else(bad)?;
    }
    Err(bad())
}
fn transact(batch: &Batch, owner: Option<&str>) -> io::Result<()> {
    // SAFETY: socket returns a fresh descriptor or -1. All sockaddr lengths
    // match their initialized storage. No pointers survive a syscall.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_NETFILTER,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = socket.as_raw_fd();
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as _;
    let size = std::mem::size_of_val(&addr) as libc::socklen_t;
    let end = Instant::now() + Duration::from_secs(1);
    let sent = unsafe {
        libc::sendto(
            fd,
            batch.bytes.as_ptr().cast(),
            batch.bytes.len(),
            0,
            (&addr as *const libc::sockaddr_nl).cast(),
            size,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != batch.bytes.len() {
        return Err(io::Error::other("short nft send"));
    }
    // Kernel emits one NLMSG_ERROR per requested ACK, in order, after commit.
    for seq in (if owner.is_some() { 1 } else { 2 })..=batch.seq {
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll, 1, left.as_millis() as i32) };
            if ready == 0 || left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if ready < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let mut buf = [0u8; 4096];
            let mut len = size;
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC,
                    (&mut addr as *mut libc::sockaddr_nl).cast(),
                    &mut len,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if len != size
                || addr.nl_family != libc::AF_NETLINK as u16
                || addr.nl_pid != 0
                || addr.nl_groups != 0
                || n as usize > buf.len()
            {
                return Err(io::Error::other("unexpected nft reply"));
            }
            if let Some(expected) = owner {
                return verify_reply(&buf[..n as usize], expected);
            }
            ack(&buf[..n as usize], seq)?;
            break;
        }
    }
    Ok(())
}
