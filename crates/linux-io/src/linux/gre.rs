//! Connected IPv4 GREv0 carrier. Linux owns the outer IP header and enforces DF.
use super::*;
use crate::gre_lane::{
    decode_with_lane, encode_steered_prefix, HEADER_PLAIN as HEADER, STEERED_PREFIX_LEN,
};
use crate::gre_seal::Envelope;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Mutex;

pub struct GreSocket {
    fd: OwnedFd,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    buffers: SocketBuffers,
    sealed: Option<Sealed>,
}

struct Sealed {
    envelope: Envelope,
    tx: Mutex<SealBatch>,
}

struct SealBatch {
    records: [Vec<u8>; super::super::TX_BATCH],
}

impl Default for SealBatch {
    fn default() -> Self {
        Self {
            records: std::array::from_fn(|_| Vec::new()),
        }
    }
}

impl Sealed {
    fn tx(&self) -> io::Result<std::sync::MutexGuard<'_, SealBatch>> {
        self.tx
            .lock()
            .map_err(|_| io::Error::other("GRE transmit buffer poisoned"))
    }
}

impl AsFd for GreSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl GreSocket {
    pub fn bind(local: Ipv4Addr, peer: Ipv4Addr, index: u32) -> io::Result<Self> {
        if index == 0
            || index > i32::MAX as u32
            || local == peer
            || !assigned(local.into(), Some(index))?
        {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let fd = socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK,
            libc::IPPROTO_GRE,
        )?;
        let raw = fd.as_raw_fd();
        require_option(raw, libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX, index as i32)?;
        require_option(
            raw,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        )?;
        require_option(raw, libc::IPPROTO_IP, libc::IP_HDRINCL, 0)?;
        for key in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            set_option(raw, libc::SOL_SOCKET, key, &(8_i32 << 20))?;
        }
        with_address(SocketAddr::new(local.into(), 0), None, |addr, len| {
            // SAFETY: with_address supplies a live initialized IPv4 sockaddr.
            checked(unsafe { libc::bind(raw, addr, len) }).map(|_| ())
        })?;
        if !peer.is_unspecified() {
            with_address(SocketAddr::new(peer.into(), 0), None, |addr, len| {
                // SAFETY: the connected destination contains the pinned peer address.
                checked(unsafe { libc::connect(raw, addr, len) }).map(|_| ())
            })?;
        }
        let buffers = SocketBuffers {
            recv_buffer: int_option(raw, libc::SOL_SOCKET, libc::SO_RCVBUF)? as usize,
            send_buffer: int_option(raw, libc::SOL_SOCKET, libc::SO_SNDBUF)? as usize,
        };
        Ok(Self {
            fd,
            local,
            peer,
            buffers,
            sealed: None,
        })
    }

    pub fn bind_sealed(
        local: Ipv4Addr,
        peer: Ipv4Addr,
        index: u32,
        key: &[u8; 32],
        client: bool,
    ) -> io::Result<Self> {
        let envelope = Envelope::new(key, client)?;
        let mut socket = Self::bind(local, peer, index)?;
        socket.sealed = Some(Sealed {
            envelope,
            tx: Mutex::new(SealBatch::default()),
        });
        Ok(socket)
    }

    /// Reconnect the same raw socket after the carrier authenticates the new WAN endpoint.
    pub fn reconnect(&mut self, peer: Ipv4Addr) -> io::Result<()> {
        if peer == self.local || peer.is_unspecified() || peer.is_multicast() || peer.is_broadcast()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        with_address(SocketAddr::new(peer.into(), 0), None, |addr, len| {
            checked(unsafe { libc::connect(self.fd.as_raw_fd(), addr, len) }).map(|_| ())
        })?;
        self.peer = peer;
        Ok(())
    }

    pub fn buffers(&self) -> SocketBuffers {
        self.buffers
    }
    pub fn peer(&self) -> SocketAddr {
        SocketAddr::new(self.peer.into(), 0)
    }

    pub fn payload<'a>(&self, packet: &'a [u8], from: SocketAddr) -> Option<&'a [u8]> {
        self.payload_with_lane(packet, from).map(|(p, _)| p)
    }

    pub fn payload_with_lane<'a>(
        &self,
        packet: &'a [u8],
        from: SocketAddr,
    ) -> Option<(&'a [u8], Option<u8>)> {
        if from.ip() != IpAddr::V4(self.peer) {
            return None;
        }
        decode_with_lane(packet, self.peer, self.local)
    }

    /// On a protected link never pass a legacy frame or damaged ciphertext to
    /// the Noise parser. `scratch` is shared across paths by the event loop.
    pub fn open_payload<'a>(
        &self,
        packet: &'a [u8],
        from: SocketAddr,
        scratch: &'a mut Vec<u8>,
    ) -> Option<&'a [u8]> {
        self.open_payload_with_lane(packet, from, scratch)
            .map(|(p, _)| p)
    }

    /// Open a GRE payload and report which ECMP lane (`None` = plain `0x88b5`,
    /// `Some(id)` = steered `0x0800` + 20-byte inner IPv4) carried it.
    pub fn open_payload_with_lane<'a>(
        &self,
        packet: &'a [u8],
        from: SocketAddr,
        scratch: &'a mut Vec<u8>,
    ) -> Option<(&'a [u8], Option<u8>)> {
        let (wire, lane) = self.payload_with_lane(packet, from)?;
        let opened = match &self.sealed {
            Some(sealed) => sealed.envelope.open(wire, scratch)?,
            None => wire,
        };
        Some((opened, lane))
    }

    pub fn receive(&self, out: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        // SAFETY: the kernel writes at most out.len() bytes. MSG_TRUNC reports the full length.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                out.as_mut_ptr().cast(),
                out.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize > out.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((n as usize, self.peer()))
    }

    pub fn send(&self, wire: &[u8], peer: SocketAddr, dscp: Option<u8>) -> io::Result<usize> {
        self.send_with_lane(wire, peer, dscp, None)
    }

    pub fn send_with_lane(
        &self,
        wire: &[u8],
        peer: SocketAddr,
        dscp: Option<u8>,
        lane: Option<u8>,
    ) -> io::Result<usize> {
        if peer != self.peer() || dscp.is_some_and(|v| v > 63) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if let Some(sealed) = &self.sealed {
            let mut tx = sealed.tx()?;
            sealed.envelope.seal(wire, &mut tx.records[0])?;
            self.send_encoded(&tx.records[0], dscp, lane)?;
        } else {
            self.send_encoded(wire, dscp, lane)?;
        }
        Ok(wire.len())
    }

    fn send_encoded(&self, wire: &[u8], dscp: Option<u8>, lane: Option<u8>) -> io::Result<()> {
        let steered = match lane {
            Some(id) => {
                Some(encode_steered_prefix(id, wire.len()).ok_or(io::ErrorKind::InvalidInput)?)
            }
            None => None,
        };
        let prefix: &[u8] = match &steered {
            Some(p) => p,
            None => &HEADER,
        };
        let mut pieces = [iov(prefix), iov(wire)];
        // SAFETY: a zeroed msghdr represents no address/control. Both iovecs and the
        // aligned optional TOS cmsg stay live and are read-only during sendmsg.
        let mut h: libc::msghdr = unsafe { mem::zeroed() };
        h.msg_iov = pieces.as_mut_ptr();
        h.msg_iovlen = pieces.len();
        let mut ancillary = [0usize; 4];
        if let Some(value) = dscp {
            let tos = i32::from(value) << 2;
            h.msg_control = ancillary.as_mut_ptr().cast();
            h.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<i32>() as _) as usize };
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&h);
                (*c).cmsg_level = libc::IPPROTO_IP;
                (*c).cmsg_type = libc::IP_TOS;
                (*c).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as _) as usize;
                libc::CMSG_DATA(c).cast::<i32>().write(tos);
            }
        }
        let n = unsafe {
            libc::sendmsg(
                self.fd.as_raw_fd(),
                &h,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != prefix.len() + wire.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    pub fn send_batch(&self, records: &[&[u8]], peer: SocketAddr) -> io::Result<usize> {
        self.send_batch_with_lane(records, peer, None)
    }

    pub fn send_batch_with_lane(
        &self,
        records: &[&[u8]],
        peer: SocketAddr,
        lane: Option<u8>,
    ) -> io::Result<usize> {
        if peer != self.peer() || records.is_empty() || records.len() > super::super::TX_BATCH {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if let Some(sealed) = &self.sealed {
            let mut tx = sealed.tx()?;
            for (plain, wire) in records.iter().zip(tx.records.iter_mut()) {
                sealed.envelope.seal(plain, wire)?;
            }
            let mut encoded = [&[][..]; super::super::TX_BATCH];
            for (slot, wire) in encoded.iter_mut().zip(tx.records.iter()) {
                *slot = wire;
            }
            return self.send_batch_encoded(&encoded[..records.len()], lane);
        }
        self.send_batch_encoded(records, lane)
    }

    fn send_batch_encoded(&self, records: &[&[u8]], lane: Option<u8>) -> io::Result<usize> {
        let mut prefixes = [[0u8; STEERED_PREFIX_LEN]; super::super::TX_BATCH];
        // SAFETY: all unpopulated C header fields are valid null/zero values.
        // Each submitted datagram has two initialized, synchronous read-only iovecs.
        let mut data = [[iov(&HEADER), iov(&[])]; super::super::TX_BATCH];
        let mut msgs: [libc::mmsghdr; super::super::TX_BATCH] = unsafe { mem::zeroed() };
        for (((entry, msg), prefix), wire) in data
            .iter_mut()
            .zip(&mut msgs)
            .zip(&mut prefixes)
            .zip(records)
        {
            if let Some(id) = lane {
                *prefix = encode_steered_prefix(id, wire.len()).ok_or(io::ErrorKind::InvalidInput)?;
                entry[0] = iov(prefix);
            }
            entry[1] = iov(wire);
            msg.msg_hdr.msg_iov = entry.as_mut_ptr();
            msg.msg_hdr.msg_iovlen = 2;
        }
        retry(|| {
            checked(unsafe {
                libc::sendmmsg(
                    self.fd.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    records.len() as _,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            })
            .map(|n| n as usize)
        })
    }
}

fn iov(data: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    }
}

#[cfg(test)]
fn decode(packet: &[u8], peer: Ipv4Addr, local: Ipv4Addr) -> Option<&[u8]> {
    decode_with_lane(packet, peer, local).map(|(p, _)| p)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_outer_addresses_length_df_and_exact_gre_header() {
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let b = Ipv4Addr::new(192, 0, 2, 2);
        let mut p = vec![0; 32];
        p[0] = 0x46;
        p[2..4].copy_from_slice(&32u16.to_be_bytes());
        p[6] = 0x40;
        p[9] = 47;
        p[12..16].copy_from_slice(&a.octets());
        p[16..20].copy_from_slice(&b.octets());
        p[24..28].copy_from_slice(&HEADER);
        p[28..].copy_from_slice(b"wire");
        assert_eq!(decode(&p, a, b), Some(&b"wire"[..]));
        // Outer DF cleared by a middlebox is accepted as long as unfragmented (MF/offset == 0).
        let mut df_clear = p.clone();
        df_clear[6] = 0;
        assert_eq!(decode(&df_clear, a, b), Some(&b"wire"[..]));
        assert_eq!(decode(&p, b, a), None);
        for (i, value) in [
            (0, 0x41),
            (2, 1),
            (6, 0x20),
            (6, 0x60),
            (7, 1),
            (9, 17),
            (24, 0x20),
            (25, 1),
            (26, 0x08),
            (27, 0),
        ] {
            let mut bad = p.clone();
            bad[i] = value;
            assert!(decode(&bad, a, b).is_none());
        }
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;
    use std::time::{Duration, Instant};
    #[test]
    #[ignore = "run in the private IPv4 namespace of the R182 component witness"]
    fn connected_gre_uses_one_kernel_protocol_and_independent_messages() {
        let local = Ipv4Addr::new(192, 0, 2, 101);
        let remote = Ipv4Addr::new(192, 0, 2, 102);
        let index = super::super::super::local_ifindex(local.into())
            .unwrap()
            .unwrap();
        let tx = GreSocket::bind(local, remote, index).unwrap();
        let rx = GreSocket::bind(remote, local, index).unwrap();
        assert_eq!(
            int_option(tx.as_fd().as_raw_fd(), libc::SOL_SOCKET, libc::SO_PROTOCOL).unwrap(),
            libc::IPPROTO_GRE
        );
        let peer = tx.peer();
        assert_eq!(tx.send(b"one", peer, Some(18)).unwrap(), 3);
        assert_eq!(tx.send_batch(&[b"two", b"three"], peer).unwrap(), 2);
        let start = Instant::now();
        let mut raw = [0; 1512];
        let mut records = Vec::new();
        while records.len() < 3 && start.elapsed() < Duration::from_secs(2) {
            match rx.receive(&mut raw) {
                Ok((n, src)) => {
                    let decoded = rx
                        .payload(&raw[..n], src)
                        .expect("valid GRE from pinned peer");
                    assert_eq!(raw[1] >> 2, if records.is_empty() { 18 } else { 0 });
                    records.push(decoded.to_vec());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(
            records,
            vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
        );
    }
}
