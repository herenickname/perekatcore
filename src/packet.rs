use crate::config::{Config, Role, Traffic};
use perekat_gateway::GatewayConfig;
use perekat_path_policy::TrafficClass;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub struct UdpFlow {
    endpoints: [u8; 8],
    ports: [u8; 4],
}

impl UdpFlow {
    pub fn client(self) -> Ipv4Addr {
        Ipv4Addr::from(<[u8; 4]>::try_from(&self.endpoints[..4]).unwrap())
    }
    pub fn destination(self) -> Ipv4Addr {
        Ipv4Addr::from(<[u8; 4]>::try_from(&self.endpoints[4..]).unwrap())
    }
}

/// NFQUEUE can copy just a prefix. Still validate the wire lengths against
/// the original datagram, and never interpret padding as application data.
pub fn udp_prefix(frame: &[u8], original_len: usize) -> Option<(UdpFlow, &[u8])> {
    if frame.len() < 28 || frame[0] >> 4 != 4 || frame[9] != 17 {
        return None;
    }
    let header = usize::from(frame[0] & 15) * 4;
    let end = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    if header < 20 || end > original_len || u16::from_be_bytes([frame[6], frame[7]]) & 0x3fff != 0 {
        return None;
    }
    let udp = frame.get(header..end.min(frame.len()))?;
    let len = usize::from(u16::from_be_bytes(udp.get(4..6)?.try_into().ok()?));
    if len < 8 || header + len > end {
        return None;
    }
    Some((
        UdpFlow {
            endpoints: frame[12..20].try_into().ok()?,
            ports: udp[..4].try_into().ok()?,
        },
        udp.get(8..len.min(udp.len()))?,
    ))
}

pub fn allowed_service_ip(service: Ipv4Addr, cfg: &Config) -> bool {
    if let Some(GatewayConfig::Server {
        egress_source_ip, ..
    }) = &cfg.gateway
    {
        if *egress_source_ip == service {
            return false;
        }
    }
    let o = service.octets();
    if service.is_private()
        || service.is_loopback()
        || service.is_link_local()
        || o[0] == 0
        || o[0] >= 224
        || o[0] == 100 && (64..128).contains(&o[1])
        || o[0] == 198 && (o[1] == 18 || o[1] == 19)
        || service == cfg.tun.local
        || service == cfg.tun.peer
    {
        return false;
    }
    if cfg.failover.as_ref().is_some_and(|b| {
        b.peers
            .iter()
            .any(|a| a.ip() == std::net::IpAddr::V4(service))
    }) {
        return false;
    }
    !cfg.paths.iter().any(|p| {
        p.local.ip() == std::net::IpAddr::V4(service)
            || p.peer
                .is_some_and(|a| a.ip() == std::net::IpAddr::V4(service))
    })
}

/// Current end-host profile. Ordinary IPv4 headers have a single verifiable
/// source and destination even on a non-initial IP fragment.
pub fn allowed(bytes: &[u8], cfg: &Config, inbound: bool) -> bool {
    if bytes.len() < 20
        || bytes[0] != 0x45
        || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) != bytes.len()
    {
        return false;
    }
    let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    let tun = &cfg.tun;
    let end_host = if inbound {
        src == tun.peer && dst == tun.local
    } else {
        src == tun.local && dst == tun.peer
    };
    if end_host {
        return true;
    }
    if cfg.gateway.is_none() {
        return false;
    }
    let client_vip = if cfg.role == Role::Client {
        tun.local
    } else {
        tun.peer
    };
    let service = if (cfg.role == Role::Client) != inbound {
        if src != client_vip {
            return false;
        }
        dst
    } else {
        if dst != client_vip {
            return false;
        }
        src
    };
    allowed_service_ip(service, cfg)
}

pub(crate) fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut words = bytes.chunks_exact(2);
    let mut sum: u32 = words
        .by_ref()
        .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
        .sum();
    if let [last] = words.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// On authenticated gateway ingress the SYN advertises a limit for the
/// opposite direction, where this gateway will send through its own TUN.
pub fn clamp_gateway_syn_mss(ip: &mut [u8], cfg: &Config, mtu: u16) -> bool {
    if ip.len() < 44 || ip[0] != 0x45 || ip[9] != 6 || ip[33] & 0x07 != 0x02 {
        return false;
    }
    if (!cfg.traffic.destination_mtu
        && (cfg.gateway.is_none()
            || (ip[12..16] == cfg.tun.peer.octets() && ip[16..20] == cfg.tun.local.octets())))
        || usize::from(u16::from_be_bytes([ip[2], ip[3]])) != ip.len()
        || u16::from_be_bytes([ip[6], ip[7]]) & !0x4000 != 0
        || mtu < 68
    {
        return false;
    }
    let tcp = &mut ip[20..];
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if !(24..=tcp.len()).contains(&header_len) {
        return false;
    }

    // Scan the complete options first. Authentication or a malformed tail
    // after MSS must leave the entire segment untouched.
    let mut pos = 20;
    let mut mss_offset = None;
    while pos < header_len {
        let kind = tcp[pos];
        match kind {
            0 if tcp[pos..header_len].iter().all(|&b| b == 0) => break,
            0 | 19 | 29 => return false, // malformed padding, TCP-MD5 or TCP-AO
            1 => {
                pos += 1;
                continue;
            }
            _ => {}
        }
        if pos + 2 > header_len {
            return false;
        }
        let len = usize::from(tcp[pos + 1]);
        if len < 2 || pos + len > header_len {
            return false;
        }
        match kind {
            2 if len == 4 && mss_offset.is_none() => mss_offset = Some(pos + 2),
            2 => return false,
            3 if len != 3 => return false,
            4 if len != 2 => return false,
            5 if len < 10 || (len - 2) % 8 != 0 => return false,
            8 if len != 10 => return false,
            _ => {}
        }
        pos += len;
    }
    let Some(i) = mss_offset else { return false };
    let old = u16::from_be_bytes([tcp[i], tcp[i + 1]]);
    let new = mtu - 40;
    if old <= new {
        return false;
    }
    // RFC 1624 incremental update, preserving the checksum contribution of
    // every other byte (including Fast Open data). An odd MSS straddles two
    // checksum words, so its low byte contributes in the high-byte position.
    let aligned = |v: u16| if i % 2 == 0 { v } else { v.swap_bytes() };
    let old_sum = u16::from_be_bytes([tcp[16], tcp[17]]);
    let mut sum = u32::from(!old_sum) + u32::from(!aligned(old)) + u32::from(aligned(new));
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    tcp[i..i + 2].copy_from_slice(&new.to_be_bytes());
    true
}

/// Build a local IPv4 ICMP Destination Unreachable / Fragmentation Needed
/// for an admitted TUN packet. The next-hop MTU is measured in inner IP bytes.
pub fn frag_needed(packet: &[u8], router: Ipv4Addr, mtu: u16, out: &mut [u8]) -> Option<usize> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0xf) * 4;
    if ihl < 20
        || packet.len() < ihl + 8
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || mtu < 68
        || packet.len() <= usize::from(mtu)
        || u16::from_be_bytes([packet[6], packet[7]]) != 0x4000
        || internet_checksum(&packet[..ihl]) != 0
    {
        return None;
    }
    // Suppress errors for invalid, multicast or limited broadcast addresses,
    // and for ICMP errors themselves. The TUN has no link-layer broadcasts.
    let unicast = |first: u8| (1..224).contains(&first) && first != 127;
    if !unicast(packet[12])
        || !unicast(packet[16])
        || (packet[9] == 1 && matches!(packet[ihl], 3 | 4 | 5 | 11 | 12))
    {
        return None;
    }

    // RFC 1812: include as much of the original datagram as fits in 576
    // bytes. At minimum the quote must cover the IP header and 8 data bytes.
    let len = (28 + packet.len()).min(576).min(out.len());
    if len < 28 + ihl + 8 {
        return None;
    }
    let reply = &mut out[..len];
    reply[..28].fill(0);
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    reply[6] = 0x40; // Atomic datagram; the IP ID can be zero.
    reply[8] = 64;
    reply[9] = 1;
    reply[12..16].copy_from_slice(&router.octets());
    reply[16..20].copy_from_slice(&packet[12..16]);
    let header_checksum = internet_checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    reply[20] = 3;
    reply[21] = 4;
    reply[26..28].copy_from_slice(&mtu.to_be_bytes());
    reply[28..].copy_from_slice(&packet[..len - 28]);
    let icmp_checksum = internet_checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    Some(len)
}

/// Fragment or re-fragment a DF-clear IPv4 datagram with the Home 2
/// 20-byte header. All validation precedes the first emitted fragment.
pub fn fragments(ip: &[u8], mtu: u16, mut emit: impl FnMut(&mut [u8])) -> bool {
    let mtu = usize::from(mtu);
    if mtu < 68
        || ip.len() <= mtu
        || ip[0] != 0x45
        || usize::from(u16::from_be_bytes([ip[2], ip[3]])) != ip.len()
        || internet_checksum(&ip[..20]) != 0
    {
        return false;
    }
    let flags_offset = u16::from_be_bytes([ip[6], ip[7]]);
    let more = flags_offset & 0x2000 != 0;
    let base = usize::from(flags_offset & 0x1fff) * 8;
    let payload = &ip[20..];
    if flags_offset & 0xc000 != 0
        || (more && payload.len() % 8 != 0)
        || base + payload.len() + 20 > usize::from(u16::MAX)
    {
        return false;
    }

    let capacity = mtu - 20;
    let aligned = capacity & !7;
    let mut buf = vec![0; mtu];
    let mut pos = 0;
    while pos < payload.len() {
        let remaining = payload.len() - pos;
        let len = if remaining <= capacity { remaining } else { aligned };
        let end = pos + len;
        let size = 20 + len;
        buf[..20].copy_from_slice(&ip[..20]);
        buf[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        let mut offset = ((base + pos) / 8) as u16;
        if more || end < payload.len() {
            offset |= 0x2000;
        }
        buf[6..8].copy_from_slice(&offset.to_be_bytes());
        buf[10..12].fill(0);
        let checksum = internet_checksum(&buf[..20]);
        buf[10..12].copy_from_slice(&checksum.to_be_bytes());
        buf[20..size].copy_from_slice(&payload[pos..end]);
        emit(&mut buf[..size]);
        pos = end;
    }
    true
}

pub fn classify(p: &[u8], config: &Traffic) -> TrafficClass {
    if p.len() >= 20 && config.realtime_dscp.contains(&(p[1] >> 2)) {
        return TrafficClass::Realtime;
    }
    if !config.realtime_tcp_ports.is_empty()
        && tcp_flow(p).is_some()
        && [20, 22].iter().any(|&i| {
            config
                .realtime_tcp_ports
                .contains(&u16::from_be_bytes([p[i], p[i + 1]]))
        })
    {
        return TrafficClass::Realtime;
    }
    if p.len() >= 28
        && p[0] == 0x45
        && p[9] == 17
        && (u16::from_be_bytes([p[6], p[7]]) & 0x3fff) == 0
    {
        let src = u16::from_be_bytes([p[20], p[21]]);
        let dst = u16::from_be_bytes([p[22], p[23]]);
        if config.realtime_udp_ports.contains(&src) || config.realtime_udp_ports.contains(&dst) {
            return TrafficClass::Realtime;
        }
    }
    TrafficClass::Bulk
}

/// Canonical end-point pair, used only to keep the two directions of a TCP
/// connection on stable paths. There is no service-port or destination policy.
pub fn tcp_flow(p: &[u8]) -> Option<(u64, u64)> {
    if p.len() < 40
        || p[0] != 0x45
        || p[9] != 6
        || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0
        || !(20..=p.len() - 20).contains(&(usize::from(p[32] >> 4) * 4))
    {
        return None;
    }
    let endpoint = |ip: usize, port: usize| {
        let addr = u32::from_be_bytes(p[ip..ip + 4].try_into().unwrap());
        (u64::from(addr) << 16) | u64::from(u16::from_be_bytes([p[port], p[port + 1]]))
    };
    let (a, b) = (endpoint(12, 20), endpoint(16, 22));
    Some((a.min(b), a.max(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finish_header(ip: &mut [u8]) {
        let ihl = usize::from(ip[0] & 15) * 4;
        ip[10..12].fill(0);
        let checksum = internet_checksum(&ip[..ihl]);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    fn test_datagram(size: u16, flags_offset: u16) -> Vec<u8> {
        let mut ip = vec![0u8; usize::from(size)];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&size.to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        ip[8..10].copy_from_slice(&[64, 6]);
        ip[12..20].copy_from_slice(&[10, 77, 0, 1, 203, 0, 113, 10]);
        for (i, b) in ip[20..].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        finish_header(&mut ip);
        ip
    }

    #[test]
    fn udp_queue_prefix_checks_wire_lengths_and_excludes_padding() {
        let mut frame = test_datagram(80, 0x4000);
        frame[0] = 0x46;
        frame[9] = 17;
        frame[28..30].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(udp_prefix(&frame, 80).unwrap().1, &frame[32..64]);
        assert_eq!(udp_prefix(&frame[..42], 80).unwrap().1, &frame[32..42]);
        assert!(udp_prefix(&frame[..42], 42).is_none());
        assert!(udp_prefix(&frame[..31], 80).is_none());
        frame[28..30].copy_from_slice(&70u16.to_be_bytes());
        assert!(udp_prefix(&frame, 80).is_none());
        frame[28..30].copy_from_slice(&40u16.to_be_bytes());
        frame[6] = 0x20;
        assert!(udp_prefix(&frame, 80).is_none());
    }

    #[test]
    fn frag_needed_quotes_exact_bytes_to_sender_in_each_direction() {
        let mut ip = test_datagram(701, 0x4000);
        let cases = [
            (Ipv4Addr::new(10, 77, 0, 2), 0x2421u16, 0x261cu16),
            (Ipv4Addr::new(10, 77, 0, 1), 0xf264u16, 0xf45fu16),
        ];
        for (router, full_sum, odd_sum) in cases {
            for (capacity, len, header_sum, icmp_sum) in [
                (600, 576, full_sum, 0x53f0u16),
                (69, 69, odd_sum, 0x8c3fu16),
            ] {
                let mut out = vec![0xdd; capacity];
                assert_eq!(frag_needed(&ip, router, 600, &mut out), Some(len));
                assert_eq!(out[0], 0x45);
                assert_eq!(&out[2..4], &(len as u16).to_be_bytes());
                assert_eq!(&out[8..10], &[64, 1]);
                assert_eq!(&out[10..12], &header_sum.to_be_bytes());
                assert_eq!(&out[12..16], &router.octets());
                assert_eq!(&out[16..20], &ip[12..16]);
                assert_eq!(&out[20..22], &[3, 4]);
                assert_eq!(&out[22..24], &icmp_sum.to_be_bytes());
                assert_eq!(&out[24..28], &[0, 0, 0x02, 0x58]);
                assert_eq!(&out[28..len], &ip[..len - 28]);
                assert!(out[len..].iter().all(|&b| b == 0xdd));
            }
            for i in 0..4 {
                ip.swap(12 + i, 16 + i);
            }
            finish_header(&mut ip);
        }
    }

    #[test]
    fn frag_needed_obeys_df_error_and_quote_limits() {
        let router = Ipv4Addr::new(10, 77, 0, 2);
        let mut out = [0u8; 576];
        let ip = test_datagram(701, 0x4000);
        assert!(frag_needed(&ip, router, 701, &mut out).is_none());
        assert!(frag_needed(&ip, router, 67, &mut out).is_none());
        assert!(frag_needed(&ip, router, 600, &mut out[..55]).is_none());
        assert!(frag_needed(&ip[..700], router, 600, &mut out).is_none());
        let mut malformed = ip.clone();
        malformed[10] ^= 1;
        assert!(frag_needed(&malformed, router, 600, &mut out).is_none());
        for flags in [0, 0x2000, 0x4001, 0x6000, 0xc000] {
            assert!(frag_needed(&test_datagram(701, flags), router, 600, &mut out).is_none());
        }
        for index in [12, 16] {
            for address in [[0; 4], [127, 0, 0, 1], [224, 0, 0, 1], [255; 4]] {
                let mut non_unicast = ip.clone();
                non_unicast[index..index + 4].copy_from_slice(&address);
                finish_header(&mut non_unicast);
                assert!(frag_needed(&non_unicast, router, 600, &mut out).is_none());
            }
        }
        let mut options = ip;
        options[0] = 0x46;
        options[9] = 1;
        finish_header(&mut options);
        for kind in [3, 4, 5, 11, 12] {
            options[24] = kind;
            assert!(frag_needed(&options, router, 600, &mut out).is_none());
        }
        options[24] = 8; // Echo request after the four bytes of IPv4 options.
        assert!(frag_needed(&options, router, 600, &mut out[..59]).is_none());
        assert_eq!(frag_needed(&options, router, 600, &mut out[..60]), Some(60));
        assert_eq!(&out[28..60], &options[..32]);
    }

    #[test]
    fn fragments_preserve_data_id_checksum_and_original_fragment_extent() {
        // MTU 93 allows 73 data bytes in the last fragment and 72 elsewhere.
        for (flags, size, lengths) in [
            (0, 237, [72, 72, 73]),
            (0x0005, 237, [72, 72, 73]),
            (0x2005, 236, [72, 72, 72]),
        ] {
            let ip = test_datagram(size, flags);
            let mut payload = Vec::new();
            let mut count = 0;
            assert!(fragments(&ip, 93, |part| {
                let data_len = lengths[count];
                assert_eq!(part.len(), data_len + 20);
                assert_eq!(usize::from(u16::from_be_bytes([part[2], part[3]])), part.len());
                assert_eq!(&part[4..6], &ip[4..6]);
                assert_eq!(internet_checksum(&part[..20]), 0);
                assert_eq!(&part[8..10], &ip[8..10]);
                assert_eq!(&part[12..20], &ip[12..20]);
                let field = u16::from_be_bytes([part[6], part[7]]);
                assert_eq!(field & 0x1fff, (flags & 0x1fff) + (payload.len() / 8) as u16);
                assert_eq!(field >> 13, u16::from(count < 2 || flags & 0x2000 != 0));
                payload.extend_from_slice(&part[20..]);
                part.fill(0); // The emit callback may modify its scratch buffer.
                count += 1;
            }));
            assert_eq!(count, 3);
            assert_eq!(payload, ip[20..]);
        }
    }

    #[test]
    fn fragmentation_rejects_invalid_inputs_before_emitting_anything() {
        let mut invalid = vec![
            test_datagram(200, 0x4000), // DF
            test_datagram(200, 0x8000), // reserved flag
            test_datagram(201, 0x2002), // nonfinal unaligned payload
            test_datagram(200, 0x1fff), // reassembled IP would exceed 65535
            test_datagram(68, 0),       // already fits
            vec![],
        ];
        let mut bad_checksum = test_datagram(200, 0);
        bad_checksum[10] ^= 1;
        invalid.push(bad_checksum);
        let mut with_options = test_datagram(200, 0);
        with_options[0] = 0x46;
        finish_header(&mut with_options);
        invalid.push(with_options);
        for ip in invalid {
            assert!(!fragments(&ip, 68, |_| panic!("invalid input emitted")));
        }
    }
    #[test]
    fn affinity_keeps_both_tcp_directions_and_excludes_fragments() {
        let mut p = [0u8; 40];
        p[0] = 0x45;
        p[9] = 6;
        p[32] = 0x50;
        p[12..20].copy_from_slice(&[10, 1, 1, 1, 10, 1, 1, 2]);
        p[20..24].copy_from_slice(&[0x88, 0xa1, 0x1, 0xbb]);
        let original = tcp_flow(&p).unwrap();
        for i in 0..4 {
            p.swap(12 + i, 16 + i);
        }
        for i in 0..2 {
            p.swap(20 + i, 22 + i);
        }
        assert_eq!(tcp_flow(&p), Some(original));
        p[21] ^= 1;
        assert_ne!(tcp_flow(&p), Some(original));
        p[6] = 0x20;
        assert_eq!(tcp_flow(&p), None);
        p[6] = 0;
        p[9] = 17;
        assert_eq!(tcp_flow(&p), None);
    }
    fn gateway(role: &str) -> Config {
        let (local, peer) = if role == "client" {
            ("10.77.0.1", "10.77.0.2")
        } else {
            ("10.77.0.2", "10.77.0.1")
        };
        let gw = if role == "client" {
            serde_json::json!({"mode":"client","lan_interface":"lan0","source_cidr":"192.168.1.0/24","table_id":48060,"rule_priority":18060})
        } else {
            serde_json::json!({"mode":"server","egress_interface":"wan0","egress_source_ip":"192.0.2.6"})
        };
        serde_json::from_value(serde_json::json!({"role":role,"private_key_file":"/keys/local","peer_public_key":"ab".repeat(32),
            "tun":{"name":"rt0","local":local,"peer":peer},"paths":[{"name":"p","local":"192.0.2.1:4000","peer":"192.0.2.2:4000"}],
            "gateway":gw})).unwrap()
    }
    fn ipv4(src: [u8; 4], dst: [u8; 4]) -> [u8; 28] {
        let mut packet = [0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet
    }

    fn tcp_checksum(ip: &[u8]) -> u16 {
        let mut pseudo = Vec::from(&ip[12..20]);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((ip.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&ip[20..]);
        internet_checksum(&pseudo)
    }

    fn gateway_syn(cfg: &Config, options: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let mut ip = test_datagram((40 + options.len() + 3) as u16, 0x4000);
        if cfg.role == Role::Client {
            ip[12..20].copy_from_slice(&[203, 0, 113, 10, 10, 77, 0, 1]);
        }
        finish_header(&mut ip);
        ip[32] = ((20 + options.len()) / 4) as u8 * 16;
        ip[33] = if cfg.role == Role::Client { 0x12 } else { 0x02 };
        ip[40..40 + options.len()].copy_from_slice(options);
        ip[36..38].fill(0);
        let check = tcp_checksum(&ip);
        ip[36..38].copy_from_slice(&check.to_be_bytes());
        ip
    }

    #[test]
    fn gateway_syn_mss_updates_only_option_and_checksum_on_both_roles() {
        for role in ["client", "server"] {
            let cfg = gateway(role);
            for pad in 0..=3 {
                let mut options = vec![1; pad];
                options.extend_from_slice(&[2, 4, 5, 180, 3, 3, 7, 1]);
                options.resize(options.len().next_multiple_of(4), 0);
                let mut ip = gateway_syn(&cfg, &options);
                let before = ip.clone();
                assert!(allowed(&ip, &cfg, true));
                assert_eq!(tcp_checksum(&ip), 0);
                assert!(clamp_gateway_syn_mss(&mut ip, &cfg, 1404));
                assert_eq!(tcp_checksum(&ip), 0);
                assert_eq!(internet_checksum(&ip[..20]), 0);
                let start = 42 + pad;
                assert_eq!(ip[start..start + 2], 1364u16.to_be_bytes());
                for i in 0..ip.len() {
                    if !(36..38).contains(&i) && !(start..start + 2).contains(&i) {
                        assert_eq!(ip[i], before[i]);
                    }
                }
                assert!(!clamp_gateway_syn_mss(&mut ip, &cfg, 1404));
            }
        }
    }

    #[test]
    fn gateway_syn_mss_preserves_authenticated_and_malformed_options() {
        let cfg = gateway("server");
        for options in [
            &[][..],
            &[1, 1, 1, 1],
            &[2, 4, 4, 0],
            &[2, 4, 5, 180, 19, 18, 0, 0],
            &[29, 4, 0, 0, 2, 4, 5, 180],
            &[2, 4, 5, 180, 2, 4, 5, 181],
            &[2, 4, 5, 180, 3, 1, 0, 0],
            &[2, 4, 5, 180, 3, 4, 0, 0],
            &[2, 4, 5, 180, 8, 10, 0, 0],
            &[2, 4, 5, 180, 1, 1, 1, 200],
            &[2, 4, 5, 180, 0, 0, 1, 0],
            &[2, 3, 5, 180],
        ] {
            let mut ip = gateway_syn(&cfg, options);
            let before = ip.clone();
            assert!(!clamp_gateway_syn_mss(&mut ip, &cfg, 1404));
            assert_eq!(ip, before);
        }
    }

    #[test]
    fn gateway_syn_mss_leaves_other_packets_and_end_host_traffic_intact() {
        let mut cfg = gateway("client");
        let transit = gateway_syn(&cfg, &[2, 4, 5, 180]);
        for (offset, byte) in [(0, 0x65), (9, 17), (3, 1), (6, 0x20), (7, 1),
                               (32, 0xf0), (32, 0x40), (33, 0x10), (33, 0x06), (33, 0x03)] {
            let mut ip = transit.clone();
            ip[offset] = byte;
            let before = ip.clone();
            assert!(!clamp_gateway_syn_mss(&mut ip, &cfg, 1404));
            assert_eq!(ip, before);
        }
        let mut local = transit.clone();
        local[12..16].copy_from_slice(&cfg.tun.peer.octets());
        local[16..20].copy_from_slice(&cfg.tun.local.octets());
        let before = local.clone();
        assert!(allowed(&local, &cfg, true));
        assert!(!clamp_gateway_syn_mss(&mut local, &cfg, 1404));
        assert_eq!(local, before);
        cfg.gateway = None;
        let mut ip = transit.clone();
        assert!(!clamp_gateway_syn_mss(&mut ip, &cfg, 1404));
        assert_eq!(ip, transit);
    }

    #[test]
    fn gateways_require_the_authenticated_vip_on_each_direction() {
        let client = gateway("client");
        let server = gateway("server");
        let vip = [10, 77, 0, 1];
        let svc = [203, 0, 113, 10];
        let outgoing = ipv4(vip, svc);
        let incoming = ipv4(svc, vip);
        assert!(allowed(&outgoing, &client, false));
        assert!(allowed(&outgoing, &server, true));
        assert!(allowed(&incoming, &server, false));
        assert!(allowed(&incoming, &client, true));
        assert!(!allowed(&outgoing, &client, true));
        assert!(!allowed(&incoming, &server, true));
        for forbidden in [
            [127, 0, 0, 1],
            [169, 254, 1, 1],
            [192, 168, 1, 7],
            [192, 0, 2, 2],
            [192, 0, 2, 6],
        ] {
            assert!(!allowed(&ipv4(vip, forbidden), &server, true));
        }
        let mut no_gw = client;
        no_gw.gateway = None;
        assert!(!allowed(&outgoing, &no_gw, false));
        assert!(allowed(&ipv4(vip, [10, 77, 0, 2]), &no_gw, false));
    }
    #[test]
    fn class_uses_explicit_ports_and_dscp() {
        let cfg = Traffic {
            qos: None,
            destination_mtu: false,
            multipath_tcp: false,
            multipath_rate_bias: false,
            multipath_mode: None,
            flow_affinity_receipts: false,
            compact_mtu: None,
            compact_six: None,
            batch_send: Some(false),
            fast_roaming: Some(false),
            bulk_fec: Some(false),
            bulk_fec_dual: Some(false),
            bulk_arq: Some(false),
            arq_fec: Some(false),
            batch_receive: Some(false),
            probe_repair: None,
            tun_gso: Some(false),
            tun_gro: Some(false),
            realtime_udp_ports: vec![49114],
            realtime_tcp_ports: vec![],
            realtime_dscp: vec![46],
            outer_realtime_dscp: None,
        };
        let mut p = [0; 28];
        p[0] = 0x45;
        p[9] = 17;
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(classify(&p, &cfg), TrafficClass::Bulk);
        p[22..24].copy_from_slice(&49114u16.to_be_bytes());
        assert_eq!(classify(&p, &cfg), TrafficClass::Realtime);
        p[7] = 1;
        assert_eq!(classify(&p, &cfg), TrafficClass::Bulk);
        p[1] = 46 << 2;
        assert_eq!(classify(&p, &cfg), TrafficClass::Realtime);
    }
}
