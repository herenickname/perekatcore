//! GREv0 ECMP lane framing.
//!
//! When the upstream path is healthy (`lane == None`), Perekat transmits standard
//! 4-byte GREv0 headers with EtherType `0x88b5` (zero extra overhead).
//! When directional packet loss triggers ECMP lane steering (`lane == Some(id)`),
//! frames switch to EtherType `0x0800` (IPv4) followed by a 20-byte synthetic
//! inner IPv4 header (`proto = 253`, RFC 3692 experimental) carrying distinct
//! inner `10.77.x.y` endpoints per `lane_id` so upstream ECMP routers hash the
//! GRE flow across alternative branches. Receivers always accept both formats
//! transparently.

use std::net::Ipv4Addr;

/// 4-byte GREv0 header for normal zero-overhead transport (`EtherType 0x88b5`).
pub const HEADER_PLAIN: [u8; 4] = [0x00, 0x00, 0x88, 0xb5];

/// 4-byte GREv0 header for ECMP-steered transport (`EtherType 0x0800` = IPv4).
pub const HEADER_IPV4: [u8; 4] = [0x00, 0x00, 0x08, 0x00];

/// Additional outer wire overhead (20-byte synthetic inner IPv4 header) when
/// ECMP lane steering is active. Zero when `lane == None`.
pub const GRE_LANE_OVERHEAD: usize = 20;

/// Combined 4-byte GRE header + 20-byte synthetic inner IPv4 header.
pub const STEERED_PREFIX_LEN: usize = 4 + GRE_LANE_OVERHEAD;

/// RFC 3692 experimental protocol number used inside the synthetic inner IPv4
/// header so middleboxes treat it as generic IPv4 without TCP/UDP DPI parsing.
pub const SYNTH_PROTO: u8 = 253;

const IPPROTO_GRE: u8 = 47;

/// Compute RFC 791 ones'-complement IPv4 header checksum over an even-length slice.
#[inline]
pub fn ipv4_checksum(header: &[u8; 20]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i < 20 {
        sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        i += 2;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Deterministic, well-dispersed `10.77.x.y` synthetic endpoints for `lane_id`.
///
/// The raw `lane_id` sits directly in `src[2]` so decoding is O(1) and exact.
/// The remaining octets are bijectively mixed so adjacent lane IDs (1, 2, 3, ...)
/// spread evenly across XOR/CRC/Toeplitz L3 ECMP hashers while avoiding `.0`/`.255`.
#[inline]
pub fn lane_endpoints(lane_id: u8) -> ([u8; 4], [u8; 4]) {
    let mix1 = lane_id.wrapping_mul(37) ^ 0x5a;
    let mix2 = lane_id.wrapping_mul(73) ^ 0xa5;
    let mix3 = lane_id.wrapping_mul(113) ^ 0x3c;
    // Clamp last octets away from 0 and 255 to look like ordinary host addresses.
    let src_last = (mix1 % 253) + 1;
    let dst_third = mix2;
    let dst_last = (mix3 % 253) + 1;
    ([10, 77, lane_id, src_last], [10, 77, dst_third, dst_last])
}

/// Build the 24-byte GRE(`0x0800`) + 20-byte synthetic inner IPv4 prefix for a
/// payload of `payload_len` bytes. Returns `None` if `payload_len` overflows IPv4.
#[inline]
pub fn encode_steered_prefix(lane_id: u8, payload_len: usize) -> Option<[u8; STEERED_PREFIX_LEN]> {
    if payload_len == 0 {
        return None;
    }
    let total_len = u16::try_from(GRE_LANE_OVERHEAD.checked_add(payload_len)?).ok()?;
    let (src, dst) = lane_endpoints(lane_id);
    let mut ip = [0u8; 20];
    ip[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[6] = 0x40; // DF
    ip[8] = 64; // TTL
    ip[9] = SYNTH_PROTO;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let csum = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut prefix = [0u8; STEERED_PREFIX_LEN];
    prefix[..4].copy_from_slice(&HEADER_IPV4);
    prefix[4..].copy_from_slice(&ip);
    Some(prefix)
}

/// Decode a raw outer IPv4+GRE packet received from a `SOCK_RAW / IPPROTO_GRE` socket.
///
/// Accepts both plain `0x88b5` (`lane = None`) and ECMP-steered `0x0800` + 20-byte
/// synthetic inner IPv4 (`lane = Some(lane_id)`). Returns `(payload, lane)`.
pub fn decode_with_lane(
    packet: &[u8],
    peer: Ipv4Addr,
    local: Ipv4Addr,
) -> Option<(&[u8], Option<u8>)> {
    if packet.len() < 25
        || packet[0] >> 4 != 4
        || packet[9] != IPPROTO_GRE
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
        || packet[12..16] != peer.octets()
        || packet[16..20] != local.octets()
    {
        return None;
    }
    let outer_ihl = usize::from(packet[0] & 15) * 4;
    if outer_ihl < 20 {
        return None;
    }
    let gre = packet.get(outer_ihl..outer_ihl + 4)?;
    if gre == HEADER_PLAIN {
        let record = packet.get(outer_ihl + 4..)?;
        return (!record.is_empty()).then_some((record, None));
    }
    if gre == HEADER_IPV4 {
        let inner = packet.get(outer_ihl + 4..)?;
        if inner.len() <= GRE_LANE_OVERHEAD
            || inner[0] != 0x45
            || inner[9] != SYNTH_PROTO
            || usize::from(u16::from_be_bytes([inner[2], inner[3]])) != inner.len()
            || u16::from_be_bytes([inner[6], inner[7]]) & 0x3fff != 0
            || inner[12] != 10
            || inner[13] != 77
        {
            return None;
        }
        let header: &[u8; 20] = inner[..20].try_into().ok()?;
        if ipv4_checksum(header) != 0 {
            return None;
        }
        let lane_id = inner[14];
        let (expected_src, expected_dst) = lane_endpoints(lane_id);
        if inner[12..16] != expected_src || inner[16..20] != expected_dst {
            return None;
        }
        return Some((&inner[GRE_LANE_OVERHEAD..], Some(lane_id)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_outer(peer: Ipv4Addr, local: Ipv4Addr, ihl_words: u8, body: &[u8]) -> Vec<u8> {
        let ihl = usize::from(ihl_words) * 4;
        let total = (ihl + body.len()) as u16;
        let mut p = vec![0u8; ihl + body.len()];
        p[0] = 0x40 | ihl_words;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[6] = 0x40;
        p[9] = IPPROTO_GRE;
        p[12..16].copy_from_slice(&peer.octets());
        p[16..20].copy_from_slice(&local.octets());
        p[ihl..].copy_from_slice(body);
        p
    }

    #[test]
    fn roundtrip_plain_and_steered_lanes() {
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let local = Ipv4Addr::new(192, 0, 2, 2);
        let payload = b"perekat-authenticated-record";

        // Plain 0x88b5
        let mut plain_body = Vec::from(HEADER_PLAIN);
        plain_body.extend_from_slice(payload);
        let plain_pkt = wrap_outer(peer, local, 6, &plain_body);
        assert_eq!(
            decode_with_lane(&plain_pkt, peer, local),
            Some((&payload[..], None))
        );
        // DF cleared by middlebox still accepted
        let mut df_clear = plain_pkt.clone();
        df_clear[6] = 0;
        assert_eq!(
            decode_with_lane(&df_clear, peer, local),
            Some((&payload[..], None))
        );

        // Steered 0x0800 across all 256 lane IDs
        let mut seen_pairs = std::collections::HashSet::new();
        for lane in 0u8..=255 {
            let prefix = encode_steered_prefix(lane, payload.len()).expect("valid prefix");
            let mut body = Vec::from(prefix);
            body.extend_from_slice(payload);
            let pkt = wrap_outer(peer, local, 5, &body);
            assert_eq!(
                decode_with_lane(&pkt, peer, local),
                Some((&payload[..], Some(lane)))
            );
            let (src, dst) = lane_endpoints(lane);
            assert!(src[3] >= 1 && src[3] <= 254);
            assert!(dst[3] >= 1 && dst[3] <= 254);
            assert!(seen_pairs.insert((src, dst)));
        }
    }

    #[test]
    fn rejects_corrupted_steered_inner_headers() {
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let local = Ipv4Addr::new(192, 0, 2, 2);
        let payload = b"wire";
        let prefix = encode_steered_prefix(7, payload.len()).unwrap();
        let mut body = Vec::from(prefix);
        body.extend_from_slice(payload);
        let pkt = wrap_outer(peer, local, 5, &body);
        assert_eq!(
            decode_with_lane(&pkt, peer, local),
            Some((&payload[..], Some(7)))
        );

        // Reject wrong checksum, wrong proto, wrong inner length, fragmented inner,
        // spoofed endpoints, empty payload, wrong outer peer.
        assert!(decode_with_lane(&pkt, local, peer).is_none());
        for (idx, val) in [
            (20, 0x20), // GRE flags
            (22, 0x08), // bad ethertype with 23=0x01
            (24, 0x46), // inner IHL != 5
            (26, 0x01), // wrong inner total_len
            (30, 0x20), // inner MF fragment flag
            (33, 17),   // inner proto UDP instead of 253
            (34, pkt[34] ^ 1), // bad inner checksum
            (36, 192),  // wrong src prefix
            (39, pkt[39] ^ 1), // mismatched deterministic src_last
            (40, 192),  // wrong dst prefix
        ] {
            let mut bad = pkt.clone();
            bad[idx] = val;
            if idx == 22 {
                bad[23] = 0x01;
            }
            assert!(
                decode_with_lane(&bad, peer, local).is_none(),
                "expected reject for byte {idx} = {val:#x}"
            );
        }
        // Empty payload after synthetic inner IPv4 must be rejected.
        assert!(encode_steered_prefix(1, 0).is_none());
    }
}
