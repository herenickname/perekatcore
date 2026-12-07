//! Bounded classifiers for the start of an outbound application flow.

#[cfg(target_os = "linux")]
pub(crate) mod egress;

const PEER_PROTOCOL: &[u8] = b"\x13BitTorrent protocol";
pub(crate) const TCP_PREFIX_LIMIT: usize = 1024;
pub(crate) const MAX_DHT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Detection {
    BitTorrent,
    Other,
    NeedMore,
}

/// Accepts the contiguous prefix starting at stream offset zero.
pub(crate) fn tcp_prefix(prefix: &[u8]) -> Detection {
    use Detection::*;
    if prefix.starts_with(PEER_PROTOCOL) {
        return BitTorrent;
    }
    if PEER_PROTOCOL.starts_with(prefix) || b"GET /".starts_with(prefix) {
        return NeedMore;
    }
    let prefix = &prefix[..prefix.len().min(TCP_PREFIX_LIMIT)];
    let Some(target) = prefix.strip_prefix(b"GET /") else {
        return Other;
    };
    let pending = if prefix.len() == TCP_PREFIX_LIMIT {
        Other
    } else {
        NeedMore
    };
    let Some(end) = target.iter().position(|b| b.is_ascii_whitespace()) else {
        return pending;
    };
    let Some(query) = target[..end].splitn(2, |&b| b == b'?').nth(1) else {
        return Other;
    };
    let mut hash = false;
    let mut peer = false;
    for pair in query.split(|&b| b == b'&') {
        if let Some(value) = pair.strip_prefix(b"info_hash=") {
            hash = encoded_id(value);
        } else if let Some(value) = pair.strip_prefix(b"peer_id=") {
            peer = encoded_id(value);
        }
    }
    if !hash || !peer {
        return Other;
    }
    let version = &target[end..];
    if version.starts_with(b" HTTP/1.0\r\n") || version.starts_with(b" HTTP/1.1\r\n") {
        BitTorrent
    } else if b" HTTP/1.0\r\n".starts_with(version) || b" HTTP/1.1\r\n".starts_with(version) {
        pending
    } else {
        Other
    }
}

// BEP 3 tracker requests carry two URL-escaped, 20-byte identifiers.
fn encoded_id(mut value: &[u8]) -> bool {
    if !(20..=60).contains(&value.len()) {
        return false;
    }
    for _ in 0..20 {
        match value {
            [b'%', a, b, tail @ ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                value = tail;
            }
            [b'%', ..] => return false,
            [c, tail @ ..] if c.is_ascii_graphic() && *c != b'#' => value = tail,
            _ => return false,
        }
    }
    value.is_empty()
}

pub(crate) fn udp_datagram(payload: &[u8]) -> bool {
    match payload.first() {
        // BEP 15 tracker connect, including the zero action and a transaction ID.
        Some(0) => {
            payload.len() >= 16
                && payload.starts_with(&[0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0])
        }
        Some(b'd') if payload.len() <= MAX_DHT_BYTES => dht_message(payload) == Some(true),
        // Initial BEP 29 SYN as sent by libutp and libtorrent. Their initial
        // sequence and window differ. No remote timestamp or ACK exists yet.
        Some(0x41) => {
            payload.len() == 20
                && payload[1] == 0
                && payload[8..12] == [0; 4]
                && payload[18..20] == [0; 2]
        }
        Some(0x01) => utp_data(payload).is_some_and(|p| p.starts_with(PEER_PROTOCOL)),
        _ => false,
    }
}

fn utp_data(payload: &[u8]) -> Option<&[u8]> {
    let (header, mut data) = payload.split_at_checked(20)?;
    let mut ext = header[1];
    for _ in 0..4 {
        if ext == 0 {
            break;
        }
        let (field, rest) = data.split_at_checked(2)?;
        ext = field[0];
        data = rest.get(usize::from(field[1])..)?;
    }
    (ext == 0).then_some(data)
}

// BEP 5 KRPC dictionaries. Consume the bencoded structure so text inside an
// opaque node ID, signature or stored value cannot masquerade as a field.
fn dht_message(packet: &[u8]) -> Option<bool> {
    let mut input = packet.strip_prefix(b"d")?;
    let mut kind = &[][..];
    let mut transaction = false;
    let mut method = false;
    let mut arguments = false;
    let mut reply = false;
    while input.first() != Some(&b'e') {
        match bstring(&mut input)? {
            b"t" => transaction = !bstring(&mut input)?.is_empty(),
            b"y" => kind = bstring(&mut input)?,
            b"q" => {
                method = matches!(
                    bstring(&mut input)?,
                    b"ping"
                        | b"find_node"
                        | b"get_peers"
                        | b"announce_peer"
                        | b"get"
                        | b"put"
                        | b"sample_infohashes"
                )
            }
            b"a" => arguments = node_dictionary(&mut input)?,
            b"r" => reply = node_dictionary(&mut input)?,
            _ => skip_value(&mut input, 0)?,
        }
    }
    Some(
        input == b"e"
            && transaction
            && match kind {
                b"q" => method && arguments,
                b"r" => reply,
                _ => false,
            },
    )
}

fn node_dictionary(input: &mut &[u8]) -> Option<bool> {
    *input = input.strip_prefix(b"d")?;
    let mut id = false;
    while input.first() != Some(&b'e') {
        if bstring(input)? == b"id" {
            id = bstring(input)?.len() == 20;
        } else {
            skip_value(input, 0)?;
        }
    }
    *input = &input[1..];
    Some(id)
}

fn bstring<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    // At most four length digits fit within MAX_DHT_BYTES.
    let colon = input.iter().take(5).position(|&b| b == b':')?;
    let digits = &input[..colon];
    if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') {
        return None;
    }
    let mut len = 0;
    for &digit in digits {
        if !digit.is_ascii_digit() {
            return None;
        }
        len = len * 10 + usize::from(digit - b'0');
    }
    let (value, rest) = input[colon + 1..].split_at_checked(len)?;
    *input = rest;
    Some(value)
}

fn skip_value(input: &mut &[u8], depth: u8) -> Option<()> {
    match *input.first()? {
        b'i' => {
            let end = input.iter().position(|&b| b == b'e')?;
            let integer = &input[1..end];
            let digits = integer.strip_prefix(b"-").unwrap_or(integer);
            if digits.is_empty()
                || !digits.iter().all(u8::is_ascii_digit)
                || (digits[0] == b'0' && integer != b"0")
            {
                return None;
            }
            *input = &input[end + 1..];
        }
        start @ (b'd' | b'l') if depth < 8 => {
            *input = &input[1..];
            while input.first() != Some(&b'e') {
                if start == b'd' {
                    bstring(input)?;
                }
                skip_value(input, depth + 1)?;
            }
            *input = &input[1..];
        }
        _ => {
            bstring(input)?;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Detection::*;

    #[test]
    fn peer_handshake_handles_coalesced_and_split_writes() {
        let mut data = PEER_PROTOCOL.to_vec();
        data.resize(68, 0xaa);
        for n in 0..20 {
            assert_eq!(tcp_prefix(&data[..n]), NeedMore);
        }
        for n in 20..=data.len() {
            assert_eq!(tcp_prefix(&data[..n]), BitTorrent);
        }
        assert_eq!(tcp_prefix(b"\x13BitCoin"), Other);
        assert_eq!(tcp_prefix(b"\x16\x03\x01"), Other);
    }

    #[test]
    fn http_announce_requires_two_complete_binary_identifiers() {
        let request = b"GET /key/tracker.php?peer_id=-UT3000-012345678901&info_hash=%00%ff012345678901234567 HTTP/1.1\r\nHost: tracker\r\n";
        for end in 0..request.iter().position(|&b| b == b'\n').unwrap() {
            assert_eq!(tcp_prefix(&request[..end]), NeedMore);
        }
        assert_eq!(tcp_prefix(request), BitTorrent);
        for bad in [
            &b"GET /announce?info_hash=01234567890123456789 HTTP/1.1\r\n"[..],
            b"GET /?info_hash=%ZZ0123456789012345678&peer_id=-UT3000-012345678901 HTTP/1.1\r\n",
            b"GET /?info_hash=x&peer_id=y HTTP/1.1\r\n",
            b"GET / HTTP/1.1\r\nCookie: info_hash=01234567890123456789\r\n",
        ] {
            assert_eq!(tcp_prefix(bad), Other);
        }
        let mut long = vec![b'x'; TCP_PREFIX_LIMIT];
        long[..5].copy_from_slice(b"GET /");
        long.extend_from_slice(&request[5..]);
        assert_eq!(tcp_prefix(&long), Other);
    }

    #[test]
    fn udp_tracker_needs_magic_action_and_transaction() {
        let mut request = [
            0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 1, 2, 3, 4,
        ];
        assert!(udp_datagram(&request));
        assert!(!udp_datagram(&request[..15]));
        request[11] = 1;
        assert!(!udp_datagram(&request));
    }

    #[test]
    fn utp_recognizes_initial_syn_or_data_with_peer_handshake() {
        let mut p = [
            0x41, 0, 1, 2, 12, 34, 56, 78, 0, 0, 0, 0, 0, 1, 0, 0, 0xbe, 0xef, 0, 0,
        ];
        assert!(udp_datagram(&p));
        for field in [1, 8, 18] {
            p[field] = 1;
            assert!(!udp_datagram(&p));
            p[field] = 0;
        }
        assert!(!udp_datagram(&p[..19]));
        let mut p = p.to_vec();
        p.extend_from_slice(PEER_PROTOCOL);
        assert!(!udp_datagram(&p));
        p[0] = 1;
        assert!(udp_datagram(&p));
        p[1] = 1;
        p.splice(20..20, [0, 4, 0, 0, 0, 0]);
        assert!(udp_datagram(&p));
        p[21] = 255;
        assert!(!udp_datagram(&p));
        assert!(!udp_datagram(&[1; 64]));
    }

    #[test]
    fn dht_requires_structured_krpc_keys_and_twenty_byte_node_id() {
        let ping = b"d1:ad2:id20:01234567890123456789e1:q4:ping1:t2:xb1:y1:qe";
        let reply = b"d1:rd2:id20:012345678901234567893:extli-3ed1:x1:yeee1:t2:xb1:y1:re";
        assert!(udp_datagram(ping));
        assert!(udp_datagram(reply));
        for end in 0..ping.len() {
            assert!(!udp_datagram(&ping[..end]));
        }
        for bad in [
            &b"d1:ad2:id3:fooe1:q4:ping1:t2:xb1:y1:qe"[..],
            b"d1:ad2:id20:01234567890123456789e1:q3:foo1:t2:xb1:y1:qe",
            b"d1:ad2:id20:01234567890123456789e1:q4:ping1:x8:1:t2:xbx1:y1:qe",
            b"d1:ad2:id20:01234567890123456789e1:q4:ping1:t2:xb1:y1:qejunk",
            b"d1:x99999999999999999999999999999999999999999:xe",
            b"d1:xlllllllllllllllllllllllllllllll",
        ] {
            assert!(!udp_datagram(bad));
        }
    }
}
