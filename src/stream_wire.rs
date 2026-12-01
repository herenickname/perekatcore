//! Compact multipath stream mux wire frames (`0x80..=0x88`), carried directly
//! inside Perekat's authenticated Noise / TLS / QUIC datagram paths.
use std::net::Ipv4Addr;

pub const MP_OPEN: u8 = 0x80;
pub const MP_OPEN_OK: u8 = 0x81;
pub const MP_DATA: u8 = 0x82;
pub const MP_DATA_FIN: u8 = 0x83;
pub const MP_ACK: u8 = 0x84;
pub const MP_FIN: u8 = 0x85;
pub const MP_RESET: u8 = 0x86;
pub const MP_SESSION_RESET: u8 = 0x87;
pub const MP_SESSION_RESET_ACK: u8 = 0x88;

pub const MP_OPEN_LEN: usize = 15;
pub const MP_OPEN_OK_LEN: usize = 9;
pub const MP_DATA_HDR: usize = 16;
pub const MP_ACK_BASE_LEN: usize = 25;
pub const MP_FIN_LEN: usize = 11;
pub const MP_RESET_LEN: usize = 6;
pub const MP_SESSION_RESET_LEN: usize = 9;
pub const MAX_SACKS: usize = 48;
pub const MAX_OFFSET_U48: u64 = (1u64 << 48) - 1;

#[inline]
pub fn is_stream_frame(first_byte: u8) -> bool {
    (MP_OPEN..=MP_SESSION_RESET_ACK).contains(&first_byte)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SackBlock {
    pub start_rel: u32,
    pub len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamFrame<'a> {
    Open {
        stream_id: u32,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        init_rwnd: u32,
    },
    OpenOk {
        stream_id: u32,
        init_rwnd: u32,
    },
    Data {
        stream_id: u32,
        offset: u64,
        tx_seq: u32,
        path_id: u8,
        fin: bool,
        payload: &'a [u8],
    },
    Ack {
        stream_id: u32,
        cum_offset: u64,
        rwnd: u32,
        acked_path_id: u8,
        acked_tx_seq: u32,
        delivered_delta: u32,
        sacks: [SackBlock; MAX_SACKS],
        sack_count: usize,
    },
    Fin {
        stream_id: u32,
        final_offset: u64,
    },
    Reset {
        stream_id: u32,
        reason: u8,
    },
    SessionReset {
        epoch: u64,
    },
    SessionResetAck {
        epoch: u64,
    },
}

fn put_u48(dst: &mut [u8], v: u64) {
    let b = v.min(MAX_OFFSET_U48).to_be_bytes();
    dst[..6].copy_from_slice(&b[2..8]);
}

fn get_u48(src: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b[2..8].copy_from_slice(&src[..6]);
    u64::from_be_bytes(b)
}

pub fn encode_open(out: &mut [u8], stream_id: u32, dst_ip: Ipv4Addr, dst_port: u16, init_rwnd: u32) -> Option<usize> {
    if out.len() < MP_OPEN_LEN {
        return None;
    }
    out[0] = MP_OPEN;
    out[1..5].copy_from_slice(&stream_id.to_be_bytes());
    out[5..9].copy_from_slice(&dst_ip.octets());
    out[9..11].copy_from_slice(&dst_port.to_be_bytes());
    out[11..15].copy_from_slice(&init_rwnd.to_be_bytes());
    Some(MP_OPEN_LEN)
}

pub fn encode_open_ok(out: &mut [u8], stream_id: u32, init_rwnd: u32) -> Option<usize> {
    if out.len() < MP_OPEN_OK_LEN {
        return None;
    }
    out[0] = MP_OPEN_OK;
    out[1..5].copy_from_slice(&stream_id.to_be_bytes());
    out[5..9].copy_from_slice(&init_rwnd.to_be_bytes());
    Some(MP_OPEN_OK_LEN)
}

pub fn encode_data(
    out: &mut [u8],
    stream_id: u32,
    offset: u64,
    tx_seq: u32,
    path_id: u8,
    fin: bool,
    payload: &[u8],
) -> Option<usize> {
    let total = MP_DATA_HDR.checked_add(payload.len())?;
    if out.len() < total || offset > MAX_OFFSET_U48 {
        return None;
    }
    out[0] = if fin { MP_DATA_FIN } else { MP_DATA };
    out[1..5].copy_from_slice(&stream_id.to_be_bytes());
    put_u48(&mut out[5..11], offset);
    out[11..15].copy_from_slice(&tx_seq.to_be_bytes());
    out[15] = path_id;
    out[16..total].copy_from_slice(payload);
    Some(total)
}

#[allow(clippy::too_many_arguments)]
pub fn encode_ack(
    out: &mut [u8],
    stream_id: u32,
    cum_offset: u64,
    rwnd: u32,
    acked_path_id: u8,
    acked_tx_seq: u32,
    delivered_delta: u32,
    sacks: &[SackBlock],
) -> Option<usize> {
    let count = sacks.len().min(MAX_SACKS);
    let total = MP_ACK_BASE_LEN + count * 8;
    if out.len() < total || cum_offset > MAX_OFFSET_U48 {
        return None;
    }
    out[0] = MP_ACK;
    out[1..5].copy_from_slice(&stream_id.to_be_bytes());
    put_u48(&mut out[5..11], cum_offset);
    out[11..15].copy_from_slice(&rwnd.to_be_bytes());
    out[15] = acked_path_id;
    out[16..20].copy_from_slice(&acked_tx_seq.to_be_bytes());
    out[20..24].copy_from_slice(&delivered_delta.to_be_bytes());
    out[24] = count as u8;
    for (i, sb) in sacks.iter().take(count).enumerate() {
        let base = MP_ACK_BASE_LEN + i * 8;
        out[base..base + 4].copy_from_slice(&sb.start_rel.to_be_bytes());
        out[base + 4..base + 8].copy_from_slice(&sb.len.to_be_bytes());
    }
    Some(total)
}

pub fn encode_fin(out: &mut [u8], stream_id: u32, final_offset: u64) -> Option<usize> {
    if out.len() < MP_FIN_LEN || final_offset > MAX_OFFSET_U48 {
        return None;
    }
    out[0] = MP_FIN;
    out[1..5].copy_from_slice(&stream_id.to_be_bytes());
    put_u48(&mut out[5..11], final_offset);
    Some(MP_FIN_LEN)
}

pub fn encode_reset(out: &mut [u8], stream_id: u32, reason: u8) -> Option<usize> {
    if out.len() < MP_RESET_LEN {
        return None;
    }
    out[0] = MP_RESET;
    out[1..5].copy_from_slice(&stream_id.to_be_bytes());
    out[5] = reason;
    Some(MP_RESET_LEN)
}

pub fn encode_session_reset(out: &mut [u8], epoch: u64) -> Option<usize> {
    if out.len() < MP_SESSION_RESET_LEN {
        return None;
    }
    out[0] = MP_SESSION_RESET;
    out[1..9].copy_from_slice(&epoch.to_be_bytes());
    Some(MP_SESSION_RESET_LEN)
}

pub fn encode_session_reset_ack(out: &mut [u8], epoch: u64) -> Option<usize> {
    if out.len() < MP_SESSION_RESET_LEN {
        return None;
    }
    out[0] = MP_SESSION_RESET_ACK;
    out[1..9].copy_from_slice(&epoch.to_be_bytes());
    Some(MP_SESSION_RESET_LEN)
}

pub fn decode(raw: &[u8]) -> Option<StreamFrame<'_>> {
    let &kind = raw.first()?;
    match kind {
        MP_OPEN if raw.len() == MP_OPEN_LEN => Some(StreamFrame::Open {
            stream_id: u32::from_be_bytes(raw[1..5].try_into().ok()?),
            dst_ip: Ipv4Addr::new(raw[5], raw[6], raw[7], raw[8]),
            dst_port: u16::from_be_bytes([raw[9], raw[10]]),
            init_rwnd: u32::from_be_bytes(raw[11..15].try_into().ok()?),
        }),
        MP_OPEN_OK if raw.len() == MP_OPEN_OK_LEN => Some(StreamFrame::OpenOk {
            stream_id: u32::from_be_bytes(raw[1..5].try_into().ok()?),
            init_rwnd: u32::from_be_bytes(raw[5..9].try_into().ok()?),
        }),
        MP_DATA | MP_DATA_FIN if raw.len() >= MP_DATA_HDR => {
            let payload = &raw[MP_DATA_HDR..];
            if kind == MP_DATA && payload.is_empty() {
                return None;
            }
            Some(StreamFrame::Data {
                stream_id: u32::from_be_bytes(raw[1..5].try_into().ok()?),
                offset: get_u48(&raw[5..11]),
                tx_seq: u32::from_be_bytes(raw[11..15].try_into().ok()?),
                path_id: raw[15],
                fin: kind == MP_DATA_FIN,
                payload,
            })
        }
        MP_ACK if raw.len() >= MP_ACK_BASE_LEN => {
            let count = usize::from(raw[24]);
            if count > MAX_SACKS || raw.len() != MP_ACK_BASE_LEN + count * 8 {
                return None;
            }
            let mut sacks = [SackBlock { start_rel: 0, len: 0 }; MAX_SACKS];
            for (i, slot) in sacks.iter_mut().take(count).enumerate() {
                let base = MP_ACK_BASE_LEN + i * 8;
                *slot = SackBlock {
                    start_rel: u32::from_be_bytes(raw[base..base + 4].try_into().ok()?),
                    len: u32::from_be_bytes(raw[base + 4..base + 8].try_into().ok()?),
                };
            }
            Some(StreamFrame::Ack {
                stream_id: u32::from_be_bytes(raw[1..5].try_into().ok()?),
                cum_offset: get_u48(&raw[5..11]),
                rwnd: u32::from_be_bytes(raw[11..15].try_into().ok()?),
                acked_path_id: raw[15],
                acked_tx_seq: u32::from_be_bytes(raw[16..20].try_into().ok()?),
                delivered_delta: u32::from_be_bytes(raw[20..24].try_into().ok()?),
                sacks,
                sack_count: count,
            })
        }
        MP_FIN if raw.len() == MP_FIN_LEN => Some(StreamFrame::Fin {
            stream_id: u32::from_be_bytes(raw[1..5].try_into().ok()?),
            final_offset: get_u48(&raw[5..11]),
        }),
        MP_RESET if raw.len() == MP_RESET_LEN => Some(StreamFrame::Reset {
            stream_id: u32::from_be_bytes(raw[1..5].try_into().ok()?),
            reason: raw[5],
        }),
        MP_SESSION_RESET if raw.len() == MP_SESSION_RESET_LEN => Some(StreamFrame::SessionReset {
            epoch: u64::from_be_bytes(raw[1..9].try_into().ok()?),
        }),
        MP_SESSION_RESET_ACK if raw.len() == MP_SESSION_RESET_LEN => {
            Some(StreamFrame::SessionResetAck {
                epoch: u64::from_be_bytes(raw[1..9].try_into().ok()?),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_stream_frame_variants_and_u48_boundaries() {
        let mut buf = [0u8; 2048];
        let n = encode_open(&mut buf, 42, Ipv4Addr::new(203, 0, 113, 80), 443, 8 << 20).unwrap();
        assert_eq!(
            decode(&buf[..n]),
            Some(StreamFrame::Open {
                stream_id: 42,
                dst_ip: Ipv4Addr::new(203, 0, 113, 80),
                dst_port: 443,
                init_rwnd: 8 << 20,
            })
        );

        let n = encode_open_ok(&mut buf, 42, 4 << 20).unwrap();
        assert_eq!(
            decode(&buf[..n]),
            Some(StreamFrame::OpenOk {
                stream_id: 42,
                init_rwnd: 4 << 20,
            })
        );

        let big_off = MAX_OFFSET_U48 - 17;
        let n = encode_data(&mut buf, 7, big_off, 991, 2, true, b"hello-fin").unwrap();
        assert_eq!(
            decode(&buf[..n]),
            Some(StreamFrame::Data {
                stream_id: 7,
                offset: big_off,
                tx_seq: 991,
                path_id: 2,
                fin: true,
                payload: b"hello-fin",
            })
        );

        let sacks = [
            SackBlock { start_rel: 1440, len: 2880 },
            SackBlock { start_rel: 5760, len: 1440 },
        ];
        let n = encode_ack(&mut buf, 7, 123_456_789, 1_048_576, 1, 55, 4320, &sacks).unwrap();
        let mut exp_sacks = [SackBlock { start_rel: 0, len: 0 }; MAX_SACKS];
        exp_sacks[0] = sacks[0];
        exp_sacks[1] = sacks[1];
        assert_eq!(
            decode(&buf[..n]),
            Some(StreamFrame::Ack {
                stream_id: 7,
                cum_offset: 123_456_789,
                rwnd: 1_048_576,
                acked_path_id: 1,
                acked_tx_seq: 55,
                delivered_delta: 4320,
                sacks: exp_sacks,
                sack_count: 2,
            })
        );

        let n = encode_fin(&mut buf, 7, MAX_OFFSET_U48).unwrap();
        assert_eq!(
            decode(&buf[..n]),
            Some(StreamFrame::Fin {
                stream_id: 7,
                final_offset: MAX_OFFSET_U48,
            })
        );

        let n = encode_reset(&mut buf, 7, 3).unwrap();
        assert_eq!(decode(&buf[..n]), Some(StreamFrame::Reset { stream_id: 7, reason: 3 }));
    }

    #[test]
    fn rejects_truncated_empty_data_or_oversize_sack() {
        let mut buf = [0u8; 128];
        assert!(encode_data(&mut buf, 1, MAX_OFFSET_U48 + 1, 1, 0, false, b"a").is_none());
        let n = encode_open(&mut buf, 1, Ipv4Addr::new(1, 1, 1, 1), 80, 1024).unwrap();
        assert!(decode(&buf[..n - 1]).is_none());
        // Empty payload without fin is invalid.
        let hdr = encode_data(&mut buf, 1, 0, 1, 0, false, b"").unwrap();
        assert!(decode(&buf[..hdr]).is_none());
        // Malicious sack_count = MAX_SACKS + 1
        let ack_n = encode_ack(&mut buf, 1, 0, 1000, 0, 1, 0, &[]).unwrap();
        buf[24] = (MAX_SACKS + 1) as u8;
        assert!(decode(&buf[..ack_n]).is_none());
    }
}
