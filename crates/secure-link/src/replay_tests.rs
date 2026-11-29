use super::*;
use std::collections::BTreeSet;

const WIDTH: u32 = 65_536;

#[test]
fn exact_span_keeps_both_partial_blocks_at_every_bit_position() {
    assert_eq!(REPLAY_WINDOW, WIDTH as usize);
    for end_bit in 0..64 {
        let mut w = Replay::new();
        let hi = WIDTH + 128 + end_bit;
        let low = hi - (WIDTH - 1);
        assert!(w.permits(low));
        w.commit(low);
        w.commit(hi);
        assert!(!w.permits(low), "oldest set bit lost with hi={hi}");
        assert!(!w.permits(low - 1));
        assert!(!w.permits(hi));
        assert!(w.permits(low + 1));
        w.commit(low + 1);
        assert!(!w.permits(low + 1));
        assert!(w.permits(hi - 1));
        w.commit(hi - 1);
        assert!(!w.permits(hi));
        assert!(!w.permits(hi - 1));
        w.commit(hi + 2);
        assert!(!w.permits(low + 1)); // now below the window regardless of the block tag
        assert!(w.permits(low + 2));
    }
}

#[test]
fn long_jumps_retire_old_tags_and_preserve_live_mask_bits() {
    let mut w = Replay::new();
    let early = 1003;
    let stride = (WIDTH / 64 + 1) * 64;
    for i in 0..30 {
        let first = early + stride * i;
        for offset in [0, 1, 2, 3, 4, 8, 9, 15, 20] {
            assert!(w.permits(first + offset));
            w.commit(first + offset);
        }
        for offset in [0, 1, 2, 3, 4, 8, 9, 15, 20] {
            assert!(!w.permits(first + offset));
        }
        assert!(w.permits(first + 5));
        if i > 0 {
            assert!(!w.permits(first - stride));
        }
    }
    w.commit(RECORD_LIMIT);
    assert!(!w.permits(early));
    assert!(!w.permits(RECORD_LIMIT));
    assert!(!w.permits(RECORD_LIMIT - WIDTH));
    assert!(w.permits(RECORD_LIMIT - WIDTH + 1));
    w.commit(RECORD_LIMIT - WIDTH + 1);
    assert!(!w.permits(RECORD_LIMIT - WIDTH + 1));
}

#[test]
fn model_checks_admission_and_commit_under_sparse_reordering_and_duplicates() {
    // Independent, intentionally unbounded reference. Every number ever authenticated stays
    // in a set, and recency is calculated independently with an inclusive lower endpoint.
    let mut seen = BTreeSet::new();
    let mut hi = 0u32;
    let mut state = 0x7dd2b15a_u32;
    let mut w = Replay::new();
    let mut accepted = 0;
    let mut denied = 0;
    for step in 0..160_000 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let n = match step % 12 {
            0 => hi.saturating_add(1 + state % 19).min(RECORD_LIMIT),
            1 => hi.saturating_sub(state % (WIDTH * 2)),
            2 => hi.saturating_sub(WIDTH),
            3 => hi.saturating_sub(WIDTH - 1),
            4 => hi.saturating_sub(WIDTH + 1),
            5 => hi & !63,
            6 => hi.saturating_sub(state % 70),
            7 => hi,
            8 if step % 119 == 8 => hi.saturating_add(WIDTH + state % 200).min(RECORD_LIMIT),
            9 => 0,
            _ => hi.saturating_sub(state % WIDTH),
        };
        let expected = n > 0 && n >= hi.saturating_sub(WIDTH - 1) && !seen.contains(&n);
        assert_eq!(
            w.permits(n),
            expected,
            "step {step} largest {hi} sequence {n}"
        );
        // Permits is observational: simulate successful and failed authentications.
        if expected && (state & 7) != 0 {
            assert!(w.permits(n));
            w.commit(n);
            seen.insert(n);
            hi = hi.max(n);
            accepted += 1;
            assert!(!w.permits(n));
        } else if !expected {
            denied += 1;
        }
        assert_eq!(w.largest, hi);
    }
    assert!(accepted > 10_000 && denied > 10_000);
}

fn sessions() -> (Session, Session) {
    let a = Identity::from_secret([33; 32]).unwrap();
    let b = Identity::from_secret([77; 32]).unwrap();
    let (mut attempt, hello) = ClientHandshake::start(&a, b.public_key()).unwrap();
    let mut server = ServerHandshake::new(&b, a.public_key()).unwrap();
    let (client, finish) = attempt.finish(&server.accept(&hello).unwrap()).unwrap();
    (client, server.confirm(&finish).unwrap().unwrap())
}
fn record(s: &mut Session, p: &[u8]) -> Vec<u8> {
    let mut wire = vec![0; p.len() + DATA_OVERHEAD];
    s.seal(p, &mut wire).unwrap();
    wire
}

#[test]
fn exactly_once_long_delayed_authenticated_record_key_rotation_and_forged_jump() {
    let (mut c, mut s) = sessions();
    let old = record(&mut c, b"first original");
    let delayed = record(&mut c, b"standby probe");
    c.next = WIDTH + 1; // test-only skip of previously unused nonces, never reuse
    let high = record(&mut c, b"bulk after jump");
    let mut out = [0u8; 128];
    s.open(&high, &mut out).unwrap();
    assert!(s.outside_receive_window(1));
    assert!(!s.outside_receive_window(2));
    assert_eq!(s.open(&old, &mut out), Err(Error::Replay));

    let mut forged = delayed.clone();
    forged[..4].copy_from_slice(&RECORD_LIMIT.to_be_bytes());
    assert_eq!(s.open(&forged, &mut out), Err(Error::Authentication));
    assert_eq!(s.received.largest, WIDTH + 1);
    let mut bad = delayed.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(s.open(&bad, &mut out), Err(Error::Authentication));
    let n = s.open(&delayed, &mut out).unwrap();
    assert_eq!(&out[..n], b"standby probe");
    assert_eq!(s.open(&delayed, &mut out), Err(Error::Replay));

    let (mut new_tx, mut new_rx) = sessions();
    assert_eq!(new_rx.open(&high, &mut out), Err(Error::Authentication));
    assert_eq!(new_rx.received.largest, 0);
    let new = record(&mut new_tx, b"new key starts at 1");
    assert!(new_rx.open(&new, &mut out).is_ok());
    assert_eq!(new_rx.open(&new, &mut out), Err(Error::Replay));
}

#[test]
fn ledger_heap_allocation_is_bounded_independently_of_the_record_limit() {
    let w = Replay::new();
    assert_eq!(w.blocks.len(), 1025);
    let heap = std::mem::size_of_val(&*w.blocks);
    assert!(heap <= 16_400, "ledger payload {heap} bytes");
    eprintln!(
        "{} blocks, {} heap bytes, {} inline bytes",
        w.blocks.len(),
        heap,
        std::mem::size_of_val(&w)
    );
}

#[test]
fn genuine_original_beyond_fec_can_arrive_once_while_synthetic_claim_is_rejected() {
    assert_eq!(FEC_HISTORY, 1024);
    let (mut tx, mut rx) = sessions();
    let first = record(&mut tx, b"well behind FEC");
    let boundary = record(&mut tx, b"exact FEC horizon");
    let inside = record(&mut tx, b"freshly reconstructed"); // seq=3
    tx.next = FEC_HISTORY as u32 + 2;
    let high = record(&mut tx, b"fast primary");
    let mut out = [0; 64];
    rx.open(&high, &mut out).unwrap();
    let hwm = rx.largest_received();
    let budget = rx.rx_bytes;
    for seq in [0, 1, 2, hwm, hwm + 1] {
        assert_eq!(rx.claim_recovered(seq, 12), Err(Error::Replay));
        assert_eq!(rx.largest_received(), hwm);
        assert_eq!(rx.rx_bytes, budget);
    }
    rx.claim_recovered(3, b"freshly reconstructed".len())
        .unwrap();
    assert_eq!(rx.open(&inside, &mut out), Err(Error::Replay));
    for (w, expected) in [
        (&boundary, &b"exact FEC horizon"[..]),
        (&first, &b"well behind FEC"[..]),
    ] {
        let n = rx.open(w, &mut out).unwrap();
        assert_eq!(&out[..n], expected);
        assert_eq!(rx.open(w, &mut out), Err(Error::Replay));
        assert_eq!(rx.largest_received(), hwm);
    }
}

#[test]
fn mixed_real_originals_and_synthetic_claims_share_one_seen_set_and_two_horizons() {
    let (mut tx, mut rx) = sessions();
    let mut out = [0; 20];
    let original: Vec<_> = (1u32..=2049)
        .map(|pn| record(&mut tx, &pn.to_be_bytes()))
        .collect();
    let mut accepted = BTreeSet::new();
    rx.open(&original[2048], &mut out).unwrap();
    accepted.insert(2049);
    let mut aead_old = 0;
    let mut repairs = 0;
    let mut r = 0xa142932fu32;
    for i in 0..14_000 {
        r ^= r << 13;
        r ^= r >> 17;
        r ^= r << 5;
        let pn = 1 + r % 2048;
        let known = accepted.contains(&pn);
        let inside_fec = 2049 - pn < 1024;
        let success = if i % 3 == 0 {
            let actual = rx.claim_recovered(pn, 4);
            if inside_fec && !known {
                assert_eq!(actual, Ok(()));
                repairs += 1;
                true
            } else {
                assert_eq!(actual, Err(Error::Replay));
                false
            }
        } else {
            let actual = rx.open(&original[pn as usize - 1], &mut out);
            if known {
                assert_eq!(actual, Err(Error::Replay));
                false
            } else {
                assert_eq!(actual, Ok(4));
                assert_eq!(&out[..4], &pn.to_be_bytes());
                if !inside_fec {
                    aead_old += 1;
                }
                true
            }
        };
        if success {
            assert!(accepted.insert(pn));
        }
        assert_eq!(rx.largest_received(), 2049);
        assert_eq!(rx.rx_bytes, 4 * accepted.len() as u64);
    }
    assert!(repairs > 100 && aead_old > 900);
}
