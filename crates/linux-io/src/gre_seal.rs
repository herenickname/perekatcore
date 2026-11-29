//! Zero-byte outer GRE header protection using QUIC-style AES-128 mask over the Noise AEAD tag.
//!
//! Each Noise record already carries an 16-byte AES-GCM authentication tag in its final 16 bytes
//! and a 4-byte sequence/type header in its first 4 bytes. Masking only the 4-byte header with a
//! key derived from the static GRE secret hides plaintext Noise markers without adding any
//! per-packet envelope overhead (`OVERHEAD == 0`).
use super::GRE_ENVELOPE_OVERHEAD as OVERHEAD;
use ring::aead::quic::{HeaderProtectionKey, AES_128};
use ring::hkdf;
use std::io;
use zeroize::Zeroizing;

const CONTEXT: &[u8] = b"perekat/native-gre/hp/v2";
const SAMPLE_LEN: usize = 16;
const HEADER_LEN: usize = 4;
// Noise records contain at least a 4-byte header and a 16-byte AEAD tag (disjoint regions).
const MIN_RECORD: usize = HEADER_LEN + SAMPLE_LEN;
const MAX_RECORD: usize = u16::MAX as usize - 24 - OVERHEAD;

struct KeyLen;

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        16
    }
}

fn direction_hp_key(key: &hkdf::Prk, direction: &[u8]) -> io::Result<HeaderProtectionKey> {
    let mut bytes = Zeroizing::new([0u8; 16]);
    key.expand(&[direction], KeyLen)
        .and_then(|okm| okm.fill(bytes.as_mut_slice()))
        .map_err(|_| io::Error::other("GRE HP key derivation failed"))?;
    HeaderProtectionKey::new(&AES_128, bytes.as_slice())
        .map_err(|_| io::Error::other("GRE HP key construction failed"))
}

pub(super) struct Envelope {
    send: HeaderProtectionKey,
    recv: HeaderProtectionKey,
}

impl Envelope {
    pub(super) fn new(shared_key: &[u8; 32], client: bool) -> io::Result<Self> {
        if shared_key == &[0; 32] {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "zero GRE key"));
        }
        let key = hkdf::Salt::new(hkdf::HKDF_SHA256, CONTEXT).extract(shared_key);
        let to_server = direction_hp_key(&key, b"client to server")?;
        let to_client = direction_hp_key(&key, b"server to client")?;
        let (send, recv) = if client {
            (to_server, to_client)
        } else {
            (to_client, to_server)
        };
        Ok(Self { send, recv })
    }

    pub(super) fn seal_in_place(&self, record: &mut [u8]) -> io::Result<()> {
        if !(MIN_RECORD..=MAX_RECORD).contains(&record.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let sample = &record[record.len() - SAMPLE_LEN..];
        let mask = self
            .send
            .new_mask(sample)
            .map_err(|_| io::Error::other("GRE HP mask failed"))?;
        for i in 0..HEADER_LEN {
            record[i] ^= mask[i];
        }
        Ok(())
    }

    pub(super) fn seal(&self, record: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        out.extend_from_slice(record);
        self.seal_in_place(out)
    }

    pub(super) fn open<'a>(&self, wire: &[u8], scratch: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        if !(MIN_RECORD..=MAX_RECORD).contains(&wire.len()) {
            return None;
        }
        let sample = &wire[wire.len() - SAMPLE_LEN..];
        let mask = self.recv.new_mask(sample).ok()?;
        scratch.clear();
        scratch.extend_from_slice(wire);
        for i in 0..HEADER_LEN {
            scratch[i] ^= mask[i];
        }
        Some(&scratch[..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_overhead_masks_headers_in_both_directions() {
        assert_eq!(OVERHEAD, 0);
        assert!(Envelope::new(&[0; 32], true).is_err());
        let client = Envelope::new(&[3; 32], true).unwrap();
        let server = Envelope::new(&[3; 32], false).unwrap();

        for (source, destination) in [(&client, &server), (&server, &client)] {
            let mut scratch = Vec::new();
            let mut old_wire = Vec::new();
            for size in [21, 32, 52, 104, 1456, MAX_RECORD] {
                for marker in [0xffff_fffdu32, 0xffff_fffe, 0xffff_ffff, 3] {
                    for sample_salt in [1u8, 2, 3, 4] {
                        let mut record = vec![0xa5; size];
                        record[..4].copy_from_slice(&marker.to_be_bytes());
                        record[size - SAMPLE_LEN] ^= sample_salt;
                        let mut wire = Vec::new();
                        source.seal(&record, &mut wire).unwrap();
                        assert_eq!(wire.len(), record.len());
                        assert_ne!(&wire[..4], &record[..4]);
                        assert_eq!(&wire[4..], &record[4..]);
                        assert_ne!(old_wire, wire);
                        old_wire.clone_from(&wire);
                        assert_eq!(
                            destination.open(&wire, &mut scratch),
                            Some(record.as_slice())
                        );
                        // Opposite direction key does not recover original marker.
                        assert_ne!(
                            source.open(&wire, &mut scratch),
                            Some(record.as_slice())
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn short_or_corrupted_records_fail_or_cannot_unmask() {
        let client = Envelope::new(&[5; 32], true).unwrap();
        let server = Envelope::new(&[5; 32], false).unwrap();
        let wrong_key = Envelope::new(&[6; 32], false).unwrap();
        let mut wire = Vec::new();
        let mut scratch = Vec::new();
        let mut record = vec![0x11; 36];
        record[..4].copy_from_slice(&0xffff_fffdu32.to_be_bytes());
        assert!(client.seal(&[1; MIN_RECORD - 1], &mut wire).is_err());
        client.seal(&record, &mut wire).unwrap();
        assert_ne!(
            wrong_key.open(&wire, &mut scratch),
            Some(record.as_slice())
        );
        assert!(server.open(&wire[..MIN_RECORD - 1], &mut scratch).is_none());
        // Flipping header byte corrupts unmasked marker; Noise AEAD rejects.
        wire[0] ^= 0x80;
        assert_ne!(server.open(&wire, &mut scratch), Some(record.as_slice()));
        wire[0] ^= 0x80;
        // Flipping AEAD sample byte changes mask, corrupting unmasked header too.
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        assert_ne!(server.open(&wire, &mut scratch), Some(record.as_slice()));
        wire[last] ^= 0x01;
        assert_eq!(server.open(&wire, &mut scratch), Some(record.as_slice()));
    }
}
