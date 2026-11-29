# secure-link

This crate authenticates and encrypts UDP records between two peers with pinned X25519 static public keys. The handshake uses `Noise_KK_25519_AESGCM_SHA256`, a protocol/version prologue, fresh ephemeral keys and the standard Noise split into independent directional transport keys. Snow implements the transcript and key schedule. Ring supplies AES-256-GCM and SHA-256. Every DH operation rejects a noncontributory all-zero shared result.

## Handshake

1. The initiator calls `ClientHandshake::start`. It keeps the pending state and exact ClientHello bytes for retransmission.
2. The responder calls `ServerHandshake::accept`. A valid ClientHello creates a pending exchange. Repeated identical ClientHellos return the cached ServerHello. The responder can retain four candidates for 15 seconds.
3. The initiator calls `ClientHandshake::finish` on its currently pending instance. A valid ServerHello produces a candidate session and an encrypted FINISH. Keep the exact FINISH for retransmission.
4. The responder calls `ServerHandshake::confirm`. A successful `Some(session)` is a commit and invalidates every prior pending exchange. A retransmission returns `Ok(None)` and preserves the established session, send counter and replay history. The connection owner can then send an encrypted READY or reply. The initiator can keep its old active session until it authenticates a reply under the candidate keys.

A timed-out initiator starts a new handshake. A recorded ClientHello may prompt a disconnected responder to generate a fresh response. Promotion still requires a FINISH authenticated using that response's ephemeral key. Reconstruct sessions through a new handshake on process restart.

## UDP records

All records start with a four-byte big-endian word. Values `0xffff_fffd`, `0xffff_fffe` and `0xffff_ffff` identify ClientHello, ServerHello and FINISH. A hello is 52 bytes including its prefix. FINISH authenticates a fixed protocol/version confirmation using the initiator transport key and its dedicated nonce zero. Data sequence numbers begin at one in each direction. The sequence is the input nonce to the standard Noise stateless transport API.

A data record contains a sequence number, encrypted application plaintext and a 16-byte tag. An inner IPv4 packet can be the entire plaintext; the surrounding protocol also permits encrypted control messages. The 20-byte record overhead leaves 1452 bytes for an inner packet at an outer IPv4 MTU of 1500. The caller uses one session across all paths. Retransmitting an encrypted record preserves its original bytes. Encrypting a new record consumes the next number.

`Session::open` uses a caller buffer with room for both the plaintext and the tag, which lets Snow's ring backend decrypt into that storage directly. On success the method returns the length of the authenticated plaintext at the start of the buffer. The 1024-record receive window advances only after authentication and accepts reordered records inside the window.

The soft rotation threshold leaves one eighth of the record and byte budgets for finishing a new handshake. The hard limit is 4,194,304 data records or 8 GiB of plaintext per direction per key, whichever is reached first. Soft and hard limits include activity across all paths. Host-side configuration, memory handling by providers and operating-system storage also affect key protection.
