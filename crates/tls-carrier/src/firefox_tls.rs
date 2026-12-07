//! RFC 8446 TLS 1.3 mTLS client with authentic Firefox 133+ ClientHello wire fingerprint.
//!
//! All X.509 chain/SAN validation and TLS 1.3 signature verification delegate directly to
//! `rustls::client::WebPkiServerVerifier`; client mTLS signing delegates to `rustls::crypto::ring`.
use ring::{
    aead::{Aad, Algorithm as AeadAlg, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305},
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256, X25519},
    digest::{self, Context as DigestCtx, SHA256, SHA384},
    hkdf::{self, KeyType, Prk, Salt, HKDF_SHA256, HKDF_SHA384},
    hmac::{self, HMAC_SHA256, HMAC_SHA384},
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    client::{danger::ServerCertVerifier, WebPkiServerVerifier},
    sign::SigningKey,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    ProtocolVersion, RootCertStore, SignatureScheme,
};
use webpki::EndEntityCert;
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::Arc,
};

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_REQUEST: u8 = 13;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;

const MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
const MAX_CIPHERTEXT_RECORD: usize = MAX_PLAINTEXT_RECORD + 256;
const GREASE_ECH_PAYLOAD_LEN: usize = 239; // 223 + 16 AEAD tag, matches uTLS HelloFirefox_120

/// Exact Firefox 133+ cipher suite list (17 suites).
pub const FIREFOX_CIPHER_SUITES: &[u16] = &[
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

/// Exact Firefox 133+ signature algorithms list.
const FIREFOX_SIG_ALGS: &[u16] = &[
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0603, // ecdsa_secp521r1_sha512
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0401, // rsa_pkcs1_sha256
    0x0501, // rsa_pkcs1_sha384
    0x0601, // rsa_pkcs1_sha512
    0x0203, // ecdsa_sha1
    0x0201, // rsa_pkcs1_sha1
];

/// Exact Firefox 133+ supported groups.
const FIREFOX_GROUPS: &[u16] = &[
    0x001d, // x25519
    0x0017, // secp256r1
    0x0018, // secp384r1
    0x0019, // secp521r1
    0x0100, // ffdhe2048
    0x0101, // ffdhe3072
];

/// HelloRetryRequest magic ServerHello.random (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
    0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
    0x33, 0x9c,
];

#[derive(Clone)]
pub(crate) struct FirefoxConfig {
    verifier: Arc<WebPkiServerVerifier>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: Arc<dyn SigningKey>,
    server_name: ServerName<'static>,
    alpns: Vec<Vec<u8>>,
}

impl FirefoxConfig {
    pub(crate) fn new(
        roots: RootCertStore,
        client_chain: Vec<CertificateDer<'static>>,
        client_key: PrivateKeyDer<'static>,
        server_name: ServerName<'static>,
        alpns: Vec<Vec<u8>>,
    ) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let signing_key = provider
            .key_provider
            .load_private_key(client_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Self {
            verifier,
            client_chain,
            client_key: signing_key,
            server_name,
            alpns,
        })
    }
}

#[derive(Clone, Copy)]
struct Suite {
    aead: &'static AeadAlg,
    digest: &'static digest::Algorithm,
    hkdf: hkdf::Algorithm,
    hmac: hmac::Algorithm,
    key_len: usize,
    hash_len: usize,
}

impl Suite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self {
                aead: &AES_128_GCM,
                digest: &SHA256,
                hkdf: HKDF_SHA256,
                hmac: HMAC_SHA256,
                key_len: 16,
                hash_len: 32,
            }),
            0x1303 => Some(Self {
                aead: &CHACHA20_POLY1305,
                digest: &SHA256,
                hkdf: HKDF_SHA256,
                hmac: HMAC_SHA256,
                key_len: 32,
                hash_len: 32,
            }),
            0x1302 => Some(Self {
                aead: &AES_256_GCM,
                digest: &SHA384,
                hkdf: HKDF_SHA384,
                hmac: HMAC_SHA384,
                key_len: 32,
                hash_len: 48,
            }),
            _ => None,
        }
    }
}

struct LenKey(usize);
impl KeyType for LenKey {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], context: &[u8], out_len: usize) -> io::Result<Vec<u8>> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, LenKey(out_len))
        .map_err(|_| proto_err("hkdf expand failed"))?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out)
        .map_err(|_| proto_err("hkdf fill failed"))?;
    Ok(out)
}

fn derive_secret(suite: Suite, prk: &Prk, label: &[u8], transcript_hash: &[u8]) -> io::Result<Vec<u8>> {
    hkdf_expand_label(prk, label, transcript_hash, suite.hash_len)
}

fn empty_hash(suite: Suite) -> Vec<u8> {
    digest::digest(suite.digest, &[]).as_ref().to_vec()
}

struct TrafficKey {
    suite: Suite,
    secret: Vec<u8>,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKey {
    fn from_secret(suite: Suite, secret: Vec<u8>) -> io::Result<Self> {
        let prk = Prk::new_less_safe(suite.hkdf, &secret);
        let key_bytes = hkdf_expand_label(&prk, b"key", b"", suite.key_len)?;
        let iv_bytes = hkdf_expand_label(&prk, b"iv", b"", 12)?;
        let unbound = UnboundKey::new(suite.aead, &key_bytes)
            .map_err(|_| proto_err("invalid AEAD key"))?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            suite,
            secret,
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn update(&mut self) -> io::Result<()> {
        let prk = Prk::new_less_safe(self.suite.hkdf, &self.secret);
        let next = hkdf_expand_label(&prk, b"traffic upd", b"", self.suite.hash_len)?;
        *self = Self::from_secret(self.suite, next)?;
        Ok(())
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        if self.seq == u64::MAX {
            return Err(proto_err("TLS sequence exhausted"));
        }
        let seq = self.seq;
        self.seq += 1;
        let mut n = self.iv;
        let sb = seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= sb[i];
        }
        Ok(Nonce::assume_unique_for_key(n))
    }

    fn encrypt_record(&mut self, content_type: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        let inner_len = payload.len() + 1;
        let cipher_len = inner_len + self.suite.aead.tag_len();
        let mut out = Vec::with_capacity(5 + cipher_len);
        out.extend_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (cipher_len >> 8) as u8,
            cipher_len as u8,
        ]);
        let aad_bytes = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (cipher_len >> 8) as u8,
            cipher_len as u8,
        ];
        let body_start = out.len();
        out.extend_from_slice(payload);
        out.push(content_type);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad_bytes), &mut out[body_start..])
            .map_err(|_| proto_err("TLS encrypt failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    fn decrypt_record(&mut self, header: [u8; 5], body: &mut [u8]) -> io::Result<(u8, usize)> {
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(header), body)
            .map_err(|_| proto_err("TLS decrypt failed"))?;
        // Strip trailing zero padding per RFC 8446 §5.4.
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(proto_err("empty TLS inner plaintext"));
        }
        let content_type = plain[end - 1];
        Ok((content_type, end - 1))
    }
}

enum Transcript {
    Dual(DigestCtx, DigestCtx),
    Active(DigestCtx),
}

impl Transcript {
    fn new() -> Self {
        Self::Dual(DigestCtx::new(&SHA256), DigestCtx::new(&SHA384))
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Dual(s256, s384) => {
                s256.update(data);
                s384.update(data);
            }
            Self::Active(ctx) => ctx.update(data),
        }
    }

    fn select(&mut self, suite: Suite) {
        if let Self::Dual(s256, s384) = std::mem::replace(self, Self::Active(DigestCtx::new(suite.digest))) {
            *self = if suite.hash_len == 32 {
                Self::Active(s256)
            } else {
                Self::Active(s384)
            };
        }
    }

    fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Active(ctx) => ctx.clone().finish().as_ref().to_vec(),
            Self::Dual(s256, _) => s256.clone().finish().as_ref().to_vec(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertOrCertReq,
    WaitCertificate,
    WaitCertVerify,
    WaitFinished,
    Connected,
    Closed,
}

fn proto_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn build_verify_message(context: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + context.len() + 1 + transcript_hash.len());
    msg.extend_from_slice(&[0x20u8; 64]);
    msg.extend_from_slice(context);
    msg.push(0);
    msg.extend_from_slice(transcript_hash);
    msg
}

fn append_ext(out: &mut Vec<u8>, id: u16, body: &[u8]) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn build_firefox_client_hello(
    server_name: &ServerName<'_>,
    alpns: &[Vec<u8>],
    x25519_pub: &[u8],
    p256_pub: &[u8],
    random: &[u8; 32],
    session_id: &[u8; 32],
    rng: &SystemRandom,
) -> io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(600);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);

    // cipher_suites
    body.extend_from_slice(&((FIREFOX_CIPHER_SUITES.len() * 2) as u16).to_be_bytes());
    for &cs in FIREFOX_CIPHER_SUITES {
        body.extend_from_slice(&cs.to_be_bytes());
    }

    // legacy_compression_methods: [null]
    body.extend_from_slice(&[0x01, 0x00]);

    // extensions in exact Firefox 133+ wire order
    let mut exts = Vec::with_capacity(420);

    // 1. server_name (0x0000)
    if let ServerName::DnsName(dns) = server_name {
        let host = dns.as_ref().as_bytes();
        let list_len = 1 + 2 + host.len();
        let mut sni = Vec::with_capacity(2 + list_len);
        sni.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni.push(0x00); // host_name
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        append_ext(&mut exts, 0x0000, &sni);
    }

    // 2. extended_master_secret (0x0017)
    append_ext(&mut exts, 0x0017, &[]);

    // 3. renegotiation_info (0xff01)
    append_ext(&mut exts, 0xff01, &[0x00]);

    // 4. supported_groups (0x000a)
    {
        let mut g = Vec::with_capacity(2 + FIREFOX_GROUPS.len() * 2);
        g.extend_from_slice(&((FIREFOX_GROUPS.len() * 2) as u16).to_be_bytes());
        for &grp in FIREFOX_GROUPS {
            g.extend_from_slice(&grp.to_be_bytes());
        }
        append_ext(&mut exts, 0x000a, &g);
    }

    // 5. ec_point_formats (0x000b)
    append_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 6. session_ticket (0x0023)
    append_ext(&mut exts, 0x0023, &[]);

    // 7. application_layer_protocol_negotiation (0x0010)
    if !alpns.is_empty() {
        let mut list = Vec::new();
        for a in alpns {
            list.push(a.len() as u8);
            list.extend_from_slice(a);
        }
        let mut ext = Vec::with_capacity(2 + list.len());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
        append_ext(&mut exts, 0x0010, &ext);
    }

    // 8. status_request (0x0005) - OCSP
    append_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);

    // 9. delegated_credential (0x0022)
    append_ext(
        &mut exts,
        0x0022,
        &[0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03],
    );

    // 10. key_share (0x0033): X25519 + secp256r1 (Firefox sends both)
    {
        let entries_len = (2 + 2 + x25519_pub.len()) + (2 + 2 + p256_pub.len());
        let mut ks = Vec::with_capacity(2 + entries_len);
        ks.extend_from_slice(&(entries_len as u16).to_be_bytes());
        ks.extend_from_slice(&0x001du16.to_be_bytes());
        ks.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
        ks.extend_from_slice(x25519_pub);
        ks.extend_from_slice(&0x0017u16.to_be_bytes());
        ks.extend_from_slice(&(p256_pub.len() as u16).to_be_bytes());
        ks.extend_from_slice(p256_pub);
        append_ext(&mut exts, 0x0033, &ks);
    }

    // 11. supported_versions (0x002b): TLS 1.3 + TLS 1.2
    append_ext(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);

    // 12. signature_algorithms (0x000d)
    {
        let mut sa = Vec::with_capacity(2 + FIREFOX_SIG_ALGS.len() * 2);
        sa.extend_from_slice(&((FIREFOX_SIG_ALGS.len() * 2) as u16).to_be_bytes());
        for &alg in FIREFOX_SIG_ALGS {
            sa.extend_from_slice(&alg.to_be_bytes());
        }
        append_ext(&mut exts, 0x000d, &sa);
    }

    // 13. psk_key_exchange_modes (0x002d): psk_dhe_ke
    append_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 14. record_size_limit (0x001c): 16385 (0x4001) - iconic Firefox fingerprint
    append_ext(&mut exts, 0x001c, &[0x40, 0x01]);

    // 15. GREASE encrypted_client_hello (0xfe0d) - exact uTLS HelloFirefox_120 structure:
    // outer(0x00) | kdf(HKDF-SHA256 0x0001) | aead(AES-128-GCM 0x0001 or ChaCha20 0x0003) |
    // config_id(1B) | enc(u16 len 32 + 32B) | payload(u16 len 239 + 239B)
    {
        let mut ech_rand = [0u8; 1 + 1 + 32 + GREASE_ECH_PAYLOAD_LEN];
        rng.fill(&mut ech_rand)
            .map_err(|_| proto_err("rng failed"))?;
        let aead_id: u16 = if ech_rand[0] & 1 == 0 { 0x0001 } else { 0x0003 };
        let config_id = ech_rand[1];
        let enc = &ech_rand[2..34];
        let payload = &ech_rand[34..];
        let mut ech = Vec::with_capacity(1 + 2 + 2 + 1 + 2 + 32 + 2 + GREASE_ECH_PAYLOAD_LEN);
        ech.push(0x00); // ECHClientHelloType::outer
        ech.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
        ech.extend_from_slice(&aead_id.to_be_bytes());
        ech.push(config_id);
        ech.extend_from_slice(&(enc.len() as u16).to_be_bytes());
        ech.extend_from_slice(enc);
        ech.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        ech.extend_from_slice(payload);
        append_ext(&mut exts, 0xfe0d, &ech);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(HS_CLIENT_HELLO);
    let len = body.len();
    hs.push((len >> 16) as u8);
    hs.push((len >> 8) as u8);
    hs.push(len as u8);
    hs.extend_from_slice(&body);
    Ok(hs)
}

pub(crate) struct FirefoxClient {
    cfg: FirefoxConfig,
    phase: HandshakePhase,
    transcript: Transcript,
    x25519_key: Option<EphemeralPrivateKey>,
    p256_key: Option<EphemeralPrivateKey>,
    session_id: [u8; 32],
    suite: Option<Suite>,
    handshake_secret: Option<Vec<u8>>,
    client_hs_secret: Option<Vec<u8>>,
    server_hs_secret: Option<Vec<u8>>,
    rx_key: Option<TrafficKey>,
    tx_key: Option<TrafficKey>,
    hs_buf: Vec<u8>,
    wire_in: Vec<u8>,
    wire_out: VecDeque<u8>,
    plain_in: VecDeque<u8>,
    buffer_limit: usize,
    peer_max_plaintext: usize,
    peer_certs: Vec<CertificateDer<'static>>,
    negotiated_alpn: Option<Vec<u8>>,
    cert_req_context: Option<Vec<u8>>,
    cert_req_schemes: Vec<SignatureScheme>,
    eof: bool,
}

impl FirefoxClient {
    pub(crate) fn new(cfg: FirefoxConfig) -> io::Result<Self> {
        let rng = SystemRandom::new();
        let x25519_key = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| proto_err("x25519 keygen failed"))?;
        let x25519_pub = x25519_key
            .compute_public_key()
            .map_err(|_| proto_err("x25519 pubkey failed"))?;
        let p256_key = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .map_err(|_| proto_err("p256 keygen failed"))?;
        let p256_pub = p256_key
            .compute_public_key()
            .map_err(|_| proto_err("p256 pubkey failed"))?;

        let mut random = [0u8; 32];
        let mut session_id = [0u8; 32];
        rng.fill(&mut random)
            .map_err(|_| proto_err("rng failed"))?;
        rng.fill(&mut session_id)
            .map_err(|_| proto_err("rng failed"))?;

        let ch = build_firefox_client_hello(
            &cfg.server_name,
            &cfg.alpns,
            x25519_pub.as_ref(),
            p256_pub.as_ref(),
            &random,
            &session_id,
            &rng,
        )?;
        let mut transcript = Transcript::new();
        transcript.update(&ch);

        // Wrap ClientHello in legacy TLS 1.0 record (0x16 0x03 0x01) like Firefox.
        let mut wire_out = VecDeque::with_capacity(5 + ch.len());
        wire_out.extend([
            CONTENT_HANDSHAKE,
            0x03,
            0x01,
            (ch.len() >> 8) as u8,
            ch.len() as u8,
        ]);
        wire_out.extend(ch);

        Ok(Self {
            cfg,
            phase: HandshakePhase::WaitServerHello,
            transcript,
            x25519_key: Some(x25519_key),
            p256_key: Some(p256_key),
            session_id,
            suite: None,
            handshake_secret: None,
            client_hs_secret: None,
            server_hs_secret: None,
            rx_key: None,
            tx_key: None,
            hs_buf: Vec::new(),
            wire_in: Vec::with_capacity(8192),
            wire_out,
            plain_in: VecDeque::new(),
            buffer_limit: 256 * 1024,
            peer_max_plaintext: MAX_PLAINTEXT_RECORD,
            peer_certs: Vec::new(),
            negotiated_alpn: None,
            cert_req_context: None,
            cert_req_schemes: Vec::new(),
            eof: false,
        })
    }

    pub(crate) fn set_buffer_limit(&mut self, limit: Option<usize>) {
        if let Some(n) = limit {
            self.buffer_limit = n;
        }
    }

    pub(crate) fn is_handshaking(&self) -> bool {
        !matches!(self.phase, HandshakePhase::Connected | HandshakePhase::Closed)
    }

    pub(crate) fn wants_read(&self) -> bool {
        !self.eof && self.phase != HandshakePhase::Closed && self.plain_in.len() < self.buffer_limit
    }

    pub(crate) fn wants_write(&self) -> bool {
        !self.wire_out.is_empty()
    }

    pub(crate) fn protocol_version(&self) -> Option<ProtocolVersion> {
        (self.phase == HandshakePhase::Connected).then_some(ProtocolVersion::TLSv1_3)
    }

    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    pub(crate) fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        (!self.peer_certs.is_empty()).then_some(self.peer_certs.as_slice())
    }

    pub(crate) fn read_tls(&mut self, rd: &mut impl Read) -> io::Result<usize> {
        let mut buf = [0u8; 16384];
        let n = rd.read(&mut buf)?;
        if n > 0 {
            self.wire_in.extend_from_slice(&buf[..n]);
        }
        Ok(n)
    }

    pub(crate) fn write_tls(&mut self, wr: &mut impl Write) -> io::Result<usize> {
        if self.wire_out.is_empty() {
            return Ok(0);
        }
        let (front, _) = self.wire_out.as_slices();
        let n = wr.write(front)?;
        self.wire_out.drain(..n);
        Ok(n)
    }

    pub(crate) fn read_plaintext(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.plain_in.is_empty() {
            return if self.eof {
                Ok(0)
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            };
        }
        let n = out.len().min(self.plain_in.len());
        for slot in &mut out[..n] {
            *slot = self.plain_in.pop_front().unwrap();
        }
        Ok(n)
    }

    pub(crate) fn write_plaintext(&mut self, data: &[u8]) -> io::Result<()> {
        if self.phase != HandshakePhase::Connected {
            return Err(proto_err("cannot write plaintext before handshake completes"));
        }
        let Some(tx) = self.tx_key.as_mut() else {
            return Err(proto_err("missing tx key"));
        };
        let chunk_limit = self.peer_max_plaintext.max(1);
        for chunk in data.chunks(chunk_limit) {
            let rec = tx.encrypt_record(CONTENT_APPLICATION_DATA, chunk)?;
            self.wire_out.extend(rec);
        }
        Ok(())
    }

    pub(crate) fn send_close_notify(&mut self) {
        if self.phase == HandshakePhase::Connected {
            if let Some(tx) = self.tx_key.as_mut() {
                if let Ok(rec) = tx.encrypt_record(CONTENT_ALERT, &[1, 0]) {
                    self.wire_out.extend(rec);
                }
            }
            self.phase = HandshakePhase::Closed;
        }
    }

    pub(crate) fn process_new_packets(&mut self) -> io::Result<()> {
        while self.wire_in.len() >= 5 {
            let header = [
                self.wire_in[0],
                self.wire_in[1],
                self.wire_in[2],
                self.wire_in[3],
                self.wire_in[4],
            ];
            let rec_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if rec_len > MAX_CIPHERTEXT_RECORD {
                return Err(proto_err("TLS record exceeds limit"));
            }
            if self.wire_in.len() < 5 + rec_len {
                break;
            }
            let mut body: Vec<u8> = self.wire_in.drain(..5 + rec_len).skip(5).collect();
            match header[0] {
                CONTENT_CHANGE_CIPHER_SPEC => {
                    if body != [1] {
                        return Err(proto_err("invalid change_cipher_spec"));
                    }
                }
                CONTENT_ALERT => {
                    self.handle_alert(&body)?;
                }
                CONTENT_HANDSHAKE => {
                    if self.phase != HandshakePhase::WaitServerHello {
                        return Err(proto_err("unexpected plaintext handshake record"));
                    }
                    self.hs_buf.extend_from_slice(&body);
                    self.drain_handshake()?;
                }
                CONTENT_APPLICATION_DATA => {
                    let rx = self
                        .rx_key
                        .as_mut()
                        .ok_or_else(|| proto_err("unexpected encrypted record before ServerHello"))?;
                    let (inner_type, inner_len) = rx.decrypt_record(header, &mut body)?;
                    let inner = &body[..inner_len];
                    match inner_type {
                        CONTENT_HANDSHAKE => {
                            self.hs_buf.extend_from_slice(inner);
                            self.drain_handshake()?;
                        }
                        CONTENT_APPLICATION_DATA => {
                            if self.phase != HandshakePhase::Connected {
                                return Err(proto_err("application data before handshake done"));
                            }
                            self.plain_in.extend(inner);
                        }
                        CONTENT_ALERT => {
                            self.handle_alert(inner)?;
                        }
                        _ => return Err(proto_err("unexpected inner TLS content type")),
                    }
                }
                _ => return Err(proto_err("unknown TLS record type")),
            }
        }
        Ok(())
    }

    fn handle_alert(&mut self, body: &[u8]) -> io::Result<()> {
        if body.len() != 2 {
            return Err(proto_err("malformed TLS alert"));
        }
        if body[1] == 0 {
            // close_notify
            self.eof = true;
            self.phase = HandshakePhase::Closed;
            Ok(())
        } else {
            Err(proto_err("peer sent fatal TLS alert"))
        }
    }

    fn drain_handshake(&mut self) -> io::Result<()> {
        while self.hs_buf.len() >= 4 {
            let msg_type = self.hs_buf[0];
            let msg_len = ((usize::from(self.hs_buf[1])) << 16)
                | ((usize::from(self.hs_buf[2])) << 8)
                | usize::from(self.hs_buf[3]);
            if msg_len > 256 * 1024 {
                return Err(proto_err("handshake message too large"));
            }
            if self.hs_buf.len() < 4 + msg_len {
                break;
            }
            let full: Vec<u8> = self.hs_buf.drain(..4 + msg_len).collect();
            let body = &full[4..];
            match self.phase {
                HandshakePhase::WaitServerHello => {
                    if msg_type != HS_SERVER_HELLO {
                        return Err(proto_err("expected ServerHello"));
                    }
                    self.handle_server_hello(&full, body)?;
                }
                HandshakePhase::WaitEncryptedExtensions => {
                    if msg_type != HS_ENCRYPTED_EXTENSIONS {
                        return Err(proto_err("expected EncryptedExtensions"));
                    }
                    self.transcript.update(&full);
                    self.handle_encrypted_extensions(body)?;
                    self.phase = HandshakePhase::WaitCertOrCertReq;
                }
                HandshakePhase::WaitCertOrCertReq => match msg_type {
                    HS_CERTIFICATE_REQUEST => {
                        self.transcript.update(&full);
                        self.handle_cert_request(body)?;
                        self.phase = HandshakePhase::WaitCertificate;
                    }
                    HS_CERTIFICATE => {
                        self.transcript.update(&full);
                        self.handle_server_certificate(body)?;
                        self.phase = HandshakePhase::WaitCertVerify;
                    }
                    _ => return Err(proto_err("expected CertificateRequest or Certificate")),
                },
                HandshakePhase::WaitCertificate => {
                    if msg_type != HS_CERTIFICATE {
                        return Err(proto_err("expected Certificate"));
                    }
                    self.transcript.update(&full);
                    self.handle_server_certificate(body)?;
                    self.phase = HandshakePhase::WaitCertVerify;
                }
                HandshakePhase::WaitCertVerify => {
                    if msg_type != HS_CERTIFICATE_VERIFY {
                        return Err(proto_err("expected CertificateVerify"));
                    }
                    self.handle_server_cert_verify(body)?;
                    self.transcript.update(&full);
                    self.phase = HandshakePhase::WaitFinished;
                }
                HandshakePhase::WaitFinished => {
                    if msg_type != HS_FINISHED {
                        return Err(proto_err("expected server Finished"));
                    }
                    self.handle_server_finished(&full, body)?;
                }
                HandshakePhase::Connected => match msg_type {
                    HS_NEW_SESSION_TICKET => {
                        // Resumption is disabled; ignore server tickets cleanly.
                    }
                    HS_KEY_UPDATE => {
                        if body.len() != 1 || body[0] > 1 {
                            return Err(proto_err("invalid KeyUpdate"));
                        }
                        if let Some(rx) = self.rx_key.as_mut() {
                            rx.update()?;
                        }
                        if body[0] == 1 {
                            // Peer requested us to update our TX keys too.
                            let ku = [HS_KEY_UPDATE, 0, 0, 1, 0];
                            if let Some(tx) = self.tx_key.as_mut() {
                                let rec = tx.encrypt_record(CONTENT_HANDSHAKE, &ku)?;
                                self.wire_out.extend(rec);
                                tx.update()?;
                            }
                        }
                    }
                    _ => return Err(proto_err("unexpected post-handshake message")),
                },
                HandshakePhase::Closed => return Err(proto_err("handshake after close")),
            }
        }
        Ok(())
    }

    fn handle_server_hello(&mut self, full: &[u8], body: &[u8]) -> io::Result<()> {
        if body.len() < 38 {
            return Err(proto_err("short ServerHello"));
        }
        if body[0..2] != [0x03, 0x03] {
            return Err(proto_err("bad ServerHello legacy version"));
        }
        if body[2..34] == HRR_RANDOM {
            return Err(proto_err("unexpected HelloRetryRequest"));
        }
        let sid_len = usize::from(body[34]);
        let mut p = 35 + sid_len;
        if p + 5 > body.len() {
            return Err(proto_err("truncated ServerHello"));
        }
        if sid_len != 32 || body[35..35 + sid_len] != self.session_id {
            return Err(proto_err("ServerHello session_id mismatch"));
        }
        let cs_id = u16::from_be_bytes([body[p], body[p + 1]]);
        let suite = Suite::from_id(cs_id).ok_or_else(|| proto_err("unsupported TLS 1.3 suite"))?;
        p += 2;
        if body[p] != 0 {
            return Err(proto_err("non-null compression"));
        }
        p += 1;
        let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 2;
        if p + ext_len != body.len() {
            return Err(proto_err("bad ServerHello extensions length"));
        }
        let mut tls13_confirmed = false;
        let mut peer_share: Option<(u16, Vec<u8>)> = None;
        let end = p + ext_len;
        while p < end {
            if p + 4 > end {
                return Err(proto_err("truncated ServerHello extension"));
            }
            let etype = u16::from_be_bytes([body[p], body[p + 1]]);
            let elen = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
            p += 4;
            if p + elen > end {
                return Err(proto_err("truncated ServerHello extension body"));
            }
            let edata = &body[p..p + elen];
            p += elen;
            match etype {
                0x002b => {
                    if edata == [0x03, 0x04] {
                        tls13_confirmed = true;
                    }
                }
                0x0033 => {
                    if edata.len() < 4 {
                        return Err(proto_err("short ServerHello key_share"));
                    }
                    let group = u16::from_be_bytes([edata[0], edata[1]]);
                    let klen = usize::from(u16::from_be_bytes([edata[2], edata[3]]));
                    if 4 + klen != edata.len() {
                        return Err(proto_err("bad ServerHello key_share length"));
                    }
                    peer_share = Some((group, edata[4..].to_vec()));
                }
                _ => {}
            }
        }
        if !tls13_confirmed {
            return Err(proto_err("server did not negotiate TLS 1.3"));
        }
        let (group, peer_pub) = peer_share.ok_or_else(|| proto_err("missing ServerHello key_share"))?;
        let shared = match group {
            0x001d => {
                let priv_key = self
                    .x25519_key
                    .take()
                    .ok_or_else(|| proto_err("missing x25519 key"))?;
                agreement::agree_ephemeral(
                    priv_key,
                    &UnparsedPublicKey::new(&X25519, &peer_pub),
                    |k| k.to_vec(),
                )
                .map_err(|_| proto_err("x25519 key agreement failed"))?
            }
            0x0017 => {
                let priv_key = self
                    .p256_key
                    .take()
                    .ok_or_else(|| proto_err("missing p256 key"))?;
                agreement::agree_ephemeral(
                    priv_key,
                    &UnparsedPublicKey::new(&ECDH_P256, &peer_pub),
                    |k| k.to_vec(),
                )
                .map_err(|_| proto_err("p256 key agreement failed"))?
            }
            _ => return Err(proto_err("unsupported ServerHello key_share group")),
        };
        // Drop unused key share promptly.
        self.x25519_key = None;
        self.p256_key = None;

        self.transcript.select(suite);
        self.transcript.update(full);
        let ch_sh_hash = self.transcript.current_hash();

        let zeros = vec![0u8; suite.hash_len];
        let early_prk = Salt::new(suite.hkdf, &zeros).extract(&zeros);
        let derived_early = derive_secret(suite, &early_prk, b"derived", &empty_hash(suite))?;
        let hs_prk = Salt::new(suite.hkdf, &derived_early).extract(&shared);
        let c_hs = derive_secret(suite, &hs_prk, b"c hs traffic", &ch_sh_hash)?;
        let s_hs = derive_secret(suite, &hs_prk, b"s hs traffic", &ch_sh_hash)?;
        let derived_hs = derive_secret(suite, &hs_prk, b"derived", &empty_hash(suite))?;

        self.suite = Some(suite);
        self.handshake_secret = Some(derived_hs);
        self.rx_key = Some(TrafficKey::from_secret(suite, s_hs.clone())?);
        self.tx_key = Some(TrafficKey::from_secret(suite, c_hs.clone())?);
        self.client_hs_secret = Some(c_hs);
        self.server_hs_secret = Some(s_hs);
        self.phase = HandshakePhase::WaitEncryptedExtensions;
        Ok(())
    }

    fn handle_encrypted_extensions(&mut self, body: &[u8]) -> io::Result<()> {
        if body.len() < 2 {
            return Err(proto_err("short EncryptedExtensions"));
        }
        let ext_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
        if 2 + ext_len != body.len() {
            return Err(proto_err("bad EncryptedExtensions length"));
        }
        let mut p = 2;
        let mut saw_rsl = false;
        while p < body.len() {
            if p + 4 > body.len() {
                return Err(proto_err("truncated EncryptedExtensions item"));
            }
            let etype = u16::from_be_bytes([body[p], body[p + 1]]);
            let elen = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
            p += 4;
            if p + elen > body.len() {
                return Err(proto_err("truncated EncryptedExtensions value"));
            }
            let edata = &body[p..p + elen];
            p += elen;
            if etype == 0x0010 {
                if edata.len() < 3 {
                    return Err(proto_err("invalid ALPN extension"));
                }
                let list_len = usize::from(u16::from_be_bytes([edata[0], edata[1]]));
                let proto_len = usize::from(edata[2]);
                if list_len != 1 + proto_len || 3 + proto_len != edata.len() {
                    return Err(proto_err("malformed ALPN response"));
                }
                self.negotiated_alpn = Some(edata[3..].to_vec());
            } else if etype == 0x001c {
                if saw_rsl || edata.len() != 2 {
                    return Err(proto_err("invalid record_size_limit extension"));
                }
                saw_rsl = true;
                let limit = u16::from_be_bytes([edata[0], edata[1]]);
                if limit < 64 {
                    return Err(proto_err("record_size_limit below 64"));
                }
                // RFC 8449 §4: TLS 1.3 RecordSizeLimit bounds TLSInnerPlaintext
                // (content + 1-byte content type + padding).
                self.peer_max_plaintext = (usize::from(limit) - 1).min(MAX_PLAINTEXT_RECORD);
            }
        }
        Ok(())
    }

    fn handle_cert_request(&mut self, body: &[u8]) -> io::Result<()> {
        if body.len() < 3 {
            return Err(proto_err("short CertificateRequest"));
        }
        let ctx_len = usize::from(body[0]);
        let mut p = 1 + ctx_len;
        if p + 2 > body.len() {
            return Err(proto_err("truncated CertificateRequest"));
        }
        self.cert_req_context = Some(body[1..1 + ctx_len].to_vec());
        let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 2;
        if p + ext_len != body.len() {
            return Err(proto_err("bad CertificateRequest extensions length"));
        }
        let mut schemes = Vec::new();
        while p < body.len() {
            if p + 4 > body.len() {
                return Err(proto_err("truncated CertificateRequest ext"));
            }
            let etype = u16::from_be_bytes([body[p], body[p + 1]]);
            let elen = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
            p += 4;
            if p + elen > body.len() {
                return Err(proto_err("truncated CertificateRequest ext body"));
            }
            let edata = &body[p..p + elen];
            p += elen;
            if etype == 0x000d && edata.len() >= 2 {
                let slen = usize::from(u16::from_be_bytes([edata[0], edata[1]]));
                if 2 + slen == edata.len() && slen % 2 == 0 {
                    for chunk in edata[2..].chunks_exact(2) {
                        schemes.push(SignatureScheme::from(u16::from_be_bytes([chunk[0], chunk[1]])));
                    }
                }
            }
        }
        self.cert_req_schemes = schemes;
        Ok(())
    }

    fn handle_server_certificate(&mut self, body: &[u8]) -> io::Result<()> {
        if body.len() < 4 {
            return Err(proto_err("short Certificate"));
        }
        let ctx_len = usize::from(body[0]);
        let mut p = 1 + ctx_len;
        if p + 3 > body.len() {
            return Err(proto_err("truncated Certificate list"));
        }
        let list_len = ((usize::from(body[p])) << 16)
            | ((usize::from(body[p + 1])) << 8)
            | usize::from(body[p + 2]);
        p += 3;
        if p + list_len != body.len() {
            return Err(proto_err("bad Certificate list length"));
        }
        let mut certs = Vec::new();
        while p < body.len() {
            if p + 3 > body.len() {
                return Err(proto_err("truncated Certificate entry"));
            }
            let clen = ((usize::from(body[p])) << 16)
                | ((usize::from(body[p + 1])) << 8)
                | usize::from(body[p + 2]);
            p += 3;
            if p + clen + 2 > body.len() {
                return Err(proto_err("truncated Certificate data"));
            }
            certs.push(CertificateDer::from(body[p..p + clen].to_vec()));
            p += clen;
            let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
            p += 2 + ext_len;
            if p > body.len() {
                return Err(proto_err("truncated Certificate extensions"));
            }
        }
        let (leaf, intermediates) = certs
            .split_first()
            .ok_or_else(|| proto_err("empty server certificate chain"))?;
        self.cfg
            .verifier
            .verify_server_cert(leaf, intermediates, &self.cfg.server_name, &[], UnixTime::now())
            .map_err(|_| proto_err("server certificate verification failed"))?;
        self.peer_certs = certs;
        Ok(())
    }

    fn handle_server_cert_verify(&mut self, body: &[u8]) -> io::Result<()> {
        if body.len() < 4 {
            return Err(proto_err("short CertificateVerify"));
        }
        let scheme = SignatureScheme::from(u16::from_be_bytes([body[0], body[1]]));
        let sig_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
        if 4 + sig_len != body.len() {
            return Err(proto_err("bad CertificateVerify signature length"));
        }
        let leaf = self
            .peer_certs
            .first()
            .ok_or_else(|| proto_err("missing server leaf cert"))?;
        let alg = match scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => webpki::ring::ECDSA_P256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384 => webpki::ring::ECDSA_P384_SHA384,
            SignatureScheme::RSA_PSS_SHA256 => webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            SignatureScheme::RSA_PSS_SHA384 => webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            SignatureScheme::RSA_PSS_SHA512 => webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            SignatureScheme::ED25519 => webpki::ring::ED25519,
            _ => return Err(proto_err("unsupported TLS 1.3 CertificateVerify scheme")),
        };
        let hash = self.transcript.current_hash();
        let msg = build_verify_message(b"TLS 1.3, server CertificateVerify", &hash);
        let end_entity = EndEntityCert::try_from(leaf)
            .map_err(|_| proto_err("invalid server leaf certificate"))?;
        end_entity
            .verify_signature(alg, &msg, &body[4..])
            .map_err(|_| proto_err("server CertificateVerify failed"))?;
        Ok(())
    }

    fn handle_server_finished(&mut self, full: &[u8], body: &[u8]) -> io::Result<()> {
        let suite = self.suite.ok_or_else(|| proto_err("missing suite"))?;
        if body.len() != suite.hash_len {
            return Err(proto_err("bad server Finished length"));
        }
        let s_hs = self
            .server_hs_secret
            .take()
            .ok_or_else(|| proto_err("missing server hs secret"))?;
        let s_prk = Prk::new_less_safe(suite.hkdf, &s_hs);
        let fin_key = hkdf_expand_label(&s_prk, b"finished", b"", suite.hash_len)?;
        let expected_hash = self.transcript.current_hash();
        hmac::verify(&hmac::Key::new(suite.hmac, &fin_key), &expected_hash, body)
            .map_err(|_| proto_err("server Finished MAC mismatch"))?;

        // Update transcript with server Finished, then derive application traffic secrets.
        self.transcript.update(full);
        let server_fin_hash = self.transcript.current_hash();

        let derived_hs = self
            .handshake_secret
            .take()
            .ok_or_else(|| proto_err("missing derived handshake secret"))?;
        let zeros = vec![0u8; suite.hash_len];
        let master_prk = Salt::new(suite.hkdf, &derived_hs).extract(&zeros);
        let c_app = derive_secret(suite, &master_prk, b"c ap traffic", &server_fin_hash)?;
        let s_app = derive_secret(suite, &master_prk, b"s ap traffic", &server_fin_hash)?;

        // Send dummy ChangeCipherSpec (Firefox middlebox compatibility).
        self.wire_out
            .extend([CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);

        // Build client handshake flight (Certificate + CertificateVerify + Finished).
        let mut client_hs_flight = Vec::new();
        if let Some(ctx) = self.cert_req_context.take() {
            // Client Certificate message
            let mut cert_body = Vec::new();
            cert_body.push(ctx.len() as u8);
            cert_body.extend_from_slice(&ctx);
            let mut list = Vec::new();
            for c in &self.cfg.client_chain {
                let clen = c.as_ref().len();
                list.push((clen >> 16) as u8);
                list.push((clen >> 8) as u8);
                list.push(clen as u8);
                list.extend_from_slice(c.as_ref());
                list.extend_from_slice(&[0, 0]); // empty cert extensions
            }
            let llen = list.len();
            cert_body.push((llen >> 16) as u8);
            cert_body.push((llen >> 8) as u8);
            cert_body.push(llen as u8);
            cert_body.extend_from_slice(&list);

            let mut cert_msg = Vec::with_capacity(4 + cert_body.len());
            cert_msg.push(HS_CERTIFICATE);
            let blen = cert_body.len();
            cert_msg.push((blen >> 16) as u8);
            cert_msg.push((blen >> 8) as u8);
            cert_msg.push(blen as u8);
            cert_msg.extend_from_slice(&cert_body);
            self.transcript.update(&cert_msg);
            client_hs_flight.extend_from_slice(&cert_msg);

            // Client CertificateVerify message
            if !self.cfg.client_chain.is_empty() {
                let offered: Vec<SignatureScheme> = if self.cert_req_schemes.is_empty() {
                    FIREFOX_SIG_ALGS
                        .iter()
                        .map(|&s| SignatureScheme::from(s))
                        .collect()
                } else {
                    self.cert_req_schemes.clone()
                };
                let signer = self
                    .cfg
                    .client_key
                    .choose_scheme(&offered)
                    .ok_or_else(|| proto_err("no compatible client signature scheme"))?;
                let cert_hash = self.transcript.current_hash();
                let to_sign = build_verify_message(b"TLS 1.3, client CertificateVerify", &cert_hash);
                let sig = signer
                    .sign(&to_sign)
                    .map_err(|_| proto_err("client CertificateVerify signing failed"))?;
                let scheme_u16: u16 = signer.scheme().into();
                let cv_len = 2 + 2 + sig.len();
                let mut cv_msg = Vec::with_capacity(4 + cv_len);
                cv_msg.push(HS_CERTIFICATE_VERIFY);
                cv_msg.push((cv_len >> 16) as u8);
                cv_msg.push((cv_len >> 8) as u8);
                cv_msg.push(cv_len as u8);
                cv_msg.extend_from_slice(&scheme_u16.to_be_bytes());
                cv_msg.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cv_msg.extend_from_slice(&sig);
                self.transcript.update(&cv_msg);
                client_hs_flight.extend_from_slice(&cv_msg);
            }
        }

        // Client Finished message
        let c_hs = self
            .client_hs_secret
            .take()
            .ok_or_else(|| proto_err("missing client hs secret"))?;
        let c_prk = Prk::new_less_safe(suite.hkdf, &c_hs);
        let c_fin_key = hkdf_expand_label(&c_prk, b"finished", b"", suite.hash_len)?;
        let c_hash = self.transcript.current_hash();
        let tag = hmac::sign(&hmac::Key::new(suite.hmac, &c_fin_key), &c_hash);
        let tlen = tag.as_ref().len();
        client_hs_flight.push(HS_FINISHED);
        client_hs_flight.push((tlen >> 16) as u8);
        client_hs_flight.push((tlen >> 8) as u8);
        client_hs_flight.push(tlen as u8);
        client_hs_flight.extend_from_slice(tag.as_ref());

        // Encrypt client handshake flight under client_hs_traffic_key.
        let hs_tx = self
            .tx_key
            .as_mut()
            .ok_or_else(|| proto_err("missing client hs tx key"))?;
        let chunk_limit = self.peer_max_plaintext.max(1);
        for chunk in client_hs_flight.chunks(chunk_limit) {
            let rec = hs_tx.encrypt_record(CONTENT_HANDSHAKE, chunk)?;
            self.wire_out.extend(rec);
        }

        // Install application traffic keys.
        self.tx_key = Some(TrafficKey::from_secret(suite, c_app)?);
        self.rx_key = Some(TrafficKey::from_secret(suite, s_app)?);
        self.phase = HandshakePhase::Connected;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 1321 MD5 (test-only, for computing standard JA3 digests without extra deps).
    fn md5_hex(data: &[u8]) -> String {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14,
            20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11,
            16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        let mut msg = data.to_vec();
        let bit_len = (msg.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        let (mut a0, mut b0, mut c0, mut d0) =
            (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
        for chunk in msg.chunks_exact(64) {
            let mut m = [0u32; 16];
            for (i, w) in chunk.chunks_exact(4).enumerate() {
                m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b.wrapping_add(
                    a.wrapping_add(f)
                        .wrapping_add(K[i])
                        .wrapping_add(m[g])
                        .rotate_left(S[i]),
                );
                a = tmp;
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }
        let mut out = String::with_capacity(32);
        for v in [a0, b0, c0, d0] {
            for b in v.to_le_bytes() {
                out.push_str(&format!("{b:02x}"));
            }
        }
        out
    }

    fn compute_ja3_ja4(hs: &[u8]) -> (String, String, String, Vec<u16>, Option<u16>, Option<String>) {
        assert_eq!(hs[0], HS_CLIENT_HELLO);
        let body = &hs[4..];
        let ver = u16::from_be_bytes([body[0], body[1]]);
        let sid_len = usize::from(body[34]);
        let mut p = 35 + sid_len;
        let cs_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 2;
        let mut ciphers = Vec::new();
        for c in body[p..p + cs_len].chunks_exact(2) {
            ciphers.push(u16::from_be_bytes([c[0], c[1]]));
        }
        p += cs_len;
        let comp_len = usize::from(body[p]);
        p += 1 + comp_len;
        let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 2;
        assert_eq!(p + ext_len, body.len());

        let mut ext_ids = Vec::new();
        let mut groups = Vec::new();
        let mut points = Vec::new();
        let mut sig_algs = Vec::new();
        let mut first_alpn = None;
        let mut has_sni = false;
        let mut sni_found = None;
        let mut rsl = None;
        let mut max_ver = ver;

        while p < body.len() {
            let id = u16::from_be_bytes([body[p], body[p + 1]]);
            let len = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
            let data = &body[p + 4..p + 4 + len];
            ext_ids.push(id);
            match id {
                0x0000 => {
                    has_sni = true;
                    let hlen = usize::from(u16::from_be_bytes([data[3], data[4]]));
                    sni_found = Some(std::str::from_utf8(&data[5..5 + hlen]).unwrap().to_owned());
                }
                0x000a => {
                    let glen = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    for g in data[2..2 + glen].chunks_exact(2) {
                        groups.push(u16::from_be_bytes([g[0], g[1]]));
                    }
                }
                0x000b => {
                    let plen = usize::from(data[0]);
                    points.extend_from_slice(&data[1..1 + plen]);
                }
                0x000d => {
                    let slen = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    for s in data[2..2 + slen].chunks_exact(2) {
                        sig_algs.push(u16::from_be_bytes([s[0], s[1]]));
                    }
                }
                0x0010 => {
                    let alen = usize::from(data[2]);
                    first_alpn = Some(std::str::from_utf8(&data[3..3 + alen]).unwrap().to_owned());
                }
                0x001c => {
                    rsl = Some(u16::from_be_bytes([data[0], data[1]]));
                }
                0x002b => {
                    let vlen = usize::from(data[0]);
                    for v in data[1..1 + vlen].chunks_exact(2) {
                        max_ver = max_ver.max(u16::from_be_bytes([v[0], v[1]]));
                    }
                }
                _ => {}
            }
            p += 4 + len;
        }

        let join_u16 = |xs: &[u16]| {
            xs.iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("-")
        };
        let join_u8 = |xs: &[u8]| {
            xs.iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("-")
        };
        let ja3_str = format!(
            "{},{},{},{},{}",
            ver,
            join_u16(&ciphers),
            join_u16(&ext_ids),
            join_u16(&groups),
            join_u8(&points)
        );
        let ja3_md5 = md5_hex(ja3_str.as_bytes());

        let ver_code = if max_ver == 0x0304 { "13" } else { "12" };
        let sni_char = if has_sni { 'd' } else { 'i' };
        let alpn_code = first_alpn
            .as_deref()
            .filter(|a| a.len() >= 2)
            .map(|a| {
                let b = a.as_bytes();
                format!("{}{}", b[0] as char, b[b.len() - 1] as char)
            })
            .unwrap_or_else(|| "00".to_owned());
        let ja4_a = format!(
            "t{}{}{:02}{:02}{}",
            ver_code,
            sni_char,
            ciphers.len(),
            ext_ids.len(),
            alpn_code
        );
        let mut sorted_ciphers: Vec<String> = ciphers.iter().map(|c| format!("{c:04x}")).collect();
        sorted_ciphers.sort();
        let ja4_b_hash = digest::digest(&SHA256, sorted_ciphers.join(",").as_bytes());
        let ja4_b: String = ja4_b_hash
            .as_ref()
            .iter()
            .take(6)
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut sorted_exts: Vec<String> = ext_ids
            .iter()
            .copied()
            .filter(|&e| e != 0x0000 && e != 0x0010)
            .map(|e| format!("{e:04x}"))
            .collect();
        sorted_exts.sort();
        let sig_hex: Vec<String> = sig_algs.iter().map(|s| format!("{s:04x}")).collect();
        let ja4_c_raw = format!("{}_{}", sorted_exts.join(","), sig_hex.join(","));
        let ja4_c_hash = digest::digest(&SHA256, ja4_c_raw.as_bytes());
        let ja4_c: String = ja4_c_hash
            .as_ref()
            .iter()
            .take(6)
            .map(|b| format!("{b:02x}"))
            .collect();
        let ja4 = format!("{ja4_a}_{ja4_b}_{ja4_c}");
        (ja3_str, ja3_md5, ja4, ext_ids, rsl, sni_found)
    }

    #[test]
    fn firefox_client_hello_matches_utls_hello_firefox_120_ja3_ja4_and_wire_length() {
        let rng = SystemRandom::new();
        let name = ServerName::try_from("www.photonengine.com".to_owned()).unwrap();
        let alpns = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let x25519 = [0x11u8; 32];
        let p256 = [0x04u8; 65];
        let rand = [0x22u8; 32];
        let sid = [0x33u8; 32];
        let hs = build_firefox_client_hello(&name, &alpns, &x25519, &p256, &rand, &sid, &rng)
            .unwrap();
        // Exact wire TLS record length emitted by refraction-networking/utls HelloFirefox_120
        // for SNI "www.photonengine.com": 5-byte TLS record header + 663-byte handshake = 668 bytes.
        assert_eq!(5 + hs.len(), 668);

        let (ja3_str, ja3_md5, ja4, ext_ids, rsl, sni_found) = compute_ja3_ja4(&hs);
        assert_eq!(
            ja3_str,
            "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-51-43-13-45-28-65037,29-23-24-25-256-257,0"
        );
        // Verified directly against github.com/refraction-networking/utls v1.7.3 HelloFirefox_120:
        assert_eq!(ja3_md5, "b5001237acdf006056b409cc433726b0");
        assert_eq!(ja4, "t13d1715h2_5b57614c22b0_5c2c66f702b0");
        assert_eq!(
            ext_ids,
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0022, 0x0033,
                0x002b, 0x000d, 0x002d, 0x001c, 0xfe0d
            ]
        );
        assert_eq!(rsl, Some(0x4001));
        assert_eq!(sni_found.as_deref(), Some("www.photonengine.com"));
    }

    #[test]
    fn firefox_client_honors_rfc8449_record_size_limit_and_rejects_under_64() {
        let mut roots = RootCertStore::empty();
        roots.extend([rustls::pki_types::TrustAnchor {
            subject: (&b"\x30\x00"[..]).into(),
            subject_public_key_info: (&b"\x30\x00"[..]).into(),
            name_constraints: None,
        }]);
        let rng = SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &rng,
        )
        .unwrap();
        let key = PrivateKeyDer::Pkcs8(pkcs8.as_ref().to_vec().into());
        let fc = FirefoxConfig::new(
            roots,
            Vec::new(),
            key,
            ServerName::try_from("www.photonengine.com".to_owned()).unwrap(),
            vec![b"h2".to_vec()],
        )
        .unwrap();
        let mut client = FirefoxClient::new(fc).unwrap();
        client.wire_out.clear();

        // record_size_limit < 64 must be rejected per RFC 8449 §4.
        let bad_ee = [0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0x00, 63];
        assert!(client.handle_encrypted_extensions(&bad_ee).is_err());

        // Negotiate record_size_limit = 257 (max 256 application bytes + 1 content_type byte).
        let ok_ee = [0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0x01, 0x01];
        client.handle_encrypted_extensions(&ok_ee).unwrap();
        assert_eq!(client.peer_max_plaintext, 256);

        let suite = Suite::from_id(0x1301).unwrap();
        client.tx_key = Some(TrafficKey::from_secret(suite, vec![0x42; 32]).unwrap());
        client.phase = HandshakePhase::Connected;
        client.write_plaintext(&[0xAB; 600]).unwrap();

        // Expect 3 TLS 1.3 records: 256+1+16=273, 256+1+16=273, 88+1+16=105 ciphertext bytes.
        let wire: Vec<u8> = client.wire_out.drain(..).collect();
        let mut p = 0;
        let mut rec_cipher_lens = Vec::new();
        while p < wire.len() {
            assert_eq!(&wire[p..p + 3], &[CONTENT_APPLICATION_DATA, 0x03, 0x03]);
            let clen = usize::from(u16::from_be_bytes([wire[p + 3], wire[p + 4]]));
            rec_cipher_lens.push(clen);
            p += 5 + clen;
        }
        assert_eq!(p, wire.len());
        assert_eq!(rec_cipher_lens, vec![273, 273, 105]);
    }
}
