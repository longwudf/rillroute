//! Pure-Rust TLS 1.3 client supporting:
//! 1. XTLS REALITY (`public-key`, `short-id`, HMAC-SHA512 Ed25519 leaf cert verification)
//! 2. Browser ClientHello fingerprinting (`chrome`, `safari`, `ios`, `firefox`, `edge`, `random`)
//! 3. Raw TCP direct-copy switching for `xtls-rprx-vision`.

#![forbid(unsafe_code)]

use crate::transport::BoxStream;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
#[cfg(feature = "reality")]
use base64::Engine;
use bytes::{Buf, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{kem::Decapsulate, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use zeroize::Zeroizing;

#[cfg(feature = "reality")]
use sha2::Sha512;
use sha2::{Digest, Sha256, Sha384};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
#[cfg(feature = "reality")]
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
#[cfg(feature = "reality")]
use x509_parser::prelude::{FromDer, X509Certificate};

const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const X25519_GROUP: u16 = 0x001d;
const HYBRID_GROUP: u16 = 0x11ec;
const HRR: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn trace(event: &str) {
    if std::env::var_os("RILLROUTE_INTEROP_TRACE").is_some() {
        eprintln!("RillRoute interop: {event}");
    }
}
const MAX_TLS_PLAINTEXT: usize = 16384;

/// Trait for outer TLS 1.3 streams that support XTLS Vision direct-copy switching.
#[cfg(feature = "vision")]
pub trait DirectCopyStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn switch_to_direct_read(&mut self);
    fn switch_to_direct_write(&mut self);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    fn len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => {
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            HashAlg::Sha384 => {
                let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec(),
            HashAlg::Sha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec(),
        }
    }

    fn hkdf_expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let full_label_len = 6 + label.len();
        let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
        hkdf_label.extend_from_slice(&(length as u16).to_be_bytes());
        hkdf_label.push(full_label_len as u8);
        hkdf_label.extend_from_slice(b"tls13 ");
        hkdf_label.extend_from_slice(label);
        hkdf_label.push(context.len() as u8);
        hkdf_label.extend_from_slice(context);
        let mut out = vec![0u8; length];
        match self {
            HashAlg::Sha256 => {
                Hkdf::<Sha256>::from_prk(secret)
                    .expect("prk")
                    .expand(&hkdf_label, &mut out)
                    .expect("expand");
            }
            HashAlg::Sha384 => {
                Hkdf::<Sha384>::from_prk(secret)
                    .expect("prk")
                    .expand(&hkdf_label, &mut out)
                    .expect("expand");
            }
        }
        out
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.len())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherKind {
    fn from_suite(suite: u16) -> Option<(Self, HashAlg)> {
        match suite {
            TLS_AES_128_GCM_SHA256 => Some((CipherKind::Aes128Gcm, HashAlg::Sha256)),
            TLS_AES_256_GCM_SHA384 => Some((CipherKind::Aes256Gcm, HashAlg::Sha384)),
            TLS_CHACHA20_POLY1305_SHA256 => Some((CipherKind::ChaCha20Poly1305, HashAlg::Sha256)),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            CipherKind::Aes128Gcm => 16,
            CipherKind::Aes256Gcm | CipherKind::ChaCha20Poly1305 => 32,
        }
    }
}

#[derive(zeroize::ZeroizeOnDrop)]
struct TrafficCipher {
    #[zeroize(skip)]
    kind: CipherKind,
    #[zeroize(skip)]
    hash: HashAlg,
    secret: Vec<u8>,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

#[cfg(test)]
#[test]
fn traffic_cipher_has_drop_guard() {
    fn protected<T: zeroize::ZeroizeOnDrop>() {}
    protected::<TrafficCipher>();
    protected::<<MlKem768 as KemCore>::DecapsulationKey>();
}

impl TrafficCipher {
    fn new(kind: CipherKind, hash: HashAlg, traffic_secret: &[u8]) -> Self {
        let key = hash.hkdf_expand_label(traffic_secret, b"key", &[], kind.key_len());
        let iv_vec = Zeroizing::new(hash.hkdf_expand_label(traffic_secret, b"iv", &[], 12));
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Self {
            kind,
            hash,
            secret: traffic_secret.to_vec(),
            key,
            iv,
            seq: 0,
        }
    }

    fn rotate(&mut self) {
        let next = zeroize::Zeroizing::new(self.hash.hkdf_expand_label(
            &self.secret,
            b"traffic upd",
            &[],
            self.hash.len(),
        ));
        // Assignment drops and zeroizes the old secret, key and IV.
        *self = Self::new(self.kind, self.hash, &next);
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(io::Error::other("TLS sequence overflow"));
        }
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    fn encrypt_record(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        let inner_len = plaintext.len() + 1;
        let cipher_len = inner_len + 16;
        let aad = [
            0x17u8,
            0x03,
            0x03,
            ((cipher_len >> 8) & 0xff) as u8,
            (cipher_len & 0xff) as u8,
        ];
        let mut buf = Vec::with_capacity(5 + cipher_len);
        buf.extend_from_slice(&aad);
        buf.extend_from_slice(plaintext);
        buf.push(content_type);
        let body = &mut buf[5..];
        let tag = match self.kind {
            CipherKind::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.key).expect("aes128");
                c.encrypt_in_place_detached(AesNonce::from_slice(&nonce), &aad, body)
                    .map_err(|_| io::Error::other("TLS encrypt failed"))?
                    .to_vec()
            }
            CipherKind::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.key).expect("aes256");
                c.encrypt_in_place_detached(AesNonce::from_slice(&nonce), &aad, body)
                    .map_err(|_| io::Error::other("TLS encrypt failed"))?
                    .to_vec()
            }
            CipherKind::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.key).expect("chacha");
                c.encrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), &aad, body)
                    .map_err(|_| io::Error::other("TLS encrypt failed"))?
                    .to_vec()
            }
        };
        buf.extend_from_slice(&tag);
        Ok(buf)
    }

    fn decrypt_record(
        &mut self,
        aad: &[u8; 5],
        ciphertext_and_tag: &[u8],
    ) -> io::Result<(u8, Vec<u8>)> {
        if ciphertext_and_tag.len() < 17 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS record too short",
            ));
        }
        let nonce = self.next_nonce()?;
        let split = ciphertext_and_tag.len() - 16;
        let mut pt = ciphertext_and_tag[..split].to_vec();
        let tag = &ciphertext_and_tag[split..];
        let res = match self.kind {
            CipherKind::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.key).expect("aes128");
                c.decrypt_in_place_detached(AesNonce::from_slice(&nonce), aad, &mut pt, tag.into())
            }
            CipherKind::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.key).expect("aes256");
                c.decrypt_in_place_detached(AesNonce::from_slice(&nonce), aad, &mut pt, tag.into())
            }
            CipherKind::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.key).expect("chacha");
                c.decrypt_in_place_detached(
                    ChaChaNonce::from_slice(&nonce),
                    aad,
                    &mut pt,
                    tag.into(),
                )
            }
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS decrypt MAC failed"))?;
        // Strip trailing zero padding per RFC 8446 §5.4
        while pt.last() == Some(&0) {
            pt.pop();
        }
        let inner_type = pt.pop().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "empty TLS inner plaintext")
        })?;
        Ok((inner_type, pt))
    }
}

#[derive(Clone, Copy, Debug)]
enum BrowserProfile {
    Chrome,
    Safari,
    Firefox,
}

impl BrowserProfile {
    fn from_name(fp: Option<&str>) -> Self {
        let lower = fp.unwrap_or("chrome").trim().to_ascii_lowercase();
        if lower.starts_with("safari") || lower == "ios" {
            BrowserProfile::Safari
        } else if lower.starts_with("firefox") {
            BrowserProfile::Firefox
        } else if lower == "random" || lower == "randomized" {
            match rand::thread_rng().next_u32() % 3 {
                1 => BrowserProfile::Safari,
                2 => BrowserProfile::Firefox,
                _ => BrowserProfile::Chrome,
            }
        } else {
            BrowserProfile::Chrome // chrome or edge
        }
    }
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn grease_value() -> u16 {
    const VALS: [u16; 16] = [
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa,
        0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
    ];
    VALS[(rand::thread_rng().next_u32() as usize) % VALS.len()]
}

// Keep the original wire image, including randomized GREASE, padding and extension order.
struct ClientHello {
    bytes: Vec<u8>,
    extensions: usize,
    shares: std::ops::Range<usize>,
    hybrid: usize,
}
impl ClientHello {
    fn encode(&self, group: Option<u16>, cookie: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes.len() + cookie.map_or(0, |c| c.len() + 4));
        if let Some(group) = group {
            let x = self.hybrid + 4 + 1216;
            let entry = if group == HYBRID_GROUP {
                &self.bytes[self.hybrid..x]
            } else {
                &self.bytes[x..self.shares.end]
            };
            out.extend_from_slice(&self.bytes[..self.shares.start]);
            out.extend_from_slice(&0x33u16.to_be_bytes());
            out.extend_from_slice(&((entry.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            out.extend_from_slice(entry);
            out.extend_from_slice(&self.bytes[self.shares.end..]);
        } else {
            out.extend_from_slice(&self.bytes);
        }
        if let Some(data) = cookie {
            push_ext(&mut out, 44, data);
        }
        let len = out.len();
        out[self.extensions..self.extensions + 2]
            .copy_from_slice(&((len - self.extensions - 2) as u16).to_be_bytes());
        out[1..4].copy_from_slice(&((len - 4) as u32).to_be_bytes()[1..]);
        out
    }
}

/// Build a browser-fingerprinted TLS 1.3 ClientHello handshake message (without the 5-byte TLS record header).
/// Session ID sits at fixed byte offset `39..71` (32 bytes), matching Go uTLS / XTLS REALITY.
fn build_client_hello(
    profile: BrowserProfile,
    sni: &str,
    alpn: &[String],
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8; 32],
    kem_pub: &ml_kem::Encoded<<MlKem768 as KemCore>::EncapsulationKey>,
) -> ClientHello {
    let mut body = Vec::with_capacity(512);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(client_random);
    body.push(32);
    body.extend_from_slice(session_id);

    // Cipher suites (profile-dependent order, TLS 1.3 only)
    let g_cipher = grease_value();
    let suites: Vec<u16> = match profile {
        BrowserProfile::Chrome => vec![
            g_cipher,
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ],
        BrowserProfile::Safari => vec![
            g_cipher,
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
            0xc02c,
            0xc02b,
            0xcca9,
            0xc030,
            0xc02f,
            0xcca8,
            0xc00a,
            0xc009,
            0xc014,
            0xc013,
            0x009d,
            0x009c,
        ],
        BrowserProfile::Firefox => vec![
            TLS_AES_128_GCM_SHA256,
            TLS_CHACHA20_POLY1305_SHA256,
            TLS_AES_256_GCM_SHA384,
            0xc02b,
            0xc02f,
            0xcca9,
            0xcca8,
            0xc02c,
            0xc030,
            0xc00a,
            0xc009,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
        ],
    };
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    // legacy_compression_methods = [0]
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let mut exts = Vec::with_capacity(320);
    let g_ext1 = grease_value();
    let mut g_ext2 = grease_value();
    if g_ext2 == g_ext1 {
        g_ext2 ^= 0x1010;
    }
    let g_group = grease_value();
    let g_ver = grease_value();

    if !matches!(profile, BrowserProfile::Firefox) {
        push_ext(&mut exts, g_ext1, &[]);
    }

    // 1. server_name (0x0000)
    if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
        let sb = sni.as_bytes();
        let mut sni_ext = Vec::with_capacity(sb.len() + 5);
        sni_ext.extend_from_slice(&((sb.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sb.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sb);
        push_ext(&mut exts, 0x0000, &sni_ext);
    }

    // 2. extended_master_secret (0x0017) & renegotiation_info (0xff01)
    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 3. supported_groups (0x000a)
    let mut groups = Vec::new();
    let g_list: Vec<u16> = if matches!(profile, BrowserProfile::Firefox) {
        vec![HYBRID_GROUP, X25519_GROUP]
    } else {
        vec![g_group, HYBRID_GROUP, X25519_GROUP]
    };
    groups.extend_from_slice(&((g_list.len() * 2) as u16).to_be_bytes());
    for g in g_list {
        groups.extend_from_slice(&g.to_be_bytes());
    }
    push_ext(&mut exts, 0x000a, &groups);

    // 4. ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 5. session_ticket (0x0023)
    push_ext(&mut exts, 0x0023, &[]);

    // 6. ALPN (0x0010)
    if !alpn.is_empty() {
        let mut proto_list = Vec::new();
        for p in alpn {
            let pb = p.as_bytes();
            proto_list.push(pb.len() as u8);
            proto_list.extend_from_slice(pb);
        }
        let mut alpn_ext = Vec::with_capacity(proto_list.len() + 2);
        alpn_ext.extend_from_slice(&(proto_list.len() as u16).to_be_bytes());
        alpn_ext.extend_from_slice(&proto_list);
        push_ext(&mut exts, 0x0010, &alpn_ext);
    }

    // 7. status_request (0x0005) & signed_certificate_timestamp (0x0012)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    push_ext(&mut exts, 0x0012, &[]);

    // 8. signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
        0x0807, // ed25519
    ];
    let mut sa_ext = Vec::with_capacity(2 + sig_algs.len() * 2);
    sa_ext.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        sa_ext.extend_from_slice(&s.to_be_bytes());
    }
    push_ext(&mut exts, 0x000d, &sa_ext);

    // 9. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 10. supported_versions (0x002b): TLS 1.3 + TLS 1.2 (+ GREASE for Chrome/Safari, profile approximation)
    if matches!(profile, BrowserProfile::Firefox) {
        push_ext(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
    } else {
        let mut sv = vec![0x06];
        sv.extend_from_slice(&g_ver.to_be_bytes());
        sv.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
        push_ext(&mut exts, 0x002b, &sv);
    }

    // Keep hybrid first and reuse the ephemeral X25519 share for both groups.
    let mut ks_entries = Vec::new();
    if !matches!(profile, BrowserProfile::Firefox) {
        ks_entries.extend_from_slice(&g_group.to_be_bytes());
        ks_entries.extend_from_slice(&1u16.to_be_bytes());
        ks_entries.push(0x00);
    }
    let extensions = 4 + body.len();
    let start = extensions + 2 + exts.len();
    let hybrid = start + 6 + ks_entries.len();
    ks_entries.extend_from_slice(&HYBRID_GROUP.to_be_bytes());
    ks_entries.extend_from_slice(&1216u16.to_be_bytes());
    ks_entries.extend_from_slice(kem_pub);
    ks_entries.extend_from_slice(x25519_pub);
    ks_entries.extend_from_slice(&X25519_GROUP.to_be_bytes());
    ks_entries.extend_from_slice(&32u16.to_be_bytes());
    ks_entries.extend_from_slice(x25519_pub);
    let mut ks_ext = Vec::with_capacity(2 + ks_entries.len());
    ks_ext.extend_from_slice(&(ks_entries.len() as u16).to_be_bytes());
    ks_ext.extend_from_slice(&ks_entries);
    push_ext(&mut exts, 0x0033, &ks_ext);
    let shares = start..extensions + 2 + exts.len();

    if !matches!(profile, BrowserProfile::Firefox) {
        push_ext(&mut exts, g_ext2, &[0x00]);
    }

    // Pad Chrome/Safari ClientHello to 512 bytes if in the F5-bug range (256..512)
    let cur_len = 4 + body.len() + 2 + exts.len();
    if (256..512).contains(&cur_len) {
        let pad_len = (512 - cur_len).saturating_sub(4);
        let pad = vec![0u8; pad_len];
        push_ext(&mut exts, 0x0015, &pad);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // HandshakeType::ClientHello
    let bl = body.len();
    hs.push(((bl >> 16) & 0xff) as u8);
    hs.push(((bl >> 8) & 0xff) as u8);
    hs.push((bl & 0xff) as u8);
    hs.extend_from_slice(&body);
    ClientHello {
        bytes: hs,
        extensions,
        shares,
        hybrid,
    }
}

/// Decode REALITY public key (base64url no-pad, base64url padded, std base64, or 64-hex).
#[cfg(feature = "reality")]
pub fn decode_reality_pubkey(raw: &str) -> Result<[u8; 32], String> {
    let s = raw.trim();
    let bytes = if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(s).map_err(|_| "REALITY public-key hex 无效".to_string())?
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
            .map_err(|_| "REALITY public-key base64 格式无效".to_string())?
    };
    if bytes.len() != 32 {
        return Err(format!(
            "REALITY public-key 长度无效（期望 32 字节，实际 {}）",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    if !X25519Secret::from([7; 32])
        .diffie_hellman(&X25519PublicKey::from(out))
        .was_contributory()
    {
        return Err("REALITY public-key 无效".into());
    }
    Ok(out)
}

/// Decode REALITY short-id (0..=16 hex chars, padded with trailing zeroes to 8 bytes).
#[cfg(feature = "reality")]
pub fn decode_reality_short_id(raw: Option<&str>) -> Result<[u8; 8], String> {
    let s = raw.unwrap_or("").trim();
    let mut out = [0u8; 8];
    if s.is_empty() {
        return Ok(out);
    }
    if s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("REALITY short-id 须为 0 至 16 位十六进制字符".into());
    }
    if !s.len().is_multiple_of(2) {
        return Err("REALITY short-id 需要偶数位十六进制".into());
    }
    let bytes = hex::decode(s).map_err(|_| "REALITY short-id hex 无效".to_string())?;
    let n = bytes.len().min(8);
    out[..n].copy_from_slice(&bytes[..n]);
    Ok(out)
}

/// Seal the 16-byte REALITY SessionId payload in-place at `hello_raw[39..71]`.
/// Returns the 32-byte `auth_key` used later to verify the server's HMAC-SHA512 Ed25519 certificate.
#[cfg(feature = "reality")]
fn seal_reality_session_id(
    hello_raw: &mut [u8],
    client_random: &[u8; 32],
    eph_secret: &X25519Secret,
    server_pubkey: &[u8; 32],
    short_id: &[u8; 8],
) -> io::Result<Zeroizing<[u8; 32]>> {
    if hello_raw.len() < 71 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ClientHello too short",
        ));
    }
    // Zero out SessionId slot before using hello_raw as AAD (matches XTLS/REALITY)
    hello_raw[39..71].fill(0);

    let shared = Zeroizing::new(eph_secret.diffie_hellman(&X25519PublicKey::from(*server_pubkey)));
    if !shared.was_contributory() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut auth_key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&client_random[..20]), shared.as_bytes())
        .expand(b"REALITY", &mut *auth_key)
        .map_err(|_| io::Error::other("REALITY HKDF failed"))?;

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut pt = [0u8; 16];
    pt[0] = 1; // Xray version major
    pt[1] = 8; // Xray version minor
    pt[2] = 24; // Xray version patch
    pt[3] = 0; // reserved
    pt[4..8].copy_from_slice(&now_ts.to_be_bytes());
    pt[8..16].copy_from_slice(short_id);

    let cipher = Aes256Gcm::new_from_slice(&*auth_key).expect("aes256");
    let nonce = AesNonce::from_slice(&client_random[20..32]);
    let mut sealed = pt.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(nonce, hello_raw, &mut sealed)
        .map_err(|_| io::Error::other("REALITY AES-GCM seal failed"))?;
    hello_raw[39..55].copy_from_slice(&sealed);
    hello_raw[55..71].copy_from_slice(&tag);
    Ok(auth_key)
}

async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let rtype = hdr[0];
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if rlen > 18432 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS record oversized",
        ));
    }
    let mut payload = vec![0u8; rlen];
    stream.read_exact(&mut payload).await?;
    Ok((rtype, hdr, payload))
}

struct ParsedServerHello<'a> {
    ciphertext: Option<&'a ml_kem::Ciphertext<MlKem768>>,
    cipher_suite: u16,
    server_x25519_pub: [u8; 32],
}

struct Retry<'a> {
    suite: u16,
    group: Option<u16>,
    cookie: Option<&'a [u8]>,
}

enum Hello<'a> {
    Retry(Retry<'a>),
    Final(ParsedServerHello<'a>),
}

fn parse_hello(msg: &[u8]) -> io::Result<Hello<'_>> {
    // Fixed 32-byte legacy session ID, null compression and TLS 1.3 only.
    if msg.len() < 76
        || msg[0] != 2
        || u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize != msg.len() - 4
        || msg[4..6] != [3, 3]
        || msg[38] != 32
        || msg[73] != 0
        || u16::from_be_bytes([msg[74], msg[75]]) as usize != msg.len() - 76
    {
        return Err(invalid());
    }
    let retry = msg[6..38] == HRR;
    let suite = u16::from_be_bytes([msg[71], msg[72]]);
    CipherKind::from_suite(suite).ok_or_else(invalid)?;
    let mut version = false;
    let mut cookie = None;
    let mut share = None;
    let mut rest = &msg[76..];
    while !rest.is_empty() {
        let [a, b, c, d, tail @ ..] = rest else {
            return Err(invalid());
        };
        let (data, next) = tail
            .split_at_checked(u16::from_be_bytes([*c, *d]) as usize)
            .ok_or_else(invalid)?;
        rest = next;
        match u16::from_be_bytes([*a, *b]) {
            43 if !version && data == [3, 4] => version = true,
            51 if share.is_none() => share = Some(data),
            44 if retry
                && cookie.is_none()
                && (3..=4098).contains(&data.len())
                && u16::from_be_bytes([data[0], data[1]]) as usize == data.len() - 2 =>
            {
                cookie = Some(data)
            }
            _ => return Err(invalid()),
        }
    }
    if !version {
        return Err(invalid());
    }
    if retry {
        let group = match share {
            Some([hi, lo]) => Some(u16::from_be_bytes([*hi, *lo])),
            None if cookie.is_some() => None,
            _ => return Err(invalid()),
        };
        if !matches!(group, None | Some(X25519_GROUP | HYBRID_GROUP)) {
            return Err(invalid());
        }
        return Ok(Hello::Retry(Retry {
            suite,
            group,
            cookie,
        }));
    }
    let (ciphertext, key) = match share {
        Some([0, 29, 0, 32, key @ ..]) => (None, key),
        Some([0x11, 0xec, 4, 0x60, key @ ..]) if key.len() == 1120 => {
            let (ct, pk) = key.split_at(1088);
            (Some(ct.try_into().map_err(|_| invalid())?), pk)
        }
        _ => return Err(invalid()),
    };
    Ok(Hello::Final(ParsedServerHello {
        cipher_suite: suite,
        ciphertext,
        server_x25519_pub: key.try_into().map_err(|_| invalid())?,
    }))
}

fn parse_server_hello(msg: &[u8]) -> io::Result<ParsedServerHello<'_>> {
    match parse_hello(msg)? {
        Hello::Final(sh) => Ok(sh),
        Hello::Retry(_) => Err(invalid()),
    }
}

const CCS: [u8; 6] = [20, 3, 3, 0, 1, 1];

async fn read_hello(stream: &mut BoxStream, sid: &[u8], allow_ccs: bool) -> io::Result<Vec<u8>> {
    let mut msg = Vec::new();
    let mut ccs = allow_ccs;
    loop {
        let (kind, header, payload) = read_tls_record(stream).await?;
        if ccs && msg.is_empty() && header == CCS[..5] && payload == [1] {
            ccs = false;
            continue;
        }
        if kind != 22 || payload.is_empty() || msg.len() + payload.len() > 16384 {
            return Err(invalid());
        }
        msg.extend_from_slice(&payload);
        if msg.len() >= 4 {
            let size = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize + 4;
            if !(76..=16384).contains(&size) || msg.len() > size {
                return Err(invalid());
            }
            if msg.len() == size {
                if &msg[39..71] != sid {
                    return Err(invalid());
                }
                return Ok(msg);
            }
        }
    }
}

async fn send_hello(stream: &mut BoxStream, msg: &[u8], retry: bool) -> io::Result<()> {
    if msg.len() > 16384 {
        return Err(invalid());
    }
    let mut wire = Vec::with_capacity(11 + msg.len());
    if retry {
        wire.extend_from_slice(&CCS);
    }
    wire.extend_from_slice(&[22, 3, if retry { 3 } else { 1 }]);
    wire.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    wire.extend_from_slice(msg);
    stream.write_all(&wire).await?;
    stream.flush().await
}

fn shared_secret(
    sh: &ParsedServerHello<'_>,
    eph: &X25519Secret,
    dk: &<MlKem768 as KemCore>::DecapsulationKey,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let dh = Zeroizing::new(eph.diffie_hellman(&X25519PublicKey::from(sh.server_x25519_pub)));
    if !dh.was_contributory() {
        return Err(invalid());
    }
    let mut secret = Zeroizing::new(Vec::with_capacity(64));
    if let Some(ct) = sh.ciphertext {
        // ML-KEM implicit rejection yields a different secret. TLS authenticates it
        // with the encrypted handshake and Finished, never a ciphertext oracle.
        let kem = Zeroizing::new(dk.decapsulate(ct).map_err(|_| invalid())?);
        secret.extend_from_slice(&kem);
    }
    secret.extend_from_slice(dh.as_bytes());
    Ok(secret)
}

fn parse_certificate_msg(body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    if body.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty Certificate msg",
        ));
    }
    let ctx_len = body[0] as usize;
    let mut pos = 1 + ctx_len;
    if pos + 3 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated Certificate list",
        ));
    }
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
    pos += 3;
    let end = pos + list_len;
    if end != body.len() || ctx_len != 0 {
        return Err(invalid());
    }
    let mut certs = Vec::new();
    while pos + 3 <= end {
        let clen =
            ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
        pos += 3;
        if pos + clen + 2 > end || clen == 0 || certs.len() >= 16 {
            return Err(invalid());
        }
        certs.push(body[pos..pos + clen].to_vec());
        pos += clen;

        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2 + ext_len;
    }
    if pos != end || certs.is_empty() {
        return Err(invalid());
    }
    Ok(certs)
}

/// Verify REALITY synthetic Ed25519 leaf certificate: `HMAC-SHA512(auth_key, ed25519_pubkey) == cert.signature_value`.
#[cfg(feature = "reality")]
fn verify_reality_cert(leaf_der: &[u8], auth_key: &[u8; 32]) -> Result<(), String> {
    let (_, cert) =
        X509Certificate::from_der(leaf_der).map_err(|_| "REALITY 证书解析失败".to_string())?;
    let spki = cert.public_key();
    // Ed25519 OID = 1.3.101.112, raw public key is 32 bytes
    if spki.algorithm.algorithm.to_id_string() != "1.3.101.112" {
        return Err("REALITY 握手校验失败（服务端返回非 REALITY 证书，请核对 public-key / short-id / servername）".into());
    }
    let pub_bytes = spki.subject_public_key.as_ref();
    let sig_bytes = cert.signature_value.as_ref();
    if pub_bytes.len() != 32 || sig_bytes.len() != 64 {
        return Err("REALITY 证书密钥或签名长度异常".into());
    }
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("hmac512");
    mac.update(pub_bytes);
    mac.verify_slice(sig_bytes).map_err(|_| {
        "REALITY 握手校验失败（HMAC 不匹配，请核对 public-key / short-id）".to_string()
    })?;
    Ok(())
}

/// Custom pure-Rust TLS 1.3 stream supporting REALITY, Browser ClientHello fingerprinting,
/// and raw TCP direct-copy switching for XTLS Vision.
pub struct CustomTlsStream {
    inner: BoxStream,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    read_direct: bool,
    write_direct: bool,
    read_raw: BytesMut,
    read_plain: BytesMut,
    read_eof: bool,
    write_buf: BytesMut,
    update_pending: bool,
}

#[cfg(feature = "vision")]
impl DirectCopyStream for CustomTlsStream {
    fn switch_to_direct_read(&mut self) {
        trace("vision read direct");
        self.read_direct = true;
    }

    fn switch_to_direct_write(&mut self) {
        trace("vision write direct");
        self.write_direct = true;
    }
}

impl CustomTlsStream {
    fn drain_encrypted_records(&mut self) -> io::Result<()> {
        while !self.read_direct {
            if self.read_raw.len() < 5 {
                return Ok(());
            }
            let rtype = self.read_raw[0];
            let rlen = u16::from_be_bytes([self.read_raw[3], self.read_raw[4]]) as usize;
            if rlen > 16640 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS record too large",
                ));
            }
            if self.read_raw.len() < 5 + rlen {
                return Ok(());
            }
            let mut aad = [0u8; 5];
            aad.copy_from_slice(&self.read_raw[..5]);
            self.read_raw.advance(5);
            let payload = self.read_raw.split_to(rlen);
            match rtype {
                0x17 => {
                    let (inner_type, pt) = self.read_cipher.decrypt_record(&aad, &payload)?;
                    match inner_type {
                        0x17 => {
                            self.read_plain.extend_from_slice(&pt);
                            // Stop after yielding one decrypted application-data record so
                            // Vision can inspect it and call switch_to_direct_read() BEFORE
                            // we accidentally try to decrypt subsequent raw inner-TLS records!
                            return Ok(());
                        }
                        0x16 if matches!(pt.first(), Some(4 | 24)) => {
                            let mut rest = &pt[..];
                            while !rest.is_empty() {
                                if rest.len() < 4 {
                                    return Err(invalid());
                                }
                                let len =
                                    u32::from_be_bytes([0, rest[1], rest[2], rest[3]]) as usize;
                                match rest[0] {
                                    4 => rest = rest.get(4 + len..).ok_or_else(invalid)?,
                                    24 => {
                                        if len != 1 || rest.len() != 5 || rest[4] > 1 {
                                            return Err(invalid());
                                        }
                                        self.read_cipher.rotate();
                                        if rest[4] == 1 {
                                            if self.write_direct {
                                                return Err(invalid());
                                            }
                                            let reply = self
                                                .write_cipher
                                                .encrypt_record(22, &[24, 0, 0, 1, 0])?;
                                            self.write_buf.extend_from_slice(&reply);
                                            self.write_cipher.rotate();
                                            self.update_pending = true;
                                            return Ok(());
                                        }
                                        break;
                                    }
                                    _ => return Err(invalid()),
                                }
                            }
                        }
                        0x16 => {
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "TLS post-handshake message",
                            ))
                        }
                        0x15 => {
                            // Alert: close_notify (level=1, desc=0) or fatal
                            if pt.len() >= 2 && pt[1] == 0 {
                                self.read_eof = true;
                                return Ok(());
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("TLS alert {:?}", pt),
                            ));
                        }
                        _ => return Err(invalid()),
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record type 0x{rtype:02x}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for CustomTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_plain.is_empty() {
                let n = self.read_plain.len().min(buf.remaining());
                buf.put_slice(&self.read_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.read_direct {
                if !self.read_raw.is_empty() {
                    let n = self.read_raw.len().min(buf.remaining());
                    buf.put_slice(&self.read_raw.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if self.update_pending {
                std::task::ready!(self.as_mut().poll_flush(cx))?;
                self.update_pending = false;
            }
            if let Err(e) = self.drain_encrypted_records() {
                return Poll::Ready(Err(e));
            }
            if self.update_pending || !self.read_plain.is_empty() || self.read_eof {
                continue;
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if !self.read_raw.is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        self.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for CustomTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.write_buf.is_empty() {
            std::task::ready!(self.as_mut().poll_flush(cx))?;
        }
        if self.write_direct {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let take = buf.len().min(MAX_TLS_PLAINTEXT);
        if take == 0 {
            return Poll::Ready(Ok(0));
        }
        let record = self.write_cipher.encrypt_record(0x17, &buf[..take])?;
        self.write_buf.extend_from_slice(&record);
        // Try to deliver immediately even for callers that do not explicitly flush.
        if let Poll::Ready(Err(e)) = self.as_mut().poll_flush(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    me.write_buf.advance(n);
                }
            }
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TLS 1.3 handshake")
}

fn verify_signature(
    leaf: &[u8],
    body: &[u8],
    transcript: &[u8],
    is_reality: bool,
) -> io::Result<()> {
    use rustls::internal::msgs::codec::Codec;
    let sig = rustls::DigitallySignedStruct::read_bytes(body).map_err(|_| invalid())?;
    if is_reality && sig.scheme != rustls::SignatureScheme::ED25519 {
        return Err(invalid());
    }
    let mut signed = vec![0x20; 64];
    signed.extend(b"TLS 1.3, server CertificateVerify\0");
    signed.extend(transcript);
    rustls::crypto::verify_tls13_signature(
        &signed,
        &leaf.into(),
        &sig,
        &crate::tls::crypto_provider().signature_verification_algorithms,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
    Ok(())
}

#[cfg(feature = "vision")]
fn check_chain(certs: &[Vec<u8>], sni: &str, ctx: &crate::outbound::DialContext) -> io::Result<()> {
    use rustls::{
        client::danger::ServerCertVerifier,
        pki_types::{CertificateDer, ServerName, UnixTime},
    };
    if let Some(pin) = &ctx.pinned_sha256 {
        if crate::tls::sha256_hex(&certs[0]) != *pin {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    } else if !ctx.skip_verify {
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            crate::tls::root_store(),
            crate::tls::crypto_provider(),
        )
        .build()
        .map_err(io::Error::other)?;
        let intermediates = certs[1..]
            .iter()
            .map(|v| CertificateDer::from(v.as_slice()))
            .collect::<Vec<_>>();
        verifier
            .verify_server_cert(
                &certs[0].as_slice().into(),
                &intermediates,
                &ServerName::try_from(sni).map_err(|_| invalid())?,
                &[],
                UnixTime::now(),
            )
            .map_err(io::Error::other)?;
    }
    Ok(())
}

pub(crate) async fn connect(
    mut stream: BoxStream,
    node: &crate::config::Node,
    ctx: &crate::outbound::DialContext,
) -> io::Result<CustomTlsStream> {
    let sni = node.sni_or_server();
    let alpn = &node.alpn;
    let fingerprint = node.client_fingerprint.as_deref();
    let profile = BrowserProfile::from_name(fingerprint);
    let mut client_random = [0u8; 32];
    let mut session_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);
    rand::thread_rng().fill_bytes(&mut session_id);

    // ml-kem's zeroize feature implements ZeroizeOnDrop for its private key.
    let (dk, ek) = MlKem768::generate(&mut rand::thread_rng());
    let eph_secret = Zeroizing::new(X25519Secret::random_from_rng(rand::thread_rng()));
    let eph_pub = X25519PublicKey::from(&*eph_secret);

    let mut template = build_client_hello(
        profile,
        sni,
        alpn,
        &client_random,
        &session_id,
        eph_pub.as_bytes(),
        &ek.as_bytes(),
    );

    use crate::config::InitialKeyShare;
    let initial = node.initial_key_share.map(|s| match s {
        InitialKeyShare::X25519 => X25519_GROUP,
        InitialKeyShare::X25519MlKem768 => HYBRID_GROUP,
    });
    let ch_msg = if initial.is_some() {
        template.encode(initial, None)
    } else {
        std::mem::take(&mut template.bytes)
    };
    #[cfg(feature = "reality")]
    let mut ch_msg = ch_msg;
    #[cfg(feature = "reality")]
    let auth = if let Some(key) = &node.reality_public_key {
        if ctx.pinned_sha256.is_some() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let public = decode_reality_pubkey(key).map_err(|_| invalid())?;
        let id =
            decode_reality_short_id(node.reality_short_id.as_deref()).map_err(|_| invalid())?;
        Some(seal_reality_session_id(
            &mut ch_msg,
            &client_random,
            &eph_secret,
            &public,
            &id,
        )?)
    } else {
        None
    };
    #[cfg(not(feature = "reality"))]
    let auth: Option<[u8; 32]> = None;
    send_hello(&mut stream, &ch_msg, false).await?;
    let sid: [u8; 32] = ch_msg[39..71].try_into().map_err(|_| invalid())?;
    let mut sh_payload = read_hello(&mut stream, &sid, false).await?;
    let mut transcript = Vec::with_capacity(ch_msg.len() + sh_payload.len() + 2048);
    let mut expected = initial;
    let mut retry_suite = None;
    if sh_payload[6..38] == HRR {
        let Hello::Retry(retry) = parse_hello(&sh_payload)? else {
            return Err(invalid());
        };
        // RFC 8446 §4.2.8 forbids re-requesting a share already sent in CH1.
        if let Some(group) = retry.group {
            if initial.is_none() || initial == Some(group) {
                return Err(invalid());
            }
            expected = Some(group);
        }
        let (_, hash) = CipherKind::from_suite(retry.suite).ok_or_else(invalid)?;
        retry_suite = Some(retry.suite);
        transcript.extend_from_slice(&[254, 0, 0, hash.len() as u8]);
        transcript.extend_from_slice(&hash.digest(&ch_msg));
        transcript.extend_from_slice(&sh_payload);
        if initial.is_none() {
            template.bytes = ch_msg;
        }
        let mut second = template.encode(expected, retry.cookie);
        second[39..71].copy_from_slice(&sid);
        send_hello(&mut stream, &second, true).await?;
        transcript.extend_from_slice(&second);
        sh_payload = read_hello(&mut stream, &sid, true).await?;
    } else {
        transcript.extend_from_slice(&ch_msg);
    }
    drop(template);
    let sh = parse_server_hello(&sh_payload)?;
    let selected = if sh.ciphertext.is_some() {
        HYBRID_GROUP
    } else {
        X25519_GROUP
    };
    if retry_suite.is_some_and(|s| s != sh.cipher_suite) || expected.is_some_and(|g| g != selected)
    {
        return Err(invalid());
    }
    transcript.extend_from_slice(&sh_payload);
    let (cipher_kind, hash_alg) = CipherKind::from_suite(sh.cipher_suite).ok_or_else(invalid)?;
    // RFC 8446 §7.1 TLS 1.3 Key Schedule
    let zeros = vec![0u8; hash_alg.len()];
    let empty_hash = hash_alg.digest(&[]);
    let early_secret = Zeroizing::new(hash_alg.hkdf_extract(&zeros, &zeros));
    let derived1 = Zeroizing::new(hash_alg.derive_secret(&early_secret, b"derived", &empty_hash));
    let shared = shared_secret(&sh, &eph_secret, &dk)?;
    drop((dk, eph_secret));
    let handshake_secret = Zeroizing::new(hash_alg.hkdf_extract(&derived1, &shared));
    drop(shared);
    let ch_sh_hash = hash_alg.digest(&transcript);

    let c_hs_secret =
        Zeroizing::new(hash_alg.derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash));
    let s_hs_secret =
        Zeroizing::new(hash_alg.derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash));

    let mut hs_read = TrafficCipher::new(cipher_kind, hash_alg, &s_hs_secret);
    let mut hs_write = TrafficCipher::new(cipher_kind, hash_alg, &c_hs_secret);

    // Read encrypted handshake messages: EncryptedExtensions, Certificate, CertificateVerify, Finished
    let mut hs_buf = BytesMut::new();
    let mut certs_der: Vec<Vec<u8>> = Vec::new();

    // No PSK or early data. Require the full authenticated TLS 1.3 flight.
    for expected_type in [8, 11, 15, 20] {
        let n = loop {
            if hs_buf.len() >= 4 {
                let len = u32::from_be_bytes([0, hs_buf[1], hs_buf[2], hs_buf[3]]) as usize;
                if hs_buf[0] != expected_type || len > 131072 {
                    return Err(invalid());
                }
                if hs_buf.len() >= len + 4 {
                    break len + 4;
                }
            }
            let (kind, aad, payload) = read_tls_record(&mut stream).await?;
            if kind == 20 && payload == [1] {
                continue;
            }
            if kind != 23 {
                return Err(invalid());
            }
            let (inner, pt) = hs_read.decrypt_record(&aad, &payload)?;
            if inner != 22 || pt.is_empty() {
                return Err(invalid());
            }
            hs_buf.extend(pt);
        };
        let msg = hs_buf.split_to(n);
        let body = &msg[4..];
        match expected_type {
            8 => {
                if body.len() < 2
                    || u16::from_be_bytes([body[0], body[1]]) as usize + 2 != body.len()
                {
                    return Err(invalid());
                }
            }
            11 => {
                certs_der = parse_certificate_msg(body)?;
                #[cfg(feature = "reality")]
                if let Some(key) = auth.as_ref() {
                    verify_reality_cert(&certs_der[0], key)
                        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                }
                if auth.is_none() {
                    #[cfg(feature = "vision")]
                    check_chain(&certs_der, sni, ctx)?;
                    #[cfg(not(feature = "vision"))]
                    return Err(invalid());
                }
            }
            15 => verify_signature(
                &certs_der[0],
                body,
                &hash_alg.digest(&transcript),
                auth.is_some(),
            )?,
            _ => {
                let key = Zeroizing::new(hash_alg.hkdf_expand_label(
                    &s_hs_secret,
                    b"finished",
                    &[],
                    hash_alg.len(),
                ));
                let expected = hash_alg.hmac(&key, &hash_alg.digest(&transcript));
                if body.len() != expected.len()
                    || body
                        .iter()
                        .zip(expected)
                        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                        != 0
                    || !hs_buf.is_empty()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "TLS Finished verification failed",
                    ));
                }
            }
        }
        transcript.extend_from_slice(&msg);
    }
    trace(if sh.ciphertext.is_some() {
        "group 11ec"
    } else {
        "group 001d"
    });
    // Derive Application Traffic Secrets
    let sf_hash = hash_alg.digest(&transcript);
    let derived2 =
        Zeroizing::new(hash_alg.derive_secret(&handshake_secret, b"derived", &empty_hash));
    let master_secret = Zeroizing::new(hash_alg.hkdf_extract(&derived2, &zeros));
    let c_ap_secret =
        zeroize::Zeroizing::new(hash_alg.derive_secret(&master_secret, b"c ap traffic", &sf_hash));
    let s_ap_secret =
        zeroize::Zeroizing::new(hash_alg.derive_secret(&master_secret, b"s ap traffic", &sf_hash));

    // Send ChangeCipherSpec + encrypted Client Finished
    let c_fin_key =
        Zeroizing::new(hash_alg.hkdf_expand_label(&c_hs_secret, b"finished", &[], hash_alg.len()));
    let c_verify_data = hash_alg.hmac(&c_fin_key, &sf_hash);
    let mut c_fin_msg = Vec::with_capacity(4 + c_verify_data.len());
    c_fin_msg.push(0x14);
    c_fin_msg.push(0);
    c_fin_msg.push(0);
    c_fin_msg.push(c_verify_data.len() as u8);
    c_fin_msg.extend_from_slice(&c_verify_data);
    let c_fin_rec = hs_write.encrypt_record(0x16, &c_fin_msg)?;

    let mut wire = Vec::with_capacity(6 + c_fin_rec.len());
    if retry_suite.is_none() {
        wire.extend_from_slice(&CCS);
    }
    wire.extend_from_slice(&c_fin_rec);
    stream.write_all(&wire).await?;
    stream.flush().await?;

    Ok(CustomTlsStream {
        inner: stream,
        read_cipher: TrafficCipher::new(cipher_kind, hash_alg, &s_ap_secret),
        write_cipher: TrafficCipher::new(cipher_kind, hash_alg, &c_ap_secret),
        read_direct: false,
        write_direct: false,
        read_raw: BytesMut::new(),
        read_plain: BytesMut::new(),
        read_eof: false,
        write_buf: BytesMut::new(),
        update_pending: false,
    })
}
#[cfg(all(test, feature = "reality"))]
mod tests {
    use super::*;

    #[test]
    fn reality_pubkey_and_short_id_decoding() {
        let raw = [7u8; 32];
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(decode_reality_pubkey(&b64).unwrap(), raw);
        assert_eq!(
            decode_reality_short_id(Some("a1b2c3")).unwrap(),
            [0xa1, 0xb2, 0xc3, 0, 0, 0, 0, 0]
        );
        assert_eq!(decode_reality_short_id(None).unwrap(), [0u8; 8]);
    }

    #[test]
    fn reality_session_id_seal_matches_server_decrypt() {
        let server_secret = X25519Secret::random_from_rng(rand::thread_rng());
        let server_pub = X25519PublicKey::from(&server_secret);
        let client_secret = X25519Secret::random_from_rng(rand::thread_rng());
        let client_pub = X25519PublicKey::from(&client_secret);

        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let dummy_sid = [0u8; 32];
        let short_id = [0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0];

        let mut ch = build_client_hello(
            BrowserProfile::Chrome,
            "www.apple.com",
            &["h2".into(), "http/1.1".into()],
            &client_random,
            &dummy_sid,
            client_pub.as_bytes(),
            &MlKem768::generate(&mut rand::thread_rng()).1.as_bytes(),
        )
        .bytes;
        // Verify SessionId offset is strictly 39..71 (byte 38 = len 32)
        assert_eq!(ch[0], 0x01);
        assert_eq!(ch[38], 32);

        let client_auth = seal_reality_session_id(
            &mut ch,
            &client_random,
            &client_secret,
            server_pub.as_bytes(),
            &short_id,
        )
        .unwrap();

        // Server side: extract sealed SessionId at 39..71, zero it for AAD, derive AuthKey, decrypt!
        let sealed = ch[39..71].to_vec();
        let mut aad = ch.clone();
        aad[39..71].fill(0);
        let shared = server_secret.diffie_hellman(&client_pub);
        let mut srv_auth = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&client_random[..20]), shared.as_bytes())
            .expand(b"REALITY", &mut srv_auth)
            .unwrap();
        assert_eq!(*client_auth, srv_auth);

        let cipher = Aes256Gcm::new_from_slice(&srv_auth).unwrap();
        let mut pt = sealed[..16].to_vec();
        cipher
            .decrypt_in_place_detached(
                AesNonce::from_slice(&client_random[20..32]),
                &aad,
                &mut pt,
                sealed[16..32].into(),
            )
            .unwrap();
        assert_eq!(&pt[0..4], &[1, 8, 24, 0]);
        assert_eq!(&pt[8..16], &short_id);
    }

    #[test]
    fn tls13_record_roundtrip_all_three_suites() {
        for suite in [
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
        ] {
            let (kind, hash) = CipherKind::from_suite(suite).unwrap();
            let secret = vec![0x42u8; hash.len()];
            let mut enc = TrafficCipher::new(kind, hash, &secret);
            let mut dec = TrafficCipher::new(kind, hash, &secret);
            let rec = enc.encrypt_record(0x17, b"hello reality tls13").unwrap();
            let mut aad = [0u8; 5];
            aad.copy_from_slice(&rec[..5]);
            let (ty, pt) = dec.decrypt_record(&aad, &rec[5..]).unwrap();
            assert_eq!(ty, 0x17);
            assert_eq!(pt, b"hello reality tls13");
        }
    }
}

#[tokio::test]
async fn key_updates() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let pair = |s: tokio::io::DuplexStream| {
        let cipher = || TrafficCipher::new(CipherKind::Aes128Gcm, HashAlg::Sha256, &[9; 32]);
        CustomTlsStream {
            inner: Box::new(s),
            read_cipher: cipher(),
            write_cipher: cipher(),
            read_direct: false,
            write_direct: false,
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            read_eof: false,
            write_buf: BytesMut::new(),
            update_pending: false,
        }
    };
    let (a, b) = tokio::io::duplex(1024);
    let (mut client, mut server) = (pair(a), pair(b));
    for flag in [0, 1, 1, 0] {
        let key = server.write_cipher.secret.clone();
        let update = server
            .write_cipher
            .encrypt_record(22, &[24, 0, 0, 1, flag])
            .unwrap();
        server.inner.write_all(&update).await.unwrap();
        server.write_cipher.rotate();
        assert_ne!(key, server.write_cipher.secret);
        assert_eq!(server.write_cipher.seq, 0);
        server.write_all(b"hello").await.unwrap();
        let mut b = [0; 5];
        client.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        client.write_all(b"world").await.unwrap();
        server.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"world");
        assert_eq!(server.read_cipher.secret, client.write_cipher.secret);
    }
    for bad in [&[24, 0, 0, 0][..], &[24, 0, 0, 1, 2], &[24, 0, 0, 1]] {
        let frame = server.write_cipher.encrypt_record(22, bad).unwrap();
        client.read_raw.extend(frame);
        assert_eq!(
            client.drain_encrypted_records().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        )
    }
}

#[cfg(test)]
mod negotiation {
    use super::*;
    use ml_kem::kem::Encapsulate;

    fn server(group: u16, key: &[u8]) -> Vec<u8> {
        let mut msg = vec![0; 74];
        msg[0] = 2;
        msg[4..6].copy_from_slice(&[3, 3]);
        msg[38] = 32;
        msg[71..73].copy_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51];
        extensions.extend_from_slice(&((key.len() + 4) as u16).to_be_bytes());
        extensions.extend_from_slice(&group.to_be_bytes());
        extensions.extend_from_slice(&(key.len() as u16).to_be_bytes());
        extensions.extend_from_slice(key);
        msg.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        msg.extend(extensions);
        let size = msg.len() - 4;
        msg[1..4].copy_from_slice(&(size as u32).to_be_bytes()[1..]);
        msg
    }

    #[test]
    fn shares_and_authenticated_records() {
        let mut rng = rand::thread_rng();
        let (dk, ek) = MlKem768::generate(&mut rng);
        let client = X25519Secret::random_from_rng(&mut rng);
        let peer = X25519Secret::random_from_rng(&mut rng);
        let peer_pk = X25519PublicKey::from(&peer);
        let pk = X25519PublicKey::from(&client);
        let dh = peer.diffie_hellman(&pk);
        for profile in ["chrome", "edge", "firefox", "safari", "ios"] {
            let ch = build_client_hello(
                BrowserProfile::from_name(Some(profile)),
                "origin.example",
                &[],
                &[1; 32],
                &[2; 32],
                pk.as_bytes(),
                &ek.as_bytes(),
            )
            .bytes;
            let start = ch
                .windows(4)
                .position(|s| s == [0x11, 0xec, 4, 192])
                .unwrap()
                + 4;
            assert!(ch[..start].windows(4).any(|s| s == [0x11, 0xec, 0, 29]));
            assert_eq!(&ch[start..start + 1184], ek.as_bytes().as_slice());
            assert_eq!(&ch[start + 1184..start + 1216], pk.as_bytes());
            assert_eq!(&ch[start + 1216..start + 1220], &[0, 29, 0, 32]);
            assert_eq!(&ch[start + 1220..start + 1252], pk.as_bytes());
        }
        let classic = server(X25519_GROUP, peer_pk.as_bytes());
        let sh = parse_server_hello(&classic).unwrap();
        assert_eq!(
            shared_secret(&sh, &client, &dk).unwrap().as_slice(),
            dh.as_bytes()
        );
        let (ct, kem) = ek.encapsulate(&mut rng).unwrap();
        let mut share = ct.to_vec();
        share.extend_from_slice(peer_pk.as_bytes());
        let hybrid = server(HYBRID_GROUP, &share);
        let expected = [kem.as_slice(), dh.as_bytes()].concat();
        let derive = |hello: &[u8]| {
            let sh = parse_server_hello(hello).unwrap();
            let secret = shared_secret(&sh, &client, &dk).unwrap();
            HashAlg::Sha256.hkdf_extract(&[0; 32], &secret)
        };
        let secret = derive(&hybrid);
        assert_eq!(secret, HashAlg::Sha256.hkdf_extract(&[0; 32], &expected));
        let cipher = |key: &[u8]| TrafficCipher::new(CipherKind::Aes128Gcm, HashAlg::Sha256, key);
        let mut tx = cipher(&secret);
        let mut rx = cipher(&secret);
        share[0] ^= 1;
        let mut wrong = cipher(&derive(&server(HYBRID_GROUP, &share)));
        for _ in 0..2 {
            let record = tx.encrypt_record(23, b"echo").unwrap();
            let header = record[..5].try_into().unwrap();
            assert!(wrong.decrypt_record(header, &record[5..]).is_err());
            assert_eq!(rx.decrypt_record(header, &record[5..]).unwrap().1, b"echo");
            tx.rotate();
            rx.rotate();
        }
        for (group, n) in [
            (HYBRID_GROUP, 1119),
            (HYBRID_GROUP, 1121),
            (0xffff, 32),
            (X25519_GROUP, 31),
            (X25519_GROUP, 33),
        ] {
            assert!(parse_server_hello(&server(group, &vec![0; n])).is_err());
        }
        for (group, n) in [(HYBRID_GROUP, 1120), (X25519_GROUP, 32)] {
            let mut msg = server(group, &vec![0; n]);
            assert!(shared_secret(&parse_server_hello(&msg).unwrap(), &client, &dk).is_err());
            msg[6..38].copy_from_slice(&HRR);
            assert_eq!(
                parse_server_hello(&msg).err().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}

#[cfg(test)]
mod hrr;
