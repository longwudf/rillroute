use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{wrap_tls, BoxStream, ObfsHttpStream, WsStream};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use base64::Engine;
use bytes::{Buf, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Clone, Copy)]
enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
}

impl CipherKind {
    fn from_name(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            other => Err(format!("不支持的 Shadowsocks 加密方式: {other}")),
        }
    }

    fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            _ => 32,
        }
    }

    fn salt_len(&self) -> usize {
        self.key_len()
    }

    fn is_2022(&self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }
}

enum AeadBox {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(ChaCha20Poly1305),
}

impl AeadBox {
    fn new(kind: CipherKind, key: &[u8]) -> Self {
        match kind {
            CipherKind::Aes128Gcm | CipherKind::Ss2022Aes128Gcm => {
                Self::Aes128(Box::new(Aes128Gcm::new_from_slice(key).unwrap()))
            }
            CipherKind::Aes256Gcm | CipherKind::Ss2022Aes256Gcm => {
                Self::Aes256(Box::new(Aes256Gcm::new_from_slice(key).unwrap()))
            }
            CipherKind::ChaCha20Poly1305 | CipherKind::Ss2022ChaCha20Poly1305 => {
                Self::ChaCha(ChaCha20Poly1305::new_from_slice(key).unwrap())
            }
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128(c) => c.encrypt(nonce.into(), plain).unwrap(),
            Self::Aes256(c) => c.encrypt(nonce.into(), plain).unwrap(),
            Self::ChaCha(c) => c.encrypt(nonce.into(), plain).unwrap(),
        }
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> io::Result<Vec<u8>> {
        let res = match self {
            Self::Aes128(c) => c.decrypt(nonce.into(), ct),
            Self::Aes256(c) => c.decrypt(nonce.into(), ct),
            Self::ChaCha(c) => c.decrypt(nonce.into(), ct),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AEAD decrypt failed"))
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut md5 = Md5::new();
        md5.update(&prev);
        md5.update(password);
        prev = md5.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

fn derive_subkey(kind: CipherKind, master: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; kind.key_len()];
    if kind.is_2022() {
        let mut material = Vec::with_capacity(master.len() + salt.len());
        material.extend_from_slice(master);
        material.extend_from_slice(salt);
        let derived = blake3::derive_key("shadowsocks 2022 session subkey", &material);
        out.copy_from_slice(&derived[..kind.key_len()]);
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master);
        hk.expand(b"ss-subkey", &mut out).unwrap();
    }
    out
}

fn inc_nonce(n: &mut [u8; 12]) {
    for b in n.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

pub struct ShadowsocksOutbound {
    node: Node,
    ctx: DialContext,
    cipher: CipherKind,
    master_key: Vec<u8>,
}

impl ShadowsocksOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let cipher_name = node.cipher.as_deref().unwrap_or("aes-256-gcm");
        let cipher = CipherKind::from_name(cipher_name)?;
        let pass = node.password.as_deref().unwrap_or("");
        let master_key = if cipher.is_2022() {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(pass.trim())
                .map_err(|_| "SS-2022 密钥必须是有效 Base64".to_string())?;
            if decoded.len() != cipher.key_len() {
                return Err(format!("SS-2022 密钥长度应为 {} 字节", cipher.key_len()));
            }
            decoded
        } else {
            evp_bytes_to_key(pass.as_bytes(), cipher.key_len())
        };
        Ok(Self {
            node,
            ctx,
            cipher,
            master_key,
        })
    }
}

impl Outbound for ShadowsocksOutbound {
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        self.node.udp && self.ctx.has_udp_path()
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, target: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(async move {
            self.ctx.check_udp(&self.node)?;
            let remote = TargetAddr::Domain(self.node.server.clone(), self.node.port);
            let io = self.ctx.udp_path(&remote).await?;
            Ok(Box::new(datagram::Session::new(
                io,
                self.cipher,
                self.master_key.clone(),
                target.clone(),
            )) as Box<dyn crate::udp::UdpSession>)
        })
    }
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "ss"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let mut stream = self
                .ctx
                .dial_server(&self.node.server, self.node.port)
                .await?;
            match self.node.plugin.as_deref() {
                Some("obfs") => {
                    let host = self
                        .node
                        .plugin_host
                        .clone()
                        .unwrap_or_else(|| self.node.server.clone());
                    if self.node.plugin_mode.as_deref() != Some("tls") {
                        stream = Box::new(ObfsHttpStream::new(stream, host));
                    }
                }
                Some("v2ray-plugin") => {
                    if self.node.plugin_tls {
                        stream = wrap_tls(
                            stream,
                            self.node
                                .plugin_host
                                .as_deref()
                                .unwrap_or(&self.node.server),
                            &["http/1.1".to_string()],
                            self.ctx.pinned_sha256.as_deref(),
                            self.ctx.skip_verify,
                        )
                        .await?;
                    }
                    let host = self
                        .node
                        .plugin_host
                        .as_deref()
                        .unwrap_or(&self.node.server);
                    let path = self.node.plugin_path.as_deref().unwrap_or("/");
                    stream =
                        Box::new(WsStream::connect(stream, host, path, &self.node.headers).await?);
                }
                _ => {}
            }

            let mut salt = vec![0u8; self.cipher.salt_len()];
            rand::thread_rng().fill_bytes(&mut salt);
            let subkey = derive_subkey(self.cipher, &self.master_key, &salt);
            let enc = AeadBox::new(self.cipher, &subkey);
            let mut enc_nonce = [0u8; 12];

            let mut first_payload = Vec::new();
            first_payload.extend_from_slice(&salt);

            let addr_bytes = target.to_socks5_bytes();
            if self.cipher.is_2022() {
                // SS-2022 TCP Request Fixed Header (11 bytes): type(0) + timestamp(8) + var_len(2)
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                // No early payload is available at dial time. SS-2022 requires nonempty padding here.
                let mut padding = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut padding);
                let mut var_hdr = Vec::with_capacity(addr_bytes.len() + 2 + padding.len());
                var_hdr.extend_from_slice(&addr_bytes);
                var_hdr.extend_from_slice(&(padding.len() as u16).to_be_bytes());
                var_hdr.extend_from_slice(&padding);
                let mut fixed = [0u8; 11];
                fixed[0] = 0; // client stream
                fixed[1..9].copy_from_slice(&ts.to_be_bytes());
                fixed[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());
                let c_fixed = enc.seal(&enc_nonce, &fixed);
                inc_nonce(&mut enc_nonce);
                let c_var = enc.seal(&enc_nonce, &var_hdr);
                inc_nonce(&mut enc_nonce);
                first_payload.extend_from_slice(&c_fixed);
                first_payload.extend_from_slice(&c_var);
            } else {
                // Classic AEAD: length chunk + payload chunk containing target addr
                let len_be = (addr_bytes.len() as u16).to_be_bytes();
                let c_len = enc.seal(&enc_nonce, &len_be);
                inc_nonce(&mut enc_nonce);
                let c_addr = enc.seal(&enc_nonce, &addr_bytes);
                inc_nonce(&mut enc_nonce);
                first_payload.extend_from_slice(&c_len);
                first_payload.extend_from_slice(&c_addr);
            }

            stream.write_all(&first_payload).await?;
            stream.flush().await?;

            Ok(Box::new(SsAeadStream {
                inner: stream,
                kind: self.cipher,
                master_key: self.master_key.clone(),
                req_salt: salt,
                enc,
                enc_nonce,
                dec: None,
                dec_nonce: [0u8; 12],
                dec_2022_hdr_done: !self.cipher.is_2022(),
                read_failed: false,
                read_raw: BytesMut::with_capacity(4096),
                read_plain: BytesMut::new(),
                write_pending: BytesMut::new(),
                expected_chunk_len: None,
            }) as BoxStream)
        })
    }
}

struct SsAeadStream {
    inner: BoxStream,
    kind: CipherKind,
    master_key: Vec<u8>,
    req_salt: Vec<u8>,
    enc: AeadBox,
    enc_nonce: [u8; 12],
    dec: Option<AeadBox>,
    dec_nonce: [u8; 12],
    dec_2022_hdr_done: bool,
    read_failed: bool,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_pending: BytesMut,
    expected_chunk_len: Option<usize>,
}

fn response_initial_length(plain: &[u8], request_salt: &[u8], now: u64) -> io::Result<usize> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SS-2022 response header",
        )
    };
    let end = 9 + request_salt.len();
    if plain.len() != end + 2 || plain[0] != 1 || plain[9..end] != *request_salt {
        return Err(invalid());
    }
    let stamp = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    if stamp.abs_diff(now) > 30 {
        return Err(invalid());
    }
    Ok(u16::from_be_bytes(plain[end..].try_into().unwrap()) as usize)
}

impl SsAeadStream {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_pending.is_empty() {
            let n =
                std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pending.advance(n);
        }
        Poll::Ready(Ok(()))
    }
    fn open_chunk(&mut self, len: usize) -> io::Result<Vec<u8>> {
        let ct = self.read_raw.split_to(len);
        let plain = self.dec.as_ref().unwrap().open(&self.dec_nonce, &ct)?;
        inc_nonce(&mut self.dec_nonce);
        Ok(plain)
    }

    fn try_decrypt(&mut self) -> io::Result<()> {
        if self.dec.is_none() {
            let slen = self.kind.salt_len();
            if self.read_raw.len() < slen {
                return Ok(());
            }
            let srv_salt = self.read_raw.split_to(slen);
            let subkey = derive_subkey(self.kind, &self.master_key, &srv_salt);
            self.dec = Some(AeadBox::new(self.kind, &subkey));
        }

        if !self.dec_2022_hdr_done {
            // SS-2022 response fixed header: 1 (type) + 8 (ts) + salt_len (req_salt) + 2 (init_len) + 16 (tag)
            let hdr_plain_len = 1 + 8 + self.req_salt.len() + 2;
            let hdr_ct_len = hdr_plain_len + 16;
            if self.read_raw.len() < hdr_ct_len {
                return Ok(());
            }
            let plain = self.open_chunk(hdr_ct_len)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid local clock"))?
                .as_secs();
            let init_len = response_initial_length(&plain, &self.req_salt, now)?;
            self.dec_2022_hdr_done = true;
            if init_len > 0 {
                self.expected_chunk_len = Some(init_len);
            }
        }

        loop {
            if let Some(clen) = self.expected_chunk_len {
                if self.read_raw.len() < clen + 16 {
                    return Ok(());
                }
                let plain = self.open_chunk(clen + 16)?;
                self.read_plain.extend_from_slice(&plain);
                self.expected_chunk_len = None;
            } else {
                if self.read_raw.len() < 2 + 16 {
                    return Ok(());
                }
                let plain = self.open_chunk(2 + 16)?;
                // SS-2022 uses all 16 length bits. Only legacy AEAD reserves the top two.
                let mask = if self.kind.is_2022() {
                    u16::MAX
                } else {
                    0x3fff
                };
                let clen = (u16::from_be_bytes([plain[0], plain[1]]) & mask) as usize;
                self.expected_chunk_len = Some(clen);
            }
        }
    }
}

impl AsyncRead for SsAeadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_failed {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        loop {
            if !self.read_plain.is_empty() {
                let n = self.read_plain.len().min(buf.remaining());
                buf.put_slice(&self.read_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend_from_slice(filled);
                    if let Err(e) = self.try_decrypt() {
                        self.read_failed = true;
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(0x3fff)];
        let len_be = (chunk.len() as u16).to_be_bytes();
        let c_len = self.enc.seal(&self.enc_nonce, &len_be);
        inc_nonce(&mut self.enc_nonce);
        let c_data = self.enc.seal(&self.enc_nonce, chunk);
        inc_nonce(&mut self.enc_nonce);
        self.write_pending.extend_from_slice(&c_len);
        self.write_pending.extend_from_slice(&c_data);
        // This bounded frame is now owned by the stream, even if the transport
        // only accepts part of it before Pending.
        if let Poll::Ready(Err(e)) = self.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tcp_regression {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    fn stream(inner: BoxStream, master: &[u8], salt: &[u8]) -> SsAeadStream {
        let kind = CipherKind::Ss2022Aes128Gcm;
        SsAeadStream {
            inner,
            kind,
            master_key: master.to_vec(),
            req_salt: salt.to_vec(),
            enc: AeadBox::new(kind, &derive_subkey(kind, master, salt)),
            enc_nonce: [0; 12],
            dec: None,
            dec_nonce: [0; 12],
            dec_2022_hdr_done: false,
            read_failed: false,
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            write_pending: BytesMut::new(),
            expected_chunk_len: None,
        }
    }

    fn header(stamp: u64, salt: &[u8], n: u16) -> Vec<u8> {
        let mut h = vec![1];
        h.extend(stamp.to_be_bytes());
        h.extend(salt);
        h.extend(n.to_be_bytes());
        h
    }

    #[tokio::test]
    async fn ss2022_full_width_chunk() {
        let (inner, mut peer) = duplex(70000);
        let mut client = stream(Box::new(inner), &[4; 16], &[5; 16]);
        let srv = [6; 16];
        let codec = AeadBox::new(
            client.kind,
            &derive_subkey(client.kind, &client.master_key, &srv),
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut nonce = [0; 12];
        let mut wire = srv.to_vec();
        let body = vec![23; 65535];
        for part in [
            header(now, &client.req_salt, 1),
            vec![1],
            65535u16.to_be_bytes().to_vec(),
            body.clone(),
        ] {
            wire.extend(codec.seal(&nonce, &part));
            inc_nonce(&mut nonce);
        }
        peer.write_all(&wire).await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 1);
        let mut actual = Vec::new();
        client.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, body);
    }

    #[test]
    fn timestamp_window_inclusive_in_both_directions() {
        for stamp in [970, 1000, 1030] {
            assert_eq!(
                response_initial_length(&header(stamp, &[3; 16], 3), &[3; 16], 1000).unwrap(),
                3
            );
        }
        for stamp in [0, 969, 1031, u64::MAX] {
            assert!(response_initial_length(&header(stamp, &[3; 16], 3), &[3; 16], 1000).is_err());
        }
    }
    #[tokio::test]
    async fn authenticated_response_bound_to_request_and_clock() {
        let master = [4; 16];
        let req = [5; 16];
        let srv = [6; 16];
        let kind = CipherKind::Ss2022Aes128Gcm;
        let codec = AeadBox::new(kind, &derive_subkey(kind, &master, &srv));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for (echo, stamp, valid) in [
            (req, now, true),
            ([7; 16], now, false),
            (req, now - 60, false),
        ] {
            let (inner, mut peer) = duplex(256);
            let mut boxed = stream(Box::new(inner), &master, &req);
            let mut frame = srv.to_vec();
            let mut nonce = [0; 12];
            frame.extend(codec.seal(&nonce, &header(stamp, &echo, 3)));
            inc_nonce(&mut nonce);
            frame.extend(codec.seal(&nonce, b"abc"));
            peer.write_all(&frame).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut data = Vec::new();
            let r = boxed.read_to_end(&mut data).await;
            if valid {
                assert_eq!(r.unwrap(), 3);
                assert_eq!(data, b"abc");
            } else {
                assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(data.is_empty());
                assert!(boxed.read_u8().await.is_err());
            }
        }
    }
    #[tokio::test]
    async fn pending_ciphertext_survives_short_writes_and_shutdown() {
        let master = [8; 16];
        let salt = [9; 16];
        let kind = CipherKind::Ss2022Aes128Gcm;
        let codec = AeadBox::new(kind, &derive_subkey(kind, &master, &salt));
        let (inner, mut peer) = duplex(3);
        let mut boxed = stream(Box::new(inner), &master, &salt);
        let expected = b"bounded-buffer-payload";
        let collect = async {
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            data
        };
        let (_, wire) = tokio::join!(
            async {
                boxed.write_all(expected).await.unwrap();
                boxed.shutdown().await.unwrap();
            },
            collect
        );
        let mut nonce = [0; 12];
        assert_eq!(
            codec.open(&nonce, &wire[..18]).unwrap(),
            (expected.len() as u16).to_be_bytes()
        );
        inc_nonce(&mut nonce);
        assert_eq!(codec.open(&nonce, &wire[18..]).unwrap(), expected);
    }
}

#[cfg(feature = "udp")]
mod datagram {
    use super::*;
    use crate::udp::{self, invalid, UdpSession};
    use aes::cipher::{BlockDecrypt, BlockEncrypt};
    use chacha20poly1305::XChaCha20Poly1305;
    use std::{
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex,
        },
        time::{Instant, SystemTime, UNIX_EPOCH},
    };
    struct Window {
        sid: u64,
        highest: u64,
        seen: u128,
        last: Instant,
    }
    fn accept(windows: &mut Vec<Window>, sid: u64, id: u64) -> io::Result<()> {
        if !windows.iter().any(|w| w.sid == sid) {
            if windows.len() == 2 {
                windows.sort_by_key(|w| w.last);
                if windows[0].last.elapsed().as_secs() < 60 {
                    return Err(invalid());
                }
                windows.remove(0);
            }
            windows.push(Window {
                sid,
                highest: id,
                seen: 0,
                last: Instant::now(),
            });
        }
        let w = windows.iter_mut().find(|w| w.sid == sid).unwrap();
        if id > w.highest {
            w.seen = w
                .seen
                .checked_shl((id - w.highest).min(128) as u32)
                .unwrap_or(0);
            w.highest = id;
        }
        let delta = w.highest - id;
        if delta >= 128 || w.seen & (1 << delta) != 0 {
            return Err(invalid());
        }
        w.seen |= 1 << delta;
        w.last = Instant::now();
        Ok(())
    }
    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
    fn block(key: &[u8], header: &mut [u8; 16], encrypt: bool) {
        fn apply<
            C: BlockEncrypt
                + BlockDecrypt
                + aes::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>,
        >(
            c: C,
            b: &mut [u8; 16],
            enc: bool,
        ) {
            if enc {
                c.encrypt_block(b.into())
            } else {
                c.decrypt_block(b.into())
            }
        }
        if key.len() == 16 {
            apply(aes::Aes128::new_from_slice(key).unwrap(), header, encrypt)
        } else {
            apply(aes::Aes256::new_from_slice(key).unwrap(), header, encrypt)
        }
    }
    struct Codec {
        kind: CipherKind,
        key: Vec<u8>,
    }
    impl Codec {
        fn seal(
            &self,
            sid: u64,
            id: u64,
            client: Option<u64>,
            target: &TargetAddr,
            data: &[u8],
        ) -> Vec<u8> {
            let mut body = Vec::new();
            if self.kind.is_2022() {
                body.push(u8::from(client.is_some()));
                body.extend(now().to_be_bytes());
                if let Some(c) = client {
                    body.extend(c.to_be_bytes())
                }
                body.extend([0, 0]);
            }
            body.extend(target.to_socks5_bytes());
            body.extend(data);
            if !self.kind.is_2022() {
                let mut salt = vec![0; self.kind.salt_len()];
                rand::thread_rng().fill_bytes(&mut salt);
                let a = AeadBox::new(self.kind, &derive_subkey(self.kind, &self.key, &salt));
                salt.extend(a.seal(&[0; 12], &body));
                return salt;
            }
            let mut hdr = [0; 16];
            hdr[..8].copy_from_slice(&sid.to_be_bytes());
            hdr[8..].copy_from_slice(&id.to_be_bytes());
            if matches!(self.kind, CipherKind::Ss2022ChaCha20Poly1305) {
                let mut nonce = rand::random::<[u8; 24]>().to_vec();
                let a = XChaCha20Poly1305::new_from_slice(&self.key).unwrap();
                let packet = a
                    .encrypt(
                        nonce.as_slice().into(),
                        [&hdr[..], &body].concat().as_slice(),
                    )
                    .unwrap();
                nonce.extend(packet);
                return nonce;
            }
            let a = AeadBox::new(self.kind, &derive_subkey(self.kind, &self.key, &hdr[..8]));
            let encrypted = a.seal(hdr[4..].try_into().unwrap(), &body);
            block(&self.key, &mut hdr, true);
            let mut frame = hdr.to_vec();
            frame.extend(encrypted);
            frame
        }
        fn open(
            &self,
            raw: &[u8],
            client: Option<u64>,
            windows: &mut Vec<Window>,
        ) -> io::Result<(TargetAddr, Vec<u8>)> {
            if !self.kind.is_2022() {
                let (salt, payload) = raw
                    .split_at_checked(self.kind.salt_len())
                    .ok_or_else(invalid)?;
                let a = AeadBox::new(self.kind, &derive_subkey(self.kind, &self.key, salt));
                let plain = a.open(&[0; 12], payload)?;
                let (addr, data) = udp::parse(&plain)?;
                return Ok((addr, data.to_vec()));
            }
            let packet = if matches!(self.kind, CipherKind::Ss2022ChaCha20Poly1305) {
                let (nonce, body) = raw.split_at_checked(24).ok_or_else(invalid)?;
                XChaCha20Poly1305::new_from_slice(&self.key)
                    .unwrap()
                    .decrypt(nonce.into(), body)
                    .map_err(|_| invalid())?
            } else {
                let (separate, body) = raw.split_at_checked(16).ok_or_else(invalid)?;
                let mut hdr: [u8; 16] = separate.try_into().unwrap();
                block(&self.key, &mut hdr, false);
                let a = AeadBox::new(self.kind, &derive_subkey(self.kind, &self.key, &hdr[..8]));
                let mut full = hdr.to_vec();
                full.extend(a.open(hdr[4..].try_into().unwrap(), body)?);
                full
            };
            let mut b = packet.as_slice();
            if b.len() < 27 + 8 * usize::from(client.is_some()) {
                return Err(invalid());
            }
            let sid = b.get_u64();
            let id = b.get_u64();
            if b.get_u8() != u8::from(client.is_some()) || now().abs_diff(b.get_u64()) > 30 {
                return Err(invalid());
            }
            if let Some(c) = client {
                if sid == c || b.get_u64() != c {
                    return Err(invalid());
                }
            }
            let pad = b.get_u16() as usize;
            let (target, data) = udp::parse(b.get(pad..).ok_or_else(invalid)?)?;
            accept(windows, sid, id)?;
            Ok((target, data.to_vec()))
        }
    }
    pub(super) struct Session {
        io: Box<dyn UdpSession>,
        codec: Codec,
        target: TargetAddr,
        sid: u64,
        seq: AtomicU64,
        windows: Mutex<Vec<Window>>,
    }
    impl Session {
        pub(super) fn new(
            io: Box<dyn UdpSession>,
            kind: CipherKind,
            key: Vec<u8>,
            target: TargetAddr,
        ) -> Self {
            Self {
                io,
                codec: Codec { kind, key },
                target,
                sid: rand::random(),
                seq: AtomicU64::new(0),
                windows: Mutex::new(Vec::new()),
            }
        }
    }
    impl UdpSession for Session {
        fn send<'a>(&'a self, data: &'a [u8]) -> udp::Io<'a, ()> {
            Box::pin(async move {
                let frame = self.codec.seal(
                    self.sid,
                    self.seq.fetch_add(1, Ordering::Relaxed),
                    None,
                    &self.target,
                    data,
                );
                self.io.send(&frame).await
            })
        }
        fn recv(&self) -> udp::Io<'_, Vec<u8>> {
            Box::pin(async move {
                let raw = self.io.recv().await?;
                let (source, data) =
                    self.codec
                        .open(&raw, Some(self.sid), &mut self.windows.lock().unwrap())?;
                if source.port() != self.target.port() {
                    return Err(invalid());
                }
                Ok(data)
            })
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[tokio::test]
        async fn six_ciphers_over_loopback() {
            for kind in [
                CipherKind::Aes128Gcm,
                CipherKind::Aes256Gcm,
                CipherKind::ChaCha20Poly1305,
                CipherKind::Ss2022Aes128Gcm,
                CipherKind::Ss2022Aes256Gcm,
                CipherKind::Ss2022ChaCha20Poly1305,
            ] {
                let endpoint = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let key = vec![8; kind.key_len()];
                let target = TargetAddr::Domain("udp.example".into(), 53);
                let client = Session::new(
                    Box::new(udp::socket(endpoint.local_addr().unwrap()).await.unwrap()),
                    kind,
                    key.clone(),
                    target.clone(),
                );
                let server = Codec { kind, key };
                client.send(b"request").await.unwrap();
                let (frame, peer) = udp::receive(&endpoint).await.unwrap();
                let mut windows = vec![];
                let (addr, data) = server.open(&frame, None, &mut windows).unwrap();
                assert_eq!(addr, target);
                assert_eq!(data, b"request");
                let reply = server.seal(42, 1, Some(client.sid), &addr, b"answer");
                endpoint.send_to(&reply, peer).await.unwrap();
                assert_eq!(client.recv().await.unwrap(), b"answer");
                if kind.is_2022() {
                    assert!(server.open(&frame, None, &mut windows).is_err());
                }
                let mut bad = reply;
                *bad.last_mut().unwrap() ^= 1;
                assert!(server.open(&bad, Some(client.sid), &mut vec![]).is_err());
            }
        }
    }
}
