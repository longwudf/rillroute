#[cfg(feature = "udp")]
mod datagram;
use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::{is_public_ip, resolve_host_ips, TargetAddr};
use crate::quic_crypto::PureQuicClientConfig;
use crate::transport::BoxStream;
use blake2::{Blake2b, Digest};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use rand::RngCore;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

fn encode_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut b0 = [0u8; 1];
    r.read_exact(&mut b0).await?;
    let tag = b0[0] >> 6;
    let first = (b0[0] & 0x3f) as u64;
    match tag {
        0 => Ok(first),
        1 => {
            let mut rest = [0u8; 1];
            r.read_exact(&mut rest).await?;
            Ok((first << 8) | rest[0] as u64)
        }
        2 => {
            let mut rest = [0u8; 3];
            r.read_exact(&mut rest).await?;
            Ok((first << 24)
                | ((rest[0] as u64) << 16)
                | ((rest[1] as u64) << 8)
                | (rest[2] as u64))
        }
        _ => {
            let mut rest = [0u8; 7];
            r.read_exact(&mut rest).await?;
            let mut v = first;
            for x in rest {
                v = (v << 8) | (x as u64);
            }
            Ok(v)
        }
    }
}

/// Wrapper combining Quinn's SendStream + RecvStream into a single BoxStream.
struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
    // Quinn's connection does not own its Endpoint. Keep both the endpoint and
    // HTTP/3 control stream for this generation until its last user closes.
    _hy2: Option<Arc<Hy2ConnState>>,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Parse Hysteria2 port-hopping spec like "20000-30000,40000,50000-50010" and pick a random port.
pub fn pick_hop_port(ports_spec: Option<&str>, default_port: u16) -> u16 {
    let Some(spec) = ports_spec.filter(|s| !s.trim().is_empty()) else {
        return default_port;
    };
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for part in spec.split([',', '/']) {
        let p = part.trim();
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if s >= 1 && e >= s {
                    ranges.push((s, e));
                }
            }
        } else if let Ok(v) = p.parse::<u16>() {
            if v >= 1 {
                ranges.push((v, v));
            }
        }
    }
    if ranges.is_empty() {
        return default_port;
    }
    let total: u32 = ranges
        .iter()
        .map(|(s, e)| (*e as u32 - *s as u32) + 1)
        .sum();
    let mut idx = rand::thread_rng().next_u32() % total;
    for (s, e) in ranges {
        let span = (e as u32 - s as u32) + 1;
        if idx < span {
            return s + idx as u16;
        }
        idx -= span;
    }
    default_port
}

struct Salamander(Arc<dyn quinn::AsyncUdpSocket>, Vec<u8>);
impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Salamander")
    }
}
fn mask(psk: &[u8], wire: &mut [u8]) {
    let (salt, body) = wire.split_at_mut(8);
    let key = Blake2b256::new()
        .chain_update(psk)
        .chain_update(salt)
        .finalize();
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= key[i % 32]
    }
}
impl quinn::AsyncUdpSocket for Salamander {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.0.clone().create_io_poller()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
    fn try_send(&self, t: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let mut wire = vec![0; 8 + t.contents.len()];
        rand::thread_rng().fill_bytes(&mut wire[..8]);
        wire[8..].copy_from_slice(t.contents);
        mask(&self.1, &mut wire);
        self.0.try_send(&quinn::udp::Transmit {
            contents: &wire,
            segment_size: None,
            ..*t
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // One logical datagram per slot. Decrypt before stripping the salt.
        let n = std::task::ready!(self.0.poll_recv(cx, bufs, meta))?;
        let mut count = 0;
        for i in 0..n {
            let len = meta[i].len;
            let stride = meta[i].stride;
            if stride <= 8 || len <= 8 || len > bufs[i].len() {
                continue;
            }
            let mut plain = 0;
            for start in (0..len).step_by(stride) {
                let end = (start + stride).min(len);
                if end - start <= 8 {
                    break;
                }
                mask(&self.1, &mut bufs[i][start..end]);
                bufs[i].copy_within(start + 8..end, plain);
                plain += end - start - 8;
            }
            if count != i {
                let (a, b) = bufs.split_at_mut(i);
                if a[count].len() < plain {
                    continue;
                }
                a[count][..plain].copy_from_slice(&b[0][..plain]);
            }
            meta[count] = meta[i];
            meta[count].len = plain;
            meta[count].stride = stride - 8;
            count += 1;
        }
        if count == 0 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }
}
async fn connect_quic_endpoint(
    node: &Node,
    ctx: &DialContext,
    alpn: &[&str],
    port: u16,
) -> io::Result<(Endpoint, Connection)> {
    let ips = resolve_host_ips(&node.server, ctx.upstream_dns, &ctx.family).await?;
    let target_ip = ips
        .into_iter()
        .find(|ip| is_public_ip(*ip) || cfg!(test) && ip.is_loopback())
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "没有可用的公网 IP 地址"))?;
    let remote = SocketAddr::new(target_ip, port);
    let bind_addr = if remote.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let tls_cfg =
        crate::tls::build_quic_tls_config(alpn, ctx.pinned_sha256.as_deref(), ctx.skip_verify)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let quic_crypto = PureQuicClientConfig::new(tls_cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    let mut tp = TransportConfig::default();
    tp.keep_alive_interval(Some(Duration::from_secs(15)));
    tp.max_idle_timeout(Some(Duration::from_secs(45).try_into().unwrap()));
    tp.initial_mtu(1200);
    client_cfg.transport_config(Arc::new(tp));

    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    let sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, std_sock)?;
    let sock: Arc<dyn quinn::AsyncUdpSocket> = if node.kind == "hysteria2" {
        if let Some(psk) = crate::sub::hy2_obfs(node).map_err(io::Error::other)? {
            Arc::new(Salamander(sock, psk.as_bytes().to_vec()))
        } else {
            sock
        }
    } else {
        sock
    };
    let mut endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::new(Arc::new(crate::quic_crypto::PureHmacKey::random())),
        None,
        sock,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(client_cfg);
    let connecting = endpoint
        .connect(remote, node.sni_or_server())
        .map_err(|e| io::Error::other(format!("QUIC connect: {e}")))?;
    let conn = tokio::time::timeout(Duration::from_secs(8), connecting)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake timeout"))?
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("QUIC: {e}")))?;
    Ok((endpoint, conn))
}

/// Minimal HTTP/3 QPACK literal header encoder for Hysteria2 `POST https://hysteria/auth`.
fn random_ascii_padding(min_len: usize, max_len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let span = (max_len.saturating_sub(min_len)) + 1;
    let len = min_len + (rand::thread_rng().next_u32() as usize % span);
    let mut raw = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut raw);
    raw.into_iter()
        .map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// Minimal HTTP/3 QPACK literal header encoder for Hysteria2 `POST https://hysteria/auth`.
/// RFC 9204 Appendix A static table:
/// - index 20: `:method: POST` -> `0xc0 | 20 = 0xd4`
/// - index 23: `:scheme: https` -> `0xc0 | 23 = 0xd7`
fn build_hy2_h3_auth_frame(password: &str, rx_bps: u64) -> Vec<u8> {
    let mut qpack = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0
    qpack.push(0xd4); // :method = POST (static index 20)
    qpack.push(0xd7); // :scheme = https (static index 23)
    let push_lit = |buf: &mut Vec<u8>, name: &str, val: &str| {
        // Literal field line with literal name (0010 N=0 H=0 + 3-bit prefix len)
        let nb = name.as_bytes();
        if nb.len() < 7 {
            buf.push(0x20 | (nb.len() as u8));
        } else {
            buf.push(0x27);
            let mut rem = nb.len() - 7;
            while rem >= 128 {
                buf.push(((rem & 0x7f) as u8) | 0x80);
                rem >>= 7;
            }
            buf.push(rem as u8);
        }
        buf.extend_from_slice(nb);
        let vb = val.as_bytes();
        if vb.len() < 127 {
            buf.push(vb.len() as u8);
        } else {
            buf.push(0x7f);
            let mut rem = vb.len() - 127;
            while rem >= 128 {
                buf.push(((rem & 0x7f) as u8) | 0x80);
                rem >>= 7;
            }
            buf.push(rem as u8);
        }
        buf.extend_from_slice(vb);
    };
    push_lit(&mut qpack, ":authority", "hysteria");
    push_lit(&mut qpack, ":path", "/auth");
    push_lit(&mut qpack, "hysteria-auth", password);
    push_lit(&mut qpack, "hysteria-cc-rx", &rx_bps.to_string());
    push_lit(
        &mut qpack,
        "hysteria-padding",
        &random_ascii_padding(64, 256),
    );

    let mut frame = Vec::with_capacity(qpack.len() + 8);
    encode_quic_varint(&mut frame, 0x01); // HTTP/3 HEADERS frame type
    encode_quic_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

/// RFC 7541 Appendix B Huffman codes for ASCII digits `'0'..='9'` (all 5 or 6 bits).
/// Used to verify `:status: 233` even when the HTTP/3 server Huffman-encodes header values
/// (e.g. Go `quic-go` encodes `"233"` as `[0x10, 0xc7]`).
fn huffman_decode_digits(bytes: &[u8]) -> Option<String> {
    // Digit codes from RFC 7541 Appendix B:
    // '0' = 00000 (5), '1' = 00001 (5), '2' = 00010 (5), '3' = 00011 (5),
    // '4' = 00100 (5), '5' = 00101 (5), '6' = 00110 (5), '7' = 00111 (5),
    // '8' = 01000 (5), '9' = 01001 (5)
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            let code = ((acc >> (bits - 5)) & 0x1f) as u8;
            if code <= 9 {
                out.push((b'0' + code) as char);
                bits -= 5;
                acc &= (1u32 << bits) - 1;
            } else {
                // Remaining bits must be all-1 EOS padding (< 8 bits)
                let mask = (1u32 << bits) - 1;
                if bits <= 7 && (acc & mask) == mask {
                    return Some(out);
                }
                return None;
            }
        }
    }
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if (acc & mask) != mask {
            return None;
        }
    }
    Some(out)
}

fn read_qpack_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= buf.len() {
        return None;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (buf[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift >= 28 {
            return None;
        }
        let b = buf[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn read_qpack_string<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    prefix_bits: u8,
) -> Option<(bool, &'a [u8])> {
    if *pos >= buf.len() {
        return None;
    }
    let huffman = (buf[*pos] & (1u8 << prefix_bits)) != 0;
    let len = read_qpack_int(buf, pos, prefix_bits)?;
    if *pos + len > buf.len() {
        return None;
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Some((huffman, slice))
}

/// Extract `:status` code from an HTTP/3 QPACK header block (handles static table,
/// literal-with-name-ref, literal-with-literal-name, and RFC 7541 Huffman digit encoding).
fn parse_h3_status_code(qpack: &[u8]) -> Option<u16> {
    let mut pos = 0usize;
    // Required Insert Count (8-bit prefix) & Delta Base (7-bit prefix)
    let _ric = read_qpack_int(qpack, &mut pos, 8)?;
    let _db = read_qpack_int(qpack, &mut pos, 7)?;

    while pos < qpack.len() {
        let first = qpack[pos];
        if (first & 0x80) != 0 {
            // Indexed Field Line: 1 T index(6+)
            let is_static = (first & 0x40) != 0;
            let idx = read_qpack_int(qpack, &mut pos, 6)?;
            if is_static {
                let st = match idx {
                    24 => Some(103),
                    25 => Some(200),
                    26 => Some(304),
                    27 => Some(404),
                    28 => Some(503),
                    63 => Some(100),
                    64 => Some(204),
                    65 => Some(206),
                    66 => Some(302),
                    67 => Some(400),
                    68 => Some(403),
                    69 => Some(421),
                    70 => Some(425),
                    71 => Some(500),
                    _ => None,
                };
                if st.is_some() {
                    return st;
                }
            }
        } else if (first & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference: 01 N T index(4+) + H len(7+) val
            let is_static = (first & 0x10) != 0;
            let idx = read_qpack_int(qpack, &mut pos, 4)?;
            let (huff, val) = read_qpack_string(qpack, &mut pos, 7)?;
            // Static table indices 24..=28 and 63..=71 all have name ":status"
            if is_static && ((24..=28).contains(&idx) || (63..=71).contains(&idx)) {
                let s = if huff {
                    huffman_decode_digits(val)?
                } else {
                    std::str::from_utf8(val).ok()?.to_string()
                };
                return s.parse::<u16>().ok();
            }
        } else if (first & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name: 001 N H name_len(3+) name + H val_len(7+) val
            let (nhuff, nbytes) = read_qpack_string(qpack, &mut pos, 3)?;
            let (vhuff, vbytes) = read_qpack_string(qpack, &mut pos, 7)?;
            // ":status" in plain ASCII or RFC 7541 Huffman (`[0xb9, 0x49, 0x53, 0x39, 0xe4, 0xb8]`)
            let is_status = (!nhuff && nbytes == b":status")
                || (nhuff && nbytes == [0xb9, 0x49, 0x53, 0x39, 0xe4, 0xb8]);
            if is_status {
                let s = if vhuff {
                    huffman_decode_digits(vbytes)?
                } else {
                    std::str::from_utf8(vbytes).ok()?.to_string()
                };
                return s.parse::<u16>().ok();
            }
        } else if (first & 0xf0) == 0x10 {
            // Indexed Field Line With Post-Base Index
            let _ = read_qpack_int(qpack, &mut pos, 4)?;
        } else {
            // Literal Field Line With Post-Base Name Reference
            let _ = read_qpack_int(qpack, &mut pos, 3)?;
            let _ = read_qpack_string(qpack, &mut pos, 7)?;
        }
    }
    None
}

struct Hy2ConnState {
    _ctrl: SendStream,
    _endpoint: Endpoint,
    conn: Connection,
    created: Instant,
}

pub struct Hysteria2Outbound {
    node: Node,
    ctx: DialContext,
    #[cfg(feature = "udp")]
    hubs: datagram::Hubs,
    state: Arc<Mutex<Option<Arc<Hy2ConnState>>>>,
}

async fn read_hy2_tcp_response(r: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let status = r.read_u8().await?;
    let msg_len = read_quic_varint(r).await?;
    if msg_len > 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Hysteria2 response message",
        ));
    }
    let mut msg = vec![0; msg_len as usize];
    r.read_exact(&mut msg).await?;
    let pad_len = read_quic_varint(r).await?;
    if pad_len > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Hysteria2 response padding",
        ));
    }
    let mut pad = vec![0; pad_len as usize];
    r.read_exact(&mut pad).await?;
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("hy2 err: {}", String::from_utf8_lossy(&msg)),
        ));
    }
    Ok(())
}

impl Hysteria2Outbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        crate::sub::hy2_obfs(&node)?;
        Ok(Self {
            node,
            ctx,
            #[cfg(feature = "udp")]
            hubs: Default::default(),
            state: Arc::new(Mutex::new(None)),
        })
    }

    async fn get_conn(&self) -> io::Result<Arc<Hy2ConnState>> {
        let hop_secs = self.node.hop_interval.unwrap_or(30).max(10) as u64;
        let has_hopping = self
            .node
            .ports
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        let mut guard = self.state.lock().await;
        if let Some(ref st) = *guard {
            let expired = has_hopping && st.created.elapsed() > Duration::from_secs(hop_secs);
            if st.conn.close_reason().is_none() && !expired {
                return Ok(st.clone());
            }
        }
        let port = pick_hop_port(self.node.ports.as_deref(), self.node.port);
        let (endpoint, conn) = connect_quic_endpoint(&self.node, &self.ctx, &["h3"], port).await?;

        // Open HTTP/3 control stream (type 0x00 + empty SETTINGS frame 0x04 0x00)
        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| io::Error::other(format!("hy2 ctrl: {e}")))?;
        ctrl.write_all(&[0x00, 0x04, 0x00])
            .await
            .map_err(|e| io::Error::other(format!("hy2 settings: {e}")))?;

        // Send HTTP/3 POST /auth on request stream
        let (mut s, mut r) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(format!("hy2 auth bi: {e}")))?;
        let rx_bps = (self.node.down_mbps.unwrap_or(100) as u64) * 125_000;
        let auth_frame =
            build_hy2_h3_auth_frame(self.node.password.as_deref().unwrap_or(""), rx_bps);
        s.write_all(&auth_frame)
            .await
            .map_err(|e| io::Error::other(format!("hy2 auth send: {e}")))?;
        let _ = s.finish();

        // Verify HTTP/3 HEADERS response contains status 233
        let ftype = read_quic_varint(&mut r).await?;
        let flen = read_quic_varint(&mut r).await?;
        if ftype != 0x01 || flen > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Hysteria2 认证响应无效",
            ));
        }
        let mut resp_hdr = vec![0u8; flen as usize];
        r.read_exact(&mut resp_hdr)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
        if parse_h3_status_code(&resp_hdr) != Some(233) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Hysteria2 密码认证失败（非 233 响应）",
            ));
        }

        let generation = Arc::new(Hy2ConnState {
            _ctrl: ctrl,
            _endpoint: endpoint,
            conn,
            created: Instant::now(),
        });
        *guard = Some(generation.clone());
        Ok(generation)
    }
}

impl Outbound for Hysteria2Outbound {
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        self.node.udp && self.ctx.relay.is_none()
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, target: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(async move {
            self.ctx.check_udp(&self.node)?;
            if self.ctx.relay.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "QUIC UDP 不支持 dialer-proxy",
                ));
            }
            let generation = self.get_conn().await?;
            self.hubs.open(
                generation.conn.clone(),
                datagram::Mode::Hy,
                target,
                Some(generation),
            )
        })
    }

    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "hysteria2"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let generation = self.get_conn().await?;
            let (mut send, mut recv) =
                generation.conn.open_bi().await.map_err(|e| {
                    io::Error::new(io::ErrorKind::BrokenPipe, format!("hy2 bi: {e}"))
                })?;
            let addr_str = target.to_string();
            let ab = addr_str.as_bytes();
            let mut req = Vec::with_capacity(16 + ab.len());
            encode_quic_varint(&mut req, 0x401); // Hysteria2 TCPRequestID
            encode_quic_varint(&mut req, ab.len() as u64);
            req.extend_from_slice(ab);
            encode_quic_varint(&mut req, 0); // padding len = 0
            send.write_all(&req)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;

            read_hy2_tcp_response(&mut recv).await?;
            Ok(Box::new(QuicBiStream {
                send,
                recv,
                _hy2: Some(generation),
            }) as BoxStream)
        })
    }
}

pub struct TuicOutbound {
    node: Node,
    ctx: DialContext,
    uuid_bytes: [u8; 16],
    #[cfg(feature = "udp")]
    hubs: datagram::Hubs,
    state: Arc<Mutex<Option<(Endpoint, Connection)>>>,
}

impl TuicOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let uid_str = node.uuid.as_deref().unwrap_or("");
        let parsed =
            uuid::Uuid::parse_str(uid_str).map_err(|_| "TUIC v5 UUID 格式无效".to_string())?;
        Ok(Self {
            node,
            ctx,
            uuid_bytes: *parsed.as_bytes(),
            #[cfg(feature = "udp")]
            hubs: Default::default(),
            state: Arc::new(Mutex::new(None)),
        })
    }

    async fn get_conn(&self) -> io::Result<Connection> {
        let mut guard = self.state.lock().await;
        if let Some((_, ref conn)) = *guard {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
        }
        let alpn_refs: Vec<&str> = if self.node.alpn.is_empty() {
            vec!["h3"]
        } else {
            self.node.alpn.iter().map(|s| s.as_str()).collect()
        };
        let (endpoint, conn) =
            connect_quic_endpoint(&self.node, &self.ctx, &alpn_refs, self.node.port).await?;

        // TUIC v5 Authenticate uni stream: ver(5) + cmd(0) + uuid(16) + token(32)
        let mut token = [0u8; 32];
        let pass = self.node.password.as_deref().unwrap_or("").as_bytes();
        conn.export_keying_material(&mut token, &self.uuid_bytes, pass)
            .map_err(|_| io::Error::other("TUIC exporter failed"))?;
        let mut auth = Vec::with_capacity(50);
        auth.push(0x05);
        auth.push(0x00);
        auth.extend_from_slice(&self.uuid_bytes);
        auth.extend_from_slice(&token);
        let mut uni = conn
            .open_uni()
            .await
            .map_err(|e| io::Error::other(format!("tuic auth uni: {e}")))?;
        uni.write_all(&auth).await.map_err(io::Error::other)?;
        let _ = uni.finish();

        *guard = Some((endpoint, conn.clone()));
        Ok(conn)
    }
}

impl Outbound for TuicOutbound {
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        self.node.udp && self.ctx.relay.is_none()
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, target: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(async move {
            self.ctx.check_udp(&self.node)?;
            if self.ctx.relay.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "QUIC UDP 不支持 dialer-proxy",
                ));
            }
            let mode = match self.node.udp_relay_mode.as_deref().unwrap_or("native") {
                "native" => datagram::Mode::Native,
                "quic" => datagram::Mode::Stream,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "TUIC udp-relay-mode",
                    ))
                }
            };
            self.hubs.open(self.get_conn().await?, mode, target, None)
        })
    }

    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "tuic"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let conn = self.get_conn().await?;
            let (mut send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("tuic bi: {e}")))?;
            // TUIC v5 Connect: ver(5) + cmd(1) + tuic_addr
            let mut hdr = Vec::with_capacity(64);
            hdr.push(0x05);
            hdr.push(0x01);
            match target {
                TargetAddr::Domain(host, port) => {
                    let b = host.as_bytes();
                    let l = b.len().min(255);
                    hdr.push(0x00);
                    hdr.push(l as u8);
                    hdr.extend_from_slice(&b[..l]);
                    hdr.extend_from_slice(&port.to_be_bytes());
                }
                TargetAddr::Ip(SocketAddr::V4(v4)) => {
                    hdr.push(0x01);
                    hdr.extend_from_slice(&v4.ip().octets());
                    hdr.extend_from_slice(&v4.port().to_be_bytes());
                }
                TargetAddr::Ip(SocketAddr::V6(v6)) => {
                    hdr.push(0x02);
                    hdr.extend_from_slice(&v6.ip().octets());
                    hdr.extend_from_slice(&v6.port().to_be_bytes());
                }
            }
            send.write_all(&hdr)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
            Ok(Box::new(QuicBiStream {
                send,
                recv,
                _hy2: None,
            }) as BoxStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_hy2_obfs_is_rejected_at_construction() {
        let node = Node {
            kind: "hysteria2".into(),
            obfs: Some("salamander".into()),
            ..Node::default()
        };
        let ctx = DialContext {
            upstream_dns: "127.0.0.1:53".parse().unwrap(),
            family: String::new(),
            pinned_sha256: None,
            skip_verify: false,
            relay: None,
        };
        assert!(Hysteria2Outbound::new(node, ctx).is_err());
    }

    #[tokio::test]
    async fn hy2_response_limits_and_stream_boundary() {
        for (msg, pad) in [(0u64, 0u64), (1024, 4096)] {
            let mut frame = vec![0];
            encode_quic_varint(&mut frame, msg);
            frame.resize(frame.len() + msg as usize, b'a');
            encode_quic_varint(&mut frame, pad);
            frame.resize(frame.len() + pad as usize, 0);
            frame.extend(b"application");
            let mut input = frame.as_slice();
            read_hy2_tcp_response(&mut input).await.unwrap();
            assert_eq!(input, b"application");
        }
        for n in [1025u64, 4097, 1u64 << 35] {
            let mut frame = vec![0];
            encode_quic_varint(&mut frame, n);
            assert_eq!(
                read_hy2_tcp_response(&mut frame.as_slice())
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            let mut pad = vec![0, 0];
            if n > 4096 {
                encode_quic_varint(&mut pad, n);
                assert_eq!(
                    read_hy2_tcp_response(&mut pad.as_slice())
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }
        assert_eq!(
            read_hy2_tcp_response(&mut [0u8, 0, 2, 1].as_slice())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn hy2_auth_frame_uses_qpack_post_index_20() {
        let frame = build_hy2_h3_auth_frame("secret123", 12_500_000);
        // Frame type = 0x01 (HEADERS), followed by varint len, then QPACK [0x00, 0x00, 0xd4, 0xd7, ...]
        assert_eq!(frame[0], 0x01);
        let qpack_start = if frame[1] < 64 { 2 } else { 3 };
        assert_eq!(
            &frame[qpack_start..qpack_start + 4],
            &[0x00, 0x00, 0xd4, 0xd7]
        );
    }

    #[test]
    fn qpack_status_decodes_plain_and_huffman_233() {
        // Literal with static name ref 25 (":status"), plain ASCII "233":
        // 0101_1111 (0x5f, 4-bit prefix=15) + (25-15=10=0x0a) + len=3 + "233"
        let plain = [0x00, 0x00, 0x5f, 0x0a, 0x03, b'2', b'3', b'3'];
        assert_eq!(parse_h3_status_code(&plain), Some(233));

        // Literal with static name ref 25 (":status"), Huffman-encoded "233" = [0x10, 0xc7]:
        // 0101_1111 + 0x0a + (0x80 | 2 = 0x82) + [0x10, 0xc7]
        let huff = [0x00, 0x00, 0x5f, 0x0a, 0x82, 0x10, 0xc7];
        assert_eq!(parse_h3_status_code(&huff), Some(233));

        // Static indexed 404 (index 27 -> 0xc0 | 27 = 0xdb)
        let not_found = [0x00, 0x00, 0xdb];
        assert_eq!(parse_h3_status_code(&not_found), Some(404));
    }
}

#[cfg(all(test, feature = "udp"))]
#[tokio::test]
#[ignore = "requires a local H3/QUIC datagram and uni-stream echo fixture"]
async fn quic_echo() {
    for (kind, mode) in [
        ("hysteria2", "native"),
        ("tuic", "native"),
        ("tuic", "quic"),
    ] {
        let node = Node {
            kind: kind.into(),
            server: "127.0.0.1".into(),
            port: 41657,
            sni: Some("localhost".into()),
            udp: true,
            udp_relay_mode: Some(mode.into()),
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            ..Default::default()
        };
        let ctx = DialContext {
            upstream_dns: "127.0.0.1:53".parse().unwrap(),
            family: "ipv4".into(),
            pinned_sha256: None,
            skip_verify: true,
            relay: None,
        };
        let out = super::build_outbound(node, ctx).unwrap();
        let a = out
            .dial_udp(&TargetAddr::Domain("example.test".into(), 53))
            .await
            .unwrap();
        let b = out
            .dial_udp(&TargetAddr::Ip("[::1]:53".parse().unwrap()))
            .await
            .unwrap();
        a.send(&[42; 3200]).await.unwrap();
        b.send(b"hello").await.unwrap();
        for (s, v) in [(b, b"hello".to_vec()), (a, vec![42; 3200])] {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), s.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                v
            );
        }
        println!("{kind} {mode} ok");
    }
}

#[tokio::test]
async fn salamander_loopback() {
    use quinn::{
        udp::{RecvMeta, Transmit},
        AsyncUdpSocket, Runtime,
    };
    let sock = || {
        Salamander(
            quinn::TokioRuntime
                .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
                .unwrap(),
            b"secret".to_vec(),
        )
    };
    let (a, b, c) = (sock(), sock(), sock());
    let raw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (src, dst) in [(&a, &b), (&b, &a), (&a, &c), (&c, &a)] {
        let mut destination = dst.local_addr().unwrap();
        destination.set_port(pick_hop_port(Some(&destination.port().to_string()), 0));
        raw.send_to(&[1; 7], destination).await.unwrap();
        src.try_send(&Transmit {
            destination,
            contents: &[42; 1200],
            segment_size: None,
            src_ip: None,
            ecn: None,
        })
        .unwrap();
        let mut buf = [0; 1500];
        let mut m = [RecvMeta::default()];
        tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                dst.poll_recv(cx, &mut [io::IoSliceMut::new(&mut buf)], &mut m)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(m[0].len, 1200);
        assert_eq!(&buf[..1200], &[42; 1200]);
    }
}
