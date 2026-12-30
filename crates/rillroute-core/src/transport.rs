use base64::Engine;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::RngCore;
use rustls::pki_types::ServerName;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

pub async fn wrap_tls(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<BoxStream> {
    let cfg = crate::tls::build_tls_config(alpn, pinned_sha256, skip_verify)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS SNI"))?;
    let connector = TlsConnector::from(cfg);
    let tls_stream = connector.connect(server_name, stream).await?;
    Ok(Box::new(tls_stream))
}

/// Lightweight RFC 6455 WebSocket client stream over any AsyncStream.
pub struct WsStream {
    write_pending: BytesMut,
    inner: BoxStream,
    read_buf: BytesMut,
    pending_plain: BytesMut,
    eof: bool,
}

impl WsStream {
    pub async fn connect(
        stream: BoxStream,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
    ) -> io::Result<Self> {
        Self::upgrade(stream, host, path, headers, false).await
    }
    async fn upgrade(
        mut stream: BoxStream,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
        raw: bool,
    ) -> io::Result<Self> {
        let path = if path.is_empty() { "/" } else { path };
        if !path.starts_with('/')
            || path.bytes().any(|b| b <= 32 || b == 127)
            || host.is_empty()
            || http::HeaderValue::from_str(host).is_err()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut key_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        );
        if !raw {
            req.push_str(&format!(
                "Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
            ))
        }
        for (k, v) in headers {
            if http::HeaderName::from_bytes(k.as_bytes()).is_err()
                || http::HeaderValue::from_str(v).is_err()
                || matches!(
                    k.to_ascii_lowercase().as_str(),
                    "content-length" | "transfer-encoding"
                )
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if !k.eq_ignore_ascii_case("host")
                && !k.eq_ignore_ascii_case("upgrade")
                && !k.eq_ignore_ascii_case("connection")
                && !k.eq_ignore_ascii_case("sec-websocket-key")
                && !k.eq_ignore_ascii_case("sec-websocket-version")
            {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut resp_buf = BytesMut::with_capacity(1024);
        let header_end = loop {
            let mut tmp = [0u8; 512];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WS handshake EOF",
                ));
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if resp_buf.len() > 16384 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WS response header too large",
                ));
            }
        };
        let header_str = std::str::from_utf8(&resp_buf[..header_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid WS headers"))?;
        let first_line = header_str.lines().next().unwrap_or("");
        let mut status = first_line.split_ascii_whitespace();
        if status.next() != Some("HTTP/1.1") || status.next() != Some("101") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("WS upgrade rejected: {first_line}"),
            ));
        }

        for (key, token) in [("Upgrade", "websocket"), ("Connection", "upgrade")] {
            if !header_str.lines().skip(1).any(|l| {
                l.split_once(':').is_some_and(|(k, v)| {
                    k.eq_ignore_ascii_case(key)
                        && v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token))
                })
            }) {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if !raw {
            let mut sha = Sha1::new();
            sha.update(ws_key.as_bytes());
            sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let expected_accept = base64::engine::general_purpose::STANDARD.encode(sha.finalize());
            let mut accept = header_str.lines().skip(1).filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("Sec-WebSocket-Accept")
                    .then_some(value.trim_matches([' ', '\t']))
            });
            if accept.next() != Some(expected_accept.as_str()) || accept.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid WS accept header",
                ));
            }
        }
        let leftover = resp_buf.split_off(header_end);
        Ok(Self {
            inner: stream,
            read_buf: leftover,
            write_pending: BytesMut::new(),
            pending_plain: BytesMut::new(),
            eof: false,
        })
    }

    fn poll_drain_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_pending.is_empty() {
            let n =
                std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "WS write zero",
                )));
            }
            self.write_pending.advance(n);
        }
        Poll::Ready(Ok(()))
    }

    fn decode_frames(&mut self) -> io::Result<()> {
        loop {
            if self.read_buf.len() < 2 {
                return Ok(());
            }
            let b0 = self.read_buf[0];
            let b1 = self.read_buf[1];
            let opcode = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let mut len = u64::from(b1 & 0x7f);
            let mut hdr_len = 2usize;
            if len == 126 {
                if self.read_buf.len() < 4 {
                    return Ok(());
                }
                len = u64::from(u16::from_be_bytes([self.read_buf[2], self.read_buf[3]]));
                hdr_len = 4;
            } else if len == 127 {
                if self.read_buf.len() < 10 {
                    return Ok(());
                }
                let mut l8 = [0u8; 8];
                l8.copy_from_slice(&self.read_buf[2..10]);
                len = u64::from_be_bytes(l8);
                hdr_len = 10;
            }
            if len > 4 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WS frame too large",
                ));
            }
            let len = len as usize; // fits even on 32-bit after the wire-length check
            let mask_offset = hdr_len;
            if masked {
                hdr_len += 4;
            }
            if self.read_buf.len() < hdr_len + len {
                return Ok(());
            }
            let mask_key = if masked {
                [
                    self.read_buf[mask_offset],
                    self.read_buf[mask_offset + 1],
                    self.read_buf[mask_offset + 2],
                    self.read_buf[mask_offset + 3],
                ]
            } else {
                [0; 4]
            };
            self.read_buf.advance(hdr_len);
            let mut payload = self.read_buf.split_to(len);
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask_key[i & 3];
                }
            }
            match opcode {
                0x0..=0x2 => self.pending_plain.extend_from_slice(&payload),
                0x8 => {
                    self.eof = true;
                    return Ok(());
                }
                0x9 | 0xA => {} // ping/pong ignored for simplicity
                _ => {}
            }
        }
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Read must not poll the underlying write half: when split into independent
        // tasks it would replace the writer's pending Waker. All call sites flush
        // after writes, and shutdown also drains the pending frame.
        loop {
            if !self.pending_plain.is_empty() {
                let n = self.pending_plain.len().min(buf.remaining());
                buf.put_slice(&self.pending_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if let Err(e) = self.decode_frames() {
                return Poll::Ready(Err(e));
            }
            if !self.pending_plain.is_empty() || self.eof {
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
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(self.poll_drain_frame(cx))?;
        let chunk = &buf[..buf.len().min(16384)];
        let mut frame = BytesMut::with_capacity(chunk.len() + 14);
        frame.put_u8(0x82); // FIN + Binary
        if chunk.len() < 126 {
            frame.put_u8(0x80 | (chunk.len() as u8));
        } else {
            frame.put_u8(0x80 | 126);
            frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, &b) in chunk.iter().enumerate() {
            frame.put_u8(b ^ mask[i & 3]);
        }
        self.write_pending = frame;
        // Own the entire masked frame before acknowledging input. A short write
        // or Pending never rebuilds the mask or replays its prefix.
        if let Poll::Ready(Err(e)) = self.poll_drain_frame(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_drain_frame(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_drain_frame(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// HTTP/2 bidirectional stream (used for H2, gRPC, and XHTTP stream-one over H2).
pub struct H2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
    grpc_mode: bool,
    grpc_plain: BytesMut,
}

impl H2Stream {
    pub async fn connect_h2(
        stream: BoxStream,
        authority: &str,
        path: &str,
        method: http::Method,
        content_type: Option<&str>,
        extra_headers: &HashMap<String, String>,
        grpc_mode: bool,
    ) -> io::Result<Self> {
        let mut builder = h2::client::Builder::new();
        builder.initial_window_size(256 * 1024);
        builder.initial_connection_window_size(512 * 1024);
        let (mut send_req, conn) = builder
            .handshake::<_, Bytes>(stream)
            .await
            .map_err(|e| io::Error::other(format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = http::Request::builder()
            .method(method)
            .uri(format!("https://{authority}{path}"))
            .version(http::Version::HTTP_2);
        if let Some(ct) = content_type {
            req_builder = req_builder.header("content-type", ct);
        }
        if grpc_mode {
            req_builder = req_builder.header("te", "trailers");
        }
        for (k, v) in extra_headers {
            if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-type") {
                req_builder = req_builder.header(k.as_str(), v.as_str());
            }
        }
        let req = req_builder
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h2 req: {e}")))?;
        let (resp_fut, send) = send_req
            .send_request(req, false)
            .map_err(|e| io::Error::other(format!("h2 send: {e}")))?;
        let resp = resp_fut
            .await
            .map_err(|e| io::Error::other(format!("h2 resp: {e}")))?;
        if !resp.status().is_success() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("h2 status {}", resp.status()),
            ));
        }
        Ok(Self {
            send,
            recv: resp.into_body(),
            read_buf: BytesMut::new(),
            grpc_mode,
            grpc_plain: BytesMut::new(),
        })
    }
}

// Decode complete gRPC frames only. Protobuf lengths are wire u64 values;
// never shift a native usize by an unvalidated peer-controlled amount.
fn decode_grpc(read: &mut BytesMut, plain: &mut BytesMut) -> io::Result<()> {
    while read.len() >= 5 {
        let len = u32::from_be_bytes(read[1..5].try_into().unwrap()) as usize;
        if len > 4 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC message too large",
            ));
        }
        if len > read.len() - 5 {
            break;
        }
        read.advance(5);
        let msg = read.split_to(len);
        if let Some(rest) = msg.strip_prefix(&[0x0a]) {
            let invalid =
                || io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC field length");
            let mut size = 0u64;
            let mut it = rest.iter();
            for shift in (0..=63).step_by(7) {
                let b = *it.next().ok_or_else(invalid)?;
                if shift == 63 && b > 1 {
                    return Err(invalid());
                }
                size |= u64::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    let n = usize::try_from(size).map_err(|_| invalid())?;
                    plain.extend_from_slice(it.as_slice().get(..n).ok_or_else(invalid)?);
                    break;
                }
            }
        } else {
            // Preserve compatibility with the existing unwrapped payload form.
            plain.extend_from_slice(&msg);
        }
    }
    Ok(())
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.grpc_mode {
                let this = &mut *self;
                decode_grpc(&mut this.read_buf, &mut this.grpc_plain)?;
                if !self.grpc_plain.is_empty() {
                    let n = self.grpc_plain.len().min(buf.remaining());
                    buf.put_slice(&self.grpc_plain.split_to(n));
                    return Poll::Ready(Ok(()));
                }
            } else if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }

            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) if self.grpc_mode && !self.read_buf.is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete gRPC frame",
                    )));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())))
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.read_buf.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Keep an individual protobuf message comfortably inside our RX limit,
        // even when a caller offers a multi-megabyte slice in one write.
        let buf = &buf[..buf.len().min(16 * 1024)];
        let payload = if self.grpc_mode {
            // Wrap in gRPC 5-byte header + protobuf field 1 (0x0a + varint len + data)
            let mut pb = BytesMut::with_capacity(buf.len() + 16);
            pb.put_u8(0x0a);
            let mut l = buf.len();
            while l >= 0x80 {
                pb.put_u8(((l & 0x7f) as u8) | 0x80);
                l >>= 7;
            }
            pb.put_u8(l as u8);
            pb.extend_from_slice(buf);
            let mut frame = BytesMut::with_capacity(pb.len() + 5);
            frame.put_u8(0);
            frame.put_u32(pb.len() as u32);
            frame.extend_from_slice(&pb);
            frame.freeze()
        } else {
            Bytes::copy_from_slice(buf)
        };

        self.send.reserve_capacity(payload.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2 send closed",
                )))
            }
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(Some(Ok(_cap))) => {}
        }
        self.send
            .send_data(payload, false)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Apply node transport layers (TLS + WS / H2 / gRPC / XHTTP) on top of a base stream.
pub async fn apply_transport(
    stream: BoxStream,
    node: &crate::config::Node,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<BoxStream> {
    apply_initial(stream, node, pinned_sha256, skip_verify, &[]).await
}

pub(crate) fn ws_options(node: &crate::config::Node) -> io::Result<(String, usize, &str)> {
    let path = node
        .ws_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .unwrap_or("/");
    let mut max = usize::from(node.max_early_data);
    let mut clean = path.to_owned();
    if let Some((base, query)) = path.split_once('?') {
        let mut rest = vec![];
        for kv in query.split('&') {
            if let Some(v) = kv.strip_prefix("ed=") {
                max = v.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
            } else {
                rest.push(kv)
            }
        }
        clean = base.to_owned();
        if !rest.is_empty() {
            clean.push('?');
            clean.push_str(&rest.join("&"))
        }
    }
    let header = node
        .early_data_header_name
        .as_deref()
        .unwrap_or("Sec-WebSocket-Protocol");
    if max > 8192
        || !clean.starts_with('/')
        || clean.bytes().any(|b| b <= 32 || b == 127)
        || (max != 0 && node.network.as_deref() == Some("httpupgrade"))
        || http::HeaderName::from_bytes(header.as_bytes()).is_err()
        || matches!(
            header.to_ascii_lowercase().as_str(),
            "host"
                | "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "content-length"
                | "transfer-encoding"
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid WebSocket early data settings",
        ));
    }
    Ok((clean, max, header))
}

pub(crate) async fn apply_initial(
    mut stream: BoxStream,
    node: &crate::config::Node,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
    mut initial: &[u8],
) -> io::Result<BoxStream> {
    let net = node.network.as_deref().unwrap_or("tcp");
    let use_tls = node.tls || matches!(node.kind.as_str(), "trojan" | "anytls");

    if use_tls {
        let mut alpn = node.alpn.clone();
        if alpn.is_empty() {
            match net {
                "grpc" | "h2" | "xhttp" => alpn.push("h2".to_string()),
                "ws" | "httpupgrade" => alpn.push("http/1.1".to_string()),
                _ => {}
            }
        }
        stream = wrap_tls(
            stream,
            node.sni_or_server(),
            &alpn,
            pinned_sha256,
            skip_verify,
        )
        .await?;
    }

    let mut output: BoxStream = match net {
        "ws" | "httpupgrade" => {
            let host = node
                .ws_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| node.sni_or_server());
            let (path, max, header) = ws_options(node)?;
            if net == "httpupgrade" {
                let raw = WsStream::upgrade(stream, host, &path, &node.headers, true).await?;
                Box::new(crate::netutil::PrefixedStream::new(
                    raw.inner,
                    raw.read_buf.to_vec(),
                ))
            } else if max > 0 && !initial.is_empty() {
                let (first, rest) = initial.split_at(initial.len().min(max));
                initial = rest;
                let mut headers = node.headers.clone();
                headers.retain(|k, _| !k.eq_ignore_ascii_case(header));
                headers.insert(
                    header.to_owned(),
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(first),
                );
                Box::new(WsStream::connect(stream, host, &path, &headers).await?)
            } else {
                Box::new(WsStream::connect(stream, host, &path, &node.headers).await?)
            }
        }
        "grpc" => {
            let svc = node
                .grpc_service_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("GunService");
            let path = format!("/{}/Tun", svc.trim_matches('/'));
            let authority = node.sni_or_server();
            let h2s = H2Stream::connect_h2(
                stream,
                authority,
                &path,
                http::Method::POST,
                Some("application/grpc"),
                &node.headers,
                true,
            )
            .await?;
            Box::new(h2s)
        }
        "h2" | "http" => {
            let host = node
                .ws_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| node.sni_or_server());
            let path = node.ws_path.as_deref().unwrap_or("/");
            let h2s = H2Stream::connect_h2(
                stream,
                host,
                path,
                http::Method::PUT,
                None,
                &node.headers,
                false,
            )
            .await?;
            Box::new(h2s)
        }
        "xhttp" => {
            let host = node
                .xhttp_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| node.sni_or_server());
            let path = node.xhttp_path.as_deref().unwrap_or("/");
            let h2s = H2Stream::connect_h2(
                stream,
                host,
                path,
                http::Method::POST,
                Some("application/octet-stream"),
                &node.headers,
                false,
            )
            .await?;
            Box::new(h2s)
        }
        _ => stream,
    };
    output.write_all(initial).await?;
    Ok(output)
}

/// Simple-OBFS HTTP disguise for Shadowsocks (`plugin: obfs`, `mode: http`).
pub struct ObfsHttpStream {
    inner: BoxStream,
    host: String,
    sent_hdr: bool,
    recv_hdr: bool,
    read_buf: BytesMut,
}

impl ObfsHttpStream {
    pub fn new(inner: BoxStream, host: String) -> Self {
        Self {
            inner,
            host,
            sent_hdr: false,
            recv_hdr: false,
            read_buf: BytesMut::new(),
        }
    }
}

impl AsyncRead for ObfsHttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.recv_hdr {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        loop {
            let mut tmp = [0u8; 2048];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(filled);
                    if let Some(pos) = self.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        self.read_buf.advance(pos + 4);
                        self.recv_hdr = true;
                        if !self.read_buf.is_empty() {
                            let n = self.read_buf.len().min(buf.remaining());
                            buf.put_slice(&self.read_buf.split_to(n));
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ObfsHttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.sent_hdr {
            let hdr = format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                self.host
            );
            let mut combined = Vec::with_capacity(hdr.len() + buf.len());
            combined.extend_from_slice(hdr.as_bytes());
            combined.extend_from_slice(buf);
            match Pin::new(&mut self.inner).poll_write(cx, &combined) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => {
                    self.sent_hdr = true;
                    return Poll::Ready(Ok(n.saturating_sub(hdr.len()).max(1).min(buf.len())));
                }
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn _unused_arc_check(_: Arc<()>) {}

#[cfg(test)]
mod audit_transport_tests {
    use super::*;
    use tokio::io::DuplexStream;

    fn accepted(key: &str) -> String {
        let mut sha = Sha1::new();
        sha.update(key.as_bytes());
        sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        base64::engine::general_purpose::STANDARD.encode(sha.finalize())
    }

    async fn handshake(peer: &mut DuplexStream, good: bool) {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(peer.read_u8().await.unwrap());
        }
        let req = std::str::from_utf8(&header).unwrap();
        let key = req
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap();
        let accept = if good {
            accepted(key)
        } else {
            String::from("mismatch")
        };
        let resp = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
        peer.write_all(resp.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn early_data_and_upgrade() {
        for raw in [false, true] {
            let (io, mut peer) = tokio::io::duplex(1024);
            let server = tokio::spawn(async move {
                let mut header = vec![];
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(peer.read_u8().await.unwrap())
                }
                let req = String::from_utf8(header).unwrap();
                assert!(req.starts_with("GET /x?a=b HTTP/1.1\r\n"));
                let mut response="HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: WebSocket\r\n".to_owned();
                if !raw {
                    assert!(req.contains("Sec-WebSocket-Protocol: -_8\r\n"));
                    let key = req
                        .lines()
                        .find_map(|s| s.strip_prefix("Sec-WebSocket-Key: "))
                        .unwrap();
                    response.push_str(&format!("Sec-WebSocket-Accept: {}\r\n", accepted(key)));
                }
                let mut bytes = format!("{response}\r\n").into_bytes();
                if !raw {
                    bytes.extend([0x82, 2])
                }
                bytes.extend(b"ok");
                peer.write_all(&bytes).await.unwrap();
                if raw {
                    assert_eq!(peer.read_u32().await.unwrap(), 0xfbff4142)
                } else {
                    assert_eq!(peer.read_u16().await.unwrap(), 0x8282);
                    let mask = peer.read_u32().await.unwrap();
                    assert_eq!(
                        peer.read_u16().await.unwrap() ^ ((mask >> 16) as u16),
                        0x4142
                    );
                }
            });
            let node = crate::config::Node {
                network: Some(if raw { "httpupgrade" } else { "ws" }.into()),
                server: "test.example".into(),
                ws_path: Some(if raw { "/x?a=b" } else { "/x?ed=2&a=b" }.into()),
                ..Default::default()
            };
            let mut stream = apply_initial(Box::new(io), &node, None, false, b"\xfb\xffAB")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.read_u16().await.unwrap(), 0x6f6b);
            server.await.unwrap();
            let (io, mut peer) = tokio::io::duplex(1024);
            peer.write_all(b"HTTP/1.1 101 OK\r\nConnection: upgrade\r\n\r\n")
                .await
                .unwrap();
            assert!(apply_initial(Box::new(io), &node, None, false, b"bad")
                .await
                .is_err());
        }
    }
    #[tokio::test]
    async fn ws_handshake_and_partial_write_preserve_frame() {
        // 9 bytes of transport capacity forces multiple partial writes and wakeups.
        let (io, mut peer) = tokio::io::duplex(9);
        let server = tokio::spawn(async move {
            handshake(&mut peer, true).await;
            for size in [301usize, 78] {
                assert_eq!(peer.read_u8().await.unwrap(), 0x82);
                let len = peer.read_u8().await.unwrap();
                assert_ne!(len & 0x80, 0);
                let len = if len & 127 == 126 {
                    usize::from(peer.read_u16().await.unwrap())
                } else {
                    usize::from(len & 127)
                };
                assert_eq!(len, size);
                let mut mask = [0; 4];
                peer.read_exact(&mut mask).await.unwrap();
                let mut data = vec![0; size];
                peer.read_exact(&mut data).await.unwrap();
                assert!(data
                    .iter()
                    .enumerate()
                    .all(|(i, b)| (b ^ mask[i % 4]) == size as u8));
            }
        });
        let mut ws = WsStream::connect(Box::new(io), "test.invalid", "/", &HashMap::new())
            .await
            .unwrap();
        ws.write_all(&[301u16 as u8; 301]).await.unwrap();
        ws.write_all(&[78u8; 78]).await.unwrap();
        ws.shutdown().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_split_reader_does_not_steal_pending_flush_waker() {
        use tokio::sync::oneshot;
        use tokio::time::{timeout, Duration};
        let (io, mut peer) = tokio::io::duplex(9);
        let (write_ready, ready) = oneshot::channel();
        let (flushed, done) = oneshot::channel();
        let server = tokio::spawn(async move {
            handshake(&mut peer, true).await;
            ready.await.unwrap();
            // Give the independent reader time to park before servicing writes.
            tokio::task::yield_now().await;
            let mut frame = vec![0; 6 + 42];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame[0], 0x82);
            assert_eq!(frame[1], 0x80 | 42);
            assert!(frame[6..]
                .iter()
                .enumerate()
                .all(|(i, b)| (b ^ frame[2 + i % 4]) == 7));
            // Send no incoming data to wake the reader until the writer completes.
            timeout(Duration::from_secs(2), done)
                .await
                .unwrap()
                .unwrap();
            peer.write_all(&[0x82, 1, 99]).await.unwrap();
        });
        let ws = WsStream::connect(Box::new(io), "test.invalid", "/", &HashMap::new())
            .await
            .unwrap();
        let (mut reader, mut writer) = tokio::io::split(ws);
        let write_task = tokio::spawn(async move {
            writer.write_all(&[7; 42]).await.unwrap();
            write_ready.send(()).unwrap();
            writer.flush().await.unwrap();
            flushed.send(()).unwrap();
        });
        let read_task = tokio::spawn(async move {
            assert_eq!(reader.read_u8().await.unwrap(), 99);
        });
        timeout(Duration::from_secs(4), async {
            server.await.unwrap();
            write_task.await.unwrap();
            read_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ws_handshake_requires_matching_accept() {
        let (io, mut peer) = tokio::io::duplex(64);
        let server = tokio::spawn(async move { handshake(&mut peer, false).await });
        let res = WsStream::connect(Box::new(io), "test.invalid", "/", &HashMap::new()).await;
        assert!(matches!(res, Err(ref e) if e.kind() == io::ErrorKind::InvalidData));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_wire_length_checked_before_native_conversion() {
        let (io, _peer) = tokio::io::duplex(1);
        let mut ws = WsStream {
            inner: Box::new(io),
            read_buf: BytesMut::from(&[0x82, 127][..]),
            write_pending: BytesMut::new(),
            pending_plain: BytesMut::new(),
            eof: false,
        };
        ws.read_buf.put_u64(u64::from(u32::MAX) + 1);
        assert_eq!(
            ws.decode_frames().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn grpc_checked_field_lengths() {
        fn parse(msg: &[u8]) -> io::Result<BytesMut> {
            let mut read = BytesMut::new();
            read.put_u8(0);
            read.put_u32(msg.len() as u32);
            read.extend_from_slice(msg);
            let mut plain = BytesMut::new();
            decode_grpc(&mut read, &mut plain)?;
            Ok(plain)
        }
        assert_eq!(parse(&[10, 2, 42, 43]).unwrap().as_ref(), &[42, 43]);
        assert!(parse(&[10, 0x80]).is_err());
        assert!(parse(&[10, 2, 42]).is_err());
        let mut overflow = vec![10];
        overflow.extend_from_slice(&[0xff; 10]);
        assert_eq!(
            parse(&overflow).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
