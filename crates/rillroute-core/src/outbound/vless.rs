use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{apply_initial, BoxStream};
use bytes::{Buf, BytesMut};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(feature = "vision")]
mod vision;
#[cfg(all(feature = "vision", feature = "udp"))]
mod xudp;
const FLOW: &str = "xtls-rprx-vision";

pub(crate) fn validate(n: &Node) -> Result<(), String> {
    let flow = n.flow.as_deref().unwrap_or("");
    let reality = n.reality_public_key.is_some();
    #[cfg(any(feature = "reality", feature = "vision"))]
    if n.initial_key_share.is_some() && !reality && flow.is_empty() {
        return Err("initial-key-share 需要 REALITY 或 Vision".into());
    }
    if !reality && n.reality_short_id.is_none() && flow.is_empty() {
        return Ok(());
    }
    if n.kind != "vless" {
        return Err("REALITY 和 Vision 仅支持 VLESS".into());
    }
    if !flow.is_empty() && flow != FLOW {
        return Err("未知 VLESS flow".into());
    }
    if reality && !cfg!(feature = "reality") {
        return Err("FeatureDisabled: reality".into());
    }
    if !flow.is_empty() && !cfg!(feature = "vision") {
        return Err("FeatureDisabled: vision".into());
    }
    if !reality && n.reality_short_id.is_some() {
        return Err("缺少 reality public-key".into());
    }
    if !n.tls || !matches!(n.network.as_deref(), None | Some("tcp" | "raw")) {
        return Err("REALITY/Vision 需要 TCP 和 TLS".into());
    }
    if !matches!(
        rustls::pki_types::ServerName::try_from(n.sni_or_server()),
        Ok(rustls::pki_types::ServerName::DnsName(_))
    ) {
        return Err("请指定有效的 servername 域名".into());
    }
    if n.alpn.len() > 16 || n.alpn.iter().any(|s| s.is_empty() || s.len() > 255) {
        return Err("ALPN 无效".into());
    }
    if let Some(fp) = &n.client_fingerprint {
        if !matches!(
            &*fp.to_ascii_lowercase(),
            "chrome" | "edge" | "safari" | "ios" | "firefox" | "random" | "randomized"
        ) {
            return Err("不支持的 client-fingerprint".into());
        }
    }
    #[cfg(feature = "reality")]
    if let Some(key) = &n.reality_public_key {
        if n.fingerprint.is_some() {
            return Err("REALITY 不允许覆盖证书认证".into());
        }
        crate::reality::decode_reality_pubkey(key)?;
        crate::reality::decode_reality_short_id(n.reality_short_id.as_deref())?;
    }
    Ok(())
}

fn encode_target(hdr: &mut Vec<u8>, target: &TargetAddr) -> io::Result<()> {
    hdr.extend_from_slice(&target.port().to_be_bytes());
    match target {
        TargetAddr::Ip(SocketAddr::V4(a)) => {
            hdr.push(1);
            hdr.extend(a.ip().octets())
        }
        TargetAddr::Ip(SocketAddr::V6(a)) => {
            hdr.push(3);
            hdr.extend(a.ip().octets())
        }
        TargetAddr::Domain(h, _) => {
            if h.is_empty() || h.len() > 255 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            hdr.extend([2, h.len() as u8]);
            hdr.extend(h.bytes());
        }
    }
    Ok(())
}

pub struct VlessOutbound {
    node: Node,
    ctx: DialContext,
    uuid_bytes: [u8; 16],
}

impl VlessOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        validate(&node)?;
        let uid_str = node.uuid.as_deref().unwrap_or("");
        let parsed =
            uuid::Uuid::parse_str(uid_str).map_err(|_| "VLESS UUID 格式无效".to_string())?;
        Ok(Self {
            node,
            ctx,
            uuid_bytes: *parsed.as_bytes(),
        })
    }
}

impl Outbound for VlessOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "vless"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        self.connect(target, 1)
    }
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        self.node.udp
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, target: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(async move {
            if !self.node.udp {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "节点 udp 未启用",
                ));
            }
            #[cfg(feature = "vision")]
            if self.node.flow.as_deref() == Some(FLOW) {
                let stream = self.connect(target, 3).await?;
                return xudp::session(stream, target);
            }
            let stream = self.connect(target, 2).await?;
            Ok(super::framed(stream, super::Framing::Vless))
        })
    }
}
impl VlessOutbound {
    fn connect<'a>(&'a self, target: &'a TargetAddr, command: u8) -> DialFuture<'a> {
        Box::pin(async move {
            let base = self
                .ctx
                .dial_server(&self.node.server, self.node.port)
                .await?;
            let mut hdr = Vec::with_capacity(64);
            hdr.push(0);
            hdr.extend(self.uuid_bytes);
            #[cfg(feature = "vision")]
            let vision = self.node.flow.as_deref() == Some(FLOW);
            #[cfg(feature = "vision")]
            if vision {
                hdr.extend([18, 10, 16]);
                hdr.extend(FLOW.bytes());
            } else {
                hdr.push(0)
            }
            #[cfg(not(feature = "vision"))]
            hdr.push(0);
            hdr.push(command);
            if command != 3 {
                encode_target(&mut hdr, target)?
            }
            let mut stream = match self.node.reality_public_key.is_some()
                || self.node.flow.as_deref() == Some(FLOW)
            {
                #[cfg(any(feature = "vision", feature = "reality"))]
                true => {
                    let outer = crate::reality::connect(base, &self.node, &self.ctx).await?;
                    #[cfg(feature = "vision")]
                    if vision {
                        return Ok(Box::new(vision::VisionStream::new(
                            outer,
                            self.uuid_bytes,
                            hdr,
                            command == 1,
                        )) as BoxStream);
                    }
                    let mut outer = outer;
                    outer.write_all(&hdr).await?;
                    Box::new(outer) as BoxStream
                }
                _ => {
                    apply_initial(
                        base,
                        &self.node,
                        self.ctx.pinned_sha256.as_deref(),
                        self.ctx.skip_verify,
                        &hdr,
                    )
                    .await?
                }
            };

            stream.flush().await?;

            Ok(Box::new(VlessStream {
                inner: stream,
                resp_hdr_done: false,
                read_buf: BytesMut::with_capacity(64),
            }) as BoxStream)
        })
    }
}

struct VlessStream {
    inner: BoxStream,
    resp_hdr_done: bool,
    read_buf: BytesMut,
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.resp_hdr_done {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }

        loop {
            if self.read_buf.len() >= 2 {
                let ver = self.read_buf[0];
                let addon_len = self.read_buf[1] as usize;
                if ver != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected VLESS resp ver {ver}"),
                    )));
                }
                if self.read_buf.len() >= 2 + addon_len {
                    self.read_buf.advance(2 + addon_len);
                    self.resp_hdr_done = true;
                    if !self.read_buf.is_empty() {
                        let n = self.read_buf.len().min(buf.remaining());
                        buf.put_slice(&self.read_buf.split_to(n));
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut self.inner).poll_read(cx, buf);
                }
            }
            let mut tmp = [0u8; 512];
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
                }
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(all(test, feature = "reality"))]
#[test]
fn reality_cannot_disable_authentication() {
    let yaml="proxies:\n - {type: vless, name: demo, server: node.example, port: 443, uuid: 12345678-1234-1234-1234-123456789abc, skip-cert-verify: true, reality-opts: {public-key: 'CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'}}";
    let mut n = crate::sub::parse_subscription_content(yaml.as_bytes())
        .unwrap()
        .nodes
        .remove(0);
    assert!(!n.skip_cert_verify_requested);
    n.skip_cert_verify_requested = true;
    validate(&n).unwrap();
    n.fingerprint = Some("00".repeat(32));
    assert!(validate(&n).is_err());
}
