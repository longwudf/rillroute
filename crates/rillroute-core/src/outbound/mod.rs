pub mod anytls;
#[cfg(feature = "quic")]
pub mod quic;
pub mod shadowsocks;
pub mod socks_http;
pub mod trojan;
pub mod vless;
pub mod vmess;
#[cfg(feature = "wireguard")]
pub mod wireguard;

use crate::config::Node;
use crate::netutil::{dial_tcp_resolved, TargetAddr};
use crate::transport::BoxStream;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub type DialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send + 'a>>;

pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &str;
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        false
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, _target: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "此出口未启用 UDP",
            ))
        })
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a>;
}

#[derive(Clone)]
pub struct DialContext {
    pub upstream_dns: SocketAddr,
    pub family: String,
    pub pinned_sha256: Option<String>,
    pub skip_verify: bool,
    pub relay: Option<Arc<dyn Outbound>>,
}

impl DialContext {
    pub async fn dial_server(&self, host: &str, port: u16) -> io::Result<BoxStream> {
        if let Some(ref relay) = self.relay {
            let target = TargetAddr::Domain(host.to_string(), port);
            return relay.dial_tcp(&target).await;
        }
        let (stream, _) =
            dial_tcp_resolved(host, port, self.upstream_dns, &self.family, true).await?;
        Ok(Box::new(stream))
    }
}

pub fn build_outbound(node: Node, ctx: DialContext) -> Result<Arc<dyn Outbound>, String> {
    if node.kind != "vless" {
        vless::validate(&node)?;
    }
    match node.kind.as_str() {
        "direct" => Ok(Arc::new(socks_http::DirectOutbound::new(ctx.upstream_dns))),
        "reject" => Ok(Arc::new(socks_http::RejectOutbound::new(false))),
        "reject-drop" => Ok(Arc::new(socks_http::RejectOutbound::new(true))),
        "socks5" => Ok(Arc::new(socks_http::Socks5Outbound::new(node, ctx))),
        "http" => Ok(Arc::new(socks_http::HttpOutbound::new(node, ctx))),
        "ss" => Ok(Arc::new(shadowsocks::ShadowsocksOutbound::new(node, ctx)?)),
        "trojan" => Ok(Arc::new(trojan::TrojanOutbound::new(node, ctx))),
        "vmess" => Ok(Arc::new(vmess::VmessOutbound::new(node, ctx)?)),
        #[cfg(feature = "wireguard")]
        "wireguard" => Ok(Arc::new(wireguard::WireGuard::new(node, ctx)?)),
        #[cfg(not(feature = "wireguard"))]
        "wireguard" => Err("FeatureDisabled: wireguard".into()),
        "vless" => Ok(Arc::new(vless::VlessOutbound::new(node, ctx)?)),
        "anytls" => Ok(Arc::new(anytls::AnyTlsOutbound::new(node, ctx))),
        #[cfg(feature = "quic")]
        "hysteria2" => Ok(Arc::new(quic::Hysteria2Outbound::new(node, ctx))),
        #[cfg(feature = "quic")]
        "tuic" => Ok(Arc::new(quic::TuicOutbound::new(node, ctx)?)),
        other => Err(format!("不支持的协议类型: {other}")),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProbeResult {
    pub millis: u64,
    pub connect_millis: u64,
}

/// Real end-to-end HTTPS 204 / HTTP connectivity probe through an Outbound adapter.
pub async fn probe_outbound(
    outbound: &dyn Outbound,
    test_url: &str,
) -> Result<ProbeResult, String> {
    let parsed = url::Url::parse(test_url)
        .unwrap_or_else(|_| url::Url::parse("https://www.gstatic.com/generate_204").unwrap());
    let host = parsed.host_str().unwrap_or("www.gstatic.com").to_string();
    let is_https = parsed.scheme() == "https";
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let path = if let Some(q) = parsed.query() {
        format!("{}?{}", parsed.path(), q)
    } else {
        parsed.path().to_string()
    };

    let target = TargetAddr::Domain(host.clone(), port);
    let started = Instant::now();
    let stream = tokio::time::timeout(Duration::from_secs(8), outbound.dial_tcp(&target))
        .await
        .map_err(|_| "连接节点超时".to_string())?
        .map_err(|e| format!("连接节点失败 · {}", friendly_err(&e)))?;
    let connect_millis = started.elapsed().as_millis() as u64;

    let mut io_stream = if is_https {
        tokio::time::timeout(
            Duration::from_secs(6),
            crate::transport::wrap_tls(stream, &host, &["http/1.1".to_string()], None, false),
        )
        .await
        .map_err(|_| format!("经节点访问 {host} TLS 握手超时"))?
        .map_err(|e| format!("经节点访问 {host} · {}", friendly_err(&e)))?
    } else {
        stream
    };

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RillRoute/1.0\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(5), io_stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "发送测速请求超时".to_string())?
        .map_err(|_| "发送测速请求失败".to_string())?;
    let _ = io_stream.flush().await;

    // Status lines can arrive in several TCP segments. A fast HTTP error
    // must not win an automatic latency test.
    let mut response = BufReader::with_capacity(256, io_stream.take(512));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(6), response.read_line(&mut line))
        .await
        .map_err(|_| "等待测试响应超时".to_string())?
        .map_err(|_| "读取测试响应失败".to_string())?;
    let mut parts = line.split_ascii_whitespace();
    let valid_http = matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2"));
    let code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !valid_http
        || !line.ends_with('\n')
        || !(200..400).contains(&code)
        || (test_url.contains("generate_204") && !matches!(code, 200 | 204))
    {
        return Err("测试站点未返回预期状态码".into());
    }
    Ok(ProbeResult {
        millis: started.elapsed().as_millis().max(1) as u64,
        connect_millis,
    })
}

pub fn friendly_err(e: &io::Error) -> String {
    let s = e.to_string();
    if s.contains("certificate fingerprints do not match") {
        "证书 SHA-256 指纹不匹配，请核实服务端是否换证".into()
    } else if s.contains("UnknownIssuer") || s.contains("unknown authority") {
        "TLS 证书不受信任（自签名证书请绑定 SHA-256 指纹）".into()
    } else if s.contains("NotValidForName") {
        "TLS 证书与域名不匹配".into()
    } else if s.contains("Expired") {
        "TLS 证书已过期，请核对路由器时间".into()
    } else if e.kind() == io::ErrorKind::TimedOut {
        "连接超时".into()
    } else if e.kind() == io::ErrorKind::ConnectionRefused {
        "目标拒绝连接".into()
    } else {
        s.chars().take(120).collect()
    }
}

async fn read_addr<R: tokio::io::AsyncRead + Unpin>(r: &mut R, atyp: u8) -> io::Result<TargetAddr> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "地址类型错误");
    Ok(match atyp {
        1 => {
            let mut v = [0; 4];
            r.read_exact(&mut v).await?;
            TargetAddr::Ip(SocketAddr::new(v.into(), r.read_u16().await?))
        }
        4 => {
            let mut v = [0; 16];
            r.read_exact(&mut v).await?;
            TargetAddr::Ip(SocketAddr::new(v.into(), r.read_u16().await?))
        }
        3 => {
            let mut v = vec![0; r.read_u8().await? as usize];
            r.read_exact(&mut v).await?;
            TargetAddr::Domain(
                String::from_utf8(v).map_err(|_| invalid())?,
                r.read_u16().await?,
            )
        }
        _ => return Err(invalid()),
    })
}
#[cfg(feature = "udp")]
impl DialContext {
    pub fn has_udp_path(&self) -> bool {
        self.relay.as_ref().is_none_or(|r| r.supports_udp())
    }
    pub fn check_udp(&self, node: &Node) -> io::Result<()> {
        if !node.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "节点 udp 未启用",
            ));
        }
        if !self.has_udp_path() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "dialer-proxy 缺少 UDP 支持",
            ));
        }
        Ok(())
    }
    async fn udp_path(&self, target: &TargetAddr) -> io::Result<Box<dyn crate::udp::UdpSession>> {
        if let Some(relay) = &self.relay {
            return relay.dial_udp(target).await;
        }
        let a = crate::udp::resolve(target, self.upstream_dns).await?;
        if !crate::netutil::is_public_ip(a.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "非公网 UDP 中继",
            ));
        }
        Ok(Box::new(crate::udp::socket(a).await?))
    }
}

#[cfg(feature = "udp")]
enum Framing {
    Trojan(TargetAddr),
    Vless,
    Vmess,
}
#[cfg(feature = "udp")]
struct DatagramStream {
    read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    framing: Framing,
}
#[cfg(feature = "udp")]
fn framed(stream: BoxStream, framing: Framing) -> Box<dyn crate::udp::UdpSession> {
    let (r, w) = tokio::io::split(stream);
    Box::new(DatagramStream {
        read: r.into(),
        write: w.into(),
        framing,
    })
}
#[cfg(feature = "udp")]
impl crate::udp::UdpSession for DatagramStream {
    fn send<'a>(&'a self, data: &'a [u8]) -> crate::udp::Io<'a, ()> {
        Box::pin(async move {
            let mut w = self.write.lock().await;
            let len = u16::try_from(data.len()).map_err(|_| crate::udp::invalid())?;
            match &self.framing {
                Framing::Trojan(target) => {
                    w.write_all(&target.to_socks5_bytes()).await?;
                    w.write_u16(len).await?;
                    w.write_all(b"\r\n").await?;
                }
                Framing::Vless => w.write_u16(len).await?,
                Framing::Vmess if data.is_empty() || data.len() > 65519 => {
                    return Err(crate::udp::invalid())
                }
                Framing::Vmess => {}
            }
            w.write_all(data).await?;
            w.flush().await
        })
    }
    fn recv(&self) -> crate::udp::Io<'_, Vec<u8>> {
        Box::pin(async move {
            let mut r = self.read.lock().await;
            if let Framing::Trojan(target) = &self.framing {
                let typ = r.read_u8().await?;
                let from = read_addr(&mut *r, typ).await?;
                if from.port() != target.port() {
                    return Err(crate::udp::invalid());
                }
            }
            // VMess supplies an internal length prefix after authenticating each chunk.
            let n = r.read_u16().await?;
            if matches!(self.framing, Framing::Trojan(_)) && r.read_u16().await? != 0x0d0a {
                return Err(crate::udp::invalid());
            }
            let mut output = vec![0; n as usize];
            r.read_exact(&mut output).await?;
            Ok(output)
        })
    }
}
