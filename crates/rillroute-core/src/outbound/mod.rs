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
use crate::netutil::{connect_ips, TargetAddr};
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
    /// Resolve once, then dial only validated IPs. Do not pass the hostname
    /// to a proxy for a second (potentially different) destination lookup.
    /// DIRECT overrides this to retain its configured upstream DNS.
    fn dial_tcp_public<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(dial_public_resolved(self, target, None))
    }
}

async fn dial_public_resolved<T: Outbound + ?Sized>(
    outbound: &T,
    target: &TargetAddr,
    dns: Option<SocketAddr>,
) -> io::Result<BoxStream> {
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "public destination required",
        )
    };
    let addresses: Vec<SocketAddr> = if let Some(ip) = target.ip() {
        vec![SocketAddr::new(ip, target.port())]
    } else if let TargetAddr::Domain(h, p) = target {
        if let Some(upstream) = dns {
            crate::netutil::resolve_host_ips(h, upstream, "ipv4_first")
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *p))
                .collect()
        } else {
            tokio::net::lookup_host((h.as_str(), *p)).await?.collect()
        }
    } else {
        return Err(denied());
    };
    let mut last = denied();
    for addr in addresses
        .into_iter()
        .filter(|addr| crate::netutil::is_public_ip(addr.ip()))
    {
        match outbound.dial_tcp(&TargetAddr::Ip(addr)).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[derive(Clone)]
pub struct DialContext {
    pub nameserver_policy: Arc<crate::config::NameServerPolicy>,
    pub upstream_dns: SocketAddr,
    pub family: String,
    pub pinned_sha256: Option<String>,
    pub skip_verify: bool,
    pub relay: Option<Arc<dyn Outbound>>,
}

impl DialContext {
    async fn resolve_server(&self, host: &str) -> io::Result<Vec<std::net::IpAddr>> {
        crate::upstream::resolve_node(
            host,
            self.upstream_dns,
            &self.family,
            &self.nameserver_policy,
        )
        .await
    }

    async fn endpoint(&self, host: &str, port: u16) -> io::Result<TargetAddr> {
        if self.relay.is_some()
            && self.nameserver_policy.is_empty()
            && host.parse::<std::net::IpAddr>().is_ok()
        {
            return Ok(TargetAddr::Domain(host.into(), port));
        }
        let ip = self
            .resolve_server(host)
            .await?
            .into_iter()
            .find(|ip| crate::netutil::is_public_ip(*ip))
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "非公网节点地址"))?;
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    }

    pub async fn dial_server(&self, host: &str, port: u16) -> io::Result<BoxStream> {
        if let Some(relay) = &self.relay {
            return relay.dial_tcp(&self.endpoint(host, port).await?).await;
        }
        let (stream, _) = connect_ips(self.resolve_server(host).await?, port, true).await?;
        Ok(Box::new(stream))
    }
}

pub fn build_outbound(node: Node, ctx: DialContext) -> Result<Arc<dyn Outbound>, String> {
    if matches!(node.network.as_deref(), Some("ws" | "httpupgrade")) {
        crate::transport::ws_options(&node).map_err(|e| e.to_string())?;
    }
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
        "hysteria2" => Ok(Arc::new(quic::Hysteria2Outbound::new(node, ctx)?)),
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
    probe_with_dns(outbound, test_url, None).await
}
pub(crate) async fn probe_with_dns(
    outbound: &dyn Outbound,
    test_url: &str,
    dns: Option<SocketAddr>,
) -> Result<ProbeResult, String> {
    let parsed = url::Url::parse(test_url).map_err(|_| "invalid probe URL")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("expected an HTTP(S) probe URL without credentials".into());
    }
    let host = match parsed.host().ok_or("probe host required")? {
        url::Host::Domain(h) if !h.is_empty() => h.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
        _ => return Err("probe host required".into()),
    };
    let authority = &parsed[url::Position::BeforeHost..url::Position::AfterPort];
    let is_https = parsed.scheme() == "https";
    let port = parsed
        .port_or_known_default()
        .ok_or("probe port required")?;
    let path = if let Some(q) = parsed.query() {
        format!("{}?{}", parsed.path(), q)
    } else {
        parsed.path().to_string()
    };

    let target = TargetAddr::Domain(host.clone(), port);
    let started = Instant::now();
    let dial = async {
        if outbound.kind() == "direct" {
            outbound.dial_tcp_public(&target).await
        } else {
            dial_public_resolved(outbound, &target, dns).await
        }
    };
    let stream = tokio::time::timeout(Duration::from_secs(8), dial)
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
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: RillRoute/1.0\r\nConnection: close\r\n\r\n"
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
        let resolved = match target {
            TargetAddr::Domain(host, port) => self.endpoint(host, *port).await?,
            _ => target.clone(),
        };
        if let Some(relay) = &self.relay {
            return relay.dial_udp(&resolved).await;
        }
        let TargetAddr::Ip(a) = resolved else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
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

#[cfg(test)]
mod probe_policy_tests {
    use super::*;
    struct NoNetwork;
    impl Outbound for NoNetwork {
        fn name(&self) -> &str {
            "fixture"
        }
        fn kind(&self) -> &str {
            "fixture"
        }
        fn dial_tcp<'a>(&'a self, _target: &'a TargetAddr) -> DialFuture<'a> {
            panic!("denied probes must not dial an outbound")
        }
    }
    #[tokio::test]
    async fn public_probe_uses_pinned_address_and_original_authority() {
        struct Mock;
        impl Outbound for Mock {
            fn name(&self) -> &str {
                "fixture"
            }
            fn kind(&self) -> &str {
                "fixture"
            }
            fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
                Box::pin(async move {
                    assert_eq!(*target, TargetAddr::Ip("1.1.1.1:8080".parse().unwrap()));
                    let (client, mut fixture) = tokio::io::duplex(512);
                    tokio::spawn(async move {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            head.push(fixture.read_u8().await.unwrap());
                            assert!(head.len() < 512);
                        }
                        assert!(head
                            .starts_with(b"GET /check?q=yes HTTP/1.1\r\nHost: 1.1.1.1:8080\r\n"));
                        fixture
                            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                            .await
                            .unwrap();
                    });
                    Ok(Box::new(client) as BoxStream)
                })
            }
        }
        assert!(probe_outbound(&Mock, "http://1.1.1.1:8080/check?q=yes")
            .await
            .is_ok());
    }
    #[tokio::test]
    async fn unsafe_probe_destinations_fail_before_dial() {
        for target in [
            "file:///path",
            "http://[::1]/",
            "http://127.0.0.1/",
            "http://localhost/",
            "http://[::ffff:127.0.0.1]/",
            "invalid url",
        ] {
            assert!(probe_outbound(&NoNetwork, target).await.is_err());
        }
    }
}
