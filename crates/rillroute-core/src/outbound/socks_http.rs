use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::{dial_tcp_resolved, TargetAddr};
use crate::transport::{wrap_tls, BoxStream};
use base64::Engine;
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct DirectOutbound {
    upstream_dns: SocketAddr,
}

impl DirectOutbound {
    pub fn new(upstream_dns: SocketAddr) -> Self {
        Self { upstream_dns }
    }
}

impl DirectOutbound {
    fn dial_with_policy<'a>(
        &'a self,
        target: &'a TargetAddr,
        require_public: bool,
    ) -> DialFuture<'a> {
        Box::pin(async move {
            match target {
                TargetAddr::Ip(sa) => {
                    if require_public && !crate::netutil::is_public_ip(sa.ip()) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "non-public DIRECT target",
                        ));
                    }
                    let s = tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        crate::netutil::connect_socket(*sa),
                    )
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct timeout"))??;
                    let _ = s.set_nodelay(true);
                    Ok(Box::new(s) as BoxStream)
                }
                TargetAddr::Domain(host, port) => {
                    // dial_tcp_resolved connects only to the numeric address it checked.
                    let (s, _) = dial_tcp_resolved(
                        host,
                        *port,
                        self.upstream_dns,
                        "ipv4_first",
                        require_public,
                    )
                    .await?;
                    Ok(Box::new(s) as BoxStream)
                }
            }
        })
    }
}

impl Outbound for DirectOutbound {
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        true
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, target: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(crate::udp::direct(target, self.upstream_dns))
    }
    fn name(&self) -> &str {
        "DIRECT"
    }
    fn kind(&self) -> &str {
        "direct"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        self.dial_with_policy(target, false)
    }
    fn dial_tcp_public<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        self.dial_with_policy(target, true)
    }
}

pub struct RejectOutbound {
    drop_silent: bool,
}

impl RejectOutbound {
    pub fn new(drop_silent: bool) -> Self {
        Self { drop_silent }
    }
}

impl Outbound for RejectOutbound {
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, _: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                self.name().to_owned(),
            ))
        })
    }

    fn name(&self) -> &str {
        if self.drop_silent {
            "REJECT-DROP"
        } else {
            "REJECT"
        }
    }
    fn kind(&self) -> &str {
        "reject"
    }
    fn dial_tcp<'a>(&'a self, _target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "blocked by REJECT rule",
            ))
        })
    }
}

pub struct Socks5Outbound {
    node: Node,
    ctx: DialContext,
}

impl Socks5Outbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        Self { node, ctx }
    }
}

impl Outbound for Socks5Outbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "socks5"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move { Ok(self.request(1, target).await?.0) })
    }
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        self.node.udp && self.ctx.has_udp_path()
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, target: &'a TargetAddr) -> crate::udp::Dial<'a> {
        Box::pin(async move {
            self.ctx.check_udp(&self.node)?;
            let (stream, mut bound) = self
                .request(3, &TargetAddr::Ip("0.0.0.0:0".parse().unwrap()))
                .await?;
            if bound.ip().is_some_and(|a| a.is_unspecified()) {
                bound = TargetAddr::Domain(self.node.server.clone(), bound.port())
            }
            if bound.port() == 0 {
                return Err(crate::udp::invalid());
            }
            let socket = self.ctx.udp_path(&bound).await?;
            Ok(Box::new(SocksUdp {
                target: target.clone(),
                socket,
                control: tokio::sync::Mutex::new(stream),
            }) as Box<dyn crate::udp::UdpSession>)
        })
    }
}
#[cfg(feature = "udp")]
struct SocksUdp {
    target: TargetAddr,
    socket: Box<dyn crate::udp::UdpSession>,
    control: tokio::sync::Mutex<BoxStream>,
}
#[cfg(feature = "udp")]
impl crate::udp::UdpSession for SocksUdp {
    fn send<'a>(&'a self, data: &'a [u8]) -> crate::udp::Io<'a, ()> {
        Box::pin(async move {
            self.socket
                .send(&crate::udp::socks_frame(&self.target, data))
                .await
        })
    }
    fn recv(&self) -> crate::udp::Io<'_, Vec<u8>> {
        Box::pin(async move {
            let mut ctrl = self.control.lock().await;
            tokio::select! {
            _=ctrl.read_u8()=>Err(io::Error::new(io::ErrorKind::BrokenPipe,"SOCKS5 关联关闭")),
            res=self.socket.recv()=>{let packet=res?;let (from,payload)=crate::udp::unpack(&packet)?;
            if from.port()!=self.target.port()||self.target.ip().is_some_and(|ip|Some(ip)!=from.ip()){return Err(crate::udp::invalid())}
            Ok(payload.to_vec())}
            }
        })
    }
}
impl Socks5Outbound {
    async fn request(&self, cmd: u8, target: &TargetAddr) -> io::Result<(BoxStream, TargetAddr)> {
        let mut stream = self
            .ctx
            .dial_server(&self.node.server, self.node.port)
            .await?;
        if self.node.tls {
            stream = wrap_tls(
                stream,
                self.node.sni_or_server(),
                &self.node.alpn,
                self.ctx.pinned_sha256.as_deref(),
                self.ctx.skip_verify,
            )
            .await?;
        }
        let has_auth = self
            .node
            .username
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if has_auth {
            stream.write_all(&[5, 2, 0, 2]).await?;
        } else {
            stream.write_all(&[5, 1, 0]).await?;
        }
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        if reply[0] != 5 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad socks5 ver"));
        }
        if reply[1] == 2 {
            let u = self.node.username.as_deref().unwrap_or("").as_bytes();
            let p = self.node.password.as_deref().unwrap_or("").as_bytes();
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(1);
            auth.push(u.len().min(255) as u8);
            auth.extend_from_slice(&u[..u.len().min(255)]);
            auth.push(p.len().min(255) as u8);
            auth.extend_from_slice(&p[..p.len().min(255)]);
            stream.write_all(&auth).await?;
            stream.read_exact(&mut reply).await?;
            if reply[1] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "socks5 auth failed",
                ));
            }
        } else if reply[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socks5 no acceptable auth",
            ));
        }
        let mut req = vec![5, cmd, 0];
        req.extend_from_slice(&target.to_socks5_bytes());
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 5 || hdr[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("socks5 connect err {}", hdr[1]),
            ));
        }
        let bound = super::read_addr(&mut stream, hdr[3]).await?;
        Ok((stream, bound))
    }
}
pub struct HttpOutbound {
    node: Node,
    ctx: DialContext,
}

impl HttpOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        Self { node, ctx }
    }
}

fn connect_request(node: &Node, target: &TargetAddr) -> io::Result<String> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT target or header",
        )
    };
    let authority = match target {
        TargetAddr::Domain(host, port) => {
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                SocketAddr::new(ip, *port).to_string()
            } else if crate::netutil::is_valid_hostname(host.strip_suffix('.').unwrap_or(host)) {
                format!("{host}:{port}")
            } else {
                return Err(invalid());
            }
        }
        TargetAddr::Ip(addr) => addr.to_string(),
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(u) = node.username.as_deref().filter(|s| !s.is_empty()) {
        let p = node.password.as_deref().unwrap_or("");
        let cred = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    for (k, v) in &node.headers {
        http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| invalid())?;
        http::HeaderValue::from_str(v).map_err(|_| invalid())?;
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    Ok(req)
}

fn connect_succeeded(line: &str) -> bool {
    let mut fields = line.split_ascii_whitespace();
    matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) && fields.next() == Some("200")
}

impl Outbound for HttpOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "http"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let req = connect_request(&self.node, target)?;
            let mut stream = self
                .ctx
                .dial_server(&self.node.server, self.node.port)
                .await?;
            if self.node.tls {
                stream = wrap_tls(
                    stream,
                    self.node.sni_or_server(),
                    &self.node.alpn,
                    self.ctx.pinned_sha256.as_deref(),
                    self.ctx.skip_verify,
                )
                .await?;
            }
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let mut resp = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            loop {
                stream.read_exact(&mut b).await?;
                resp.push(b[0]);
                if resp.ends_with(b"\r\n\r\n") {
                    break;
                }
                if resp.len() > 8192 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "http proxy header too large",
                    ));
                }
            }
            let line = std::str::from_utf8(&resp)
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            if !connect_succeeded(line) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("http connect rejected: {line}"),
                ));
            }
            Ok(stream)
        })
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    fn ctx() -> DialContext {
        DialContext {
            nameserver_policy: Default::default(),
            upstream_dns: "127.0.0.1:1".parse().unwrap(),
            family: "ipv4_only".into(),
            pinned_sha256: None,
            skip_verify: false,
            relay: None,
        }
    }

    #[tokio::test]
    async fn http_connect_checks_target_and_headers_before_dial() {
        let n = Node {
            server: "127.0.0.1".into(),
            port: 1,
            ..Node::default()
        };
        let invalid = TargetAddr::Domain("example.org\n".into(), 443);
        assert_eq!(
            HttpOutbound::new(n.clone(), ctx())
                .dial_tcp(&invalid)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let good = TargetAddr::Domain("example.org".into(), 443);
        assert!(connect_request(&n, &good)
            .unwrap()
            .starts_with("CONNECT example.org:443 HTTP/1.1\r\n"));
        for (k, v) in [("Bad\rKey", "ok"), ("Test", "bad\nvalue")] {
            let mut n = n.clone();
            n.headers.insert(k.into(), v.into());
            assert_eq!(
                HttpOutbound::new(n, ctx())
                    .dial_tcp(&good)
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(connect_succeeded("HTTP/1.1 200 OK"));
        assert!(connect_succeeded("HTTP/1.0 200"));
        assert!(!connect_succeeded("HTTP/1.1 500 status 200"));
        assert!(!connect_succeeded("HTTP/1.1 2000"));
    }

    #[tokio::test]
    async fn public_direct_policy_applies_to_numeric_and_resolved_destinations() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct = DirectOutbound::new(upstream.local_addr().unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let private = TargetAddr::Ip(listener.local_addr().unwrap());
        assert_eq!(
            direct.dial_tcp_public(&private).await.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(direct.dial_tcp(&private).await.is_ok());

        let domain = TargetAddr::Domain("fixture.invalid".into(), private.port());
        let responder = async {
            for _ in 0..2 {
                let mut buf = [0; 512];
                let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
                let mut answer = buf[..len].to_vec();
                answer[2] = 0x81;
                if answer[len - 3] == 1 {
                    answer[7] = 1;
                    answer.extend_from_slice(
                        b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\x7f\x00\x00\x01",
                    );
                }
                upstream.send_to(&answer, peer).await.unwrap();
            }
        };
        let (result, ()) = tokio::join!(direct.dial_tcp_public(&domain), responder);
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
