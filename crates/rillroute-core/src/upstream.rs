//! Shared DNS transports. Bootstrap never consults the node policy or OS resolver.
use crate::{
    atomic::AtomicU64,
    netutil::{self, recv_dns_udp},
    transport::wrap_tls,
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::Ordering,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

pub(crate) struct Resolver<'a> {
    pub bootstrap: SocketAddr,
    pub retries: Option<&'a AtomicU64>,
    pub node: bool,
}
impl Resolver<'_> {
    async fn addresses(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        for ty in [1, 28] {
            if let Ok(ips) = netutil::dns_query_simple(self.bootstrap, host, ty).await {
                if !ips.is_empty() {
                    return Ok(ips);
                }
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }
    async fn connect(&self, host: &str, port: u16) -> io::Result<(TcpStream, SocketAddr)> {
        netutil::connect_ips(self.addresses(host).await?, port, !self.node).await
    }
    pub async fn query(&self, spec: &str, req: &[u8]) -> io::Result<Vec<u8>> {
        tokio::time::timeout(Duration::from_secs(8), self.exchange(spec.trim(), req)).await?
    }
    async fn exchange(&self, s: &str, req: &[u8]) -> io::Result<Vec<u8>> {
        if s.starts_with("https://") {
            return self.forward_doh(s, req).await;
        }
        let tls = s.starts_with("tls://");
        let raw = s
            .strip_prefix("tls://")
            .or_else(|| s.strip_prefix("tcp://"))
            .or_else(|| s.strip_prefix("udp://"))
            .unwrap_or(s);
        let (host, port) = netutil::dns_address(raw, if tls { 853 } else { 53 })
            .ok_or(io::ErrorKind::InvalidInput)?;
        if tls {
            let (tcp, _) = self.connect(host, port).await?;
            return dot_exchange(tcp, host, req).await;
        }
        let ip = self
            .addresses(host)
            .await?
            .into_iter()
            .next()
            .ok_or(io::ErrorKind::NotFound)?;
        let server = SocketAddr::new(ip, port);
        if s.starts_with("tcp://") {
            forward_tcp_dns(server, req).await
        } else {
            self.forward_udp_tcp(server, req).await
        }
    }
    async fn forward_doh(&self, url_str: &str, req: &[u8]) -> io::Result<Vec<u8>> {
        let u = url::Url::parse(url_str)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad doh url"))?;
        let host = u
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no doh host"))?;
        let port = u.port().unwrap_or(443);
        let path = &u[url::Position::BeforePath..url::Position::AfterQuery];
        let (tcp, _) = self.connect(host.trim_matches(['[', ']']), port).await?;
        let mut tls = wrap_tls(
            Box::new(tcp),
            host.trim_matches(['[', ']']),
            &["http/1.1".to_string()],
            None,
            false,
        )
        .await?;
        let authority = &u[url::Position::BeforeHost..url::Position::AfterPort];
        let http_req = format!(
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            req.len()
        );
        tls.write_all(http_req.as_bytes()).await?;
        tls.write_all(req).await?;
        tls.flush().await?;

        read_doh_response(tls).await
    }

    pub(crate) async fn forward_udp_tcp(
        &self,
        server: SocketAddr,
        req: &[u8],
    ) -> io::Result<Vec<u8>> {
        let bind = if server.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = UdpSocket::bind(bind).await?;
        crate::netutil::mark(&sock)?;
        sock.send_to(req, server).await?;
        let mut buf = vec![0u8; 4096];
        let id = req.get(..2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing DNS transaction ID")
        })?;
        let n = recv_dns_udp(&sock, server, u16::from_be_bytes([id[0], id[1]]), &mut buf).await?;
        buf.truncate(n);
        // Check TC (truncated) bit; retry over TCP if set
        if buf.len() >= 12 && (buf[2] & 0x02) != 0 {
            if let Some(counter) = self.retries {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            if let Ok(tcp_ans) = forward_tcp_dns(server, req).await {
                return Ok(tcp_ans);
            }
        }
        Ok(buf)
    }
}

pub(crate) async fn read_doh_response(
    reader: impl tokio::io::AsyncRead + Unpin,
) -> io::Result<Vec<u8>> {
    const LIMIT: usize = 64 * 1024;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid DoH response");
    let mut buf = Vec::with_capacity(1024);
    tokio::time::timeout(
        Duration::from_secs(4),
        reader.take((LIMIT + 1) as u64).read_to_end(&mut buf),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "doh timeout"))??;
    if buf.len() > LIMIT {
        return Err(invalid());
    }
    let pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(invalid)?;
    let mut lines = std::str::from_utf8(&buf[..pos])
        .map_err(|_| invalid())?
        .split("\r\n");
    let mut status = lines.next().unwrap_or_default().split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next() != Some("200") {
        return Err(invalid());
    }
    let body = &buf[pos + 4..];
    let mut length = None;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or_else(invalid)?;
        let key = http::HeaderName::from_bytes(key.as_bytes()).map_err(|_| invalid())?;
        if key == http::header::TRANSFER_ENCODING {
            // The wire framing is not a DNS packet; fail closed and let the caller try its fallback.
            return Err(invalid());
        }
        if key == http::header::CONTENT_LENGTH
            && length
                .replace(value.trim().parse::<usize>().map_err(|_| invalid())?)
                .is_some()
        {
            return Err(invalid());
        }
    }
    if body.len() < 12 || length.is_some_and(|n| n != body.len()) {
        return Err(invalid());
    }
    Ok(body.to_vec())
}

pub(crate) async fn forward_tcp_dns(server: SocketAddr, req: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = tokio::time::timeout(
        Duration::from_secs(3),
        crate::netutil::connect_socket(server),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns tcp connect timeout"))??;
    s.write_all(&(req.len() as u16).to_be_bytes()).await?;
    s.write_all(req).await?;
    let mut len_b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut len_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns tcp read timeout"))??;
    let len = u16::from_be_bytes(len_b) as usize;
    if !(12..=16384).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad dns tcp len",
        ));
    }
    let mut ans = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut ans))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns tcp body timeout"))??;
    if req.get(..2) != ans.get(..2) || ans[2] & 0x80 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected DNS TCP reply",
        ));
    }
    Ok(ans)
}

pub(crate) async fn dot_exchange(tcp: TcpStream, host: &str, req: &[u8]) -> io::Result<Vec<u8>> {
    if req.len() < 12 || req.len() > 65535 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut tls = wrap_tls(
        Box::new(tcp),
        host.trim_matches(['[', ']']),
        &[],
        None,
        false,
    )
    .await?;
    tls.write_u16(req.len() as u16).await?;
    tls.write_all(req).await?;
    tls.flush().await?;
    let n = tls.read_u16().await? as usize;
    if n < 12 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut reply = vec![0; n];
    tls.read_exact(&mut reply).await?;
    if reply[..2] != req[..2] || reply[2] & 128 == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(reply)
}

pub(crate) fn policy_for<'a>(
    host: &str,
    policy: &'a crate::config::NameServerPolicy,
) -> Option<&'a Vec<String>> {
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    policy
        .iter()
        .filter(|(p, _)| crate::rules::match_wildcard(p, host))
        .max_by_key(|(p, _)| (!p.contains('*') && !p.starts_with("+."), p.len(), *p))
        .map(|(_, v)| v)
}
pub(crate) async fn resolve_node(
    host: &str,
    bootstrap: SocketAddr,
    family: &str,
    policy: &crate::config::NameServerPolicy,
) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    if let Some(servers) = policy_for(host, policy) {
        let resolver = Resolver {
            bootstrap,
            retries: None,
            node: true,
        };
        let types: &[u16] = match family {
            "ipv6_only" => &[28],
            "ipv4_only" => &[1],
            "ipv6_first" => &[28, 1],
            _ => &[1, 28],
        };
        let lookup = async {
            for spec in servers {
                let mut ips = vec![];
                for &ty in types {
                    let (id, q) = netutil::dns_request(host, ty).ok()?;
                    if let Ok(resp) = resolver.query(spec, &q).await {
                        if resp.len() >= 12
                            && resp[2] & 0x82 == 0x80
                            && resp[3] & 15 == 0
                            && resp.get(12..q.len()) == Some(&q[12..])
                        {
                            if let Ok(ans) = netutil::dns_response(id, &resp) {
                                ips.extend(ans.into_iter().filter(|ip| ip.is_ipv4() == (ty == 1)));
                            }
                        }
                    }
                }
                if !ips.is_empty() {
                    return Some(ips);
                }
            }
            None
        };
        if let Ok(Some(ips)) = tokio::time::timeout(Duration::from_secs(12), lookup).await {
            return Ok(ips);
        }
    }
    tokio::time::timeout(
        Duration::from_secs(8),
        netutil::resolve_host_ips(host, bootstrap, family),
    )
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SubscriptionSource;
    use crate::outbound::DialContext;
    use std::sync::Arc;

    async fn fixture(ip: [u8; 4], count: usize) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        (
            addr,
            tokio::spawn(async move {
                for _ in 0..count {
                    let mut buf = [0; 512];
                    let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                    let mut reply = buf[..n].to_vec();
                    reply[2] |= 128;
                    reply[7] = 1;
                    reply.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]);
                    reply.extend(ip);
                    udp.send_to(&reply, peer).await.unwrap();
                }
            }),
        )
    }

    #[tokio::test]
    async fn source_isolation_provider_and_fallback() {
        let (bootstrap, host) = fixture([1, 1, 1, 1], 2).await;
        let (a, left) = fixture([8, 8, 8, 8], 1).await;
        let (b, right) = fixture([127, 0, 0, 1], 1).await;
        let make = |spec: String| {
            let yaml=format!("dns:\n  nameserver-policy:\n    '+.example': {spec}\nproxy-providers:\n  pool:\n    type: inline\n    payload:\n      - {{name: n, type: socks5, server: node.example, port: 443}}\nproxy-groups:\n  - {{name: g, type: select, use: [pool]}}");
            let p = crate::sub::parse_subscription_content(yaml.as_bytes()).unwrap();
            assert_eq!(p.groups[0].proxies, ["n"]);
            let source = SubscriptionSource {
                nodes: p.nodes,
                nameserver_policy: p.nameserver_policy,
                ..Default::default()
            };
            serde_json::from_slice::<SubscriptionSource>(&serde_json::to_vec(&source).unwrap())
                .unwrap()
        };
        let first = make(format!("['bad://','udp://{a}']"));
        let second = make(b.to_string());
        let resolve = |host: &'static str| {
            resolve_node(host, bootstrap, "ipv4_only", &first.nameserver_policy)
        };
        assert_eq!(
            resolve("node.example").await.unwrap()[0].to_string(),
            "8.8.8.8"
        );
        assert_eq!(
            resolve("miss.test").await.unwrap()[0].to_string(),
            "1.1.1.1"
        );
        let broken = make("'bad://'".into());
        assert_eq!(
            resolve_node(
                "node.example",
                bootstrap,
                "ipv4_only",
                &broken.nameserver_policy
            )
            .await
            .unwrap()[0]
                .to_string(),
            "1.1.1.1"
        );
        let ctx = DialContext {
            nameserver_policy: Arc::new(second.nameserver_policy),
            upstream_dns: bootstrap,
            family: "ipv4_only".into(),
            pinned_sha256: None,
            skip_verify: false,
            relay: None,
        };
        assert_eq!(
            ctx.dial_server("node.example", 443)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        host.await.unwrap();
        left.await.unwrap();
        right.await.unwrap();
    }
}
