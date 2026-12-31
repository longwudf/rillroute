use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Domain(String, u16),
    Ip(SocketAddr),
}

impl TargetAddr {
    pub fn host_string(&self) -> String {
        match self {
            TargetAddr::Domain(h, _) => h.clone(),
            TargetAddr::Ip(sa) => sa.ip().to_string(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Domain(_, p) => *p,
            TargetAddr::Ip(sa) => sa.port(),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            TargetAddr::Ip(sa) => Some(sa.ip()),
            TargetAddr::Domain(h, _) => h.parse().ok(),
        }
    }

    pub fn to_socks5_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                buf.push(1);
                buf.extend_from_slice(&v4.ip().octets());
                buf.extend_from_slice(&v4.port().to_be_bytes());
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                buf.push(4);
                buf.extend_from_slice(&v6.ip().octets());
                buf.extend_from_slice(&v6.port().to_be_bytes());
            }
            TargetAddr::Domain(host, port) => {
                let b = host.as_bytes();
                let len = b.len().min(255);
                buf.push(3);
                buf.push(len as u8);
                buf.extend_from_slice(&b[..len]);
                buf.extend_from_slice(&port.to_be_bytes());
            }
        }
        buf
    }

    pub fn parse_host_port(s: &str, default_port: u16) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Some(TargetAddr::Ip(sa));
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Some(TargetAddr::Ip(SocketAddr::new(ip, port)));
            }
            return None;
        }
        if let Some((host, p)) = s.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return Some(TargetAddr::Ip(SocketAddr::new(ip, port)));
                }
                return Some(TargetAddr::Domain(
                    host.trim_end_matches('.').to_ascii_lowercase(),
                    port,
                ));
            }
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Some(TargetAddr::Ip(SocketAddr::new(ip, default_port)));
        }
        Some(TargetAddr::Domain(
            s.trim_end_matches('.').to_ascii_lowercase(),
            default_port,
        ))
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Domain(h, p) => write!(f, "{h}:{p}"),
            TargetAddr::Ip(sa) => write!(f, "{sa}"),
        }
    }
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Fake-IP / benchmark 198.18.0.0/15
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 240
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // Only global unicast 2000::/3, excluding doc/6to4/benchmark
            if (seg[0] & 0xe000) != 0x2000 {
                return false;
            }
            if seg[0] == 0x2001 && (seg[1] == 0x0db8 || seg[1] < 0x0200) {
                return false;
            }
            if seg[0] == 0x2002 || seg[0] == 0x3fff {
                return false;
            }
            true
        }
    }
}

pub fn is_valid_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    for part in s.split('.') {
        if part.is_empty() || part.len() > 63 || part.starts_with('-') || part.ends_with('-') {
            return false;
        }
        if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

pub fn normalize_mac(s: &str) -> Option<String> {
    let clean = s.trim().to_ascii_lowercase().replace('-', ":");
    let parts: Vec<&str> = clean.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        bytes[i] = u8::from_str_radix(p, 16).ok()?;
    }
    if bytes == [0; 6] || (bytes[0] & 1) != 0 {
        return None;
    }
    Some(clean)
}

#[cfg(all(target_os = "linux", any(feature = "redirect", feature = "tproxy")))]
mod original {
    use super::*;
    use std::{mem::size_of, os::fd::AsRawFd};
    fn parse(raw: &libc::sockaddr_storage, len: usize, v6: bool) -> io::Result<SocketAddr> {
        let family = raw.ss_family as i32;
        let max = size_of::<libc::sockaddr_storage>();
        // SAFETY: storage is initialized, aligned for both layouts, and the
        // family and returned byte count are checked before each cast.
        // Linux netfilter SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST leave *optlen
        // unchanged when the caller passes a larger buffer (e.g. sockaddr_storage).
        if v6 && family == libc::AF_INET6 && (size_of::<libc::sockaddr_in6>()..=max).contains(&len)
        {
            let a = unsafe { &*std::ptr::from_ref(raw).cast::<libc::sockaddr_in6>() };
            let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
            let port = u16::from_be(a.sin6_port);
            return Ok(match ip.to_ipv4_mapped() {
                Some(v) => SocketAddr::new(v.into(), port),
                None => std::net::SocketAddrV6::new(
                    ip,
                    port,
                    u32::from_be(a.sin6_flowinfo),
                    a.sin6_scope_id,
                )
                .into(),
            });
        }
        if !v6 && family == libc::AF_INET && (size_of::<libc::sockaddr_in>()..=max).contains(&len) {
            let a = unsafe { &*std::ptr::from_ref(raw).cast::<libc::sockaddr_in>() };
            return Ok(SocketAddr::new(
                Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()).into(),
                u16::from_be(a.sin_port),
            ));
        }
        Err(io::ErrorKind::InvalidData.into())
    }
    pub fn get_original_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
        let v6 = stream.local_addr()?.ip().to_canonical().is_ipv6();
        let level = if v6 {
            libc::IPPROTO_IPV6
        } else {
            libc::IPPROTO_IP
        };
        let mut len = if v6 {
            size_of::<libc::sockaddr_in6>()
        } else {
            size_of::<libc::sockaddr_in>()
        } as libc::socklen_t;
        // SAFETY: zero initializes plain storage. The borrowed fd stays open,
        // and getsockopt receives the exact capacity of the target sockaddr layout.
        let mut raw: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                level,
                80,
                std::ptr::from_mut(&mut raw).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        parse(&raw, len as usize, v6)
    }
    #[test]
    fn address_layout() {
        assert_eq!(size_of::<libc::sockaddr_in>(), 16);
        assert_eq!(size_of::<libc::sockaddr_in6>(), 28);
        let storage_len = size_of::<libc::sockaddr_storage>();
        // SAFETY: zeroed storage is valid and large enough for an aligned sockaddr_in6.
        let mut raw: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        for ip in ["2001:db8::7", "::ffff:192.0.2.8"] {
            let a = unsafe { &mut *std::ptr::from_mut(&mut raw).cast::<libc::sockaddr_in6>() };
            a.sin6_family = libc::AF_INET6 as _;
            a.sin6_port = 443u16.to_be();
            a.sin6_addr.s6_addr = ip.parse::<Ipv6Addr>().unwrap().octets();
            let expected = SocketAddr::new(ip.parse::<IpAddr>().unwrap().to_canonical(), 443);
            assert_eq!(parse(&raw, 28, true).unwrap(), expected);
            assert_eq!(parse(&raw, storage_len, true).unwrap(), expected);
            assert!(parse(&raw, 16, true).is_err());
            assert!(parse(&raw, 16, false).is_err());
        }
        // SAFETY: zeroed storage is valid and large enough for an aligned sockaddr_in.
        let mut raw4: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let a4 = unsafe { &mut *std::ptr::from_mut(&mut raw4).cast::<libc::sockaddr_in>() };
        a4.sin_family = libc::AF_INET as _;
        a4.sin_port = 443u16.to_be();
        a4.sin_addr.s_addr = u32::from_ne_bytes([198, 18, 0, 1]);
        let expected4: SocketAddr = "198.18.0.1:443".parse().unwrap();
        assert_eq!(parse(&raw4, 16, false).unwrap(), expected4);
        assert_eq!(parse(&raw4, storage_len, false).unwrap(), expected4);
        assert!(parse(&raw4, 15, false).is_err());
        assert!(parse(&raw4, storage_len + 1, false).is_err());
    }
}
#[cfg(all(target_os = "linux", any(feature = "redirect", feature = "tproxy")))]
pub use original::get_original_dst;

#[cfg(feature = "yaml")]
pub(crate) fn dot_addr(s: &str) -> Option<(&str, u16)> {
    let (host, port) = dns_address(s.strip_prefix("tls://")?, 853)?;
    (!host.parse::<IpAddr>().is_ok_and(|ip| !is_public_ip(ip))).then_some((host, port))
}
pub(crate) fn dns_address(raw: &str, default: u16) -> Option<(&str, u16)> {
    if raw.contains(['/', '?', '#', '@']) || raw.ends_with(':') {
        return None;
    }
    let (host, port) = if let Some(v) = raw.strip_prefix('[') {
        let (ip, tail) = v.split_once(']')?;
        ip.parse::<Ipv6Addr>().ok()?;
        (
            ip,
            if tail.is_empty() {
                default
            } else {
                tail.strip_prefix(':')?.parse().ok()?
            },
        )
    } else if raw.parse::<Ipv6Addr>().is_ok() {
        (raw, default)
    } else if let Some((h, p)) = raw.split_once(':') {
        (h, p.parse().ok()?)
    } else {
        (raw, default)
    };
    if port == 0 || host.is_empty() || rustls::pki_types::ServerName::try_from(host).is_err() {
        return None;
    }
    Some((host, port))
}

pub async fn resolve_host_ips(
    host: &str,
    upstream_dns: SocketAddr,
    family: &str,
) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let want_v4 = family != "ipv6_only";
    let want_v6 = family != "ipv4_only";
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();

    if want_v4 {
        if let Ok(ips) = dns_query_simple(upstream_dns, host, 1).await {
            v4s.extend(ips);
        }
    }
    if want_v6 {
        if let Ok(ips) = dns_query_simple(upstream_dns, host, 28).await {
            v6s.extend(ips);
        }
    }

    // Final fallback to system resolver
    if v4s.is_empty() && v6s.is_empty() {
        if let Ok(addrs) = tokio::net::lookup_host((host, 443)).await {
            for sa in addrs {
                match sa.ip() {
                    IpAddr::V4(a) if want_v4 => v4s.push(IpAddr::V4(a)),
                    IpAddr::V6(a) if want_v6 => v6s.push(IpAddr::V6(a)),
                    _ => {}
                }
            }
        }
    }

    let mut out = Vec::new();
    if family == "ipv6_first" {
        out.extend(v6s);
        out.extend(v4s);
    } else {
        out.extend(v4s);
        out.extend(v6s);
    }
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS resolve failed for {host}"),
        ));
    }
    Ok(out)
}

/// Minimal pure-Rust UDP DNS A/AAAA query helper (zero extra dependencies).
pub async fn dns_query_simple(
    server: SocketAddr,
    host: &str,
    qtype: u16,
) -> io::Result<Vec<IpAddr>> {
    let (txid, pkt) = dns_request(host, qtype)?;
    let bind_addr: SocketAddr = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
    mark(&sock)?;
    sock.send_to(&pkt, server).await?;
    let mut resp = [0u8; 1500];
    let n = recv_dns_udp(&sock, server, txid, &mut resp).await?;
    dns_response(txid, &resp[..n])
}

/// Discard unrelated packets without restarting the query's single deadline.
pub(crate) async fn recv_dns_udp(
    sock: &tokio::net::UdpSocket,
    server: SocketAddr,
    txid: u16,
    buf: &mut [u8],
) -> io::Result<usize> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (n, peer) = sock.recv_from(buf).await?;
            if peer == server && n >= 12 && buf[..2] == txid.to_be_bytes() && buf[2] & 0x80 != 0 {
                return Ok(n);
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns udp timeout"))?
}
pub(crate) fn dns_request(host: &str, qtype: u16) -> io::Result<(u16, Vec<u8>)> {
    let mut pkt = Vec::with_capacity(64);
    let txid: u16 = rand::random();
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad hostname"));
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());

    Ok((txid, pkt))
}
pub(crate) fn dns_response(txid: u16, buf: &[u8]) -> io::Result<Vec<IpAddr>> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != txid {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad dns header"));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 4 > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated q"));
        }
        pos += 4;
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            )));
        } else if rtype == 28 && rdlen == 16 {
            let mut b16 = [0u8; 16];
            b16.copy_from_slice(&buf[pos..pos + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(b16)));
        }
        pos += rdlen;
    }
    Ok(ips)
}

pub fn skip_dns_name(buf: &[u8], mut pos: usize) -> io::Result<usize> {
    let mut hops = 0;
    loop {
        if pos >= buf.len() || hops > 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad dns name"));
        }
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 2 > buf.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad dns ptr"));
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
        hops += 1;
    }
}

pub async fn dial_tcp_resolved(
    host: &str,
    port: u16,
    upstream_dns: SocketAddr,
    family: &str,
    require_public: bool,
) -> io::Result<(TcpStream, SocketAddr)> {
    let ips = resolve_host_ips(host, upstream_dns, family).await?;
    connect_ips(ips, port, require_public).await
}
pub(crate) async fn connect_ips(
    ips: Vec<IpAddr>,
    port: u16,
    require_public: bool,
) -> io::Result<(TcpStream, SocketAddr)> {
    let mut last_err = io::Error::new(io::ErrorKind::PermissionDenied, "没有可用的公网 IP 地址");
    for ip in ips {
        if require_public && !is_public_ip(ip) {
            continue;
        }
        let sa = SocketAddr::new(ip, port);
        match tokio::time::timeout(Duration::from_secs(6), connect_socket(sa)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, sa));
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"),
        }
    }
    Err(last_err)
}

/// Stream wrapper that replays initial sniffed bytes before reading from inner stream.
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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

/// Peek the initial payload on a TCP connection to sniff TLS SNI or HTTP Host header.
pub async fn sniff_client_hello(
    stream: &mut (impl AsyncRead + Unpin),
    sniff_tls: bool,
    sniff_http: bool,
) -> (Vec<u8>, Option<String>) {
    let mut buf = vec![0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return (Vec::new(), None),
    };
    buf.truncate(n);
    let domain = if sniff_tls && buf.len() >= 5 && buf[0] == 0x16 {
        extract_tls_sni(&buf)
    } else if sniff_http {
        extract_http_host(&buf)
    } else {
        None
    };
    (buf, domain)
}

pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + record_len).min(data.len());
    let hs = &data[5..end];
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // type(1)+len(3)+ver(2)+random(32)
    if pos >= hs.len() {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let mut ep = pos + 2;
            let e_end = pos + elen;
            while ep + 3 <= e_end {
                let ntype = hs[ep];
                let nlen = u16::from_be_bytes([hs[ep + 1], hs[ep + 2]]) as usize;
                ep += 3;
                if ep + nlen > e_end {
                    break;
                }
                if ntype == 0x00 {
                    let s = std::str::from_utf8(&hs[ep..ep + nlen]).ok()?;
                    let clean = s.trim().trim_end_matches('.').to_ascii_lowercase();
                    if is_valid_hostname(&clean) && clean.contains('.') {
                        return Some(clean);
                    }
                }
                ep += nlen;
            }
        }
        pos += elen;
    }
    None
}

pub fn extract_http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let first_line = text.lines().next()?;
    let ok_method = [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ",
    ]
    .iter()
    .any(|m| first_line.starts_with(m));
    if !ok_method {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host_raw = v.trim();
                let host = host_raw.split(':').next().unwrap_or(host_raw).trim();
                let clean = host.trim_end_matches('.').to_ascii_lowercase();
                if is_valid_hostname(&clean) && clean.contains('.') {
                    return Some(clean);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn mark(socket: &impl std::os::fd::AsFd) -> io::Result<()> {
    if let Ok(Some(value)) = crate::tls::ROOTS.try_with(|ctx| ctx.1) {
        socket2::SockRef::from(socket).set_mark(value)?;
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn mark<T>(_: &T) -> io::Result<()> {
    Ok(())
}

pub(crate) async fn connect_socket(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    mark(&socket)?;
    socket.connect(addr).await
}
