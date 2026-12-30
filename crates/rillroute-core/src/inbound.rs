use crate::atomic::AtomicU64;
use crate::config::{Listener, MixedConfig};

use crate::groups::ProxyManager;
use crate::netutil::{is_public_ip, PrefixedStream, TargetAddr};
use crate::outbound::Outbound;
use crate::rules::RuleEngine;
use crate::state::State;
use base64::Engine;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[cfg(all(target_os = "linux", any(feature = "redirect", feature = "tproxy")))]
mod redirect {
    use super::*;
    use crate::netutil::get_original_dst;
    pub async fn run_redirect_server(
        listener: TcpListener,
        state: Arc<State>,
        mut probe: crate::health::Inbox,
        transparent: bool,
    ) -> io::Result<()> {
        loop {
            let (stream, peer) = tokio::select! {
                Some(ack) = probe.recv() => { let _ = ack.send(()); continue; },
                result = listener.accept() => result?,
            };
            let st = state.clone();
            let Ok(permit) = st.slots.clone().try_acquire_owned() else {
                st.telemetry.refused.fetch_add(1, Ordering::Relaxed);
                st.telemetry.failed.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            crate::tls::spawn(async move {
                let _permit = permit;
                let mut stop = st.stop.subscribe();
                if !*stop.borrow() {
                    tokio::select! {_=stop.changed()=>{},_=handle_redirect_conn(stream,peer,st,transparent)=>{}}
                }
            });
        }
    }

    async fn handle_redirect_conn(
        client: TcpStream,
        peer: SocketAddr,
        state: Arc<State>,
        transparent: bool,
    ) -> io::Result<()> {
        let _ = client.set_nodelay(true);
        let orig = if transparent {
            let dst = client.local_addr()?;
            if state
                .current
                .read()
                .unwrap()
                .config
                .listeners
                .iter()
                .any(|(k, a)| {
                    *k == Listener::Tproxy
                        && a.port() == dst.port()
                        && (a.ip().is_unspecified() || *a == dst)
                })
            {
                return Ok(());
            }
            dst
        } else {
            get_original_dst(&client)?
        };
        let peer = match peer {
            SocketAddr::V6(v) if v.ip().to_ipv4_mapped().is_some() => {
                SocketAddr::new(peer.ip().to_canonical(), peer.port())
            }
            _ => peer,
        };
        redirect_to(client, peer, orig, false, state).await
    }
}
#[cfg(all(target_os = "linux", any(feature = "redirect", feature = "tproxy")))]
pub use redirect::run_redirect_server;
/// Mixed LAN Proxy Server (SOCKS5 + HTTP / HTTPS CONNECT on single port, e.g. 7890).
pub async fn run_mixed_server(
    listener: TcpListener,
    kind: Listener,
    state: Arc<State>,
    mut probe: crate::health::Inbox,
) -> io::Result<()> {
    loop {
        let (stream, peer) = tokio::select! {
            Some(ack) = probe.recv() => { let _ = ack.send(()); continue; },
            result = listener.accept() => result?,
        };
        let mixed_cfg = state.current.read().unwrap().config.mixed.clone();
        if !mixed_cfg.enabled || !mixed_peer_allowed(&mixed_cfg, peer.ip()) {
            continue;
        }
        let st = state.clone();
        let Ok(permit) = st.slots.clone().try_acquire_owned() else {
            st.telemetry.refused.fetch_add(1, Ordering::Relaxed);
            st.telemetry.failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        crate::tls::spawn(async move {
            let _permit = permit;
            let mut stop = st.stop.subscribe();
            if !*stop.borrow() {
                tokio::select! {
                    _ = stop.changed() => {},
                    _ = handle_mixed_conn(stream, peer, st, mixed_cfg, kind) => {}
                }
            }
        });
    }
}

fn mixed_peer_allowed(cfg: &MixedConfig, peer: IpAddr) -> bool {
    let ip = peer.to_canonical();
    cfg.allow_lan
        || ip.is_loopback()
        || cfg
            .allowed_client
            .parse::<IpAddr>()
            .is_ok_and(|a| a.to_canonical() == ip)
}

fn verify_mixed_auth(cfg: &MixedConfig, user: &str, pass: &str) -> bool {
    if !cfg.require_auth {
        return true;
    }
    if !cfg.users.is_empty() {
        return cfg
            .users
            .get(user)
            .is_some_and(|hash| *hash == crate::tls::sha256_hex(pass.as_bytes()));
    }
    user == cfg.username && crate::tls::sha256_hex(pass.as_bytes()) == cfg.password_sha256
}

async fn handle_mixed_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    state: Arc<State>,
    mixed_cfg: MixedConfig,
    kind: Listener,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut first = [0u8; 1];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    tokio::time::timeout_at(deadline, client.read_exact(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mixed peek timeout"))??;

    if (first[0] == 5 && kind == Listener::Http) || (first[0] != 5 && kind == Listener::Socks) {
        return Ok(());
    }
    if first[0] == 0x05 {
        handle_socks5(client, peer, state, mixed_cfg, deadline).await
    } else {
        handle_http_proxy(client, first[0], peer, state, mixed_cfg, deadline).await
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    peer: SocketAddr,
    state: Arc<State>,
    cfg: MixedConfig,
    deadline: tokio::time::Instant,
) -> io::Result<()> {
    let udp = cfg!(feature = "udp") && state.current.read().unwrap().config.udp;
    let Some((associate, target)) = socks_handshake(&mut client, &cfg, udp, deadline).await? else {
        return Ok(());
    };
    if associate {
        #[cfg(feature = "udp")]
        return crate::udp::associate(client, peer, state, target.port()).await;
        #[cfg(not(feature = "udp"))]
        return Ok(());
    }

    if let Some(ip) = target.ip() {
        if !is_public_ip(ip) {
            let _ = client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    }

    let route = FlowRoute::mixed(&state, target, peer);
    forward_tcp(client, state, route, Protocol::Socks).await
}

// Bound the entire negotiation, not the established TCP relay or UDP association.
async fn socks_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    cfg: &MixedConfig,
    udp: bool,
    deadline: tokio::time::Instant,
) -> io::Result<Option<(bool, TargetAddr)>> {
    tokio::time::timeout_at(deadline, socks_request(client, cfg, udp)).await?
}

async fn socks_request<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    cfg: &MixedConfig,
    udp: bool,
) -> io::Result<Option<(bool, TargetAddr)>> {
    let mut n_m = [0u8; 1];
    client.read_exact(&mut n_m).await?;
    let mut methods = vec![0u8; n_m[0] as usize];
    client.read_exact(&mut methods).await?;

    if cfg.require_auth {
        if !methods.contains(&2) {
            let _ = client.write_all(&[5, 0xff]).await;
            return Ok(None);
        }
        client.write_all(&[5, 2]).await?;
        let mut vh = [0u8; 2];
        client.read_exact(&mut vh).await?;
        if vh[0] != 1 || vh[1] == 0 {
            client.write_all(&[1, 1]).await?;
            return Ok(None);
        }
        let mut ub = vec![0u8; vh[1] as usize];
        client.read_exact(&mut ub).await?;
        let mut pl = [0u8; 1];
        client.read_exact(&mut pl).await?;
        let mut pb = vec![0u8; pl[0] as usize];
        client.read_exact(&mut pb).await?;
        if pb.is_empty()
            || !matches!((std::str::from_utf8(&ub), std::str::from_utf8(&pb)), (Ok(u),Ok(p)) if verify_mixed_auth(cfg,u,p))
        {
            let _ = client.write_all(&[1, 1]).await;
            return Ok(None);
        }
        client.write_all(&[1, 0]).await?;
    } else if methods.contains(&0) {
        client.write_all(&[5, 0]).await?;
    } else {
        client.write_all(&[5, 0xff]).await?;
        return Ok(None);
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    let associate = req[1] == 3 && udp;
    if req[0] != 5 || req[2] != 0 || (req[1] != 1 && !associate) {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(None);
    }
    let target = match req[3] {
        1 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
            let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        3 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await?;
            let mut hb = vec![0u8; l[0] as usize];
            client.read_exact(&mut hb).await?;
            let mut pb = [0u8; 2];
            client.read_exact(&mut pb).await?;
            let Ok(host) = std::str::from_utf8(&hb) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS hostname",
                ));
            };
            if host.is_empty() || host.bytes().any(|b| b.is_ascii_control()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS hostname",
                ));
            }
            let host = host.to_ascii_lowercase();
            TargetAddr::Domain(host, u16::from_be_bytes(pb))
        }
        4 => {
            let mut b = [0u8; 18];
            client.read_exact(&mut b).await?;
            let mut ipb = [0u8; 16];
            ipb.copy_from_slice(&b[..16]);
            let ip = std::net::Ipv6Addr::from(ipb);
            let port = u16::from_be_bytes([b[16], b[17]]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => {
            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(None);
        }
    };

    Ok(Some((associate, target)))
}

fn http_target(u: &url::Url) -> Result<TargetAddr, u16> {
    if u.scheme() != "http" {
        return Err(400);
    }
    let port = u.port_or_known_default().ok_or(400u16)?;
    let addr = match u.host().ok_or(400u16)? {
        url::Host::Domain(h) if !h.is_empty() => TargetAddr::Domain(h.to_owned(), port),
        url::Host::Ipv4(ip) => TargetAddr::Ip(SocketAddr::new(ip.into(), port)),
        url::Host::Ipv6(ip) => TargetAddr::Ip(SocketAddr::new(ip.into(), port)),
        _ => return Err(400),
    };
    if addr.ip().is_some_and(|ip| !is_public_ip(ip)) {
        return Err(403);
    }
    Ok(addr)
}

async fn handle_http_proxy(
    mut client: TcpStream,
    first_byte: u8,
    peer: SocketAddr,
    state: Arc<State>,
    cfg: MixedConfig,
    deadline: tokio::time::Instant,
) -> io::Result<()> {
    let mut raw = vec![first_byte];
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = tokio::time::timeout_at(deadline, client.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http hdr timeout"))??;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 16384 {
            return Ok(());
        }
    };
    let hdr_str = std::str::from_utf8(&raw[..hdr_end]).unwrap_or("");
    let mut lines = hdr_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");

    if cfg.require_auth {
        let mut authed = false;
        for line in lines.clone() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                    if let Some(b64) = v
                        .trim()
                        .strip_prefix("Basic ")
                        .or_else(|| v.trim().strip_prefix("basic "))
                    {
                        if let Ok(dec) =
                            base64::engine::general_purpose::STANDARD.decode(b64.trim())
                        {
                            if let Ok(s) = std::str::from_utf8(&dec) {
                                if let Some((u, p)) = s.split_once(':') {
                                    authed = verify_mixed_auth(&cfg, u, p);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !authed {
            let _ = client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"RillRoute\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = TargetAddr::parse_host_port(uri, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        if let Some(ip) = target.ip() {
            if !is_public_ip(ip) {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                return Ok(());
            }
        }
        let route = FlowRoute::mixed(&state, target, peer);
        let client = PrefixedStream::new(client, raw[hdr_end..].to_vec());
        forward_tcp(client, state, route, Protocol::Connect).await?;
    } else if let Ok(u) = url::Url::parse(uri) {
        let target = match http_target(&u) {
            Ok(target) => target,
            Err(403) => return client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await,
            Err(_) => return client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await,
        };
        // Rewrite request line to origin form and strip Proxy-* headers
        let path_q = if let Some(q) = u.query() {
            format!("{}?{q}", u.path())
        } else {
            u.path().to_string()
        };
        let mut rewritten = format!("{method} {path_q} HTTP/1.1\r\n");
        for line in lines {
            if line.is_empty() {
                break;
            }
            if !line.to_ascii_lowercase().starts_with("proxy-") {
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
        }
        rewritten.push_str("\r\n");
        let mut request = rewritten.into_bytes();
        request.extend_from_slice(&raw[hdr_end..]);
        let route = FlowRoute::mixed(&state, target, peer);
        forward_tcp(client, state, route, Protocol::Http(request)).await?;
    } else {
        return client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
    }
    Ok(())
}

// Keep the actual rule inputs. A display hostname cannot distinguish an
// IP-only connection, a sniffed IP destination and a mapped Fake-IP.
#[cfg_attr(test, derive(Clone))]
pub struct FlowRoute {
    pub target: TargetAddr,
    original_ip: Option<IpAddr>,
    pub client: IpAddr,
    pub source_port: u16,
    pub destination_ip: Option<IpAddr>,
    pub udp: bool,
    mac: Option<String>,
    pub(crate) transparent: bool,
}

impl FlowRoute {
    // Resolve static hosts after policy evaluation. Preserve the inbound address
    // for Fake-IP replies and telemetry even when the outbound uses another IP.
    pub(crate) fn dial_target(&mut self, kind: &str, cfg: &crate::Config) -> TargetAddr {
        if kind == "direct" {
            if let TargetAddr::Domain(host, port) = &self.target {
                if let Some(ip) = cfg.dns.hosts.get(host).and_then(|v| v.parse().ok()) {
                    self.destination_ip.get_or_insert(ip);
                    return TargetAddr::Ip(SocketAddr::new(ip, *port));
                }
            }
        }
        self.target.clone()
    }

    pub(crate) fn mixed(state: &State, target: TargetAddr, peer: SocketAddr) -> Self {
        let client = peer.ip();
        Self {
            original_ip: target.ip(),
            source_port: peer.port(),
            destination_ip: target.ip(),
            udp: false,
            target,
            client,
            mac: state.devices.lookup_mac(client),
            transparent: false,
        }
    }

    pub fn resolve(
        &self,
        rules: &RuleEngine,
        proxies: &ProxyManager,
        mixed: &MixedConfig,
        previous: Option<&[String]>,
    ) -> (Arc<dyn Outbound>, Vec<String>, String) {
        let domain = match &self.target {
            TargetAddr::Domain(h, _) => h.as_str(),
            TargetAddr::Ip(_) => "",
        };
        let fixed_exit = !self.transparent && !mixed.use_rules;
        let (target, rule) = if self.transparent && !rules.enabled {
            ("DIRECT".to_string(), "已暂停直连".to_string())
        } else if fixed_exit {
            let name = if mixed.exit_target.is_empty() {
                &rules.default_group
            } else {
                &mixed.exit_target
            };
            (name.clone(), "固定出口".to_string())
        } else {
            let d = rules.evaluate(
                domain,
                self.original_ip,
                self.target.port(),
                Some(self.client),
                self.mac.as_deref(),
            );
            (d.target, d.rule)
        };
        let ip_hint = (fixed_exit && domain.is_empty()).then(|| self.target.host_string());
        let hint = ip_hint.as_deref().unwrap_or(domain);
        let (outbound, chain) = proxies.resolve_route(&target, hint, previous);
        let desc = if chain.len() > 1 || fixed_exit {
            format!("{} → {}", rule, chain.join(" → "))
        } else {
            rule
        };
        (outbound, chain, desc)
    }
}

#[cfg(any(
    feature = "tun",
    all(target_os = "linux", any(feature = "redirect", feature = "tproxy"))
))]
use crate::{geosite::is_telegram_ip, netutil::sniff_client_hello};
#[cfg(any(
    feature = "tun",
    all(target_os = "linux", any(feature = "redirect", feature = "tproxy"))
))]
pub(crate) async fn redirect_to(
    mut client: impl AsyncRead + AsyncWrite + Send + Unpin,
    peer: SocketAddr,
    orig: SocketAddr,
    tun: bool,
    state: Arc<State>,
) -> io::Result<()> {
    if orig.port() == 0 {
        return Ok(());
    }

    let client_mac = state.devices.lookup_mac(peer.ip());

    // Resolve Fake-IP (198.18.0.0/16) back to original domain
    #[cfg(feature = "dns")]
    let mut fake_ip_pin: Option<std::net::Ipv4Addr> = None;
    #[cfg(not(feature = "dns"))]
    let fake_ip_pin: Option<std::net::Ipv4Addr> = None;
    let mut domain = String::new();
    let mut via_tag = "透明分流";

    #[cfg(feature = "dns")]
    if let IpAddr::V4(v4) = orig.ip() {
        let oct = v4.octets();
        if oct[0] == 198 && oct[1] == 18 {
            if let Some(d) = state.dns.fake_pool.lock().unwrap().lookup_and_pin(v4) {
                domain = d;
                fake_ip_pin = Some(v4);
            } else {
                // Unmapped Fake-IP: reject safely
                return Ok(());
            }
        } else if is_telegram_ip(orig.ip()) {
            via_tag = "Telegram IP";
        }
    }

    // Ensure Fake-IP unpin on drop
    #[cfg(feature = "dns")]
    struct FakeUnpinGuard {
        state: Arc<State>,
        ip: Option<std::net::Ipv4Addr>,
    }
    #[cfg(feature = "dns")]
    impl Drop for FakeUnpinGuard {
        fn drop(&mut self) {
            if let Some(ip) = self.ip {
                self.state.dns.fake_pool.lock().unwrap().unpin(ip);
            }
        }
    }
    #[cfg(feature = "dns")]
    let _unpin = FakeUnpinGuard {
        state: state.clone(),
        ip: fake_ip_pin,
    };

    // Retain the original mapping for clients still holding a cached Fake-IP.
    let mapped_domain = domain.clone();

    // Optional Clash Traffic Sniffing (TLS SNI / HTTP Host)
    let sniff_cfg = state.current.read().unwrap().config.sniff.clone();
    let (prefix, sniffed_domain) =
        if sniff_cfg.enabled && (domain.is_empty() || sniff_cfg.override_destination) {
            sniff_client_hello(&mut client, sniff_cfg.sniff_tls, sniff_cfg.sniff_http).await
        } else {
            (Vec::new(), None)
        };
    if let Some(sd) = sniffed_domain {
        let skipped = sniff_cfg
            .skip_domains
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&sd));
        if !skipped && (domain.is_empty() || sniff_cfg.override_destination) {
            domain = sd;
            if fake_ip_pin.is_none() {
                via_tag = "嗅探分流";
            }
        }
    }

    if !state.current.read().unwrap().rules.enabled {
        if fake_ip_pin.is_none() && !is_telegram_ip(orig.ip()) {
            return Ok(());
        }
        domain = mapped_domain;
    }
    let target = if domain.is_empty() {
        TargetAddr::Ip(orig)
    } else {
        TargetAddr::Domain(domain, orig.port())
    };
    let route = FlowRoute {
        target,
        original_ip: fake_ip_pin.is_none().then_some(orig.ip()),
        client: peer.ip(),
        source_port: peer.port(),
        destination_ip: Some(orig.ip()),
        udp: false,
        mac: client_mac,
        transparent: true,
    };
    forward_tcp(
        PrefixedStream::new(client, prefix),
        state,
        route,
        Protocol::Redirect(if tun { "Tun" } else { via_tag }),
    )
    .await
}
enum Protocol {
    #[cfg(any(
        feature = "tun",
        all(target_os = "linux", any(feature = "redirect", feature = "tproxy"))
    ))]
    Redirect(&'static str),
    Socks,
    Connect,
    Http(Vec<u8>),
}

async fn forward_tcp<C>(
    mut client: C,
    state: Arc<State>,
    route: FlowRoute,
    protocol: Protocol,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut route = route;
    let via = match protocol {
        #[cfg(any(
            feature = "tun",
            all(target_os = "linux", any(feature = "redirect", feature = "tproxy"))
        ))]
        Protocol::Redirect(tag) => tag,
        Protocol::Socks => "SOCKS5 代理",
        Protocol::Connect => "HTTP CONNECT",
        Protocol::Http(_) => "HTTP 代理",
    };
    // Resolve and subscribe synchronously on the single-threaded runtime.
    // A change during a slow dial must cancel that dial as well as live relays.
    let require_public = !route.transparent;
    let (outbound, target, id, up, down, mut close) = {
        let snap = state.current.read().unwrap();
        let (outbound, chain, rule) =
            route.resolve(&snap.rules, &snap.proxies, &snap.config.mixed, None);

        let target = route.dial_target(outbound.kind(), &snap.config);
        snap.proxies.note_use(&chain);
        let (id, up, down, close) = state.telemetry.register_flow(
            route,
            chain,
            outbound.name().to_string(),
            rule,
            via.to_string(),
        );
        (outbound, target, id, up, down, close)
    };
    // Cancellation during a dial or shutdown must also unregister the flow.
    struct FlowGuard<'a>(&'a crate::telemetry::Telemetry, u64);
    impl Drop for FlowGuard<'_> {
        fn drop(&mut self) {
            self.0.finish_flow(self.1)
        }
    }
    let _flow = FlowGuard(&state.telemetry, id);
    let transfer = async {
        let dial = if require_public && outbound.kind() == "direct" {
            outbound.dial_tcp_public(&target)
        } else {
            outbound.dial_tcp(&target)
        };
        let mut remote = match tokio::time::timeout(Duration::from_secs(10), dial).await {
            Ok(Ok(s)) => s,
            _ => {
                state.telemetry.failed.fetch_add(1, Ordering::Relaxed);
                let error: &[u8] = match protocol {
                    #[cfg(any(
                        feature = "tun",
                        all(target_os = "linux", any(feature = "redirect", feature = "tproxy"))
                    ))]
                    Protocol::Redirect(_) => return Ok(()),
                    Protocol::Socks => &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
                    _ => b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                };
                return client.write_all(error).await;
            }
        };
        match protocol {
            #[cfg(any(
                feature = "tun",
                all(target_os = "linux", any(feature = "redirect", feature = "tproxy"))
            ))]
            Protocol::Redirect(_) => {}
            Protocol::Socks => client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?,
            Protocol::Connect => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?
            }
            Protocol::Http(request) => {
                remote.write_all(&request).await?;
                remote.flush().await?;
            }
        }
        state.telemetry.mark_connected(id);
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut rr, mut rw) = tokio::io::split(remote);
        let total = (outbound.kind() != "direct").then(|| state.clone());
        let _ = tokio::join!(
            copy_counted(&mut cr, &mut rw, up, total.clone(), true),
            copy_counted(&mut rr, &mut cw, down, total, false),
        );
        Ok(())
    };
    tokio::select! {
        biased;
        _ = &mut close => Ok(()),
        result = transfer => result,
    }
}

async fn copy_counted<R, W>(
    r: &mut R,
    w: &mut W,
    flow_counter: Arc<AtomicU64>,
    state_opt: Option<Arc<State>>,
    is_up: bool,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        // Drain final records in either direction, including buffered WS frames.
        w.flush().await?;
        flow_counter.fetch_add(n as u64, Ordering::Relaxed);
        if let Some(ref st) = state_opt {
            if is_up {
                st.telemetry.up_total.fetch_add(n as u64, Ordering::Relaxed);
            } else {
                st.telemetry
                    .down_total
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn restricted_peers_match_canonical_addresses() {
        let cfg = MixedConfig {
            allow_lan: false,
            allowed_client: "192.0.2.8".into(),
            ..Default::default()
        };
        for addr in ["::1", "::ffff:127.0.0.1", "::ffff:192.0.2.8"] {
            assert!(mixed_peer_allowed(&cfg, addr.parse().unwrap()));
        }
        assert!(!mixed_peer_allowed(&cfg, "192.0.2.9".parse().unwrap()));
    }

    #[test]
    fn http_targets_enforce_public_literals_and_http_scheme() {
        let target = |s: &str| http_target(&url::Url::parse(s).unwrap());
        assert_eq!(
            target("http://[2606:4700:4700::1111]:8080/")
                .unwrap()
                .port(),
            8080
        );
        assert!(target("http://[::ffff:127.0.0.1]/").is_err());
        assert!(target("https://example.org/").is_err());
        assert!(target("file:///path").is_err());
    }

    #[tokio::test]
    async fn short_deadline_bounds_an_incomplete_handshake() {
        let (_peer, mut stream) = tokio::io::duplex(32);
        let now = tokio::time::Instant::now();
        let error = socks_handshake(
            &mut stream,
            &MixedConfig::default(),
            false,
            now + Duration::from_millis(15),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
    #[tokio::test]
    async fn socks_auth_version_and_domain_validation() {
        let cfg = MixedConfig {
            require_auth: true,
            ..Default::default()
        };
        let (mut a, mut b) = tokio::io::duplex(128);
        a.write_all(&[1, 2, 2, 1]).await.unwrap();
        assert!(socks_request(&mut b, &cfg, false).await.unwrap().is_none());
        let mut response = [0; 4];
        a.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [5, 2, 1, 1]);
        let (mut a, mut b) = tokio::io::duplex(128);
        a.write_all(&[1, 0, 5, 1, 0, 3, 3, b'x', 13, b'y', 0, 80])
            .await
            .unwrap();
        assert!(socks_request(&mut b, &MixedConfig::default(), false)
            .await
            .is_err());
    }
}
