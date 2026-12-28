#![cfg(all(feature = "udp", feature = "yaml"))]
use rillroute_core::{netutil::TargetAddr, Config, Engine, EngineHandle};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
async fn local() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}
async fn setup(extra: &str) -> (EngineHandle, SocketAddr) {
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let cfg = Config::from_yaml(&format!(
        "mixed-port: {}\nudp: true\nudp-timeout: 1\n{extra}",
        addr.port()
    ))
    .unwrap();
    let h = Engine::builder(cfg).build().unwrap().start().await.unwrap();
    (h, addr)
}
async fn associate(addr: SocketAddr) -> (TcpStream, UdpSocket) {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut buf = [0; 12];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf[..6], &[5, 0, 5, 0, 0, 1]);
    let s = local().await;
    s.connect(("127.0.0.1", u16::from_be_bytes([buf[10], buf[11]])))
        .await
        .unwrap();
    (tcp, s)
}
async fn echo() -> SocketAddr {
    let sock = local().await;
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut data = vec![0; 65536];
        while let Ok((n, peer)) = sock.recv_from(&mut data).await {
            sock.send_to(&data[..n], peer).await.unwrap();
        }
    });
    addr
}
async fn roundtrip(s: &UdpSocket, target: SocketAddr, data: &[u8]) {
    let mut req = vec![0, 0, 0];
    req.extend(TargetAddr::Ip(target).to_socks5_bytes());
    req.extend(data);
    s.send(&req).await.unwrap();
    let mut out = vec![0; 65536];
    let n = timeout(Duration::from_secs(3), s.recv(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&out[..n], req);
}
async fn count(h: &EngineHandle, n: usize) {
    timeout(Duration::from_secs(4), async {
        while h.udp_sessions() != n || h.telemetry().snapshot_flows().len() != n {
            sleep(Duration::from_millis(2)).await
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn echo_500_and_idle() {
    let (h, a) = setup("").await;
    let addr = echo().await;
    for i in 0..500u16 {
        let (tcp, s) = associate(a).await;
        roundtrip(&s, addr, &i.to_be_bytes()).await;
        drop(tcp);
        if i % 20 == 19 {
            count(&h, 0).await
        }
    }
    let (_tcp, s) = associate(a).await;
    roundtrip(&s, addr, &vec![3; 48000]).await;
    count(&h, 1).await;
    count(&h, 0).await;
    h.shutdown().await;
}
#[tokio::test]
async fn selective_udp() {
    let first = echo().await;
    let second = echo().await;
    let (h,a)=setup(&format!("proxy-groups: [{{name: G, type: select, proxies: [DIRECT, REJECT]}}]\nrules:\n - DST-PORT,{},G\n - MATCH,DIRECT",first.port())).await;
    let (_tcp, s) = associate(a).await;
    roundtrip(&s, first, b"one").await;
    roundtrip(&s, second, b"two").await;
    let ids = || {
        h.telemetry()
            .snapshot_flows()
            .into_iter()
            .map(|v| v.id)
            .collect::<Vec<_>>()
    };
    let before = ids();
    assert_eq!(h.reload(h.config()).await.unwrap(), 0);
    assert_eq!(ids(), before);
    assert_eq!(h.select_proxy("G", "REJECT").unwrap(), 1);
    count(&h, 1).await;
    roundtrip(&s, second, b"still here").await;
    assert_eq!(ids(), [before[0]]);
    h.select_proxy("G", "DIRECT").unwrap();
    roundtrip(&s, first, b"restored").await;
    let mut cfg = h.config();
    cfg.rules.custom_rules[0].target = "REJECT".into();
    assert_eq!(h.reload(cfg).await.unwrap(), 1);
    count(&h, 1).await;
    roundtrip(&s, second, b"after reload").await;
    assert_eq!(ids(), [before[0]]);
    h.shutdown().await;
}
#[cfg(feature = "dns")]
#[tokio::test]
async fn fake_ip_source_and_dns() {
    mapped(false).await
}
#[cfg(all(feature = "dns", feature = "tproxy", target_os = "linux"))]
#[tokio::test]
#[ignore = "requires CAP_NET_ADMIN and a local route for 198.18.0.0/16"]
async fn transparent_fake_source() {
    mapped(true).await
}
#[cfg(feature = "dns")]
async fn mapped(transparent: bool) {
    // Choose candidates across the unprivileged range rather than repeatedly
    // taking neighboring port-0 assignments from the same Windows exclusion.
    // Bind both transports on loopback and never send traffic to other hosts.
    let real = echo().await;
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos()
        ^ std::process::id();
    let mut dns = None;
    for i in 0..128u32 {
        let port = 16000 + ((seed % 30000 + i * 8191) % 30000) as u16;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let Ok(tcp) = TcpListener::bind(addr).await else {
            continue;
        };
        if UdpSocket::bind(tcp.local_addr().unwrap()).await.is_ok() {
            dns = Some(addr);
            break;
        }
    }
    let dns = dns.expect("no loopback port available for DNS on both transports");
    let (h,a)=setup(&format!("dns:\n enable: true\n listen: {dns}\n enhanced-mode: fake-ip\nhosts:\n echo.example.org: 127.0.0.1\nrules:\n - DOMAIN,echo.example.org,DIRECT\n - MATCH,REJECT")).await;
    let (_tcp, s) = associate(a).await;
    let q=b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04echo\x07example\x03org\x00\x00\x01\x00\x01";
    // An actual local DNS service answers through the SOCKS relay.
    let mut cfg = h.config();
    cfg.rules.custom_rules.insert(
        0,
        rillroute_core::sub::parse_clash_rule_line(&format!("DST-PORT,{},DIRECT", dns.port()))
            .unwrap(),
    );
    h.reload(cfg.clone()).await.unwrap();
    let mut request = vec![0, 0, 0];
    request.extend(TargetAddr::Ip(dns).to_socks5_bytes());
    request.extend(q);
    s.send(&request).await.unwrap();
    let mut reply = [0; 512];
    let n = timeout(Duration::from_secs(3), s.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[n - 4..n], &[127, 0, 0, 1]);
    cfg.dns.hosts.clear();
    cfg.rules.custom_rules[1].target = "REJECT".into();
    h.reload(cfg.clone()).await.unwrap();
    s.send(&request).await.unwrap();
    let n = timeout(Duration::from_secs(3), s.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let octets: [u8; 4] = reply[n - 4..n].try_into().unwrap();
    assert_eq!(octets[..2], [198, 18]);
    let fake = SocketAddr::new(octets.into(), real.port());
    cfg.rules.custom_rules[1].target = "DIRECT".into();
    cfg.dns
        .hosts
        .insert("echo.example.org".into(), "127.0.0.1".into());
    if transparent {
        cfg.listeners
            .push((rillroute_core::config::Listener::Tproxy, fake));
    }
    h.reload(cfg).await.unwrap();
    if transparent {
        let client = local().await;
        let mut buf = vec![0; 65536];
        for size in [6, 4096, 48000, 17, 32] {
            let payload = vec![size as u8; size];
            client.send_to(&payload, fake).await.unwrap();
            let (n, src) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], payload);
            assert_eq!(src, fake);
        }
    } else {
        roundtrip(&s, fake, b"mapped").await;
    }
    assert!(h
        .telemetry()
        .snapshot_flows()
        .iter()
        .any(|f| f.host == "echo.example.org" && f.destination_ip == fake.ip().to_string()));
    h.shutdown().await;
}

#[tokio::test]
async fn flood_is_bounded() {
    let (h, addr) = setup("udp-max-sessions: 4").await;
    let (ctrl, s) = associate(addr).await;
    let one = echo().await;
    let two = echo().await;
    roundtrip(&s, one, b"one").await;
    roundtrip(&s, two, b"two").await;
    let three = echo().await;
    let four = echo().await;
    roundtrip(&s, three, b"three").await;
    roundtrip(&s, four, b"four").await;
    count(&h, 4).await;
    // Loopback can use all four slots; further destinations must be refused.
    for port in 10000..10500 {
        let mut req = vec![0, 0, 0, 1, 127, 0, 0, 1];
        req.extend((port as u16).to_be_bytes());
        req.push(1);
        s.send(&req).await.unwrap();
        assert!(h.udp_sessions() <= 4);
    }
    timeout(Duration::from_secs(2), async {
        while h
            .telemetry()
            .refused
            .load(std::sync::atomic::Ordering::Relaxed)
            == 0
        {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
    count(&h, 4).await;
    drop(ctrl);
    count(&h, 0).await;
    h.shutdown().await
}
