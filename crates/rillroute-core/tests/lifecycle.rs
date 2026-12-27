use rillroute_core::{config::Listener, Config, Engine};
use tokio::net::TcpListener;
async fn local() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
#[tokio::test]
async fn independent_engines_and_rollback() {
    let busy = local().await;
    let first = local().await.local_addr().unwrap();
    let mut cfg = Config::default();
    cfg.mixed.enabled = true;
    cfg.listeners.push((Listener::Mixed, first));
    let a = Engine::builder(cfg.clone())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let b = Engine::builder(Config::default())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    assert!(a.healthy().await && b.healthy().await);
    cfg.listeners
        .push((Listener::Http, busy.local_addr().unwrap()));
    assert!(a.reload(cfg).await.is_err());
    assert_eq!(a.config().listeners.len(), 1);
    assert!(a.healthy().await);
    a.shutdown().await;
    assert!(TcpListener::bind(first).await.is_ok());
    assert!(b.healthy().await);
    b.shutdown().await;
}

#[cfg(feature = "yaml")]
#[tokio::test]
async fn mixed_live_reload() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
    };
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = resolver.local_addr().unwrap();
    let dns = tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, peer) = resolver.recv_from(&mut buf).await.unwrap();
            let mut ans = buf[..n].to_vec();
            ans[2] = 129;
            ans[3] = 128;
            if buf[n - 3] == 1 {
                ans[7] = 1;
                ans.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            resolver.send_to(&ans, peer).await.unwrap();
        }
    });
    let target = local().await;
    let port = target.local_addr().unwrap().port();
    let addr = local().await.local_addr().unwrap();
    let yaml = format!("mixed-port: {}\nrules:\n - MATCH,DIRECT", addr.port());
    let cfg = Config::from_yaml(&yaml).unwrap();
    let h = Engine::builder(cfg.clone())
        .upstream(upstream)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut http = TcpStream::connect(addr).await.unwrap();
        http.write_all(format!("CONNECT a.example:{port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (mut a, _) = target.accept().await.unwrap();
        let mut buf = [0; 128];
        let n = http.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
        let mut socks = TcpStream::connect(addr).await.unwrap();
        socks.write_all(&[5, 1, 0]).await.unwrap();
        socks.read_exact(&mut buf[..2]).await.unwrap();
        assert_eq!(&buf[..2], &[5, 0]);
        socks
            .write_all(b"\x05\x01\x00\x03\x09b.example")
            .await
            .unwrap();
        socks.write_u16(port).await.unwrap();
        let (mut b, _) = target.accept().await.unwrap();
        socks.read_exact(&mut buf[..10]).await.unwrap();
        assert_eq!(buf[1], 0);
        for _ in 0..100 {
            assert_eq!(h.reload(cfg.clone()).await.unwrap(), 0)
        }
        a.write_all(b"a").await.unwrap();
        assert_eq!(http.read_u8().await.unwrap(), b'a');
        let changed = Config::from_yaml(
            &yaml.replace("MATCH,DIRECT", "DOMAIN,a.example,REJECT\n - MATCH,DIRECT"),
        )
        .unwrap();
        assert_eq!(h.reload(changed).await.unwrap(), 1);
        assert_eq!(http.read(&mut buf).await.unwrap(), 0);
        b.write_all(b"b").await.unwrap();
        assert_eq!(socks.read_u8().await.unwrap(), b'b');
        h.shutdown().await;
        assert!(h.telemetry().snapshot_flows().is_empty());
        assert!(!h.healthy().await);
    })
    .await
    .unwrap();
    dns.abort();
}
