#![cfg(feature = "udp")]
use rillroute_core::{
    config::Node,
    netutil::TargetAddr,
    outbound::{build_outbound, socks_http::DirectOutbound, DialContext},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};
fn ctx() -> DialContext {
    let upstream_dns = "127.0.0.1:1".parse().unwrap();
    DialContext {
        nameserver_policy: Default::default(),
        upstream_dns,
        family: String::new(),
        pinned_sha256: None,
        skip_verify: false,
        relay: Some(Arc::new(DirectOutbound::new(upstream_dns))),
    }
}
#[tokio::test]
async fn upstream_socks_control_and_native_udp() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = TargetAddr::Ip(echo.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut hello = [0; 3];
        stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 1, 0]);
        stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request[..3], [5, 3, 0]);
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reply = vec![5, 0, 0];
        reply.extend(TargetAddr::Ip(relay.local_addr().unwrap()).to_socks5_bytes());
        stream.write_all(&reply).await.unwrap();
        let mut data = [0; 256];
        let (n, from) = relay.recv_from(&mut data).await.unwrap();
        assert_eq!(&data[..4], &[0, 0, 0, 1]);
        assert_eq!(&data[10..n], b"request");
        relay
            .send_to(&data[10..n], echo.local_addr().unwrap())
            .await
            .unwrap();
        let mut raw = [0; 10];
        let (_, src) = echo.recv_from(&mut raw).await.unwrap();
        echo.send_to(b"response", src).await.unwrap();
        let (n, _) = relay.recv_from(&mut data[10..]).await.unwrap();
        relay.send_to(&data[..10 + n], from).await.unwrap();
        let _ = stream.read_u8().await;
    });
    let node = Node {
        kind: "socks5".into(),
        server: "127.0.0.1".into(),
        port,
        udp: true,
        ..Default::default()
    };
    let ob = build_outbound(node, ctx()).unwrap();
    let io = ob.dial_udp(&target).await.unwrap();
    io.send(b"request").await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), io.recv())
            .await
            .unwrap()
            .unwrap(),
        b"response"
    );
    drop(io);
    server.await.unwrap();
}
#[tokio::test]
async fn no_implicit_direct() {
    for kind in ["http", "reject", "reject-drop", "socks5"] {
        let n = Node {
            kind: kind.into(),
            ..Default::default()
        };
        let ob = build_outbound(n, ctx()).unwrap();
        let e = ob
            .dial_udp(&TargetAddr::Domain("example.org".into(), 53))
            .await
            .err()
            .unwrap();
        assert!(matches!(
            e.kind(),
            std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
        ));
    }
}

// Public loopback-only test identity. The client pins its DER certificate.
fn loopback_tls() -> (tokio_rustls::TlsAcceptor, String) {
    use base64::Engine;
    let decode = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).unwrap();
    let cert=decode("MIIBLjCB1aADAgECAgEqMAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yMDAxMDEwMDAwMDBaFw00MDAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCOjnV1WkqqRm6TAbtuevsPyvphTEYgCU3b6qaNKGrUAZQ0TcRTAZ0qEhK8+4bpvGZRLMaURmdUadqYeQiCm0cGjGDAWMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAKBggqhkjOPQQDAgNIADBFAiEAmdXss51TCmRVzTXgSW+01hD5hxJ5JxB4Sc3Ud9BHwvoCIFEuaYWyTX6yyws55saUZ6Qcze76fA9YEhmLQBBItiP1");
    let key=decode("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFe/VjY51IFyNwqtb6Ur2+6k0cH+wAJ2zkX5uYmlKJ+GhRANCAAQjo51dVpKqkZukwG7bnr7D8r6YUxGIAlN2+qmjShq1AGUNE3EUwGdKhISvPuG6bxmUSzGlEZnVGnamHkIgptHB");
    let pin = rillroute_core::tls::sha256_hex(&cert);
    let cfg = rustls::ServerConfig::builder_with_provider(rillroute_core::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
        .unwrap();
    (tokio_rustls::TlsAcceptor::from(Arc::new(cfg)), pin)
}
#[tokio::test]
async fn trojan_and_vless_bidirectional() {
    for kind in ["trojan", "vless"] {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let (tls, pin) = loopback_tls();
        let task = tokio::spawn(async move {
            let (stream, _) = tcp.accept().await.unwrap();
            let mut s = tls.accept(stream).await.unwrap();
            let mut header = vec![0; if kind == "trojan" { 68 } else { 26 }];
            s.read_exact(&mut header).await.unwrap();
            if kind == "trojan" {
                assert_eq!(header[58], 3)
            } else {
                assert_eq!(header[18], 2);
                s.write_all(&[0, 0]).await.unwrap()
            }
            for i in 1..=2 {
                let mut addr = [0; 7];
                if kind == "trojan" {
                    s.read_exact(&mut addr).await.unwrap();
                }
                let n = s.read_u16().await.unwrap();
                assert_eq!(n, i);
                if kind == "trojan" {
                    assert_eq!(s.read_u16().await.unwrap(), 0xd0a)
                }
                let mut body = vec![0; n as usize];
                s.read_exact(&mut body).await.unwrap();
                assert_eq!(body, vec![7; n as usize]);
                if kind == "trojan" {
                    s.write_all(&addr).await.unwrap()
                }
                s.write_u16(1).await.unwrap();
                if kind == "trojan" {
                    s.write_all(b"\r\n").await.unwrap()
                }
                s.write_u8(n as u8).await.unwrap();
                s.flush().await.unwrap();
            }
        });
        let node = Node {
            kind: kind.into(),
            server: "127.0.0.1".into(),
            port,
            udp: true,
            tls: true,
            sni: Some("localhost".into()),
            password: Some("test".into()),
            uuid: Some("99999999-0000-4000-8000-000000000001".into()),
            ..Default::default()
        };
        let mut context = ctx();
        context.pinned_sha256 = Some(pin);
        let ob = build_outbound(node, context).unwrap();
        let io = ob
            .dial_udp(&TargetAddr::Ip("127.0.0.1:53".parse().unwrap()))
            .await
            .unwrap();
        for i in 1..=2 {
            io.send(&vec![7; i]).await.unwrap();
            assert_eq!(
                timeout(Duration::from_secs(3), io.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                [i as u8]
            );
        }
        task.await.unwrap();
    }
}
