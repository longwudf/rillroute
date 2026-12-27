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
