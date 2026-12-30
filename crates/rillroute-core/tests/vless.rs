#![cfg(any(feature = "reality", feature = "vision"))]

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use rillroute_core::{
    config::Node,
    netutil::{PrefixedStream, TargetAddr},
    outbound::{build_outbound, socks_http::DirectOutbound, DialContext, Outbound},
    tls,
};
use sha2::{Sha256, Sha512};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

// Public deterministic loopback fixture. No trust store modifications.
const CERT:&str="MIH/MIGyoAMCAQICAREwBQYDK2VwMBkxFzAVBgNVBAMMDm9yaWdpbi5leGFtcGxlMCAXDTIwMDEwMTAwMDAwMFoYDzIwOTkwMTAxMDAwMDAwWjAZMRcwFQYDVQQDDA5vcmlnaW4uZXhhbXBsZTAqMAUGAytlcAMhAGa+fjMsekUzMr2dCn99sFX1xe8aBq2mbZizn7aBDEc6ox0wGzAZBgNVHREEEjAQgg5vcmlnaW4uZXhhbXBsZTAFBgMrZXADQQDQkRC4YZpAtmXvkznsVSBnXh3zYVr2JF6L8iQT1Kybc003HFD4Eel9CkVE3NYV4KIXILbgfj49m7FKLMU/MVMI";
const KEY: &str = "MC4CAQAwBQYDK2VwBCIEIAsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsL";
const SNI: &str = "origin.example";
const UUID: [u8; 16] = [77; 16];
fn server_config(cert: Vec<u8>) -> Arc<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(tls::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(STANDARD.decode(KEY).unwrap()).into(),
        )
        .unwrap();
    cfg.send_tls13_tickets = 0;
    Arc::new(cfg)
}
fn node(port: u16, reality: bool, vision: bool) -> Arc<dyn Outbound> {
    let dns = "127.0.0.1:1".parse().unwrap();
    let n = Node {
        name: "fixture".into(),
        kind: "vless".into(),
        server: "127.0.0.1".into(),
        port,
        tls: true,
        udp: true,
        sni: Some(SNI.into()),
        client_fingerprint: Some("chrome".into()),
        uuid: Some(uuid::Uuid::from_bytes(UUID).to_string()),
        reality_public_key: reality
            .then(|| hex::encode(PublicKey::from(&StaticSecret::from([9; 32])).as_bytes())),
        reality_short_id: reality.then(|| "ab12".into()),
        flow: vision.then(|| "xtls-rprx-vision".into()),
        ..Default::default()
    };
    build_outbound(
        n,
        DialContext {
            nameserver_policy: Default::default(),
            upstream_dns: dns,
            family: String::new(),
            skip_verify: false,
            relay: Some(Arc::new(DirectOutbound::new(dns))),
            pinned_sha256: (!reality).then(|| tls::sha256_hex(&STANDARD.decode(CERT).unwrap())),
        },
    )
    .unwrap()
}
fn target() -> TargetAddr {
    TargetAddr::Ip("192.0.2.1:53".parse().unwrap())
}
type Outer = tokio_rustls::server::TlsStream<PrefixedStream<TcpStream>>;

// Independently parse the wire ClientHello, authenticate its session ID and
// give rustls a per-connection synthetic REALITY certificate.
async fn accept(l: TcpListener, reality: bool, wrong_mac: bool) -> std::io::Result<Outer> {
    let (mut sock, _) = l.accept().await?;
    let mut record = vec![0; 5];
    sock.read_exact(&mut record).await?;
    assert_eq!(record[0], 22);
    record.resize(5 + u16::from_be_bytes([record[3], record[4]]) as usize, 0);
    sock.read_exact(&mut record[5..]).await?;
    let mut cert = STANDARD.decode(CERT).unwrap();
    if reality {
        let mut h = record[5..].to_vec();
        let pos = h.windows(4).position(|w| w == [0, 29, 0, 32]).unwrap() + 4;
        let peer = PublicKey::from(<[u8; 32]>::try_from(&h[pos..pos + 32]).unwrap());
        let shared = StaticSecret::from([9; 32]).diffie_hellman(&peer);
        let mut key = [0; 32];
        hkdf::Hkdf::<Sha256>::new(Some(&h[6..26]), shared.as_bytes())
            .expand(b"REALITY", &mut key)
            .unwrap();
        let mut sid = h[39..71].to_vec();
        h[39..71].fill(0);
        Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt_in_place((&h[26..38]).into(), &h, &mut sid)
            .unwrap();
        assert_eq!(&sid[8..], &[0xab, 0x12, 0, 0, 0, 0, 0, 0]);
        let time = u32::from_be_bytes(sid[4..8].try_into().unwrap()) as u64;
        assert!(
            time.abs_diff(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            ) < 30
        );
        let pk = x509_parser::parse_x509_certificate(&cert)
            .unwrap()
            .1
            .public_key()
            .subject_public_key
            .data
            .to_vec();
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key).unwrap();
        mac.update(&pk);
        let start = cert.len() - 64;
        cert[start..].copy_from_slice(&mac.finalize().into_bytes());
        if wrong_mac {
            cert[start] ^= 1
        }
    }
    let tls = tokio_rustls::TlsAcceptor::from(server_config(cert))
        .accept(PrefixedStream::new(sock, record))
        .await?;
    assert_eq!(tls.get_ref().1.server_name(), Some(SNI));
    Ok(tls)
}
async fn header(s: &mut Outer, vision: bool, cmd: u8) {
    let mut request = vec![0];
    request.extend(UUID);
    if vision {
        request.extend(b"\x12\x0a\x10xtls-rprx-vision")
    } else {
        request.push(0)
    }
    request.push(cmd);
    if cmd != 3 {
        request.extend([0, 53, 1, 192, 0, 2, 1])
    }
    let mut got = vec![0; request.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(got, request);
}
#[cfg(feature = "reality")]
#[tokio::test]
async fn authenticated_tcp_and_invalid_certificate() {
    timeout(Duration::from_secs(8), async {
        for wrong in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let out = node(listener.local_addr().unwrap().port(), true, false);
            let server = tokio::spawn(async move {
                let conn = accept(listener, true, wrong).await;
                if wrong {
                    return;
                }
                let mut s = conn.unwrap();
                header(&mut s, false, 1).await;
                let mut b = [0; 4];
                s.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"ping");
                s.write_all(b"\0\0pong").await.unwrap();
                s.flush().await.unwrap();
            });
            let conn = out.dial_tcp(&target()).await;
            if wrong {
                assert_eq!(
                    conn.err().unwrap().kind(),
                    std::io::ErrorKind::PermissionDenied
                )
            } else {
                let mut s = conn.unwrap();
                s.write_all(b"ping").await.unwrap();
                s.flush().await.unwrap();
                let mut b = [0; 4];
                s.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"pong")
            }
            server.await.unwrap();
        }
    })
    .await
    .unwrap()
}

#[cfg(feature = "vision")]
async fn block(s: &mut Outer, first: bool) -> (u8, Vec<u8>) {
    if first {
        let mut id = [0; 16];
        s.read_exact(&mut id).await.unwrap();
        assert_eq!(id, UUID)
    }
    let cmd = s.read_u8().await.unwrap();
    let n = s.read_u16().await.unwrap() as usize;
    let pad = s.read_u16().await.unwrap() as usize;
    assert!(n + pad <= 8192);
    let mut buf = vec![0; n + pad];
    s.read_exact(&mut buf).await.unwrap();
    buf.truncate(n);
    (cmd, buf)
}
#[cfg(feature = "vision")]
async fn send_block(s: &mut Outer, first: bool, cmd: u8, data: &[u8]) {
    let mut b = vec![];
    if first {
        b.extend([0, 0]);
        b.extend(UUID)
    }
    b.push(cmd);
    b.extend((data.len() as u16).to_be_bytes());
    b.extend([0, 3]);
    b.extend(data);
    b.extend([5, 6, 7]);
    // Split the UUID and block header across outer TLS records.
    for part in [&b[..2], &b[2..4], &b[4..]] {
        s.write_all(part).await.unwrap();
        s.flush().await.unwrap()
    }
}
#[cfg(feature = "vision")]
async fn vision_endpoint(l: TcpListener, reality: bool) {
    use std::io::{Read, Write};
    let mut s = accept(l, reality, false).await.unwrap();
    header(&mut s, true, 1).await;
    let mut inner =
        rustls::ServerConnection::new(server_config(STANDARD.decode(CERT).unwrap())).unwrap();
    let mut first = true;
    let mut sent = false;
    let mut first_reply = true;
    loop {
        let (cmd, bytes) = block(&mut s, first).await;
        first = false;
        let mut input = &bytes[..];
        while !input.is_empty() {
            inner.read_tls(&mut input).unwrap();
            inner.process_new_packets().unwrap();
        }
        if !sent && inner.wants_write() {
            let mut flight = vec![];
            while inner.wants_write() {
                inner.write_tls(&mut flight).unwrap();
            }
            // The test provider may request a second key share.
            if flight[11..15] == [0xcf, 0x21, 0xad, 0x74] {
                send_block(&mut s, first_reply, 0, &flight).await;
                first_reply = false;
                continue;
            }
            send_block(&mut s, first_reply, 0, &flight[..7]).await;
            send_block(&mut s, false, 2, &flight[7..]).await;
            sent = true;
        }
        if cmd == 2 {
            break;
        }
        assert_eq!(cmd, 0);
    }
    assert!(!inner.is_handshaking());
    // After DIRECT in both directions only the inner TLS records remain.
    let wire = s.get_mut().0;
    inner.writer().write_all(b"ready").unwrap();
    let mut data = vec![];
    inner.write_tls(&mut data).unwrap();
    wire.write_all(&data).await.unwrap();
    let mut buf = [0; 4096];
    loop {
        let n = wire.read(&mut buf).await.unwrap();
        assert!(n > 0);
        inner.read_tls(&mut &buf[..n]).unwrap();
        if inner
            .process_new_packets()
            .unwrap()
            .plaintext_bytes_to_read()
            >= 4
        {
            break;
        }
    }
    let mut ping = [0; 4];
    inner.reader().read_exact(&mut ping).unwrap();
    assert_eq!(&ping, b"ping");
    inner.writer().write_all(b"pong").unwrap();
    data.clear();
    inner.write_tls(&mut data).unwrap();
    wire.write_all(&data).await.unwrap();
}
#[cfg(feature = "vision")]
#[tokio::test]
async fn vision_direct_with_inner_tls() {
    timeout(Duration::from_secs(10), async {
        for reality in [false, true] {
            if reality && !cfg!(feature = "reality") {
                continue;
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let out = node(listener.local_addr().unwrap().port(), reality, true);
            let server = tokio::spawn(vision_endpoint(listener, reality));
            let s = out.dial_tcp(&target()).await.unwrap();
            let pin = tls::sha256_hex(&STANDARD.decode(CERT).unwrap());
            let connector = tokio_rustls::TlsConnector::from(
                tls::build_tls_config(&[], Some(&pin), false).unwrap(),
            );
            let mut client = connector.connect(SNI.try_into().unwrap(), s).await.unwrap();
            let mut buf = [0; 5];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ready");
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            client.read_exact(&mut buf[..4]).await.unwrap();
            assert_eq!(&buf[..4], b"pong");
            server.await.unwrap();
        }
    })
    .await
    .unwrap()
}

#[cfg(feature = "udp")]
#[tokio::test]
async fn udp_roundtrip() {
    timeout(Duration::from_secs(10), async {
        for (reality, vision) in [(true, false), (false, true), (true, true)] {
            if reality && !cfg!(feature = "reality") || vision && !cfg!(feature = "vision") {
                continue;
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let out = node(listener.local_addr().unwrap().port(), reality, vision);
            let server = tokio::spawn(async move {
                let mut s = accept(listener, reality, false).await.unwrap();
                header(&mut s, vision, if vision { 3 } else { 2 }).await;
                for i in 0..2 {
                    #[cfg(feature = "vision")]
                    if vision {
                        let (cmd, p) = block(&mut s, i == 0).await;
                        assert_eq!(cmd, 0);
                        let meta = u16::from_be_bytes([p[0], p[1]]) as usize;
                        assert_eq!(meta, if i == 0 { 20 } else { 12 });
                        assert_eq!(&p[2..14], &[0, 0, i + 1, 1, 2, 0, 53, 1, 192, 0, 2, 1]);
                        assert_eq!(&p[meta + 2..], &[0, 2, 9, i]);
                        send_block(
                            &mut s,
                            i == 0,
                            if i == 0 { 0 } else { 1 },
                            &[0, 4, 0, 0, 2, 1, 0, 2, 8, i],
                        )
                        .await;
                        continue;
                    }
                    let mut frame = [0; 4];
                    s.read_exact(&mut frame).await.unwrap();
                    assert_eq!(frame, [0, 2, 9, i]);
                    if i == 0 {
                        s.write_all(&[0, 0]).await.unwrap()
                    }
                    s.write_all(&[0, 2, 8, i]).await.unwrap();
                    s.flush().await.unwrap()
                }
            });
            let session = out.dial_udp(&target()).await.unwrap();
            for i in 0..2 {
                session.send(&[9, i]).await.unwrap();
                assert_eq!(session.recv().await.unwrap(), [8, i])
            }
            server.await.unwrap()
        }
    })
    .await
    .unwrap()
}
