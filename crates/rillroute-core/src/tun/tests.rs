use super::*;
use crate::{netstack::Budget, Config, Engine};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::Mutex,
    time::timeout,
};
struct Mock {
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: mpsc::Sender<Vec<u8>>,
}
impl PacketDevice for Mock {
    fn read<'a>(&'a self, b: &'a mut [u8]) -> Io<'a, usize> {
        Box::pin(async move {
            let p = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            b[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        })
    }
    fn write<'a>(&'a self, p: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            self.tx
                .send(p.to_vec())
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        })
    }
}
#[tokio::test]
async fn mock_flows() {
    timeout(Duration::from_secs(8), flows(false)).await.unwrap()
}
#[cfg(all(feature = "wireguard", target_os = "linux"))]
#[tokio::test]
#[ignore = "requires isolated WireGuard peer and a local address; see docs/wireguard.md"]
async fn kernel_peer_tun() {
    timeout(Duration::from_secs(18), flows(true)).await.unwrap()
}
async fn flows(tunnel: bool) {
    let host = if tunnel { "10.50.1.1" } else { "127.0.0.1" };
    let bind = format!("{host}:0");
    let extra = if tunnel {
        // Refuse to run outside the fixture. This address exists only on its isolated loopback.
        UdpSocket::bind("192.31.196.1:0").await.unwrap();
        let dns = UdpSocket::bind("10.50.1.1:53").await.unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let mut buf = [0; 512];
                let (n, client) = dns.recv_from(&mut buf).await.unwrap();
                assert_eq!(client.ip().to_string(), "10.50.1.2");
                let mut answer = buf[..n].to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80;
                answer[7] = 1;
                answer.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 50, 1, 1]);
                dns.send_to(&answer, client).await.unwrap();
            }
        });
        r#"
proxies:
  - name: wg
    type: wireguard
    server: 192.31.196.1
    port: 51901
    ip: 10.50.1.2
    private-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    public-key: pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=
    pre-shared-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=
    remote-dns-resolve: true
    dns: [10.50.1.1]
    udp: true
"#
    } else {
        ""
    };
    let (tx, rx) = mpsc::channel(32);
    let (back, mut replies) = mpsc::channel(32);
    let mut cfg=Config::from_yaml(&format!("tun:\n  enable: true\n  stack: smoltcp\n  inet4-address: [172.19.0.1/30]\n  dns-hijack: ['any:53','tcp://any:53']\ndns:\n  enhanced-mode: fake-ip\nrules: ['DOMAIN,echo.example.org,REJECT','MATCH,REJECT']{extra}")).unwrap();
    let engine = Engine::builder(cfg.clone())
        .tun_device(Mock {
            rx: Mutex::new(rx),
            tx: back,
        })
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = "172.19.0.2:44321".parse().unwrap();
    let dns = "1.1.1.1:53".parse().unwrap();
    tx.send(vec![0; 1]).await.unwrap();
    let (id, q) = crate::netutil::dns_request("echo.example.org", 1).unwrap();
    tx.send(netstack::datagram(client, dns, &q, 1500).unwrap())
        .await
        .unwrap();
    let pkt = replies.recv().await.unwrap();
    let Some(Packet::Udp(src, dst, ans)) = netstack::parse(&pkt) else {
        panic!()
    };
    assert_eq!((src, dst), (dns, client));
    let ip = crate::netutil::dns_response(id, ans).unwrap()[0];
    assert!(ip.to_string().starts_with("198.18."));
    cfg.dns.hosts.insert("echo.example.org".into(), host.into());
    cfg.rules.custom_rules[0].target = if tunnel { "wg" } else { "DIRECT" }.into();
    engine.reload(cfg.clone()).await.unwrap();
    let u = UdpSocket::bind(&bind).await.unwrap();
    let fake = (ip, u.local_addr().unwrap().port()).into();
    tx.send(netstack::datagram(client, fake, b"ping", 1500).unwrap())
        .await
        .unwrap();
    let mut b = [0; 8];
    let (n, addr) = u.recv_from(&mut b).await.unwrap();
    assert_eq!(&b[..n], b"ping");
    u.send_to(b"pong", addr).await.unwrap();
    let pkt = replies.recv().await.unwrap();
    let Some(Packet::Udp(src, dst, ans)) = netstack::parse(&pkt) else {
        panic!()
    };
    assert_eq!((src, dst, ans), (fake, client, &b"pong"[..]));
    let t = TcpListener::bind(&bind).await.unwrap();
    let mut stack = Stack::new([client.ip()].into_iter(), 1500, Budget::new(64), false);
    let mut s = stack
        .sockets
        .add(client, (ip, t.local_addr().unwrap().port()).into(), false)
        .unwrap();
    let mut ds = stack
        .sockets
        .add((client.ip(), 44322).into(), dns, false)
        .unwrap();
    let pump = tokio::spawn(async move {
        let mut input = None;
        let wake = stack.sockets.notify.clone();
        loop {
            let delay = stack.poll(input.take());
            while let Some(p) = stack.pop() {
                if tx.send(p).await.is_err() {
                    return;
                }
            }
            tokio::select! {p=replies.recv()=>{if p.is_none(){return}input=p},_=wake.notified()=>{},_=tokio::time::sleep(delay)=>{}}
        }
    });
    s.ready().await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let (mut remote, _) = t.accept().await.unwrap();
    remote.read_exact(&mut b[..4]).await.unwrap();
    assert_eq!(&b[..4], b"ping");
    remote.write_all(b"pong").await.unwrap();
    s.read_exact(&mut b[..4]).await.unwrap();
    assert_eq!(&b[..4], b"pong");
    ds.ready().await.unwrap();
    ds.write_u16(q.len() as u16).await.unwrap();
    ds.write_all(&q).await.unwrap();
    let mut answer = vec![0; ds.read_u16().await.unwrap() as usize];
    ds.read_exact(&mut answer).await.unwrap();
    assert_eq!(
        crate::netutil::dns_response(id, &answer).unwrap()[0].to_string(),
        host
    );
    let mut bad = cfg.clone();
    bad.tun.as_mut().unwrap().device = "bad".into();
    assert!(engine.reload(bad).await.is_err());
    assert_eq!(engine.reload(cfg.clone()).await.unwrap(), 0);
    cfg.rules.custom_rules[0].target = "REJECT".into();
    assert_eq!(engine.reload(cfg).await.unwrap(), 2);
    engine.shutdown().await;
    pump.abort();
}
#[test]
fn ipv6_datagram() {
    let a = "[fd00::1]:111".parse().unwrap();
    let b = "[fd00::2]:222".parse().unwrap();
    let mut buf = netstack::datagram(a, b, b"v6", 1280).unwrap();
    let Some(Packet::Udp(src, dst, p)) = netstack::parse(&buf) else {
        panic!()
    };
    assert_eq!((src, dst, p), (a, b, &b"v6"[..]));
    buf[49] ^= 4;
    assert!(netstack::parse(&buf).is_none())
}
