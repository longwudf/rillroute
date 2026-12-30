mod noise;
use super::{DialContext, DialFuture, Outbound};
use crate::{
    config::Node,
    netstack::{self, Budget, Packet, Sockets, Stack},
    netutil::TargetAddr,
    udp::{self, UdpSession},
};
use base64::Engine;
use noise::{Identity, Pending, Session};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, Mutex as AsyncMutex},
    time::{timeout, Instant},
};

#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct Options {
    ip: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    private_key: String,
    public_key: String,
    pre_shared_key: Option<String>,
    #[serde(default)]
    reserved: [u8; 3],
    mtu: Option<u16>,
    #[serde(default)]
    remote_dns_resolve: bool,
    #[serde(default)]
    dns: Vec<IpAddr>,
    #[serde(default)]
    persistent_keepalive: u16,
    #[serde(skip)]
    pub(crate) budget: Budget,
}
impl Drop for Options {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
        self.pre_shared_key.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for Options {}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WireGuard(redacted)")
    }
}
impl Options {
    fn ips(&self) -> impl Iterator<Item = IpAddr> {
        self.ip
            .map(IpAddr::V4)
            .into_iter()
            .chain(self.ipv6.map(IpAddr::V6))
    }
    fn mtu(&self) -> usize {
        self.mtu.unwrap_or(1420) as usize
    }
    fn source(&self, dst: SocketAddr) -> io::Result<SocketAddr> {
        let ip = self
            .ips()
            .find(|i| i.is_ipv4() == dst.is_ipv4())
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        Ok(SocketAddr::new(ip, 49152 + (rand::random::<u16>() % 16384)))
    }
    fn identity(&self) -> Result<Identity, String> {
        let key = |s: &str| -> Result<noise::Key, String> {
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .ok()
                .and_then(|b| zeroize::Zeroizing::new(b).as_slice().try_into().ok())
                .ok_or_else(|| "WireGuard 密钥格式无效".into())
        };
        let sk = zeroize::Zeroizing::new(key(&self.private_key)?);
        let id = Identity {
            sk: (*sk).into(),
            peer: key(&self.public_key)?,
            psk: self
                .pre_shared_key
                .as_deref()
                .map(key)
                .transpose()?
                .unwrap_or_default(),
            reserved: self.reserved,
        };
        if *sk == [0; 32] || !id.valid() {
            return Err("WireGuard 密钥无效".into());
        }
        if self.ips().next().is_none()
            || self.ips().any(|a| a.is_unspecified() || a.is_multicast())
            || !(if self.ipv6.is_some() { 1280 } else { 576 }..=9000).contains(&self.mtu())
        {
            return Err("WireGuard 隧道地址或 MTU 无效".into());
        }
        if self.remote_dns_resolve
            && (self.dns.is_empty()
                || self
                    .dns
                    .iter()
                    .any(|i| self.source((*i, 53).into()).is_err()))
        {
            return Err("WireGuard remote-dns-resolve 需要可达的 dns 地址".into());
        }
        Ok(id)
    }
}
pub struct WireGuard {
    node: Node,
    ctx: DialContext,
    opts: Options,
    identity: Arc<Identity>,
    link: AsyncMutex<Option<Arc<Link>>>,
}
type Peers = Arc<Mutex<HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>>>>;
struct Link {
    sockets: Sockets,
    peers: Peers,
    tx: mpsc::Sender<Vec<u8>>,
}
struct Datagram {
    link: Arc<Link>,
    local: SocketAddr,
    remote: SocketAddr,
    mtu: usize,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}
impl Drop for Datagram {
    fn drop(&mut self) {
        self.link
            .peers
            .lock()
            .unwrap()
            .remove(&(self.local, self.remote));
    }
}
impl UdpSession for Datagram {
    fn send<'a>(&'a self, data: &'a [u8]) -> udp::Io<'a, ()> {
        Box::pin(async move {
            let p = netstack::datagram(self.local, self.remote, data, self.mtu)?;
            self.link
                .tx
                .send(p)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        })
    }
    fn recv(&self) -> udp::Io<'_, Vec<u8>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            tokio::select! {
            p=rx.recv()=>p.ok_or_else(||io::ErrorKind::BrokenPipe.into()),
            _=self.link.tx.closed()=>Err(io::ErrorKind::BrokenPipe.into())
            }
        })
    }
}
impl WireGuard {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let opts = node.wireguard.clone().ok_or("缺少 WireGuard 配置")?;
        let identity = Arc::new(opts.identity()?);
        if !ctx.has_udp_path() {
            return Err("WireGuard 需要 UDP 中继".into());
        }
        Ok(Self {
            node,
            ctx,
            opts,
            identity,
            link: AsyncMutex::new(None),
        })
    }
    async fn connect(&self) -> io::Result<Arc<Link>> {
        let mut guard = self.link.lock().await;
        if let Some(l) = &*guard {
            if !l.tx.is_closed() {
                return Ok(l.clone());
            }
        }
        let target = TargetAddr::Domain(self.node.server.clone(), self.node.port);
        let path = self.ctx.udp_path(&target).await?;
        self.launch(path, &mut guard).await
    }
    async fn launch(
        &self,
        path: Box<dyn UdpSession>,
        guard: &mut Option<Arc<Link>>,
    ) -> io::Result<Arc<Link>> {
        let session = timeout(Duration::from_secs(15), handshake(&self.identity, &*path)).await??;
        let stack = Stack::new(
            self.opts.ips(),
            self.opts.mtu(),
            self.opts.budget.clone(),
            false,
        );
        let (tx, rx) = mpsc::channel(32);
        let link = Arc::new(Link {
            sockets: stack.sockets.clone(),
            tx,
            peers: Default::default(),
        });
        let driver = Driver {
            stack,
            path: path.into(),
            session,
            previous: None,
            pending: None,
            identity: self.identity.clone(),
            peers: link.peers.clone(),
            opts: self.opts.clone(),
            last_sent: Instant::now(),
        };
        tokio::spawn(driver.run(rx));
        *guard = Some(link.clone());
        Ok(link)
    }
    fn datagram(&self, l: &Arc<Link>, remote: SocketAddr) -> io::Result<Datagram> {
        let mut peers = l.peers.lock().unwrap();
        if peers.len() >= 256 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        for _ in 0..32 {
            let local = self.opts.source(remote)?;
            if let std::collections::hash_map::Entry::Vacant(e) = peers.entry((local, remote)) {
                let (tx, rx) = mpsc::channel(8);
                e.insert(tx);
                return Ok(Datagram {
                    link: l.clone(),
                    local,
                    remote,
                    mtu: self.opts.mtu(),
                    rx: AsyncMutex::new(rx),
                });
            }
        }
        Err(io::ErrorKind::AddrInUse.into())
    }
    async fn resolve(&self, l: &Arc<Link>, target: &TargetAddr) -> io::Result<SocketAddr> {
        let TargetAddr::Domain(host, port) = target else {
            return udp::resolve(target, self.ctx.upstream_dns).await;
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok((ip, *port).into());
        }
        for ty in [1, 28] {
            if (ty == 1 && self.opts.ip.is_none()) || (ty == 28 && self.opts.ipv6.is_none()) {
                continue;
            }
            let servers = if self.opts.remote_dns_resolve {
                self.opts.dns.iter().map(|i| (*i, 53).into()).collect()
            } else {
                vec![self.ctx.upstream_dns]
            };
            for server in servers {
                let ips = if self.opts.remote_dns_resolve {
                    let (id, q) = crate::netutil::dns_request(host, ty)?;
                    let s = self.datagram(l, server)?;
                    s.send(&q).await?;
                    let Ok(Ok(p)) = timeout(Duration::from_secs(3), s.recv()).await else {
                        continue;
                    };
                    if p.get(2).is_none_or(|x| x & 0x80 == 0)
                        || p.get(12..q.len()) != Some(&q[12..])
                    {
                        continue;
                    }
                    crate::netutil::dns_response(id, &p)
                } else {
                    crate::netutil::dns_query_simple(server, host, ty).await
                };
                if let Some(ip) = ips
                    .unwrap_or_default()
                    .into_iter()
                    .find(|ip| ip.is_ipv4() == (ty == 1))
                {
                    return Ok((ip, *port).into());
                }
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }
}
fn open_tcp_socket(
    sockets: &Sockets,
    dst: SocketAddr,
    mut source: impl FnMut() -> io::Result<SocketAddr>,
) -> io::Result<netstack::Stream> {
    // A collision of one ephemeral local port must not fail a new connection.
    for _ in 0..32 {
        match sockets.add(source()?, dst, false) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            result => return result,
        }
    }
    Err(io::ErrorKind::AddrInUse.into())
}
impl Outbound for WireGuard {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "wireguard"
    }
    fn supports_udp(&self) -> bool {
        self.node.udp
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let l = self.connect().await?;
            let dst = self.resolve(&l, target).await?;
            let s = open_tcp_socket(&l.sockets, dst, || self.opts.source(dst))?;
            s.ready().await?;
            Ok(Box::new(s) as crate::transport::BoxStream)
        })
    }
    fn dial_udp<'a>(&'a self, target: &'a TargetAddr) -> udp::Dial<'a> {
        Box::pin(async move {
            self.ctx.check_udp(&self.node)?;
            let l = self.connect().await?;
            let dst = self.resolve(&l, target).await?;
            Ok(Box::new(self.datagram(&l, dst)?) as Box<dyn UdpSession>)
        })
    }
}

async fn handshake(id: &Identity, path: &dyn UdpSession) -> io::Result<Session> {
    loop {
        let mut p = id.start();
        path.send(&p.packet).await?;
        let end = Instant::now() + Duration::from_secs(5);
        while let Ok(r) = tokio::time::timeout_at(end, path.recv()).await {
            let r = r?;
            if let Some(mut s) = id.complete(&p, &r) {
                #[cfg(test)]
                {
                    let mut altered = r.clone();
                    altered[60] ^= 1;
                    assert!(id.complete(&p, &altered).is_none());
                }
                path.send(&s.seal(vec![], 0)).await?;
                return Ok(s);
            }
            if id.cookie(&mut p, &r) {
                path.send(&p.packet).await?
            }
        }
    }
}
struct Driver {
    stack: Stack,
    path: Arc<dyn UdpSession>,
    session: Session,
    previous: Option<Session>,
    pending: Option<Pending>,
    identity: Arc<Identity>,
    peers: Peers,
    opts: Options,
    last_sent: Instant,
}
impl Driver {
    async fn send(&mut self, p: Vec<u8>) -> io::Result<()> {
        let frame = self.session.seal(p, self.opts.mtu());
        self.path.send(&frame).await?;
        self.last_sent = Instant::now();
        Ok(())
    }
    async fn run(mut self, mut rx: mpsc::Receiver<Vec<u8>>) -> io::Result<()> {
        let mut input = None;
        let mut last_data = Instant::now();
        let mut response_due = None;
        let wake = self.stack.sockets.notify.clone();
        // A relay can frame UDP on a byte stream. Preserve partial reads across timer ticks.
        let path = self.path.clone();
        let mut receive = path.recv();
        loop {
            if self.session.expired() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if self.previous.as_ref().is_some_and(Session::expired) {
                self.previous = None
            }
            if last_data.elapsed().as_secs() > 180
                && self.opts.persistent_keepalive == 0
                && self.stack.sockets.idle()
                && self.peers.lock().unwrap().is_empty()
            {
                return Ok(());
            }
            if self.session.stale()
                && self
                    .pending
                    .as_ref()
                    .is_none_or(|p| p.since.elapsed().as_secs() >= 5)
            {
                let p = self.identity.start();
                self.path.send(&p.packet).await?;
                self.pending = Some(p)
            }
            let delay = self.stack.poll(input.take());
            while let Some(p) = self.stack.pop() {
                self.send(p).await?;
                last_data = Instant::now()
            }
            let ka = self.opts.persistent_keepalive as u64;
            if (ka > 0 && self.last_sent.elapsed().as_secs() >= ka)
                || response_due
                    .is_some_and(|t: Instant| self.last_sent < t && t.elapsed().as_secs() >= 10)
            {
                self.send(vec![]).await?;
                response_due = None
            }
            tokio::select! {
            _=wake.notified()=>{},
            _=tokio::time::sleep(delay)=>{},
            p=rx.recv(),if !rx.is_closed()=>{if let Some(p)=p{self.send(p).await?;last_data=Instant::now()}},
            r=&mut receive=>{
            receive=path.recv();
            let r=r?;
            if let Some(p)=&mut self.pending{
            if let Some(s)=self.identity.complete(p,&r){self.previous=Some(std::mem::replace(&mut self.session,s));self.pending=None;self.send(vec![]).await?;continue}
            if self.identity.cookie(p,&r){self.path.send(&p.packet).await?;continue}
            }
            let Some(b)=self.session.open(&r).or_else(||self.previous.as_mut()?.open(&r))else{continue};
            if b.is_empty(){continue}last_data=Instant::now();
            if response_due.is_none_or(|t|t<=self.last_sent){response_due=Some(last_data)}
            match netstack::parse(&b){
            Some(Packet::Tcp(src,dst,syn)) if self.opts.ips().any(|ip|ip==dst.ip()) && !syn && src.port()!=0=>input=Some(b),
            Some(Packet::Udp(src,dst,d))=>{if let Some(tx)=self.peers.lock().unwrap().get(&(dst,src)){let _=tx.try_send(d.to_vec());}},
            _=>{}
            }
            }
            }
            if rx.is_closed() && self.stack.sockets.idle() {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    fn client() -> WireGuard {
        let opts:Options=serde_yaml_ng::from_str("ip: 10.50.1.2\nipv6: fd88::2\nprivate-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\npublic-key: pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=\npre-shared-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n").unwrap();
        WireGuard::new(
            Node {
                udp: true,
                wireguard: Some(opts),
                ..Default::default()
            },
            DialContext {
                nameserver_policy: Default::default(),
                upstream_dns: "127.0.0.1:53".parse().unwrap(),
                family: String::new(),
                pinned_sha256: None,
                skip_verify: false,
                relay: None,
            },
        )
        .unwrap()
    }
    #[tokio::test]
    async fn tcp_retries_occupied_ephemeral_port() {
        let wg = client();
        let stack = Stack::new(wg.opts.ips(), wg.opts.mtu(), wg.opts.budget.clone(), false);
        let dst = "10.50.1.1:443".parse().unwrap();
        let occupied = "10.50.1.2:50000".parse().unwrap();
        let free = "10.50.1.2:50001".parse().unwrap();
        let _first = stack.sockets.add(occupied, dst, false).unwrap();
        let mut candidates = [occupied, free].into_iter();
        let _second =
            open_tcp_socket(&stack.sockets, dst, || Ok(candidates.next().unwrap())).unwrap();
        assert!(candidates.next().is_none());
        let mut attempts = 0;
        let err = open_tcp_socket(&stack.sockets, dst, || {
            attempts += 1;
            Ok(occupied)
        })
        .err()
        .unwrap();
        assert_eq!((err.kind(), attempts), (io::ErrorKind::AddrInUse, 32));
    }

    #[tokio::test]
    async fn silent_peer() {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let path = udp::socket(s.local_addr().unwrap()).await.unwrap();
        let wg = client();
        let mut link = None;
        let mut buf = [0; 148];
        let wait = async {
            let first = s.recv(&mut buf).await.unwrap();
            assert_eq!(first, 148);
            let before = buf;
            let second = s.recv(&mut buf).await.unwrap();
            assert_eq!(second, 148);
            assert_ne!(before[8..40], buf[8..40]);
        };
        let (result, ()) = timeout(Duration::from_secs(20), async {
            tokio::join!(wg.launch(Box::new(path), &mut link), wait)
        })
        .await
        .unwrap();
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
        assert!(link.is_none());
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires isolated Linux kernel WireGuard peer; see docs/wireguard.md"]
    async fn kernel_peer() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        struct Observed(UdpSocket, Arc<AtomicUsize>, Arc<AtomicUsize>);
        impl UdpSession for Observed {
            fn send<'a>(&'a self, b: &'a [u8]) -> udp::Io<'a, ()> {
                Box::pin(async move {
                    self.0.send(b).await?;
                    if b[0] == 4 && b[8..16] == [0; 8] {
                        self.1.fetch_add(1, Ordering::Relaxed);
                    } else if b[0] == 4 && b.len() == 32 {
                        self.2.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                })
            }
            fn recv(&self) -> udp::Io<'_, Vec<u8>> {
                UdpSession::recv(&self.0)
            }
        }
        let keys = Arc::new(AtomicUsize::new(0));
        timeout(Duration::from_secs(145), async {
            let mut wg = client();
            wg.opts.persistent_keepalive = 25;
            let keepalives = Arc::new(AtomicUsize::new(0));
            let path = udp::socket("127.0.0.1:51901".parse().unwrap())
                .await
                .unwrap();
            let mut g = wg.link.lock().await;
            wg.launch(
                Box::new(Observed(path, keys.clone(), keepalives.clone())),
                &mut g,
            )
            .await
            .unwrap();
            drop(g);
            for ip in ["10.50.1.1", "fd88::1"] {
                let bind = SocketAddr::new(ip.parse().unwrap(), 0);
                let u = UdpSocket::bind(bind).await.unwrap();
                let d = wg
                    .dial_udp(&TargetAddr::Ip(u.local_addr().unwrap()))
                    .await
                    .unwrap();
                for i in 1..=2 {
                    d.send(&[i; 37]).await.unwrap();
                    let mut buf = [0; 99];
                    let (n, a) = u.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], &[i; 37]);
                    u.send_to(&[i; 42], a).await.unwrap();
                    assert_eq!(d.recv().await.unwrap(), [i; 42]);
                }
                let t = TcpListener::bind(bind).await.unwrap();
                let mut c = wg
                    .dial_tcp(&TargetAddr::Ip(t.local_addr().unwrap()))
                    .await
                    .unwrap();
                let (mut s, _) = t.accept().await.unwrap();
                c.write_all(b"hello").await.unwrap();
                let mut b = [0; 5];
                s.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"hello");
                s.write_all(b"world").await.unwrap();
                c.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"world");
                if bind.is_ipv4() {
                    while keys.load(Ordering::Relaxed) < 2 {
                        tokio::time::sleep(Duration::from_secs(1)).await
                    }
                    assert!(keepalives.load(Ordering::Relaxed) > 0);
                    c.write_all(b"again").await.unwrap();
                    s.read_exact(&mut b).await.unwrap();
                    assert_eq!(&b, b"again");
                    d.send(b"rekey").await.unwrap();
                    let (n, a) = u.recv_from(&mut b).await.unwrap();
                    assert_eq!(&b[..n], b"rekey");
                    u.send_to(b"reply", a).await.unwrap();
                    assert_eq!(d.recv().await.unwrap(), b"reply");
                }
            }
        })
        .await
        .unwrap();
    }
}
