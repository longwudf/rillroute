//! One bounded queue and one cancellation domain per client/destination pair.
use crate::atomic::AtomicU64;
use crate::{
    inbound::FlowRoute,
    netutil::{resolve_host_ips, TargetAddr},
    state::State,
    tls,
};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{atomic::Ordering, Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

pub type Io<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;
pub type Dial<'a> = Io<'a, Box<dyn UdpSession>>;
/// Target-bound sessions also support protocols with one destination per stream.
/// Receive futures are kept alive across sends to preserve partial stream frames.
pub trait UdpSession: Send + Sync {
    fn send<'a>(&'a self, data: &'a [u8]) -> Io<'a, ()>;
    fn recv(&self) -> Io<'_, Vec<u8>>;
}
pub(crate) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "无效的 UDP 帧")
}
pub(crate) async fn socket(remote: SocketAddr) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind(if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    crate::netutil::mark(&s)?;
    s.connect(remote).await?;
    Ok(s)
}
pub(crate) async fn resolve(target: &TargetAddr, dns: SocketAddr) -> io::Result<SocketAddr> {
    match target {
        TargetAddr::Ip(a) => Ok(*a),
        TargetAddr::Domain(h, p) => resolve_host_ips(h, dns, "ipv4_first")
            .await?
            .first()
            .map(|ip| SocketAddr::new(*ip, *p))
            .ok_or_else(invalid),
    }
}
pub(crate) async fn direct(
    target: &TargetAddr,
    dns: SocketAddr,
) -> io::Result<Box<dyn UdpSession>> {
    Ok(Box::new(socket(resolve(target, dns).await?).await?))
}
// Allocate only after readiness. No 64 KiB buffer is held by an idle socket.
pub(crate) async fn receive(s: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    loop {
        s.readable().await?;
        // MSG_PEEK preserves datagrams on Unix truncation and Winsock WSAEMSGSIZE.
        thread_local! {
            // GNU Windows expands even a const initializer through a lazy TLS shim.
            #[cfg_attr(all(windows,target_env="gnu"),allow(clippy::missing_const_for_thread_local))]
            static SCRATCH: std::cell::RefCell<[u8;MTU]> = const {std::cell::RefCell::new([0;MTU])};
        }
        let size = match SCRATCH.with(|b| s.try_peek_from(&mut *b.borrow_mut())) {
            Ok((n, _)) if n < MTU => n.max(1),
            Ok(_) => 65536,
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(10040) => 65536,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        let mut buf = vec![0; size];
        match s.try_recv_from(&mut buf) {
            Ok((n, a)) => {
                buf.truncate(n);
                return Ok((buf, a));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}
impl UdpSession for UdpSocket {
    fn send<'a>(&'a self, data: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move { self.send(data).await.map(|_| ()) })
    }
    fn recv(&self) -> Io<'_, Vec<u8>> {
        Box::pin(async move { Ok(receive(self).await?.0) })
    }
}

pub(crate) fn parse(data: &[u8]) -> io::Result<(TargetAddr, &[u8])> {
    let n = match data.first() {
        Some(1) => 5,
        Some(4) => 17,
        Some(3) => 2 + usize::from(*data.get(1).ok_or_else(invalid)?),
        _ => return Err(invalid()),
    };
    if data.len() < n + 2 || n == 2 {
        return Err(invalid());
    }
    let port = u16::from_be_bytes([data[n], data[n + 1]]);
    let target = if data[0] == 3 {
        TargetAddr::Domain(
            std::str::from_utf8(&data[2..n])
                .map_err(|_| invalid())?
                .to_ascii_lowercase(),
            port,
        )
    } else {
        let ip = if n == 5 {
            IpAddr::from(<[u8; 4]>::try_from(&data[1..n]).unwrap())
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&data[1..n]).unwrap())
        };
        TargetAddr::Ip(SocketAddr::new(ip, port))
    };
    Ok((target, &data[n + 2..]))
}
pub(crate) fn socks_frame(target: &TargetAddr, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0, 0, 0];
    frame.extend(target.to_socks5_bytes());
    frame.extend_from_slice(data);
    frame
}
pub(crate) fn unpack(data: &[u8]) -> io::Result<(TargetAddr, &[u8])> {
    parse(data.strip_prefix(&[0, 0, 0]).ok_or_else(invalid)?)
}

const MTU: usize = 4096;
type Pool = Arc<Mutex<Vec<Vec<u8>>>>;
struct Packet {
    data: Vec<u8>,
    pool: Pool,
    _bytes: OwnedSemaphorePermit,
}
impl Drop for Packet {
    fn drop(&mut self) {
        if self.data.capacity() == MTU {
            let mut p = self.pool.lock().unwrap();
            if p.len() < 16 {
                self.data.clear();
                p.push(std::mem::take(&mut self.data))
            }
        }
    }
}
#[derive(Hash, PartialEq, Eq, Clone)]
struct Key {
    association: u64,
    client: SocketAddr,
    original: TargetAddr,
}
struct Entry {
    id: u64,
    tx: mpsc::Sender<Packet>,
    _stop: tokio::sync::oneshot::Sender<()>,
}
pub(crate) struct Nat {
    cap: usize,
    slots: Arc<Semaphore>,
    entries: Mutex<HashMap<Key, Entry>>,
    budget: Arc<Semaphore>,
    pool: Pool,
    seq: AtomicU64,
}
pub(crate) enum ReturnPath {
    #[cfg(feature = "tun")]
    Tun(mpsc::Sender<Vec<u8>>, usize),
    Socks(Arc<UdpSocket>),
    #[cfg(all(target_os = "linux", feature = "tproxy"))]
    Transparent(Option<Arc<UdpSocket>>),
}
impl ReturnPath {
    async fn reply(&mut self, key: &Key, data: &[u8]) -> io::Result<()> {
        match self {
            #[cfg(all(target_os = "linux", feature = "tproxy"))]
            Self::Transparent(socket) => {
                let TargetAddr::Ip(addr) = key.original else {
                    return Err(invalid());
                };
                crate::tproxy::reply(socket, addr, key.client, data).await?;
            }
            #[cfg(feature = "tun")]
            Self::Tun(tx, mtu) => {
                let TargetAddr::Ip(addr) = key.original else {
                    return Err(invalid());
                };
                tx.try_send(crate::netstack::datagram(addr, key.client, data, *mtu)?)
                    .map_err(|_| io::ErrorKind::WouldBlock)?;
            }
            Self::Socks(sock) => {
                sock.send_to(&socks_frame(&key.original, data), key.client)
                    .await?;
            }
        }
        Ok(())
    }
}
pub(crate) struct Association(pub(crate) Arc<State>, pub(crate) u64);
impl Drop for Association {
    fn drop(&mut self) {
        self.0
            .nat
            .entries
            .lock()
            .unwrap()
            .retain(|k, _| k.association != self.1)
    }
}
struct Guard {
    state: Arc<State>,
    key: Key,
    id: u64,
}
impl Drop for Guard {
    fn drop(&mut self) {
        let mut entries = self.state.nat.entries.lock().unwrap();
        if entries.get(&self.key).is_some_and(|v| v.id == self.id) {
            entries.remove(&self.key);
        }
        self.state.telemetry.finish_flow(self.id);
        #[cfg(feature = "dns")]
        if let Some(IpAddr::V4(ip)) = self.key.original.ip() {
            if ip.octets()[..2] == [198, 18] {
                self.state.dns.fake_pool.lock().unwrap().unpin(ip)
            }
        }
    }
}
impl Nat {
    pub fn new(slots: usize) -> Self {
        let cap = if slots <= 64 {
            64
        } else if slots <= 160 {
            128
        } else {
            256
        };
        Self {
            cap,
            slots: Arc::new(Semaphore::new(cap)),
            entries: Mutex::new(HashMap::new()),
            budget: Arc::new(Semaphore::new(cap * MTU)),
            pool: Default::default(),
            seq: AtomicU64::new(1),
        }
    }
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
    pub async fn drain(&self) {
        self.clear();
        drop(self.slots.acquire_many(self.cap as u32).await);
    }
    pub fn clear(&self) {
        self.entries.lock().unwrap().clear()
    }
    pub fn association(&self, st: Arc<State>) -> Association {
        Association(st, self.seq.fetch_add(1, Ordering::Relaxed))
    }
    fn packet(&self, data: &[u8]) -> Option<Packet> {
        let bytes = self
            .budget
            .clone()
            .try_acquire_many_owned(data.len().max(MTU) as u32)
            .ok()?;
        let mut buf = if data.len() > MTU {
            Vec::with_capacity(data.len())
        } else {
            self.pool
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(MTU))
        };
        buf.extend_from_slice(data);
        Some(Packet {
            data: buf,
            pool: self.pool.clone(),
            _bytes: bytes,
        })
    }
}
// Limit each untrusted LAN client to half the shared pool, but a local
// single-client SOCKS or TUN deployment can use the configured global limit.
fn per_client_cap(cap: usize, ip: IpAddr, tun: bool) -> usize {
    if ip.to_canonical().is_loopback() || tun {
        cap
    } else {
        (cap / 2).max(1)
    }
}
impl Association {
    pub(crate) fn dispatch(
        &self,
        client: SocketAddr,
        original: TargetAddr,
        mut path: ReturnPath,
        data: &[u8],
    ) {
        let st = &self.0;
        let nat = &st.nat;
        let snap = st.current.read().unwrap();
        let reject = || {
            st.telemetry.refused.fetch_add(1, Ordering::Relaxed);
        };
        if !snap.config.udp || original.port() == 0 {
            return reject();
        }
        let key = Key {
            association: self.1,
            client,
            original,
        };
        let mut entries = nat.entries.lock().unwrap();
        let Some(packet) = nat.packet(data) else {
            return reject();
        };
        if let Some(entry) = entries.get(&key) {
            if entry.tx.try_send(packet).is_err() {
                reject()
            }
            return;
        }
        let cap = snap.config.udp_max_sessions.unwrap_or(nat.cap).min(nat.cap);
        #[cfg(feature = "tun")]
        let tun = matches!(path, ReturnPath::Tun(..));
        #[cfg(not(feature = "tun"))]
        let tun = false;
        if entries.len() >= cap
            || entries
                .keys()
                .filter(|k| k.client.ip() == client.ip())
                .count()
                >= per_client_cap(cap, client.ip(), tun)
        {
            return reject();
        }
        let Ok(slot) = nat.slots.clone().try_acquire_owned() else {
            return reject();
        };
        let target = key.original.clone();
        #[cfg(feature = "dns")]
        let target = match target.ip() {
            Some(IpAddr::V4(ip)) if ip.octets()[..2] == [198, 18] => {
                let Some(domain) = st.dns.fake_pool.lock().unwrap().lookup_and_pin(ip) else {
                    return reject();
                };
                TargetAddr::Domain(domain, target.port())
            }
            _ => target,
        };
        let mut route = FlowRoute::mixed(st, target, client);
        route.udp = true;
        route.destination_ip = key.original.ip();
        route.transparent = !matches!(path, ReturnPath::Socks(_));
        let via = if tun {
            "Tun"
        } else if route.transparent {
            "TProxy"
        } else {
            "Socks5"
        };
        let (out, chain, rule) =
            route.resolve(&snap.rules, &snap.proxies, &snap.config.mixed, None);
        let dial = route.dial_target(out.kind(), &snap.config);
        snap.proxies.note_use(&chain);
        let (id, up, down, mut cancel) =
            st.telemetry
                .register_flow(route, chain, out.name().to_owned(), rule, via.into());
        let ttl = Duration::from_secs(snap.config.udp_timeout);
        let (tx, mut rx) = mpsc::channel::<Packet>(4);
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        entries.insert(
            key.clone(),
            Entry {
                id,
                tx,
                _stop: stop,
            },
        );
        let guard = Guard {
            state: st.clone(),
            key,
            id,
        };
        tls::spawn(async move {
            let st = &guard.state;
            let t = &st.telemetry;
            let run = async {
                let session = timeout(Duration::from_secs(10), out.dial_udp(&dial)).await??;
                t.mark_connected(id);
                let mut next = session.recv();
                enum Transfer {
                    Reply(Vec<u8>),
                    Request(Option<Packet>),
                }
                let mut first = Some(packet);
                loop {
                    let packet = if let Some(p) = first.take() {
                        p
                    } else {
                        let response = tokio::select! {
                            data=&mut next=>Transfer::Reply(data?),
                            p=rx.recv()=>Transfer::Request(p),
                            _=tokio::time::sleep(ttl)=>{
                                t.idle_closed.fetch_add(1,Ordering::Relaxed);
                                break
                            }
                        };
                        match response {
                            Transfer::Reply(buf) => {
                                path.reply(&guard.key, &buf).await?;
                                down.fetch_add(buf.len() as u64, Ordering::Relaxed);
                                t.down_total.fetch_add(buf.len() as u64, Ordering::Relaxed);
                                next = session.recv();
                                continue;
                            }
                            Transfer::Request(Some(p)) => p,
                            Transfer::Request(None) => break,
                        }
                    };
                    timeout(Duration::from_secs(10), session.send(&packet.data)).await??;
                    up.fetch_add(packet.data.len() as u64, Ordering::Relaxed);
                    t.up_total
                        .fetch_add(packet.data.len() as u64, Ordering::Relaxed);
                }
                Ok::<(), io::Error>(())
            };
            let result = tokio::select! {
                biased;
                _=&mut stopped=>Ok(()),
                _=&mut cancel=>Ok(()),
                result=run=>result
            };
            if let Err(e) = result {
                t.failed.fetch_add(1, Ordering::Relaxed);
                t.log("错误", "UDP", &format!("{}: {e}", out.name()));
            }
            drop(guard);
            drop(slot);
        });
    }
}
pub(crate) async fn associate(
    mut client: TcpStream,
    peer: SocketAddr,
    st: Arc<State>,
    port: u16,
) -> io::Result<()> {
    let relay = Arc::new(UdpSocket::bind(SocketAddr::new(client.local_addr()?.ip(), 0)).await?);
    let mut response = vec![5, 0, 0];
    response.extend(TargetAddr::Ip(relay.local_addr()?).to_socks5_bytes());
    client.write_all(&response).await?;
    let assoc = st.nat.association(st.clone());
    let mut bound = (port != 0).then_some(port);
    let mut end = [0];
    loop {
        let (buf, src) = tokio::select! {
            biased;
            _=client.read(&mut end)=>return Ok(()),
            packet=receive(&relay)=>packet?,
        };
        if src.ip() != peer.ip() || bound.is_some_and(|p| p != src.port()) {
            continue;
        }
        if let Ok((target, payload)) = unpack(&buf) {
            bound = Some(src.port());
            assoc.dispatch(src, target, ReturnPath::Socks(relay.clone()), payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_limits() {
        assert_eq!(per_client_cap(32, "127.0.0.1".parse().unwrap(), false), 32);
        assert_eq!(
            per_client_cap(32, "::ffff:127.0.0.1".parse().unwrap(), false),
            32
        );
        assert_eq!(per_client_cap(32, "10.0.0.1".parse().unwrap(), true), 32);
        assert_eq!(per_client_cap(4, "10.0.0.1".parse().unwrap(), false), 2);
    }
    #[test]
    fn buffer_budget() {
        let nat = Nat::new(64);
        drop(nat.packet(&[7; 4096]).unwrap());
        drop(nat.packet(&[7; 65000]).unwrap());
        assert_eq!(nat.pool.lock().unwrap().len(), 1);
        let batch: Vec<_> = (0..64).map(|_| nat.packet(b"a").unwrap()).collect();
        assert!(nat.packet(b"a").is_none());
        drop(batch);
        assert_eq!(nat.budget.available_permits(), 64 * MTU);
        assert_eq!(nat.pool.lock().unwrap().len(), 16);
    }
}
