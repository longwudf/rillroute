//! IP-only smoltcp driver. A shared semaphore accounts for both TCP rings.
use smoltcp::{
    iface::{Interface, SocketHandle, SocketSet},
    phy::{self, ChecksumCapabilities},
    socket::tcp,
    time::Instant as Tick,
    wire::*,
};
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

#[derive(Clone, Debug)]
pub(crate) struct Budget {
    slots: Arc<Semaphore>,
    window: usize,
}
impl Budget {
    pub fn new(slots: usize) -> Self {
        let (n, k) = match slots {
            0..=64 => (32, 16),
            65..=160 => (96, 32),
            _ => (192, 64),
        };
        Self {
            slots: Arc::new(Semaphore::new(n)),
            window: k * 1024,
        }
    }
}
impl PartialEq for Budget {
    fn eq(&self, other: &Self) -> bool {
        self.window == other.window
    }
}
impl Default for Budget {
    fn default() -> Self {
        Self::new(160)
    }
}

pub fn datagram(src: SocketAddr, dst: SocketAddr, data: &[u8], mtu: usize) -> io::Result<Vec<u8>> {
    if src.is_ipv4() != dst.is_ipv4()
        || data.len() + if src.is_ipv4() { 28 } else { 48 } > mtu.min(65535)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (a, b) = (src.ip().into(), dst.ip().into());
    let ip = IpRepr::new(a, b, IpProtocol::Udp, 8 + data.len(), 64);
    let mut buf = vec![0; ip.header_len() + 8 + data.len()];
    let caps = ChecksumCapabilities::default();
    ip.emit(&mut buf[..], &caps);
    UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut buf[ip.header_len()..]),
        &a,
        &b,
        data.len(),
        |p| p.copy_from_slice(data),
        &caps,
    );
    Ok(buf)
}
pub enum Packet<'a> {
    Udp(SocketAddr, SocketAddr, &'a [u8]),
    Tcp(SocketAddr, SocketAddr, bool),
}
pub fn parse(raw: &[u8]) -> Option<Packet<'_>> {
    let caps = ChecksumCapabilities::default();
    let (a, b, proto, p): (IpAddress, IpAddress, _, _) = match raw.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(raw).ok()?;
            Ipv4Repr::parse(&ip, &caps).ok()?;
            if ip.more_frags() || ip.frag_offset() != 0 {
                return None;
            }
            (
                ip.src_addr().into(),
                ip.dst_addr().into(),
                ip.next_header(),
                ip.payload(),
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(raw).ok()?;
            Ipv6Repr::parse(&ip).ok()?;
            (
                ip.src_addr().into(),
                ip.dst_addr().into(),
                ip.next_header(),
                ip.payload(),
            )
        }
        _ => return None,
    };
    let addr = |ip: IpAddress, port| SocketAddr::new(ip.into(), port);
    match proto {
        IpProtocol::Udp => {
            let u = UdpPacket::new_checked(p).ok()?;
            UdpRepr::parse(&u, &a, &b, &caps).ok()?;
            if u.len() as usize != p.len() || (raw[0] >> 4 == 6 && u.checksum() == 0) {
                return None;
            }
            Some(Packet::Udp(
                addr(a, u.src_port()),
                addr(b, u.dst_port()),
                u.payload(),
            ))
        }
        IpProtocol::Tcp => {
            let t = TcpPacket::new_checked(p).ok()?;
            TcpRepr::parse(&t, &a, &b, &caps).ok()?;
            Some(Packet::Tcp(
                addr(a, t.src_port()),
                addr(b, t.dst_port()),
                t.syn() && !t.ack(),
            ))
        }
        _ => None,
    }
}
struct Device {
    mtu: usize,
    input: Option<Vec<u8>>,
    out: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut p = vec![0; len];
        let r = f(&mut p);
        self.0.push_back(p);
        r
    }
}
impl phy::Device for Device {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> phy::DeviceCapabilities {
        let mut c = phy::DeviceCapabilities::default();
        c.medium = phy::Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
    fn receive(&mut self, _: Tick) -> Option<(Rx, Tx<'_>)> {
        if self.out.len() >= 32 {
            return None;
        }
        Some((Rx(self.input.take()?), Tx(&mut self.out)))
    }
    fn transmit(&mut self, _: Tick) -> Option<Tx<'_>> {
        (self.out.len() < 32).then_some(Tx(&mut self.out))
    }
}
struct Entry {
    expired: Arc<Notify>,
    h: SocketHandle,
    _permit: OwnedSemaphorePermit,
    done: bool,
    last: Instant,
    local: SocketAddr,
    remote: SocketAddr,
}
struct Inner {
    iface: Interface,
    set: SocketSet<'static>,
    entries: Vec<Entry>,
    closed: bool,
}
#[derive(Clone)]
pub struct Sockets {
    inner: Arc<Mutex<Inner>>,
    pub notify: Arc<Notify>,
    budget: Budget,
}
pub struct Stack {
    pub sockets: Sockets,
    dev: Device,
    start: Instant,
}
impl Stack {
    pub fn new(ips: impl Iterator<Item = IpAddr>, mtu: usize, budget: Budget, any: bool) -> Self {
        let mut dev = Device {
            mtu,
            input: None,
            out: VecDeque::new(),
        };
        let mut cfg = smoltcp::iface::Config::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut dev, Tick::ZERO);
        iface.set_any_ip(any);
        for ip in ips {
            iface.update_ip_addrs(|v| {
                v.push(IpCidr::new(ip.into(), if ip.is_ipv4() { 32 } else { 128 }))
                    .unwrap()
            });
            match ip {
                IpAddr::V4(a) => {
                    iface.routes_mut().add_default_ipv4_route(a).unwrap();
                }
                IpAddr::V6(a) => {
                    iface.routes_mut().add_default_ipv6_route(a).unwrap();
                }
            }
        }
        Self {
            dev,
            start: Instant::now(),
            sockets: Sockets {
                inner: Arc::new(Mutex::new(Inner {
                    iface,
                    set: SocketSet::new(vec![]),
                    entries: vec![],
                    closed: false,
                })),
                budget,
                notify: Arc::new(Notify::new()),
            },
        }
    }
    pub fn poll(&mut self, input: Option<Vec<u8>>) -> Duration {
        let mut inner = self.sockets.inner.lock().unwrap();
        let Inner {
            iface,
            set,
            entries,
            ..
        } = &mut *inner;
        let now = Tick::from_millis(self.start.elapsed().as_millis() as i64);
        if input.is_some() {
            self.dev.input = input
        }
        let had_input = self.dev.input.is_some();
        iface.poll(now, &mut self.dev, set);
        let consumed_input = had_input && self.dev.input.is_none();
        entries.retain_mut(|e| {
            let s = set.get_mut::<tcp::Socket>(e.h);
            // TUN listeners exist for one observed SYN. smoltcp matches a
            // listener by local endpoint, not by its expected peer. Never let
            // a stale listener claim another flow, even during SYN processing.
            if (consumed_input && s.is_listening())
                || s.remote_endpoint()
                    .is_some_and(|peer| peer != e.remote.into())
            {
                s.abort();
                e.expired.notify_one();
                set.remove(e.h);
                return false;
            }
            if e.last.elapsed()
                >= Duration::from_secs(
                    if s.is_listening()
                        || matches!(s.state(), tcp::State::SynReceived | tcp::State::SynSent)
                    {
                        15
                    } else {
                        300
                    },
                )
            {
                s.abort();
                e.expired.notify_one();
                set.remove(e.h);
                return false;
            }
            if e.done && (!s.is_open() || e.last.elapsed() >= Duration::from_secs(15)) {
                set.remove(e.h);
                return false;
            }
            true
        });
        iface
            .poll_delay(now, set)
            .map(|t| Duration::from_millis(t.total_millis()))
            .unwrap_or(Duration::from_secs(1))
            .min(Duration::from_secs(1))
    }
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        self.dev.out.pop_front()
    }
}
impl Drop for Stack {
    fn drop(&mut self) {
        let mut inner = self.sockets.inner.lock().unwrap();
        inner.closed = true;
        let Inner { entries, set, .. } = &mut *inner;
        for e in entries {
            set.get_mut::<tcp::Socket>(e.h).abort()
        }
    }
}
impl Sockets {
    #[cfg(feature = "wireguard")]
    pub fn idle(&self) -> bool {
        self.inner.lock().unwrap().entries.is_empty()
    }
    pub fn add(&self, local: SocketAddr, remote: SocketAddr, listen: bool) -> io::Result<Stream> {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed
            || inner
                .entries
                .iter()
                .any(|e| e.local == local && e.remote == remote)
        {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let permit = self
            .budget
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let buf = || tcp::SocketBuffer::new(vec![0; self.budget.window]);
        let mut s = tcp::Socket::new(buf(), buf());
        s.set_timeout(Some(smoltcp::time::Duration::from_secs(300)));
        if listen {
            s.listen(local).map_err(|_| io::ErrorKind::InvalidInput)?
        } else {
            s.connect(inner.iface.context(), remote, local)
                .map_err(|_| io::ErrorKind::InvalidInput)?
        }
        let h = inner.set.add(s);
        let expired = Arc::new(Notify::new());
        inner.entries.push(Entry {
            expired: expired.clone(),
            h,
            _permit: permit,
            done: false,
            last: Instant::now(),
            local,
            remote,
        });
        self.notify.notify_one();
        Ok(Stream {
            expired,
            h,
            sockets: self.clone(),
        })
    }
}
pub struct Stream {
    pub expired: Arc<Notify>,
    h: SocketHandle,
    sockets: Sockets,
}
impl Stream {
    fn access<T>(
        &self,
        f: impl FnOnce(&mut tcp::Socket) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut i = self.sockets.inner.lock().unwrap();
        if i.closed
            || !i
                .entries
                .iter()
                .any(|e| Arc::ptr_eq(&e.expired, &self.expired))
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let remote = i.entries.iter().find(|e| e.h == self.h).unwrap().remote;
        let socket = i.set.get_mut::<tcp::Socket>(self.h);
        if socket
            .remote_endpoint()
            .is_some_and(|peer| peer != remote.into())
        {
            socket.abort();
            self.sockets.notify.notify_one();
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let p = f(socket);
        if p.is_ready() {
            i.entries.iter_mut().find(|e| e.h == self.h).unwrap().last = Instant::now();
            self.sockets.notify.notify_one()
        }
        p
    }
    pub async fn ready(&self) -> io::Result<()> {
        tokio::time::timeout(
            Duration::from_secs(15),
            std::future::poll_fn(|cx| {
                self.access(|s| {
                    if s.may_send() {
                        Poll::Ready(Ok(()))
                    } else if !s.is_open() {
                        Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into()))
                    } else {
                        s.register_send_waker(cx.waker());
                        Poll::Pending
                    }
                })
            }),
        )
        .await?
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        let mut i = self.sockets.inner.lock().unwrap();
        if !i
            .entries
            .iter()
            .any(|e| Arc::ptr_eq(&e.expired, &self.expired))
        {
            return;
        }
        i.set.get_mut::<tcp::Socket>(self.h).close();
        let e = i.entries.iter_mut().find(|e| e.h == self.h).unwrap();
        e.done = true;
        e.last = Instant::now();
        self.sockets.notify.notify_one()
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.access(|s| {
            if s.can_recv() {
                let n = s
                    .recv_slice(b.initialize_unfilled())
                    .map_err(|_| io::ErrorKind::ConnectionReset)?;
                b.advance(n);
                Poll::Ready(Ok(()))
            } else if !s.may_recv() {
                Poll::Ready(Ok(()))
            } else {
                s.register_recv_waker(cx.waker());
                Poll::Pending
            }
        })
    }
}
impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        self.access(|s| {
            if s.can_send() {
                Poll::Ready(
                    s.send_slice(b)
                        .map_err(|_| io::ErrorKind::BrokenPipe.into()),
                )
            } else if !s.may_send() {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                s.register_send_waker(cx.waker());
                Poll::Pending
            }
        })
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.access(|s| {
            s.close();
            Poll::Ready(Ok(()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn tun_listener_never_claims_a_different_peer() {
        let local: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let wrong: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let actual: SocketAddr = "10.0.0.3:12346".parse().unwrap();
        let budget = Budget::new(64);
        let mut server = Stack::new([local.ip()].into_iter(), 1500, budget.clone(), false);
        let mut client = Stack::new([actual.ip()].into_iter(), 1500, Budget::new(64), false);
        let stale = server.sockets.add(local, wrong, true).unwrap();
        let client_stream = client.sockets.add(actual, local, false).unwrap();
        client.poll(None);
        let syn = client.pop().expect("SYN");
        server.poll(Some(syn.clone()));
        // The wrong acceptor is removed synchronously instead of forwarding a
        // connection attributed to the other client. Its slot is reclaimed.
        assert!(stale.ready().await.is_err());
        assert_eq!(budget.slots.available_permits(), 32);
        while server.pop().is_some() {}
        let expected = server.sockets.add(local, actual, true).unwrap();
        server.poll(Some(syn));
        let syn_ack = server.pop().expect("SYN ACK");
        client.poll(Some(syn_ack));
        while let Some(packet) = client.pop() {
            server.poll(Some(packet));
        }
        expected.ready().await.unwrap();
        client_stream.ready().await.unwrap();
    }

    #[test]
    fn memory_caps() {
        for (s, n, w) in [(64, 32, 16384), (160, 96, 32768), (256, 192, 65536)] {
            let b = Budget::new(s);
            assert_eq!(b.window, w);
            assert_eq!(b.slots.available_permits(), n);
            if s == 64 {
                assert_eq!(n * w * 2, 1024 * 1024);
            }
        }
        let budget = Budget::new(64);
        let ip = "10.5.0.1".parse::<IpAddr>().unwrap();
        let mut stack = Stack::new([ip].into_iter(), 1500, budget.clone(), true);
        let add = |p| stack.sockets.add((ip, p).into(), (ip, 1234).into(), true);
        let sockets = (1..=32).map(|p| add(p).unwrap()).collect::<Vec<_>>();
        assert!(add(33).is_err());
        for e in &mut stack.sockets.inner.lock().unwrap().entries {
            e.last -= Duration::from_secs(301)
        }
        stack.poll(None);
        assert_eq!(budget.slots.available_permits(), 32);
        let replacement = stack
            .sockets
            .add((ip, 1).into(), (ip, 1234).into(), true)
            .unwrap();
        drop(sockets);
        assert_eq!(budget.slots.available_permits(), 31);
        drop(replacement);
        stack.poll(None);
        assert_eq!(budget.slots.available_permits(), 32);
    }
}
