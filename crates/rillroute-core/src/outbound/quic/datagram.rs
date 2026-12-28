use super::{encode_quic_varint, Connection, TargetAddr};
use crate::udp::{invalid, Io, UdpSession};
use std::{
    collections::HashMap,
    io,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc, Mutex, Weak,
    },
    time::Instant,
};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mode {
    Hy,
    Native,
    Stream,
}

fn address(mode: Mode, target: &TargetAddr) -> Vec<u8> {
    if mode == Mode::Hy {
        let s = target.to_string();
        let mut a = vec![];
        encode_quic_varint(&mut a, s.len() as u64);
        a.extend(s.bytes());
        a
    } else {
        let mut a = target.to_socks5_bytes();
        a[0] = match a[0] {
            3 => 0,
            4 => 2,
            x => x,
        };
        a
    }
}
fn frame(mode: Mode, id: u32, pkt: u16, index: u8, count: u8, addr: &[u8], data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(10 + addr.len() + data.len());
    if mode == Mode::Hy {
        v.extend(id.to_be_bytes());
        v.extend(pkt.to_be_bytes());
        v.extend([index, count]);
        v.extend(addr);
    } else {
        v.extend([5, 2]);
        v.extend((id as u16).to_be_bytes());
        v.extend(pkt.to_be_bytes());
        v.extend([count, index]);
        v.extend((data.len() as u16).to_be_bytes());
        if index == 0 {
            v.extend(addr)
        } else {
            v.push(255)
        }
    }
    v.extend(data);
    v
}
struct Fragment<'a> {
    id: u32,
    pkt: u16,
    index: u8,
    count: u8,
    data: &'a [u8],
}
fn parse(mode: Mode, b: &[u8]) -> Option<Fragment<'_>> {
    let h = b.get(..8)?;
    let pkt = u16::from_be_bytes([h[4], h[5]]);
    let (id, index, count, data) = if mode == Mode::Hy {
        let n = 1usize << (b.get(8)? >> 6);
        let mut len = (b[8] & 63) as u64;
        for byte in b.get(9..8 + n)? {
            len = (len << 8) | *byte as u64
        }
        if len > 2048 {
            return None;
        }
        (
            u32::from_be_bytes(h[..4].try_into().ok()?),
            h[6],
            h[7],
            b.get(8 + n + len as usize..)?,
        )
    } else {
        if h[..2] != [5, 2] {
            return None;
        }
        let n = match b.get(10)? {
            0 => 4 + *b.get(11)? as usize,
            1 => 7,
            2 => 19,
            255 if h[7] > 0 => 1,
            _ => return None,
        };
        let data = b.get(10 + n..)?;
        if data.len() != u16::from_be_bytes([b[8], b[9]]) as usize {
            return None;
        }
        (u16::from_be_bytes([h[2], h[3]]) as u32, h[7], h[6], data)
    };
    (index < count).then_some(Fragment {
        id,
        pkt,
        index,
        count,
        data,
    })
}
// Bound incomplete assemblies per connection. Expire abandoned packet IDs on reuse.
struct Assembly {
    start: Instant,
    pkt: u16,
    parts: Vec<Option<Vec<u8>>>,
    bytes: usize,
}
#[derive(Default)]
struct Assembler(HashMap<u32, Assembly>);
impl Assembler {
    fn push(&mut self, f: Fragment<'_>) -> Option<Vec<u8>> {
        if f.count == 1 {
            return Some(f.data.to_vec());
        }
        self.0.retain(|_, a| a.start.elapsed().as_secs() < 3);
        if self.0.len() >= 8 && !self.0.contains_key(&f.id) {
            return None;
        }
        if self.0.get(&f.id).is_some_and(|a| a.pkt != f.pkt) {
            self.0.remove(&f.id);
        }
        let a = self.0.entry(f.id).or_insert_with(|| Assembly {
            start: Instant::now(),
            pkt: f.pkt,
            parts: vec![None; f.count as usize],
            bytes: 0,
        });
        if a.parts.len() != f.count as usize
            || a.parts[f.index as usize].is_some()
            || a.bytes + f.data.len() > 65535
        {
            return None;
        }
        a.bytes += f.data.len();
        a.parts[f.index as usize] = Some(f.data.to_vec());
        if a.parts.iter().any(Option::is_none) {
            return None;
        }
        Some(
            self.0
                .remove(&f.id)?
                .parts
                .into_iter()
                .flatten()
                .flatten()
                .collect(),
        )
    }
}
type Routes = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;
struct Hub {
    conn: Connection,
    routes: Routes,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Hub {
    fn drop(&mut self) {
        self.task.abort()
    }
}
async fn pump(conn: Connection, mode: Mode, routes: Routes) {
    let mut assembler = Assembler::default();
    loop {
        let data = if mode == Mode::Stream {
            let Ok(mut s) = conn.accept_uni().await else {
                break;
            };
            let Ok(Ok(v)) =
                tokio::time::timeout(std::time::Duration::from_secs(3), s.read_to_end(66000)).await
            else {
                continue;
            };
            v
        } else {
            let Ok(d) = conn.read_datagram().await else {
                break;
            };
            d.to_vec()
        };
        let Some(f) = parse(mode, &data) else {
            continue;
        };
        let table = routes.lock().unwrap();
        if let Some(tx) = table.get(&f.id) {
            if let Some(v) = assembler.push(f) {
                let _ = tx.try_send(v);
            }
        }
    }
    routes.lock().unwrap().clear()
}
#[derive(Default)]
pub(super) struct Hubs(Mutex<Weak<Hub>>);
impl Hubs {
    pub(super) fn open(
        &self,
        conn: Connection,
        mode: Mode,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn UdpSession>> {
        if mode != Mode::Stream && conn.max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QUIC DATAGRAM unavailable",
            ));
        }
        let mut lock = self.0.lock().unwrap();
        let hub = lock
            .upgrade()
            .filter(|h| h.conn.stable_id() == conn.stable_id())
            .unwrap_or_else(|| {
                let routes = Routes::default();
                let task = tokio::spawn(pump(conn.clone(), mode, routes.clone()));
                let hub = Arc::new(Hub { conn, routes, task });
                *lock = Arc::downgrade(&hub);
                hub
            });
        let mut table = hub.routes.lock().unwrap();
        if hub.conn.close_reason().is_some() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut id = rand::random::<u16>() as u32;
        while table.contains_key(&id) {
            id = (id + 1) & 65535
        }
        let (tx, rx) = mpsc::channel(2);
        table.insert(id, tx);
        drop(table);
        Ok(Box::new(Session {
            hub,
            id,
            mode,
            addr: address(mode, target),
            pkt: AtomicU16::new(1),
            rx: AsyncMutex::new(rx),
        }))
    }
}
struct Session {
    hub: Arc<Hub>,
    id: u32,
    mode: Mode,
    addr: Vec<u8>,
    pkt: AtomicU16,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.hub.routes.lock().unwrap().remove(&self.id);
        if self.mode != Mode::Hy {
            let c = self.hub.conn.clone();
            let [hi, lo] = (self.id as u16).to_be_bytes();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                    if let Ok(mut s) = c.open_uni().await {
                        let _ = s.write_all(&[5, 3, hi, lo]).await;
                        let _ = s.finish();
                    }
                })
                .await;
            });
        }
    }
}
impl UdpSession for Session {
    fn send<'a>(&'a self, data: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let conn = &self.hub.conn;
            if data.len() > 65535 {
                return Err(invalid());
            }
            let n = if self.mode == Mode::Stream {
                65535
            } else {
                conn.max_datagram_size()
                    .unwrap_or(0)
                    .checked_sub(10 + self.addr.len())
                    .filter(|n| *n > 0)
                    .ok_or_else(invalid)?
            };
            let count = u8::try_from(data.len().max(1).div_ceil(n)).map_err(|_| invalid())?;
            let pkt = if self.mode == Mode::Hy && count == 1 {
                0
            } else {
                self.pkt.fetch_add(1, Ordering::Relaxed)
            };
            for i in 0..count {
                let offset = i as usize * n;
                let v = frame(
                    self.mode,
                    self.id,
                    pkt,
                    i,
                    count,
                    &self.addr,
                    &data[offset..data.len().min(offset + n)],
                );
                if self.mode == Mode::Stream {
                    let mut s = conn.open_uni().await.map_err(io::Error::other)?;
                    s.write_all(&v).await.map_err(io::Error::other)?;
                    s.finish().map_err(io::Error::other)?;
                } else {
                    conn.send_datagram_wait(v.into())
                        .await
                        .map_err(io::Error::other)?
                }
            }
            Ok(())
        })
    }
    fn recv(&self) -> Io<'_, Vec<u8>> {
        Box::pin(async {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
        })
    }
}
#[test]
fn reordered_fragments() {
    for mode in [Mode::Hy, Mode::Native, Mode::Stream] {
        for target in [
            TargetAddr::Domain("a".repeat(80), 53),
            TargetAddr::Ip("[::1]:53".parse().unwrap()),
            TargetAddr::Ip("127.0.0.1:53".parse().unwrap()),
        ] {
            let mut a = Assembler::default();
            let addr = address(mode, &target);
            let second = frame(mode, 8, 3, 1, 2, &addr, b"b");
            for i in 0..2 {
                assert!(a.push(parse(mode, &second).unwrap()).is_none(), "{i}")
            }
            assert_eq!(
                a.push(parse(mode, &frame(mode, 8, 3, 0, 2, &addr, b"a")).unwrap())
                    .unwrap(),
                b"ab"
            );
            for n in 0..second.len() {
                let _ = parse(mode, &second[..n]);
            }
        }
    }
}
