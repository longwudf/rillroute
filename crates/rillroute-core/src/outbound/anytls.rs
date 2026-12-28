use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{wrap_tls, BoxStream};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as SyncMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex, OwnedSemaphorePermit, Semaphore};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQ: u8 = 8;
const CMD_HEART_RESP: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

pub struct AnyTlsOutbound {
    node: Node,
    ctx: DialContext,
    password_hash: [u8; 32],
    pool: Arc<Mutex<Vec<PooledSession>>>,
    rx_budget: Arc<Semaphore>,
}

struct PooledSession {
    session: Arc<AnyTlsSession>,
    last_used: Instant,
}

// A session admits a bounded number of streams. Keep one reserved FIN slot per
// open stream, so Drop can enqueue an ordered FIN even under write backpressure.
const MAX_STREAMS: usize = 128;
const TX_DATA_SLOTS: usize = 32;
const RX_DATA_SLOTS: usize = 8;
// Payload bytes retained across *all* sessions of one outbound, including partially read frames.
const OUTBOUND_RX_BYTES: usize = 2 * 1024 * 1024;

enum Outgoing {
    Frame(Vec<u8>),
    Flush(oneshot::Sender<()>),
}
type Permit = mpsc::OwnedPermit<Outgoing>;
type Reservation = Pin<Box<dyn Future<Output = Result<Permit, mpsc::error::SendError<()>>> + Send>>;

struct Finish {
    sid: u32,
    permit: SyncMutex<Option<Permit>>,
    _admission: OwnedSemaphorePermit,
}

impl Finish {
    fn send(&self) -> bool {
        if let Some(permit) = self.permit.lock().unwrap().take() {
            let mut frame = Vec::with_capacity(7);
            encode_frame(&mut frame, CMD_FIN, self.sid, &[]);
            permit.send(Outgoing::Frame(frame));
            true
        } else {
            false
        }
    }
}

struct Incoming {
    bytes: Bytes,
    _credit: OwnedSemaphorePermit,
}

struct Entry {
    tx: mpsc::Sender<io::Result<Incoming>>,
    finish: Arc<Finish>,
}

struct SessionState {
    streams: SyncMutex<HashMap<u32, Entry>>,
    admission: Arc<Semaphore>,
    closed: AtomicBool,
}

impl SessionState {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.admission.close();
        // Each stream keeps one RX slot free for a terminal error. A transport
        // disconnect without FIN is a reset, not a successful EOF.
        for (_, entry) in self.streams.lock().unwrap().drain() {
            let _ = entry.tx.try_send(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "AnyTLS session ended without FIN",
            )));
        }
    }
}

struct AnyTlsSession {
    tx: mpsc::Sender<Outgoing>,
    state: Arc<SessionState>,
    next_sid: AtomicU32,
    driver: tokio::task::JoinHandle<()>,
}

fn broken() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS session closed")
}

impl Drop for AnyTlsSession {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Drop for PooledSession {
    fn drop(&mut self) {
        // Pool eviction/reload must not leave socket halves polling forever.
        self.session.stop();
    }
}

impl AnyTlsSession {
    async fn connect(
        node: &Node,
        ctx: &DialContext,
        pass_hash: &[u8; 32],
        rx_budget: Arc<Semaphore>,
    ) -> io::Result<Arc<Self>> {
        let base = ctx.dial_server(&node.server, node.port).await?;
        let mut tls = wrap_tls(
            base,
            node.sni_or_server(),
            &node.alpn,
            ctx.pinned_sha256.as_deref(),
            ctx.skip_verify,
        )
        .await?;

        // AnyTLS auth header: sha256(password) + padding_len(0)
        let mut auth = Vec::with_capacity(34 + 7 + 48);
        auth.extend_from_slice(pass_hash);
        auth.extend_from_slice(&0u16.to_be_bytes());
        // Initial SETTINGS frame
        let settings_body = b"v=2\nclient=rillroute/1.0\npadding-md5=0\n";
        encode_frame(&mut auth, CMD_SETTINGS, 0, settings_body);
        tls.write_all(&auth).await?;
        tls.flush().await?;

        Ok(Self::start(tls, rx_budget))
    }

    fn start(io: BoxStream, rx_budget: Arc<Semaphore>) -> Arc<Self> {
        let (mut rd, mut wr) = tokio::io::split(io);
        let (tx, mut rx) = mpsc::channel(MAX_STREAMS + TX_DATA_SLOTS);
        let state = Arc::new(SessionState {
            streams: SyncMutex::new(HashMap::new()),
            admission: Arc::new(Semaphore::new(MAX_STREAMS)),
            closed: AtomicBool::new(false),
        });
        let shared = state.clone();
        let replies = tx.downgrade();
        let driver = tokio::spawn(async move {
            let writer = async {
                while let Some(out) = rx.recv().await {
                    match out {
                        Outgoing::Frame(frame) => {
                            wr.write_all(&frame).await?;
                            if rx.is_empty() {
                                wr.flush().await?;
                            }
                        }
                        Outgoing::Flush(done) => {
                            wr.flush().await?;
                            let _ = done.send(());
                        }
                    }
                }
                io::Result::Ok(())
            };
            let reader = async {
                let mut hdr = [0; 7];
                loop {
                    rd.read_exact(&mut hdr).await?;
                    let cmd = hdr[0];
                    let sid = u32::from_be_bytes(hdr[1..5].try_into().unwrap());
                    let mut data = vec![0u8; u16::from_be_bytes([hdr[5], hdr[6]]) as usize];
                    rd.read_exact(&mut data).await?;
                    match cmd {
                        CMD_PSH if !data.is_empty() => {
                            // A reader with immediately ready wire data can run ahead of an
                            // otherwise healthy consumer. Give it one turn, never wait on
                            // an individual slow stream indefinitely.
                            let saturated = shared
                                .streams
                                .lock()
                                .unwrap()
                                .get(&sid)
                                .is_some_and(|entry| entry.tx.capacity() <= 1);
                            if saturated || rx_budget.available_permits() < data.len() {
                                tokio::task::yield_now().await;
                            }
                            let mut streams = shared.streams.lock().unwrap();
                            if let Some(entry) = streams.get(&sid) {
                                // Never park the entire multiplexed reader behind a stalled SID.
                                // Reserve the final RX slot for a terminal error, not silent EOF.
                                let credit =
                                    rx_budget.clone().try_acquire_many_owned(data.len() as u32);
                                if let (true, Ok(credit)) = (entry.tx.capacity() > 1, credit) {
                                    let _ = entry.tx.try_send(Ok(Incoming {
                                        bytes: Bytes::from(data),
                                        _credit: credit,
                                    }));
                                } else {
                                    let entry = streams.remove(&sid).unwrap();
                                    let _ = entry.tx.try_send(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "AnyTLS receive buffer limit",
                                    )));
                                    entry.finish.send();
                                }
                            }
                        }
                        CMD_FIN => {
                            shared.streams.lock().unwrap().remove(&sid);
                        }
                        CMD_SYNACK if !data.is_empty() => {
                            if let Some(entry) = shared.streams.lock().unwrap().remove(&sid) {
                                let _ = entry.tx.try_send(Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    String::from_utf8_lossy(&data[..data.len().min(256)])
                                        .into_owned(),
                                )));
                                entry.finish.send();
                            }
                        }
                        CMD_ALERT => {
                            // A peer alert ends the entire session. Never replicate an
                            // arbitrary-length alert body into every stream's queue.
                            for (_, entry) in shared.streams.lock().unwrap().drain() {
                                let _ = entry.tx.try_send(Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "AnyTLS peer alert",
                                )));
                            }
                            return io::Result::Ok(());
                        }
                        CMD_HEART_REQ => {
                            let mut frame = Vec::with_capacity(7);
                            encode_frame(&mut frame, CMD_HEART_RESP, sid, &[]);
                            let tx = replies.upgrade().ok_or_else(broken)?;
                            // The peer can send a heartbeat while the wire writer
                            // stalls. Never block the multiplexed reader on a
                            // full queue; abort the session rather than hang.
                            tx.try_send(Outgoing::Frame(frame)).map_err(|_| broken())?;
                        }
                        CMD_WASTE | CMD_UPDATE_PADDING | CMD_SERVER_SETTINGS | CMD_HEART_RESP => {}
                        _ => {}
                    }
                }
            };
            // Either half ending cancels the other half, including blocked socket I/O.
            tokio::select! { _ = reader => {}, _ = writer => {} }
            shared.close();
        });
        Arc::new(Self {
            tx,
            state,
            next_sid: AtomicU32::new(1),
            driver,
        })
    }

    fn stop(&self) {
        self.state.close();
        self.driver.abort();
    }

    fn is_alive(&self) -> bool {
        !self.state.closed.load(Ordering::Acquire)
    }

    fn has_capacity(&self) -> bool {
        self.state.admission.available_permits() > 0
    }

    fn idle(&self) -> bool {
        self.state.admission.available_permits() == MAX_STREAMS
    }

    async fn open_stream(self: &Arc<Self>, target: &TargetAddr) -> io::Result<BoxStream> {
        // Reserve before insertion: cancelling this future cannot strand an entry.
        let admission = self
            .state
            .admission
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| broken())?;
        let fin = self
            .tx
            .clone()
            .reserve_owned()
            .await
            .map_err(|_| broken())?;
        let init_slot = self.tx.reserve().await.map_err(|_| broken())?;
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (stx, rx) = mpsc::channel(RX_DATA_SLOTS + 1);
        let finish = Arc::new(Finish {
            sid,
            permit: SyncMutex::new(Some(fin)),
            _admission: admission,
        });
        {
            let mut streams = self.state.streams.lock().unwrap();
            if !self.is_alive() {
                return Err(broken());
            }
            streams.insert(
                sid,
                Entry {
                    tx: stx,
                    finish: finish.clone(),
                },
            );
        }
        let addr_bytes = target.to_socks5_bytes();
        let mut init = Vec::with_capacity(14 + addr_bytes.len());
        encode_frame(&mut init, CMD_SYN, sid, &[]);
        encode_frame(&mut init, CMD_PSH, sid, &addr_bytes);
        init_slot.send(Outgoing::Frame(init));
        Ok(Box::new(AnyTlsStream {
            sid,
            session: self.clone(),
            finish,
            rx,
            reserve: None,
            flush: None,
            pending: None,
            eof: false,
        }))
    }
}

fn encode_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, payload: &[u8]) {
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

struct AnyTlsStream {
    sid: u32,
    session: Arc<AnyTlsSession>,
    finish: Arc<Finish>,
    rx: mpsc::Receiver<io::Result<Incoming>>,
    reserve: Option<Reservation>,
    flush: Option<oneshot::Receiver<()>>,
    pending: Option<Incoming>,
    eof: bool,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.session.state.streams.lock().unwrap().remove(&self.sid);
        self.finish.send();
    }
}

impl AnyTlsStream {
    fn poll_slot(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Permit>> {
        if !self.session.is_alive() {
            return Poll::Ready(Err(broken()));
        }
        if self.reserve.is_none() {
            match self.session.tx.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => return Poll::Ready(Err(broken())),
                Err(mpsc::error::TrySendError::Full(tx)) => {
                    self.reserve = Some(Box::pin(tx.reserve_owned()));
                }
            }
        }
        let res = std::task::ready!(self.reserve.as_mut().unwrap().as_mut().poll(cx));
        self.reserve = None;
        Poll::Ready(res.map_err(|_| broken()))
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_none() {
            match std::task::ready!(self.rx.poll_recv(cx)) {
                None => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Some(result) => self.pending = Some(result?),
            }
        }
        let frame = self.pending.as_mut().unwrap();
        let n = buf.remaining().min(frame.bytes.len());
        buf.put_slice(&frame.bytes.split_to(n));
        if frame.bytes.is_empty() {
            self.pending = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.finish.permit.lock().unwrap().is_none() {
            return Poll::Ready(Err(broken()));
        }
        let slot = std::task::ready!(self.poll_slot(cx))?;
        // An earlier cancelled flush predates this write and cannot satisfy
        // a later flush. Serialize with a peer-triggered FIN on queue overflow.
        self.flush = None;
        let open = self.finish.permit.lock().unwrap();
        if open.is_none() {
            return Poll::Ready(Err(broken()));
        }
        let chunk = &buf[..buf.len().min(16384)];
        let mut frame = Vec::with_capacity(7 + chunk.len());
        encode_frame(&mut frame, CMD_PSH, self.sid, chunk);
        slot.send(Outgoing::Frame(frame));
        drop(open);
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flush.is_none() {
            let slot = std::task::ready!(self.poll_slot(cx))?;
            let (done, rx) = oneshot::channel();
            slot.send(Outgoing::Flush(done));
            self.flush = Some(rx);
        }
        let res = std::task::ready!(Pin::new(self.flush.as_mut().unwrap()).poll(cx));
        self.flush = None;
        Poll::Ready(res.map_err(|_| broken()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.finish.send() {
            self.flush = None;
        }
        self.as_mut().poll_flush(cx)
    }
}

impl AnyTlsOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        let mut h = Sha256::new();
        h.update(node.password.as_deref().unwrap_or("").as_bytes());
        let password_hash: [u8; 32] = h.finalize().into();
        Self {
            node,
            ctx,
            password_hash,
            pool: Arc::new(Mutex::new(Vec::new())),
            rx_budget: Arc::new(Semaphore::new(OUTBOUND_RX_BYTES)),
        }
    }

    async fn acquire_session(&self) -> io::Result<Arc<AnyTlsSession>> {
        let idle_timeout =
            Duration::from_secs(self.node.idle_session_timeout.unwrap_or(60).clamp(5, 3600) as u64);
        if !self.node.disable_reuse {
            let mut guard = self.pool.lock().await;
            guard.retain(|p| {
                p.session.is_alive()
                    && (Arc::strong_count(&p.session) > 1
                        || !p.session.idle()
                        || p.last_used.elapsed() < idle_timeout)
            });
            if let Some(p) = guard.iter_mut().rev().find(|p| p.session.has_capacity()) {
                p.last_used = Instant::now();
                return Ok(p.session.clone());
            }
        }
        let session = AnyTlsSession::connect(
            &self.node,
            &self.ctx,
            &self.password_hash,
            self.rx_budget.clone(),
        )
        .await?;
        if !self.node.disable_reuse {
            let mut guard = self.pool.lock().await;
            if guard.len() >= 4 {
                if let Some(idx) = guard
                    .iter()
                    .position(|p| Arc::strong_count(&p.session) == 1 && p.session.idle())
                {
                    guard.remove(idx);
                } else {
                    return Ok(session);
                }
            }
            guard.push(PooledSession {
                session: session.clone(),
                last_used: Instant::now(),
            });
        }
        Ok(session)
    }
}

impl Outbound for AnyTlsOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "anytls"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let session = self.acquire_session().await?;
            session.open_stream(target).await
        })
    }
}

#[cfg(test)]
mod audit_anytls_tests {
    use super::*;
    use tokio::time::timeout;

    fn target() -> TargetAddr {
        TargetAddr::Domain("example.invalid".to_owned(), 80)
    }

    #[tokio::test]
    async fn dropping_sid_and_evicting_pool_release_transport() {
        let (local, mut peer) = tokio::io::duplex(32);
        let session =
            AnyTlsSession::start(Box::new(local), Arc::new(Semaphore::new(OUTBOUND_RX_BYTES)));
        let stream = session.open_stream(&target()).await.unwrap();
        assert_eq!(session.state.streams.lock().unwrap().len(), 1);
        drop(stream);
        assert!(session.state.streams.lock().unwrap().is_empty());
        assert_eq!(session.state.admission.available_permits(), MAX_STREAMS);
        // Read SYN, target PSH, FIN, in order before eviction.
        for cmd in [CMD_SYN, CMD_PSH, CMD_FIN] {
            let mut hdr = [0; 7];
            timeout(Duration::from_secs(2), peer.read_exact(&mut hdr))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(hdr[0], cmd);
            let mut data = vec![0; usize::from(u16::from_be_bytes([hdr[5], hdr[6]]))];
            peer.read_exact(&mut data).await.unwrap();
        }
        drop(PooledSession {
            session: session.clone(),
            last_used: Instant::now(),
        });
        assert!(!session.is_alive());
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(2), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn stalled_receiver_resets_only_its_own_sid() {
        let (local, mut peer) = tokio::io::duplex(8192);
        let session =
            AnyTlsSession::start(Box::new(local), Arc::new(Semaphore::new(OUTBOUND_RX_BYTES)));
        let mut slow = session.open_stream(&target()).await.unwrap();
        let mut fast = session.open_stream(&target()).await.unwrap();
        let mut frames = Vec::new();
        for _ in 0..=RX_DATA_SLOTS {
            encode_frame(&mut frames, CMD_PSH, 1, b"a");
        }
        encode_frame(&mut frames, CMD_PSH, 2, b"b");
        peer.write_all(&frames).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), fast.read_u8())
                .await
                .unwrap()
                .unwrap(),
            b'b'
        );
        for _ in 0..RX_DATA_SLOTS {
            assert_eq!(slow.read_u8().await.unwrap(), b'a');
        }
        assert_eq!(
            slow.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            slow.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(session.state.streams.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn shared_byte_budget_counts_partially_read_frames_and_releases_on_drop() {
        let budget = Arc::new(Semaphore::new(8));
        let (a, mut peer_a) = tokio::io::duplex(256);
        let (b, mut peer_b) = tokio::io::duplex(256);
        let a = AnyTlsSession::start(Box::new(a), budget.clone());
        let b = AnyTlsSession::start(Box::new(b), budget.clone());
        let mut one = a.open_stream(&target()).await.unwrap();
        let mut two = b.open_stream(&target()).await.unwrap();
        let mut frame = Vec::new();
        encode_frame(&mut frame, CMD_PSH, 1, b"12345678");
        peer_a.write_all(&frame).await.unwrap();
        assert_eq!(one.read_u8().await.unwrap(), b'1');
        assert_eq!(budget.available_permits(), 0);
        peer_b.write_all(&frame).await.unwrap();
        assert_eq!(
            two.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        drop(one);
        assert_eq!(budget.available_permits(), 8);
    }

    #[tokio::test]
    async fn heartbeat_with_full_tx_terminates_session_without_hol() {
        let (local, mut peer) = tokio::io::duplex(1);
        let session =
            AnyTlsSession::start(Box::new(local), Arc::new(Semaphore::new(OUTBOUND_RX_BYTES)));
        let mut stream = session.open_stream(&target()).await.unwrap();
        // Prove the writer dequeued SYN by reading its first byte. Its
        // remaining six bytes cannot fit in the one-byte output transport.
        assert_eq!(peer.read_u8().await.unwrap(), CMD_SYN);
        while session.tx.try_send(Outgoing::Frame(vec![0; 7])).is_ok() {}
        assert_eq!(session.tx.capacity(), 0);
        let mut heartbeat = Vec::new();
        encode_frame(&mut heartbeat, CMD_HEART_REQ, 0, &[]);
        timeout(Duration::from_secs(2), peer.write_all(&heartbeat))
            .await
            .unwrap()
            .unwrap();
        let e = timeout(Duration::from_secs(2), stream.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        assert!(!session.is_alive());
    }

    #[tokio::test]
    async fn disconnect_preserves_queued_data_then_reports_reset() {
        let (local, mut peer) = tokio::io::duplex(256);
        let session =
            AnyTlsSession::start(Box::new(local), Arc::new(Semaphore::new(OUTBOUND_RX_BYTES)));
        let mut stream = session.open_stream(&target()).await.unwrap();
        let mut frames = Vec::new();
        for _ in 0..RX_DATA_SLOTS {
            encode_frame(&mut frames, CMD_PSH, 1, b"x");
        }
        peer.write_all(&frames).await.unwrap();
        // Shutdown only the peer's write half, keeping its read end open;
        // the local writer cannot win a race with a write error on this test.
        peer.shutdown().await.unwrap();
        for _ in 0..RX_DATA_SLOTS {
            assert_eq!(stream.read_u8().await.unwrap(), b'x');
        }
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert!(!session.is_alive());
    }

    #[tokio::test]
    async fn write_queue_backpressures_and_wakes() {
        let (local, mut peer) = tokio::io::duplex(1);
        let session =
            AnyTlsSession::start(Box::new(local), Arc::new(Semaphore::new(OUTBOUND_RX_BYTES)));
        let mut stream = session.open_stream(&target()).await.unwrap();
        let total = MAX_STREAMS + TX_DATA_SLOTS + 4;
        let mut writer = tokio::spawn(async move {
            for _ in 0..total {
                stream.write_all(b"Q").await.unwrap();
            }
            stream.shutdown().await.unwrap();
        });
        // No wire capacity: the bounded TX queue cannot acknowledge every write.
        assert!(timeout(Duration::from_millis(30), &mut writer)
            .await
            .is_err());
        let reader = async {
            for expected in [CMD_SYN, CMD_PSH]
                .into_iter()
                .chain(std::iter::repeat_n(CMD_PSH, total))
                .chain([CMD_FIN])
            {
                let mut h = [0; 7];
                peer.read_exact(&mut h).await.unwrap();
                assert_eq!(h[0], expected);
                let mut body = vec![0; usize::from(u16::from_be_bytes([h[5], h[6]]))];
                peer.read_exact(&mut body).await.unwrap();
            }
        };
        timeout(Duration::from_secs(5), reader).await.unwrap();
        timeout(Duration::from_secs(2), writer)
            .await
            .unwrap()
            .unwrap();
    }
}
