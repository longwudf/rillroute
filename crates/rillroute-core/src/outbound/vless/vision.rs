//! VLESS Vision padding and independent read/write transitions.
use super::*;
use crate::reality::{CustomTlsStream, DirectCopyStream};
use rand::RngCore;
use std::task::ready;

const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Vision frame")
}

fn xtls_pad_block(
    content: &[u8],
    command: u8,
    write_once_uuid: &mut Option<[u8; 16]>,
    long_padding: bool,
    out: &mut BytesMut,
) {
    let content_len = content.len();
    let max_pad = 8192usize.saturating_sub(21 + content_len);
    let mut padding_len = if content_len < 900 && long_padding {
        let r = (rand::thread_rng().next_u32() as usize) % 500;
        (r + 900).saturating_sub(content_len)
    } else {
        (rand::thread_rng().next_u32() as usize) % 256
    };
    if padding_len > max_pad {
        padding_len = max_pad;
    }
    if let Some(uuid) = write_once_uuid.take() {
        out.extend_from_slice(&uuid);
    }
    out.extend_from_slice(&[
        command,
        ((content_len >> 8) & 0xff) as u8,
        (content_len & 0xff) as u8,
        ((padding_len >> 8) & 0xff) as u8,
        (padding_len & 0xff) as u8,
    ]);
    out.extend_from_slice(content);
    let start = out.len();
    out.resize(start + padding_len, 0);
    rand::thread_rng().fill_bytes(&mut out[start..]);
}

// Observe complete records across arbitrary AsyncWrite boundaries. Only the
// first complete application-data boundary may terminate outer TLS.
#[derive(Default)]
struct Records {
    header: [u8; 5],
    have: usize,
    remaining: usize,
    client_hello: bool,
    invalid: bool,
}
impl Records {
    fn observe(&mut self, bytes: &[u8]) -> Option<usize> {
        let mut pos = 0;
        while pos < bytes.len() && !self.invalid {
            if self.have < 5 {
                let n = (5 - self.have).min(bytes.len() - pos);
                self.header[self.have..self.have + n].copy_from_slice(&bytes[pos..pos + n]);
                self.have += n;
                pos += n;
                if self.have < 5 {
                    break;
                }
                self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if !matches!(self.header, [20..=23, 3, 1..=3, _, _])
                    || !(1..=16640).contains(&self.remaining)
                {
                    self.invalid = true;
                    break;
                }
            }
            if pos == bytes.len() {
                break;
            }
            if self.header[0] == 22 && !self.client_hello {
                if bytes[pos] != 1 {
                    self.invalid = true;
                    break;
                }
                self.client_hello = true;
            }
            let take = self.remaining.min(bytes.len() - pos);
            self.remaining -= take;
            pos += take;
            if self.remaining == 0 {
                self.have = 0;
                if self.header[0] == 23 && self.client_hello {
                    return Some(pos);
                }
            }
        }
        None
    }
}

// Validate ServerHello structure and the negotiated version. Do not search
// arbitrary payload for a TLS marker or treat a TLS 1.2 session as direct.
fn tls13(record: &[u8]) -> bool {
    fn parse(r: &[u8]) -> Option<bool> {
        if r.get(..3)? != [22, 3, 3] || *r.get(5)? != 2 {
            return None;
        }
        let size = u32::from_be_bytes([0, *r.get(6)?, *r.get(7)?, *r.get(8)?]) as usize;
        let hello = r.get(9..9 + size)?;
        let sid = *hello.get(34)? as usize;
        if sid > 32 {
            return None;
        }
        let tail = hello.get(35 + sid..)?;
        if !matches!(tail, [0x13, 1..=4, 0, _, _, ..]) {
            return None;
        }
        let mut ext = &tail[5..];
        if ext.len() != u16::from_be_bytes([tail[3], tail[4]]) as usize {
            return None;
        }
        let mut version = false;
        while !ext.is_empty() {
            let head = ext.get(..4)?;
            let n = u16::from_be_bytes([head[2], head[3]]) as usize;
            let data = ext.get(4..4 + n)?;
            if head[..2] == [0, 43] {
                version = data == [3, 4]
            }
            ext = &ext[4 + n..];
        }
        Some(version)
    }
    parse(record).unwrap_or(false)
}

pub(super) struct VisionStream {
    inner: CustomTlsStream,
    uuid: [u8; 16],
    first: Option<[u8; 16]>,
    pending: BytesMut,
    write_padding: bool,
    switch_write: bool,
    headers: bool,
    read_padding: bool,
    expect_uuid: bool,
    raw: BytesMut,
    plain: BytesMut,
    records: Records,
    server_hello: Option<Vec<u8>>,
    direct_allowed: bool,
    budget: u8,
}

impl VisionStream {
    pub(super) fn new(inner: CustomTlsStream, uuid: [u8; 16], hdr: Vec<u8>, tcp: bool) -> Self {
        Self {
            inner,
            uuid,
            first: Some(uuid),
            pending: BytesMut::from(&hdr[..]),
            write_padding: true,
            switch_write: false,
            headers: true,
            read_padding: true,
            expect_uuid: true,
            raw: BytesMut::new(),
            plain: BytesMut::new(),
            records: Records::default(),
            server_hello: tcp.then(Vec::new),
            direct_allowed: false,
            budget: 8,
        }
    }
    fn observe_server(&mut self, content: &[u8]) {
        let Some(hello) = &mut self.server_hello else {
            return;
        };
        hello.extend_from_slice(content);
        while hello.len() >= 5 {
            let n = u16::from_be_bytes([hello[3], hello[4]]) as usize + 5;
            if n > 16389 || !matches!(hello[0], 20 | 22) {
                break;
            }
            if hello.len() < n {
                return;
            }
            // TLS 1.3 HelloRetryRequest uses a reserved ServerHello.random.
            const RETRY: [u8; 32] = [
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
                0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                0xc8, 0xa8, 0x33, 0x9c,
            ];
            if hello[0] == 20 || hello[..n].get(11..43) == Some(&RETRY) {
                hello.drain(..n);
                continue;
            }
            self.direct_allowed = tls13(&hello[..n]);
            break;
        }
        if hello.len() < 5 {
            return;
        }
        self.server_hello = None;
    }
    fn decode(&mut self) -> io::Result<()> {
        if self.headers {
            if self.raw.len() < 2 {
                return Ok(());
            }
            if self.raw[0] != 0 {
                return Err(invalid());
            }
            let skip = 2 + self.raw[1] as usize;
            if self.raw.len() < skip {
                return Ok(());
            }
            self.raw.advance(skip);
            self.headers = false;
        }
        if self.expect_uuid {
            let n = self.raw.len().min(16);
            if self.raw[..n] != self.uuid[..n] {
                self.read_padding = false;
            } else if n < 16 {
                return Ok(());
            } else {
                self.raw.advance(16)
            }
            self.expect_uuid = false;
        }
        while self.read_padding {
            if self.raw.len() < 5 {
                return Ok(());
            }
            let cmd = self.raw[0];
            let n = u16::from_be_bytes([self.raw[1], self.raw[2]]) as usize;
            let pad = u16::from_be_bytes([self.raw[3], self.raw[4]]) as usize;
            if cmd > DIRECT || 5 + n + pad > 8192 {
                return Err(invalid());
            }
            if self.raw.len() < 5 + n + pad {
                return Ok(());
            }
            self.raw.advance(5);
            let content = self.raw.split_to(n);
            self.observe_server(&content);
            self.plain.extend(content);
            self.raw.advance(pad);
            if cmd == DIRECT {
                if !self.direct_allowed || !self.records.client_hello {
                    return Err(invalid());
                }
                self.inner.switch_to_direct_read();
            }
            self.read_padding = cmd == CONTINUE;
        }
        self.plain.extend(self.raw.split());
        Ok(())
    }
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        if self.switch_write {
            self.switch_write = false;
            self.inner.switch_to_direct_write();
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if me.first.is_some() && !me.pending.is_empty() {
            ready!(me.drain(cx))?
        }
        while me.plain.is_empty() {
            if !me.read_padding {
                return Pin::new(&mut me.inner).poll_read(cx, out);
            }
            let mut buf = [0; 4096];
            let mut rb = ReadBuf::new(&mut buf);
            ready!(Pin::new(&mut me.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                return Poll::Ready(if me.headers || !me.raw.is_empty() {
                    Err(io::ErrorKind::UnexpectedEof.into())
                } else {
                    Ok(())
                });
            }
            me.raw.extend_from_slice(rb.filled());
            me.decode()?;
        }
        out.put_slice(&me.plain.split_to(out.remaining().min(me.plain.len())));
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.first.is_none() && (!me.pending.is_empty() || me.switch_write) {
            ready!(me.drain(cx))?
        }
        if !me.write_padding {
            return Pin::new(&mut me.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let data = &buf[..buf.len().min(8100)];
        me.budget = me.budget.saturating_sub(1);
        let end = me.records.observe(data);
        let cmd = if end.is_some() && me.direct_allowed {
            DIRECT
        } else if end.is_some() || me.budget == 0 && !me.records.client_hello {
            END
        } else {
            CONTINUE
        };
        let n = end.unwrap_or(data.len());
        xtls_pad_block(
            &data[..n],
            cmd,
            &mut me.first,
            me.records.client_hello,
            &mut me.pending,
        );
        me.switch_write = cmd == DIRECT;
        me.write_padding = cmd == CONTINUE;
        if let Poll::Ready(Err(e)) = me.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().drain(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        ready!(me.drain(cx))?;
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}
#[test]
fn split_headers() {
    let mut records = Records::default();
    for b in [22, 3, 1, 0, 2, 1, 0, 23, 3, 3, 0, 2, 1] {
        assert_eq!(records.observe(&[b]), None)
    }
    assert_eq!(records.observe(&[2, 23, 3, 3]), Some(1));
    assert!(!tls13(&[22, 3, 3, 0, 6, 0, 43, 0, 2, 3, 4]));
}
