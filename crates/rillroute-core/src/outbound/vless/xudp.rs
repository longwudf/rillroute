//! One target-bound Mux session per NAT mapping.
use super::*;
use crate::udp::{invalid, Io, UdpSession};
use tokio::{
    io::{AsyncReadExt, ReadHalf, WriteHalf},
    sync::Mutex,
};
struct Session {
    read: Mutex<ReadHalf<BoxStream>>,
    write: Mutex<(WriteHalf<BoxStream>, bool)>,
    target: Vec<u8>,
    id: [u8; 8],
}
pub(super) fn session(stream: BoxStream, target: &TargetAddr) -> io::Result<Box<dyn UdpSession>> {
    let (read, write) = tokio::io::split(stream);
    let mut addr = vec![];
    encode_target(&mut addr, target)?;
    Ok(Box::new(Session {
        read: read.into(),
        write: (write, true).into(),
        target: addr,
        id: rand::random(),
    }))
}
impl UdpSession for Session {
    fn send<'a>(&'a self, data: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let len = u16::try_from(data.len()).map_err(|_| invalid())?;
            let mut w = self.write.lock().await;
            let mut frame = vec![0, 0, 0, 0, if w.1 { 1 } else { 2 }, 1, 2];
            frame.extend(&self.target);
            if w.1 {
                frame.extend(self.id)
            }
            let n = (frame.len() - 2) as u16;
            frame[..2].copy_from_slice(&n.to_be_bytes());
            frame.extend(len.to_be_bytes());
            frame.extend(data);
            w.0.write_all(&frame).await?;
            w.0.flush().await?;
            w.1 = false;
            Ok(())
        })
    }
    fn recv(&self) -> Io<'_, Vec<u8>> {
        Box::pin(async move {
            let mut r = self.read.lock().await;
            let mut meta = [0; 280];
            loop {
                let n = r.read_u16().await? as usize;
                if !(4..=meta.len()).contains(&n) {
                    return Err(invalid());
                }
                r.read_exact(&mut meta[..n]).await?;
                if meta[2] == 3 || meta[3] & 2 != 0 {
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
                if meta[2] == 4 && meta[3] == 0 {
                    continue;
                }
                if meta[..3] != [0, 0, 2] || meta[3] != 1 {
                    return Err(invalid());
                }
                if n > 4 {
                    if n < 8 || meta[4] != 2 || meta[5..7] != self.target[..2] {
                        return Err(invalid());
                    }
                    let addr_len = match meta[7] {
                        1 => 4,
                        3 => 16,
                        2 if n >= 9 && meta[8] != 0 => 1 + meta[8] as usize,
                        _ => return Err(invalid()),
                    };
                    if n != 8 + addr_len {
                        return Err(invalid());
                    }
                }
                let size = r.read_u16().await? as usize;
                let mut v = vec![0; size];
                r.read_exact(&mut v).await?;
                return Ok(v);
            }
        })
    }
}
