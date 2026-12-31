use crate::atomic::AtomicU64;
use crate::{netutil::TargetAddr, state::State, udp::ReturnPath};
use socket2::{Domain, Socket, Type};
use std::{
    io,
    mem::{size_of, zeroed},
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::{atomic::Ordering, Arc},
};
use tokio::{
    io::Interest,
    net::{TcpListener, UdpSocket},
};

fn enable(s: &impl AsRawFd, level: i32, opt: i32) -> io::Result<()> {
    let one = 1i32;
    // SAFETY: this is a live socket and Linux copies the integer during setsockopt.
    if unsafe { libc::setsockopt(s.as_raw_fd(), level, opt, (&one as *const i32).cast(), 4) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bind_socket(addr: SocketAddr, kind: Type, original: bool) -> io::Result<Socket> {
    let s = Socket::new(Domain::for_address(addr), kind, None)?;
    s.set_nonblocking(true)?;
    s.set_reuse_address(true)?;
    let (level, transparent, dst) = if addr.is_ipv6() {
        s.set_only_v6(true)?;
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_TRANSPARENT,
            libc::IPV6_RECVORIGDSTADDR,
        )
    } else {
        (
            libc::IPPROTO_IP,
            libc::IP_TRANSPARENT,
            libc::IP_RECVORIGDSTADDR,
        )
    };
    enable(&s, level, transparent)?;
    if original {
        enable(&s, level, dst)?
    }
    if kind == Type::DGRAM && !original {
        crate::netutil::mark(&s)?;
    }
    s.bind(&addr.into())?;
    Ok(s)
}
pub fn bind(addr: SocketAddr) -> io::Result<(TcpListener, UdpSocket)> {
    let tcp = bind_socket(addr, Type::STREAM, false)?;
    tcp.listen(128)?;
    let udp = bind_socket(addr, Type::DGRAM, true)?;
    Ok((
        TcpListener::from_std(tcp.into())?,
        UdpSocket::from_std(udp.into())?,
    ))
}
// The NAT task owns this slot. Only the first successful reply needs a bind.
pub async fn reply(
    slot: &mut Option<Arc<UdpSocket>>,
    src: SocketAddr,
    dst: SocketAddr,
    data: &[u8],
) -> io::Result<()> {
    let udp = match slot {
        Some(udp) => udp,
        None => slot.insert(Arc::new(UdpSocket::from_std(
            bind_socket(src, Type::DGRAM, false)?.into(),
        )?)),
    };
    udp.send_to(data, dst).await?;
    Ok(())
}

// Linux returns the complete datagram length with MSG_TRUNC, even for a
// zero-length buffer. The listener has one reader, so the next recvmsg
// consumes the same datagram, including zero-length payloads.
fn pending_len(socket: &UdpSocket) -> io::Result<usize> {
    // SAFETY: recv is given a live fd and no output buffer (length zero).
    let n = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            std::ptr::null_mut(),
            0,
            libc::MSG_DONTWAIT | libc::MSG_PEEK | libc::MSG_TRUNC,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    // SAFETY: msg points to initialized, aligned storage alive throughout recvmsg.
    // Read only checked sockaddr sizes. No ancillary references escape this call.
    unsafe {
        let mut peer: socket2::SockAddrStorage = zeroed();
        let mut control = [0u64; 16];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = zeroed();
        msg.msg_name = (&mut peer as *mut socket2::SockAddrStorage).cast();
        msg.msg_namelen = size_of::<socket2::SockAddrStorage>() as _;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let invalid = crate::udp::invalid;
        if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
            return Err(invalid());
        }
        let src = socket2::SockAddr::new(peer, msg.msg_namelen)
            .as_socket()
            .ok_or_else(invalid)?;
        let mut ptr = libc::CMSG_FIRSTHDR(&msg);
        while !ptr.is_null() {
            let h = &*ptr;
            let len = match (h.cmsg_level, h.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR) => size_of::<libc::sockaddr_in>(),
                (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR) => size_of::<libc::sockaddr_in6>(),
                _ => {
                    ptr = libc::CMSG_NXTHDR(&msg, ptr);
                    continue;
                }
            };
            if (h.cmsg_len as usize) < libc::CMSG_LEN(len as _) as usize {
                return Err(invalid());
            }
            let mut storage: socket2::SockAddrStorage = zeroed();
            std::ptr::copy_nonoverlapping(
                libc::CMSG_DATA(ptr),
                (&mut storage as *mut socket2::SockAddrStorage).cast(),
                len,
            );
            let dst = socket2::SockAddr::new(storage, len as _)
                .as_socket()
                .ok_or_else(invalid)?;
            return Ok((n as usize, src, dst));
        }
        Err(invalid())
    }
}
// InvalidData is emitted only after recvmsg consumed the offending packet.
// Preserve fatal socket errors so the supervisor can report a failed listener.
async fn read_packet(
    sock: &UdpSocket,
    buf: &mut [u8],
    failed: &AtomicU64,
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    match sock
        .async_io(Interest::READABLE, || receive(sock, buf))
        .await
    {
        Ok(packet) => Ok(Some(packet)),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            failed.fetch_add(1, Ordering::Relaxed);
            Ok(None)
        }
        Err(e) => Err(e),
    }
}
pub async fn serve(sock: UdpSocket, st: Arc<State>) -> io::Result<()> {
    let listen = sock.local_addr()?;
    let sock = Arc::new(sock);
    let association = st.nat.association(st.clone());
    let mut small = vec![0; 4096];
    loop {
        let size = sock
            .async_io(Interest::READABLE, || pending_len(&sock))
            .await?;
        let mut large;
        let data = if size > small.len() {
            large = vec![0; size.min(65536)];
            &mut large
        } else {
            &mut small
        };
        let Some((n, src, dst)) = read_packet(&sock, data, &st.telemetry.failed).await? else {
            continue;
        };
        // A direct packet to the listener itself must never recurse through DIRECT.
        if dst.port() == listen.port()
            && (listen.ip().is_unspecified() || listen == dst)
            && !matches!(dst.ip(),std::net::IpAddr::V4(ip) if ip.octets()[..2]==[198,18])
        {
            continue;
        }
        // A second SO_REUSEADDR bind on this exact address would steal
        // subsequent packets from the listener. It already has the right source.
        let shared = (listen == dst).then(|| sock.clone());
        association.dispatch(
            src,
            TargetAddr::Ip(dst),
            ReturnPath::Transparent(shared),
            &data[..n],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn malformed_datagrams_do_not_stop_reads() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = sock.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let failed = AtomicU64::new(0);
        let mut buf = [0u8; 4096];

        // The ordinary socket does not deliver ORIGDSTADDR yet.
        client.send_to(b"missing", dst).await.unwrap();
        assert!(read_packet(&sock, &mut buf, &failed)
            .await
            .unwrap()
            .is_none());
        enable(&sock, libc::IPPROTO_IP, libc::IP_RECVORIGDSTADDR).unwrap();
        client.send_to(b"truncated", dst).await.unwrap();
        assert!(read_packet(&sock, &mut buf[..1], &failed)
            .await
            .unwrap()
            .is_none());

        // The same socket still consumes zero, normal and oversized packets.
        for size in [0, 17, 4096, 48000] {
            let payload = vec![0x5a; size];
            client.send_to(&payload, dst).await.unwrap();
            let pending = sock
                .async_io(Interest::READABLE, || pending_len(&sock))
                .await
                .unwrap();
            assert_eq!(pending, size);
            let mut packet = vec![0; pending];
            let (n, src, original) = read_packet(&sock, &mut packet, &failed)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, size);
            assert_eq!(packet, payload);
            assert_eq!(src, client.local_addr().unwrap());
            assert_eq!(original, dst);
        }
        assert_eq!(failed.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN or CAP_NET_RAW"]
    async fn original_destination() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let (tcp, s) = bind(host.parse().unwrap()).unwrap();
            let dst = s.local_addr().unwrap();
            let client = UdpSocket::bind(host).await.unwrap();
            client.send_to(b"udp", dst).await.unwrap();
            let mut buf = [0; 32];
            let (n, src, original) = s
                .async_io(Interest::READABLE, || receive(&s, &mut buf))
                .await
                .unwrap();
            assert_eq!(&buf[..n], b"udp");
            assert_eq!(original, dst);
            assert_eq!(src, client.local_addr().unwrap());
            drop(s);
            let mut slot = None;
            reply(&mut slot, original, src, b"ok").await.unwrap();
            let weak = Arc::downgrade(slot.as_ref().unwrap());
            for i in 0..32u8 {
                let (_, from) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, dst);
                reply(&mut slot, original, src, &[i]).await.unwrap();
                assert!(weak.ptr_eq(&Arc::downgrade(slot.as_ref().unwrap())));
            }
            assert_eq!(client.recv_from(&mut buf).await.unwrap(), (1, dst));
            assert_eq!(buf[0], 31);
            drop(slot);
            assert!(weak.upgrade().is_none());
            let _released = UdpSocket::bind(dst).await.unwrap();
            let a = tcp.local_addr().unwrap();
            let _c = tokio::net::TcpStream::connect(a).await.unwrap();
            assert_eq!(tcp.accept().await.unwrap().0.local_addr().unwrap(), a);
        }
    }
}
