use crate::{netutil::TargetAddr, state::State, udp::ReturnPath};
use socket2::{Domain, Socket, Type};
use std::{
    io,
    mem::{size_of, zeroed},
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::Arc,
};
use tokio::{
    io::Interest,
    net::{TcpListener, UdpSocket},
};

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
    let enable = |opt| {
        let one = 1i32;
        // SAFETY: this is a live socket and Linux copies the integer during setsockopt.
        if unsafe { libc::setsockopt(s.as_raw_fd(), level, opt, (&one as *const i32).cast(), 4) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    enable(transparent)?;
    if original {
        enable(dst)?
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
pub async fn reply(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> io::Result<()> {
    let udp = UdpSocket::from_std(bind_socket(src, Type::DGRAM, false)?.into())?;
    udp.send_to(data, dst).await?;
    Ok(())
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
pub async fn serve(sock: UdpSocket, st: Arc<State>) -> io::Result<()> {
    let listen = sock.local_addr()?;
    let association = st.nat.association(st.clone());
    let mut small = vec![0; 4096];
    loop {
        let mut large;
        let data = if sock.peek_from(&mut small).await?.0 == small.len() {
            large = vec![0; 65536];
            &mut large
        } else {
            &mut small
        };
        let (n, src, dst) = sock
            .async_io(Interest::READABLE, || receive(&sock, data))
            .await?;
        // A direct packet to the listener itself must never recurse through DIRECT.
        if dst.port() == listen.port()
            && (listen.ip().is_unspecified() || listen == dst)
            && !matches!(dst.ip(),std::net::IpAddr::V4(ip) if ip.octets()[..2]==[198,18])
        {
            continue;
        }
        association.dispatch(
            src,
            TargetAddr::Ip(dst),
            ReturnPath::Transparent,
            &data[..n],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            reply(original, src, b"ok").await.unwrap();
            assert_eq!(client.recv_from(&mut buf).await.unwrap(), (2, dst));
            let a = tcp.local_addr().unwrap();
            let _c = tokio::net::TcpStream::connect(a).await.unwrap();
            assert_eq!(tcp.accept().await.unwrap().0.local_addr().unwrap(), a);
        }
    }
}
