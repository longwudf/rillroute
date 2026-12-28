use super::*;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::{fs::OpenOptionsExt, io::AsRawFd},
};
use tokio::io::{unix::AsyncFd, Interest};

struct Linux(AsyncFd<File>);
impl PacketDevice for Linux {
    fn read<'a>(&'a self, buf: &'a mut [u8]) -> Io<'a, usize> {
        Box::pin(
            self.0
                .async_io(Interest::READABLE, move |mut f| f.read(buf)),
        )
    }
    fn write<'a>(&'a self, p: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let n = self
                .0
                .async_io(Interest::WRITABLE, |mut f| f.write(p))
                .await?;
            if n != p.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            Ok(())
        })
    }
}
pub(crate) fn open(t: &Options) -> io::Result<Box<dyn PacketDevice>> {
    t.validate().map_err(io::Error::other)?;
    let (address, prefix) = t.address().map_err(io::Error::other)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    // SAFETY: zero is valid for ifreq and all union fields used below are initialized
    // before the corresponding ioctl. The validated name leaves a trailing NUL.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in req.ifr_name.iter_mut().zip(t.device.bytes()) {
        *d = b as _
    }
    let call = |fd, op, r: &mut libc::ifreq| -> io::Result<()> {
        // SAFETY: each request takes a writable ifreq and both descriptors outlive the call.
        if unsafe { libc::ioctl(fd, op, r as *mut libc::ifreq) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as _;
    call(file.as_raw_fd(), libc::TUNSETIFF, &mut req)?;
    // All mutations apply only to this new, nonpersistent device. Closing rolls back.
    let ctl = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let fd = ctl.as_raw_fd();
    req.ifr_ifru.ifru_mtu = t.mtu as _;
    call(fd, libc::SIOCSIFMTU as _, &mut req)?;
    for (op, addr) in [
        (libc::SIOCSIFADDR, address),
        (
            libc::SIOCSIFNETMASK,
            Ipv4Addr::from(u32::MAX << (32 - prefix)),
        ),
    ] {
        let a = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(addr.octets()),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: Linux sockaddr_in and sockaddr have the same size and the kernel reads AF_INET.
        req.ifr_ifru.ifru_addr =
            unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(a) };
        call(fd, op as _, &mut req)?;
    }
    call(fd, libc::SIOCGIFFLAGS as _, &mut req)?;
    // SAFETY: SIOCGIFFLAGS initialized ifru_flags.
    unsafe {
        req.ifr_ifru.ifru_flags |= libc::IFF_UP as i16;
    }
    call(fd, libc::SIOCSIFFLAGS as _, &mut req)?;
    // SAFETY: AsyncFd exclusively owns this File until deregistration.
    Ok(Box::new(Linux(unsafe { AsyncFd::register(file) }?)))
}

#[tokio::test]
#[ignore = "requires isolated Linux namespace with CAP_NET_ADMIN and /dev/net/tun"]
async fn native_device() {
    let cfg = Options::default();
    let device = open(&cfg).unwrap();
    assert!(open(&cfg).is_err());
    let s = tokio::net::UdpSocket::bind("172.19.0.1:0").await.unwrap();
    s.send_to(b"ping", "172.19.0.2:9090").await.unwrap();
    let mut buf = [0; 1500];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = device.read(&mut buf).await.unwrap();
            if let Some(Packet::Udp(src, dst, b"ping")) = netstack::parse(&buf[..n]) {
                device
                    .write(&netstack::datagram(dst, src, b"pong", 1500).unwrap())
                    .await
                    .unwrap();
                break;
            }
        }
        let n = s.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
    })
    .await
    .unwrap();
}
