//! Packet-oriented TUN ingress. Hosts can supply a device without any OS privileges.
use crate::{
    netstack::{self, Packet, Stack},
    netutil::TargetAddr,
    state::State,
    udp::{Io, ReturnPath},
};
#[cfg(any(feature = "dns", all(test, target_os = "linux")))]
use std::time::Duration;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{atomic::Ordering, Arc},
};
use tokio::{sync::mpsc, task::JoinSet};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::open;

pub trait PacketDevice: Send + Sync {
    /// One complete IP packet. Implementations must be cancellation-safe.
    fn read<'a>(&'a self, buf: &'a mut [u8]) -> Io<'a, usize>;
    fn write<'a>(&'a self, packet: &'a [u8]) -> Io<'a, ()>;
}
#[derive(Clone, Debug, serde::Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct Options {
    pub enable: bool,
    pub stack: String,
    pub device: String,
    pub mtu: usize,
    pub auto_route: bool,
    pub strict_route: bool,
    pub dns_hijack: Vec<String>,
    pub inet4_address: Vec<String>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            enable: true,
            stack: "smoltcp".into(),
            device: "rill0".into(),
            mtu: 1500,
            auto_route: false,
            strict_route: false,
            dns_hijack: vec![],
            inet4_address: vec!["172.19.0.1/30".into()],
        }
    }
}
impl Options {
    fn address(&self) -> Result<(Ipv4Addr, u8), String> {
        let bad = "tun.inet4-address 需要一个有效的 IPv4 CIDR";
        let [s] = &self.inet4_address[..] else {
            return Err(bad.into());
        };
        let (ip, prefix) = s.split_once('/').ok_or(bad)?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| bad)?;
        let prefix: u8 = prefix.parse().map_err(|_| bad)?;
        if ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
            || !(1..=32).contains(&prefix)
        {
            return Err(bad.into());
        }
        Ok((ip, prefix))
    }
    pub(crate) fn validate(&self) -> Result<(), String> {
        if !self.enable
            || self.stack != "smoltcp"
            || !(1280..=9000).contains(&self.mtu)
            || self.device.is_empty()
            || self.device.len() > 15
            || !self
                .device
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err("tun 需要 smoltcp、有效设备名和 1280–9000 MTU".into());
        }
        if self.auto_route || self.strict_route {
            return Err(
                "UnsupportedOption: auto-route/strict-route，需由宿主管理路由和出口豁免".into(),
            );
        }
        if !cfg!(feature = "dns") && !self.dns_hijack.is_empty() {
            return Err("FeatureDisabled: dns".into());
        }
        if self
            .dns_hijack
            .iter()
            .any(|s| !matches!(s.as_str(), "any:53" | "udp://any:53" | "tcp://any:53"))
        {
            return Err("tun.dns-hijack 仅支持 any:53、udp://any:53 和 tcp://any:53".into());
        }
        self.address()?;
        Ok(())
    }
    #[cfg(feature = "dns")]
    fn hijack(&self, tcp: bool) -> bool {
        self.dns_hijack.iter().any(|s| {
            if tcp {
                s == "tcp://any:53"
            } else {
                s == "any:53" || s == "udp://any:53"
            }
        })
    }
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn open(_: &Options) -> io::Result<Box<dyn PacketDevice>> {
    let msg = if cfg!(windows) {
        "UnsupportedPlatform: Windows 需宿主运行时加载官方签名 wintun.dll 并通过 tun_device 注入"
    } else {
        "UnsupportedPlatform: 请通过 tun_device 注入 utun 或其他 IP 设备"
    };
    Err(io::Error::new(io::ErrorKind::Unsupported, msg))
}

#[cfg(feature = "dns")]
async fn dns_tcp(mut s: netstack::Stream, state: Arc<State>) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let n = s.read_u16().await? as usize;
        if !(12..=4096).contains(&n) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut q = vec![0; n];
        s.read_exact(&mut q).await?;
        let p = state
            .dns
            .handle_query(&q)
            .await
            .ok_or(io::ErrorKind::InvalidData)?;
        s.write_u16(p.len().try_into().map_err(|_| io::ErrorKind::InvalidData)?)
            .await?;
        s.write_all(&p).await?;
    }
}

pub(crate) async fn run(
    device: Box<dyn PacketDevice>,
    opt: Options,
    state: Arc<State>,
) -> io::Result<()> {
    let mtu = opt.mtu;
    let budget = state.current.read().unwrap().config.budget.clone();
    let ip = opt.address().map_err(io::Error::other)?.0;
    let mut stack = Stack::new(
        [IpAddr::V4(ip), "fdff:7269:6c6c::1".parse().unwrap()].into_iter(),
        mtu,
        budget,
        true,
    );
    let wake = stack.sockets.notify.clone();
    let assoc = state.nat.association(state.clone());
    let (tx, mut replies) = mpsc::channel::<Vec<u8>>(32);
    let mut jobs = JoinSet::new();
    let mut buf = vec![0; mtu + 1];
    let mut input = None;
    let reject = || {
        state.telemetry.refused.fetch_add(1, Ordering::Relaxed);
    };
    loop {
        let delay = stack.poll(input.take());
        while let Some(p) = stack.pop() {
            device.write(&p).await?
        }
        while jobs.try_join_next().is_some() {}
        let n = tokio::select! {
        _=wake.notified()=>continue,
        _=tokio::time::sleep(delay)=>continue,
        Some(p)=replies.recv()=>{device.write(&p).await?;continue},
        n=device.read(&mut buf)=>n?
        };
        if n > mtu {
            reject();
            continue;
        }
        match netstack::parse(&buf[..n]) {
            Some(Packet::Udp(src, dst, data)) => {
                #[cfg(feature = "dns")]
                if dst.port() == 53 && opt.hijack(false) {
                    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
                        reject();
                        continue;
                    };
                    let (st, tx, q) = (state.clone(), tx.clone(), data.to_vec());
                    jobs.spawn(async move {
                        let _slot = slot;
                        if let Ok(Some(answer)) =
                            tokio::time::timeout(Duration::from_secs(10), st.dns.handle_query(&q))
                                .await
                        {
                            if let Ok(p) = netstack::datagram(dst, src, &answer, mtu) {
                                let _ = tx.try_send(p);
                            }
                        }
                    });
                    continue;
                }
                assoc.dispatch(
                    src,
                    TargetAddr::Ip(dst),
                    ReturnPath::Tun(tx.clone(), mtu),
                    data,
                )
            }
            Some(Packet::Tcp(src, dst, syn)) => {
                if syn {
                    if let Ok(s) = stack.sockets.add(dst, src, true) {
                        let Ok(slot) = state.slots.clone().try_acquire_owned() else {
                            reject();
                            continue;
                        };
                        let st = state.clone();
                        #[cfg(feature = "dns")]
                        let dns = dst.port() == 53 && opt.hijack(true);
                        jobs.spawn(
                            crate::tls::ROOTS.scope(crate::tls::root_store(), async move {
                                let _slot = slot;
                                if s.ready().await.is_err() {
                                    return;
                                }
                                #[cfg(feature = "dns")]
                                if dns {
                                    let _ = dns_tcp(s, st).await;
                                    return;
                                }
                                let expired = s.expired.clone();
                                tokio::select! {
                                    _=expired.notified()=>{},
                                    _=crate::inbound::redirect_to(s,src,dst,true,st)=>{}
                                }
                            }),
                        );
                    }
                }
                input = Some(buf[..n].to_vec())
            }
            None => reject(),
        }
    }
}
#[cfg(all(test, feature = "yaml", feature = "dns"))]
mod tests;
