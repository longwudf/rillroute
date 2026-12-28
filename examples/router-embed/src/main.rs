use rillroute_core::{
    config::Listener,
    host::{DeviceResolver, HostReporter, ResourceProvider},
    Config, Engine,
};
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

struct Router {
    samples: mpsc::Sender<(i64, u64, u64)>,
    lookups: AtomicUsize,
}
impl HostReporter for Router {
    fn try_report(&self, active: i64, up: u64, down: u64) {
        // A slow UI must never stall the forwarding task.
        let _ = self.samples.try_send((active, up, down));
    }
}
impl DeviceResolver for Router {
    fn lookup_mac(&self, ip: IpAddr) -> Option<String> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        ip.is_loopback().then(|| "02:00:00:00:00:01".into())
    }
}
impl ResourceProvider for Router {
    fn memory_kib(&self) -> Option<u64> {
        Some(256 * 1024)
    }
}

async fn demo() -> Result<(), Box<dyn std::error::Error>> {
    let (samples, mut rx) = mpsc::channel(4);
    let router = Arc::new(Router {
        samples,
        lookups: AtomicUsize::new(0),
    });
    let local = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let busy = TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = Config::default();
    cfg.mixed.enabled = true;
    cfg.mixed.use_rules = false;
    cfg.mixed.exit_target = "REJECT".into();
    cfg.listeners.push((Listener::Mixed, local));
    let handle = Engine::builder(cfg.clone())
        .resources(&*router)
        .devices(router.clone())
        .reporter(router.clone())
        .build()?
        .start()
        .await?;
    let sample = timeout(Duration::from_secs(4), rx.recv())
        .await?
        .ok_or("no sample")?;
    println!("采样 {sample:?}，连接上限 {}", router.slots());
    let mut conflict = cfg.clone();
    conflict
        .listeners
        .push((Listener::Http, busy.local_addr()?));
    assert!(handle.reload(conflict).await.is_err());
    assert_eq!(handle.config().listeners, cfg.listeners);
    // Send a request through the retained listener. REJECT keeps this demo offline.
    let mut client = TcpStream::connect(local).await?;
    client
        .write_all(b"CONNECT demo.invalid:443 HTTP/1.1\r\nHost: demo.invalid\r\n\r\n")
        .await?;
    let mut reply = [0; 12];
    timeout(Duration::from_secs(3), client.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"HTTP/1.1 502");
    assert!(router.lookups.load(Ordering::Relaxed) > 0);
    drop(client);
    cfg.mixed.exit_target = "DIRECT".into();
    let closed = handle.reload(cfg).await?;
    assert_eq!(handle.config().mixed.exit_target, "DIRECT");
    assert!(handle.healthy().await);
    handle.shutdown().await;
    assert!(!handle.healthy().await);
    let _released = TcpListener::bind(local).await?;
    println!("回滚后原监听仍可用，热重载完成，断开 {closed} 条流，已关闭并释放端口");
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    demo().await
}

#[tokio::test]
async fn lifecycle() {
    demo().await.unwrap()
}
