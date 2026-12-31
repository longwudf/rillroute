use rillroute_core::{host::ResourceProvider, Config, Engine};
use std::path::{Path, PathBuf};
struct Resources;
impl ResourceProvider for Resources {
    fn memory_kib(&self) -> Option<u64> {
        #[cfg(target_os = "linux")]
        {
            let m = std::fs::read_to_string("/proc/meminfo").ok()?;
            let total = m
                .lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?;
            let limit = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(|v| v / 1024);
            Some(total.min(limit.unwrap_or(total)))
        }
        #[cfg(not(target_os = "linux"))]
        None
    }
}
#[cfg(feature = "yaml")]
fn load(path: &Path) -> Result<Config, String> {
    use std::io::Read;
    let mut raw = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(2097153).read_to_string(&mut raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let cfg = Config::from_yaml_in(&raw, path.parent().unwrap_or(Path::new(".")))?;
    if cfg.controller.is_some() && !cfg!(feature = "controller") {
        return Err("需要 controller feature".into());
    }
    Ok(cfg)
}
#[cfg(not(feature = "yaml"))]
fn load(_: &Path) -> Result<Config, String> {
    Err("需要 yaml feature".into())
}
mod cache;
fn main() {
    if let Err(e) = run() {
        eprintln!("RillRoute: {e}");
        std::process::exit(1)
    }
}
fn run() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let mut file = None;
    let mut dir = PathBuf::from(".");
    let mut test = false;
    let mut mark = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-v" | "--version") => {
                println!("RillRoute {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("-h" | "--help") => {
                println!("rillroute [-t] [-d DIR] [-f config.yaml] [--routing-mark N] [-v]");
                return Ok(());
            }
            Some("--routing-mark") => {
                mark = Some(
                    args.next()
                        .and_then(|v| v.to_str()?.parse::<u32>().ok())
                        .filter(|m| *m != 0)
                        .ok_or("--routing-mark 需要非零 u32")?,
                )
            }
            Some("-f") => file = Some(PathBuf::from(args.next().ok_or("-f 需要路径")?)),
            Some("-d") => dir = PathBuf::from(args.next().ok_or("-d 需要目录")?),
            Some("-t") => test = true,
            _ => return Err(format!("未知参数 {arg:?}")),
        }
    }
    let path = file.unwrap_or_else(|| dir.join("config.yaml"));
    let cache = std::sync::Arc::new(cache::Cache(dir.join("providers"), mark));
    let cfg = cache.load(&path)?;
    let mut builder = Engine::builder(cfg)
        .resources(&Resources)
        .provider_cache(cache.clone());
    let pem = dir.join("ca-certificates.crt");
    if pem.exists() {
        builder = builder.ca_pem(&std::fs::read(pem).map_err(|e| e.to_string())?)?
    }
    let engine = builder.build()?;
    if test {
        println!("配置有效");
        return Ok(());
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(serve(engine, path, cache))
}
async fn serve(
    engine: Engine,
    path: PathBuf,
    cache: std::sync::Arc<cache::Cache>,
) -> Result<(), String> {
    #[cfg(unix)]
    use tokio::signal::unix::{signal, SignalKind};
    #[cfg(unix)]
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let handle = engine.start().await?;
    let mut admin = Admin::start(&handle).await?;
    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<Result<(), String>>>(4);
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    eprintln!("RillRoute {} ready", env!("CARGO_PKG_VERSION"));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = async {
                #[cfg(unix)] term.recv().await;
                #[cfg(not(unix))] std::future::pending::<()>().await;
            } => break,
            _ = async {
                #[cfg(unix)] hup.recv().await;
                #[cfg(not(unix))] std::future::pending::<()>().await;
            } => {
                if let Err(e) = reload(&handle, &path, &mut admin,&cache).await {
                    eprintln!("重载失败 {e}");
                }
            },
            Some(reply) = rx.recv() => {
                let _ = reply.send(reload(&handle, &path, &mut admin,&cache).await);
            },
            result = admin.next(&handle, &tx, &slots) => result?,
        }
    }
    handle.shutdown().await;
    Ok(())
}
use rillroute_core::EngineHandle;
#[cfg(feature = "controller")]
mod controller;

struct Admin(
    Option<tokio::net::TcpListener>,
    #[cfg(feature = "controller-ws")] controller::WsSlots,
);
impl Admin {
    async fn bind(addr: Option<std::net::SocketAddr>) -> Result<Self, String> {
        let listener = if let Some(a) = addr {
            Some(
                tokio::net::TcpListener::bind(a)
                    .await
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };
        Ok(Self(
            listener,
            #[cfg(feature = "controller-ws")]
            controller::WsSlots::default(),
        ))
    }
    async fn start(handle: &EngineHandle) -> Result<Self, String> {
        Self::bind(handle.config().controller).await
    }
    async fn next(
        &mut self,
        _handle: &EngineHandle,
        _tx: &tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<Result<(), String>>>,
        _slots: &std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Result<(), String> {
        #[cfg(feature = "controller")]
        if let Some(listener) = &self.0 {
            let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
            if let Ok(permit) = _slots.clone().try_acquire_owned() {
                let h = _handle.clone();
                let tx = _tx.clone();
                #[cfg(feature = "controller-ws")]
                let ws_slots = self.1.clone();
                tokio::spawn(async move {
                    let _ = controller::serve(
                        stream,
                        h,
                        tx,
                        permit,
                        #[cfg(feature = "controller-ws")]
                        ws_slots,
                    )
                    .await;
                });
            }
            return Ok(());
        }
        debug_assert!(self.0.is_none());
        std::future::pending().await
    }
}
async fn reload(
    handle: &EngineHandle,
    path: &Path,
    admin: &mut Admin,
    cache: &std::sync::Arc<cache::Cache>,
) -> Result<(), String> {
    let cache = cache.clone();
    let path = path.to_owned();
    let cfg = tokio::task::spawn_blocking(move || cache.load(&path))
        .await
        .map_err(|e| e.to_string())??;
    let next = if cfg.controller != handle.config().controller {
        Some(Admin::bind(cfg.controller).await?)
    } else {
        None
    };
    handle.reload(cfg).await?;
    if let Some(a) = next {
        *admin = a;
    }
    Ok(())
}
