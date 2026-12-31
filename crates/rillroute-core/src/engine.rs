use crate::{
    config::Listener,
    groups::ProxyManager,
    health,
    host::*,
    inbound,
    rules::{parse_rule_provider, RuleEngine},
    state::{Snapshot, State},
    telemetry::Telemetry,
    tls, Config,
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{atomic::Ordering, Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
    task::JoinHandle,
};
type Key = (Listener, SocketAddr);
type Result<T> = std::result::Result<T, String>;
pub struct EngineBuilder {
    #[cfg(feature = "tun")]
    tun_device: Option<Box<dyn crate::tun::PacketDevice>>,
    cfg: Config,
    upstream: SocketAddr,
    slots: usize,
    devices: Arc<dyn DeviceResolver>,
    reporter: Arc<dyn HostReporter>,
    geo: Option<Arc<dyn GeoIpMatcher>>,
    cache: Option<Arc<dyn ProviderCache>>,
    roots: tls::Context,
}
pub struct Engine(EngineBuilder, Snapshot);
#[derive(Clone)]
pub struct EngineHandle(Arc<Inner>);
struct Inner {
    #[cfg(feature = "tun")]
    tun: Mutex<Option<Job>>,
    state: Arc<State>,
    tasks: Mutex<HashMap<Key, Service>>,
    upstream: SocketAddr,
    roots: tls::Context,
    slots: u32,
    timer: Job,
    refresh: Mutex<Job>,
    geo: Option<Arc<dyn GeoIpMatcher>>,
    cache: Option<Arc<dyn ProviderCache>>,
    provider_lock: Mutex<()>,
    reset: tokio::sync::watch::Sender<()>,
}
struct Job(JoinHandle<()>);
impl Drop for Job {
    fn drop(&mut self) {
        self.0.abort()
    }
}
struct Service {
    job: Job,
    probes: Vec<health::Probe>,
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.state.stop.send_replace(true);
        self.state.telemetry.disconnect_all();
    }
}
impl Engine {
    pub fn builder(cfg: Config) -> EngineBuilder {
        EngineBuilder {
            #[cfg(feature = "tun")]
            tun_device: None,
            upstream: "1.1.1.1:53".parse().unwrap(),
            slots: 160,
            devices: Arc::new(NoHost),
            reporter: Arc::new(NoHost),
            geo: None,
            cache: None,
            roots: (tls::root_store(), cfg.routing_mark),
            cfg,
        }
    }
    pub async fn start(self) -> Result<EngineHandle> {
        let Engine(b, snap) = self;
        let keys = snap.config.listeners.clone();
        #[cfg(feature = "dns")]
        let dns = Arc::new(crate::dns::DnsServerState::new(
            b.upstream,
            snap.config.dns.clone(),
            snap.rules.clone(),
        ));
        let state = Arc::new(State {
            #[cfg(feature = "udp")]
            nat: crate::udp::Nat::new(b.slots),
            stop: tokio::sync::watch::channel(false).0,
            slots: Arc::new(Semaphore::new(b.slots)),
            devices: b.devices,
            telemetry: Arc::new(Telemetry::new(snap.config.enabled)),
            current: RwLock::new(snap),
            #[cfg(feature = "dns")]
            dns,
        });
        let mut sockets = Vec::new();
        for k in keys {
            sockets.push((k, bind(k).await?))
        }
        #[cfg(feature = "tun")]
        let tun = {
            let cfg = state.current.read().unwrap().config.tun.clone();
            if let Some(t) = cfg {
                let device = match b.tun_device {
                    Some(d) => d,
                    None => crate::tun::open(&t).map_err(|e| format!("TUN: {e}"))?,
                };
                let st = state.clone();
                Some(Job(tokio::spawn(tls::ROOTS.scope(
                    b.roots.clone(),
                    async move {
                        if let Err(e) = crate::tun::run(device, t, st.clone()).await {
                            st.telemetry.log("错误", "TUN", &e.to_string())
                        }
                    },
                ))))
            } else {
                None
            }
        };
        let mut tasks = HashMap::new();
        for (k, s) in sockets {
            tasks.insert(k, serve(k, s, state.clone(), b.roots.clone()));
        }
        let st = state.clone();
        let timer = Job(tokio::spawn(tls::ROOTS.scope(
            b.roots.clone(),
            async move {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut checks = tokio::task::JoinSet::new();
                let mut generation = None;
                loop {
                    tick.tick().await;
                    let t = &st.telemetry;
                    t.sample_tick();
                    b.reporter.try_report(
                        t.active.load(Ordering::Relaxed),
                        t.up_total.load(Ordering::Relaxed),
                        t.down_total.load(Ordering::Relaxed),
                    );
                    let s = st.current.read().unwrap();
                    let pm = s.proxies.clone();
                    if generation.as_ref().is_none_or(|old| !Arc::ptr_eq(old, &pm)) {
                        checks.abort_all();
                        generation = Some(pm.clone());
                    }
                    while checks.try_join_next().is_some() {}
                    if s.config.enabled && checks.is_empty() {
                        for name in pm.due_groups(s.config.active_target()) {
                            let st = st.clone();
                            let pm = pm.clone();
                            let url = s.config.test_url.clone();
                            checks.spawn(tls::ROOTS.scope(tls::context(), async move {
                                if pm.health_check_group(&name, &url).await.is_ok() {
                                    let s = st.current.read().unwrap();
                                    if Arc::ptr_eq(&pm, &s.proxies) {
                                        st.telemetry.recheck_routes(&s.rules, &pm, &s.config.mixed);
                                    }
                                }
                            }));
                        }
                    }
                }
            },
        )));
        let handle = EngineHandle(Arc::new_cyclic(|weak: &std::sync::Weak<Inner>| {
            let weak = weak.clone();
            let (reset, mut rx) = tokio::sync::watch::channel(());
            let refresh = Job(tokio::spawn(tls::ROOTS.scope(
                b.roots.clone(),
                async move {
                    if rx.changed().await.is_err() {
                        return;
                    }
                    loop {
                        tokio::select! {
                            biased;
                            changed = rx.changed() => if changed.is_err() {return},
                            () = schedule(&weak) => return,
                        }
                    }
                },
            )));
            Inner {
                #[cfg(feature = "tun")]
                tun: Mutex::new(tun),
                refresh: Mutex::new(refresh),
                reset,
                geo: b.geo,
                cache: b.cache,
                provider_lock: Mutex::new(()),
                slots: b.slots as u32,
                state,
                tasks: Mutex::new(tasks),
                upstream: b.upstream,
                roots: b.roots,
                timer,
            }
        }));
        handle.0.reset.send_replace(());
        Ok(handle)
    }
}
impl EngineBuilder {
    /// Override the Linux socket mark for this engine.
    pub fn routing_mark(mut self, mark: Option<u32>) -> Self {
        self.cfg.routing_mark = mark;
        self.roots.1 = mark;
        self
    }
    #[cfg(feature = "tun")]
    pub fn tun_device(mut self, device: impl crate::tun::PacketDevice + 'static) -> Self {
        self.tun_device = Some(Box::new(device));
        self
    }
    pub fn upstream(mut self, addr: SocketAddr) -> Self {
        self.upstream = addr;
        self
    }
    pub fn resources(mut self, r: &dyn ResourceProvider) -> Self {
        self.slots = r.slots();
        self
    }
    pub fn devices(mut self, d: Arc<dyn DeviceResolver>) -> Self {
        self.devices = d;
        self
    }
    pub fn geo_ip_matcher(mut self, matcher: Arc<dyn GeoIpMatcher>) -> Self {
        self.geo = Some(matcher);
        self
    }
    pub fn provider_cache(mut self, cache: Arc<dyn ProviderCache>) -> Self {
        self.cache = Some(cache);
        self
    }
    pub fn reporter(mut self, r: Arc<dyn HostReporter>) -> Self {
        self.reporter = r;
        self
    }
    pub fn ca_pem(mut self, pem: &[u8]) -> Result<Self> {
        self.roots.0 = tls::roots(pem)?;
        Ok(self)
    }
    pub fn build(mut self) -> Result<Engine> {
        if self.slots == 0 || self.slots > Semaphore::MAX_PERMITS.min(u32::MAX as usize) {
            return Err("连接槽位无效".into());
        }
        #[cfg(any(feature = "wireguard", feature = "tun"))]
        {
            self.cfg.budget = crate::netstack::Budget::new(self.slots);
        }
        let snapshot = prepare(
            std::mem::take(&mut self.cfg),
            self.upstream,
            self.geo.clone(),
        )?;
        Ok(Engine(self, snapshot))
    }
}
fn prepare(
    mut cfg: Config,
    upstream: SocketAddr,
    geo: Option<Arc<dyn GeoIpMatcher>>,
) -> Result<Snapshot> {
    cfg.validate()?;
    let mut providers = HashMap::new();
    for p in &mut cfg.rules.providers {
        if let Some(text) = cfg.local_providers.get(&p.name) {
            let data = parse_rule_provider(&p.behavior, text);
            p.count = data.entry_count();
            if p.count == 0 {
                return Err(format!("无效或空规则集 {}", p.name));
            }
            providers.insert(p.name.clone(), data);
        }
    }
    Ok(Snapshot {
        rules: Arc::new(RuleEngine::compile(&cfg, providers).with_geo(geo)),
        proxies: Arc::new(ProxyManager::build(&cfg, upstream)?),
        config: cfg,
    })
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.routing_mark == Some(0) {
            return Err("routing-mark 必须非零".into());
        }
        #[cfg(feature = "tun")]
        if let Some(t) = &self.tun {
            t.validate()?;
        }
        #[cfg(feature = "yaml")]
        if self.standard {
            crate::yaml::validate(self)?;
        }
        if self.listeners.iter().any(|(k, _)| *k == Listener::Tproxy) {
            if !cfg!(target_os = "linux") {
                return Err("UnsupportedPlatform: tproxy requires Linux".into());
            }
            if !cfg!(feature = "tproxy") {
                return Err("FeatureDisabled: tproxy".into());
            }
            if !self.udp {
                return Err("tproxy-port requires udp".into());
            }
        }
        if self.udp && !cfg!(feature = "udp") {
            return Err("FeatureDisabled: udp".into());
        }
        if !(1..=3600).contains(&self.udp_timeout)
            || self
                .udp_max_sessions
                .is_some_and(|v| !(1..=256).contains(&v))
        {
            return Err("UDP 会话数应为 1..256，超时应为 1..3600 秒".into());
        }
        let mut addresses = std::collections::HashSet::new();
        for &(kind, addr) in &self.listeners {
            if kind == Listener::Redirect && !cfg!(all(target_os = "linux", feature = "redirect")) {
                return Err("REDIRECT 需要 Linux 和 redirect feature".into());
            }
            if kind == Listener::Dns && !cfg!(feature = "dns") {
                return Err("需要 dns feature".into());
            }
            if addr.port() == 0 || !addresses.insert(addr) || Some(addr) == self.controller {
                return Err(format!("监听地址无效或重复 {addr}"));
            }
        }
        Ok(())
    }
}
struct Bound {
    tcp: TcpListener,
    #[cfg(any(feature = "dns", all(target_os = "linux", feature = "tproxy")))]
    udp: Option<tokio::net::UdpSocket>,
}
async fn bind(key: Key) -> Result<Bound> {
    let addr = key.1;
    let error = |e| format!("监听 {addr} 失败: {e}");
    #[cfg(all(target_os = "linux", feature = "tproxy"))]
    if key.0 == Listener::Tproxy {
        let (tcp, udp) = crate::tproxy::bind(addr).map_err(error)?;
        return Ok(Bound {
            tcp,
            udp: Some(udp),
        });
    }
    let tcp = TcpListener::bind(addr).await.map_err(error)?;
    #[cfg(any(feature = "dns", all(target_os = "linux", feature = "tproxy")))]
    let udp = if key.0 == Listener::Dns {
        Some(tokio::net::UdpSocket::bind(addr).await.map_err(error)?)
    } else {
        None
    };
    Ok(Bound {
        tcp,
        #[cfg(any(feature = "dns", all(target_os = "linux", feature = "tproxy")))]
        udp,
    })
}
fn serve(key: Key, s: Bound, state: Arc<State>, roots: tls::Context) -> Service {
    let (tx, rx) = health::channel();
    let probes = vec![tx];
    #[cfg(feature = "dns")]
    let mut probes = probes;
    #[cfg(feature = "dns")]
    let dns_rx = (key.0 == Listener::Dns).then(|| {
        let (tx, rx) = health::channel();
        probes.push(tx);
        rx
    });
    let job = Job(tokio::spawn(tls::ROOTS.scope(roots, async move {
        let res = match key.0 {
            #[cfg(feature = "dns")]
            Listener::Dns => {
                crate::dns::run_dns_servers(
                    s.udp.unwrap(),
                    s.tcp,
                    state.dns.clone(),
                    rx,
                    dns_rx.unwrap(),
                )
                .await
            }
            #[cfg(all(target_os = "linux", feature = "redirect"))]
            Listener::Redirect => {
                inbound::run_redirect_server(s.tcp, state.clone(), rx, false).await
            }
            #[cfg(all(target_os = "linux", feature = "tproxy"))]
            Listener::Tproxy => tokio::select! {
            r=inbound::run_redirect_server(s.tcp,state.clone(),rx,true)=>r,
            r=crate::tproxy::serve(s.udp.unwrap(),state.clone())=>r,
            },
            _ => inbound::run_mixed_server(s.tcp, key.0, state.clone(), rx).await,
        };
        if let Err(e) = res {
            state.telemetry.log("错误", "监听", &e.to_string())
        }
    })));
    Service { job, probes }
}
impl EngineHandle {
    pub fn config(&self) -> Config {
        self.0.state.current.read().unwrap().config.clone()
    }
    pub fn controller_policy(&self) -> (String, crate::config::Cors) {
        let s = self.0.state.current.read().unwrap();
        (s.config.controller_secret.clone(), s.config.cors.clone())
    }
    pub fn controller_secret(&self) -> String {
        self.0
            .state
            .current
            .read()
            .unwrap()
            .config
            .controller_secret
            .clone()
    }
    #[cfg(feature = "udp")]
    pub fn udp_sessions(&self) -> usize {
        self.0.state.nat.len()
    }
    pub fn telemetry(&self) -> &Telemetry {
        &self.0.state.telemetry
    }
    pub fn proxies(&self) -> Arc<ProxyManager> {
        self.0.state.current.read().unwrap().proxies.clone()
    }
    pub fn select_proxy(&self, group: &str, name: &str) -> Result<usize> {
        let s = self.0.state.current.read().unwrap();
        s.proxies.select_in_group(group, name)?;
        Ok(self
            .telemetry()
            .recheck_routes(&s.rules, &s.proxies, &s.config.mixed))
    }
    /// Scope a host operation to this engine's CA store. Detached tasks need their own scope.
    pub async fn with_roots<F: std::future::Future>(&self, operation: F) -> F::Output {
        tls::ROOTS.scope(self.0.roots.clone(), operation).await
    }

    #[cfg(feature = "dns")]
    pub fn dns_stats(&self) -> crate::dns::DnsStats {
        self.0.state.dns.stats()
    }

    pub async fn listener_health(&self) -> HashMap<(Listener, SocketAddr), bool> {
        let probes: Vec<_> = self
            .0
            .tasks
            .lock()
            .await
            .iter()
            .map(|(&key, s)| (key, !s.job.0.is_finished(), s.probes.clone()))
            .collect();
        let mut snapshot = HashMap::new();
        for (key, mut ok, channels) in probes {
            for p in channels {
                ok = ok && health::alive(&p).await;
            }
            snapshot.insert(key, ok);
        }
        snapshot
    }

    pub async fn healthy(&self) -> bool {
        #[cfg(feature = "tun")]
        if self
            .0
            .tun
            .lock()
            .await
            .as_ref()
            .is_some_and(|j| j.0.is_finished())
        {
            return false;
        }
        if *self.0.state.stop.borrow() || self.0.timer.0.is_finished() {
            return false;
        }
        self.listener_health().await.values().all(|ok| *ok) && !*self.0.state.stop.borrow()
    }
    pub async fn shutdown(&self) {
        let mut tasks = self.0.tasks.lock().await;
        self.0.state.stop.send_replace(true);
        #[cfg(feature = "udp")]
        self.0.state.nat.clear();
        #[cfg(feature = "tun")]
        if let Some(mut t) = self.0.tun.lock().await.take() {
            t.0.abort();
            let _ = (&mut t.0).await;
        }
        self.0.timer.0.abort();
        let mut refresh = self.0.refresh.lock().await;
        refresh.0.abort();
        let _ = (&mut refresh.0).await;
        for (_, mut service) in tasks.drain() {
            service.job.0.abort();
            let _ = (&mut service.job.0).await;
        }
        #[cfg(feature = "udp")]
        self.0.state.nat.drain().await;
        self.telemetry().disconnect_all();
        // Wait until every accepted connection has dropped its guard and permit.
        drop(self.0.state.slots.acquire_many(self.0.slots).await);
    }
}

impl EngineHandle {
    pub async fn reload(&self, cfg: Config) -> Result<usize> {
        self.publish(cfg, None).await
    }
    #[cfg(feature = "dns")]
    pub fn flush_fakeip(&self) -> (usize, usize) {
        self.0.state.dns.flush_cache()
    }

    pub async fn refresh_rule_provider(&self, name: &str) -> Result<usize> {
        let _guard = self.0.provider_lock.lock().await;
        let (mut cfg, pm) = {
            let snap = self.0.state.current.read().unwrap();
            (snap.config.clone(), snap.proxies.clone())
        };
        let p = cfg
            .rules
            .providers
            .iter()
            .find(|p| p.name == name)
            .ok_or("未知规则集")?;
        if !p.url.starts_with("https://") {
            return Err("仅支持已配置的 HTTPS 规则集".into());
        }
        let url = crate::sub::apply_github_proxy(&p.url, &cfg.github_proxy);
        let opts = crate::config::DownloadOptions {
            follow_https: true,
            user_agent: cfg.global_ua.clone(),
            ..Default::default()
        };
        let fetch = crate::sub::fetch_https(&url, &opts, self.0.upstream, None);
        let (raw, _) = tokio::time::timeout(
            Duration::from_secs(15),
            tls::ROOTS.scope(self.0.roots.clone(), fetch),
        )
        .await
        .map_err(|_| "刷新超时")?
        .map_err(|_| "规则集下载失败")?;
        let text = String::from_utf8(raw).map_err(|_| "规则集编码无效")?;
        let text: Arc<str> = text.into();
        cfg.local_providers.insert(name.to_owned(), text.clone());
        let provider = cfg
            .rules
            .providers
            .iter_mut()
            .find(|p| p.name == name)
            .unwrap();
        provider.updated_at = unix_time();
        let metadata = provider.clone();
        let closed = self.publish(cfg, Some(&pm)).await?;
        if let Some(cache) = self.0.cache.clone() {
            if !matches!(
                tokio::task::spawn_blocking(move || cache.store(&metadata, &text)).await,
                Ok(Ok(()))
            ) {
                self.telemetry().log("错误", "规则集缓存", "持久化失败");
            }
        }
        Ok(closed)
    }
    async fn publish(&self, cfg: Config, expected: Option<&Arc<ProxyManager>>) -> Result<usize> {
        if cfg.routing_mark != self.0.roots.1 {
            return Err("修改 routing-mark 需要重启引擎".into());
        }
        let mut tasks = self.0.tasks.lock().await;
        let st = &self.0.state;
        if *st.stop.borrow() {
            return Err("引擎已关闭".into());
        }
        if expected.is_some_and(|p| !Arc::ptr_eq(p, &self.proxies())) {
            return Err("配置已变化，跳过过期刷新".into());
        }
        #[cfg(any(feature = "wireguard", feature = "tun"))]
        let cfg = {
            let mut c = cfg;
            c.budget = st.current.read().unwrap().config.budget.clone();
            c
        };
        #[cfg(feature = "tun")]
        if cfg.tun != st.current.read().unwrap().config.tun {
            return Err("TUN 设备参数变化需要重启".into());
        }
        let next = prepare(cfg, self.0.upstream, self.0.geo.clone())?;
        let mut pending = Vec::new();
        for &k in &next.config.listeners {
            if !tasks.contains_key(&k) {
                pending.push((k, bind(k).await?))
            }
        }
        let mut old = st.current.write().unwrap();
        let mut changed = std::collections::HashSet::new();
        let mut before = HashMap::new();
        for src in &old.config.sources {
            for n in &src.nodes {
                before.insert(old.proxies.node_key(&src.id, &n.name), (src, n));
            }
        }
        next.proxies.inherit_runtime(&old.proxies);
        let mut relays = Vec::new();
        for src in &next.config.sources {
            for n in &src.nodes {
                let key = next.proxies.node_key(&src.id, &n.name);
                if let Some(relay) = &n.dialer_proxy {
                    let via = next.proxies.node_key(&src.id, relay);
                    if next.proxies.groups.contains_key(via) || old.proxies.groups.contains_key(via)
                    {
                        let actual = next.proxies.resolve(via, "").0;
                        if actual.name() != old.proxies.resolve(via, "").0.name() {
                            changed.insert(key.to_owned());
                        }
                        relays.push((key, actual.name().to_owned()));
                    } else {
                        relays.push((key, via.to_owned()));
                    }
                }
                if let Some(&(prev, node)) = before.get(key) {
                    if n != node
                        || (src.nameserver_policy != prev.nameserver_policy
                            && crate::upstream::policy_for(&n.server, &src.nameserver_policy)
                                != crate::upstream::policy_for(&n.server, &prev.nameserver_policy))
                        || src.options.family != prev.options.family
                        || old.config.effective_pin(prev, node) != next.config.effective_pin(src, n)
                        || old.config.skip_verify_active(prev, node)
                            != next.config.skip_verify_active(src, n)
                    {
                        changed.insert(key.to_owned());
                    }
                }
            }
        }
        loop {
            let count = changed.len();
            for (name, via) in &relays {
                if changed.contains(via) {
                    changed.insert((*name).into());
                }
            }
            if count == changed.len() {
                break;
            }
        }
        // Reuse an authenticated tunnel only if its entire dialer chain is unchanged.
        #[cfg(feature = "wireguard")]
        let next = {
            let mut next = next;
            if let Some(pm) = Arc::get_mut(&mut next.proxies) {
                for (key, ob) in &mut pm.outbounds {
                    if ob.kind() == "wireguard"
                        && before.contains_key(key.as_str())
                        && !changed.contains(key)
                    {
                        if let Some(prev) = old.proxies.outbounds.get(key) {
                            *ob = prev.clone();
                        }
                    }
                }
            }
            next
        };

        for (n, v) in old.proxies.get_latencies() {
            if !changed.contains(&n) && next.proxies.outbounds.contains_key(&n) {
                next.proxies.record_latency(&n, v)
            }
        }
        #[cfg(feature = "dns")]
        st.dns.update(next.config.dns.clone(), next.rules.clone());
        tasks.retain(|k, _| next.config.listeners.contains(k));
        #[cfg(feature = "udp")]
        if !next.config.udp {
            st.nat.clear();
        }
        *old = next;
        if expected.is_none() {
            self.0.reset.send_replace(());
        }
        self.telemetry().set_enabled(old.config.enabled);
        let count =
            self.telemetry()
                .recheck_changed(&old.rules, &old.proxies, &old.config.mixed, &changed);
        for (k, s) in pending {
            tasks.insert(k, serve(k, s, st.clone(), self.0.roots.clone()));
        }
        Ok(count)
    }
}

impl EngineHandle {
    pub async fn delay(&self, name: &str, url: &str) -> Result<u64> {
        let pm = self.proxies();
        if !pm.groups.contains_key(name) && !pm.outbounds.contains_key(name) {
            return Err("未知节点".into());
        }
        let (out, _) = pm.resolve(name, "");
        let probe = tls::ROOTS
            .scope(
                self.0.roots.clone(),
                crate::outbound::probe_with_dns(&*out, url, Some(self.0.upstream)),
            )
            .await?;
        pm.record_latency(name, probe.millis as i64);
        Ok(probe.millis)
    }
}

fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Default)]
struct Retry {
    delay: u64,
    until: Option<tokio::time::Instant>,
}
impl Retry {
    fn fail(&mut self, hours: u32) {
        self.delay = (self.delay * 2).max(60).min(u64::from(hours.max(1)) * 3600);
        self.until = Some(tokio::time::Instant::now() + Duration::from_secs(self.delay));
    }
}
fn due(cfg: &Config, now: i64, retries: &HashMap<String, Retry>) -> Vec<String> {
    cfg.rules
        .providers
        .iter()
        .filter(|p| {
            p.url.starts_with("https://")
                && (!cfg.local_providers.contains_key(&p.name)
                    || now.saturating_sub(p.updated_at)
                        >= i64::from(p.interval_hours.max(1)) * 3600)
                && retries
                    .get(&p.name)
                    .and_then(|r| r.until)
                    .is_none_or(|t| tokio::time::Instant::now() >= t)
        })
        .map(|p| p.name.clone())
        .collect()
}

// Dropping this future on reload cancels in-flight downloads and resets all deadlines.
async fn schedule(weak: &std::sync::Weak<Inner>) {
    let mut retries = HashMap::new();
    let mut first = true;
    loop {
        {
            let Some(inner) = weak.upgrade() else { return };
            let h = EngineHandle(inner);
            let names = due(
                &h.0.state.current.read().unwrap().config,
                unix_time(),
                &retries,
            );
            for name in names {
                if let Err(e) = h.refresh_rule_provider(&name).await {
                    let snap = h.0.state.current.read().unwrap();
                    if let Some(p) = snap.config.rules.providers.iter().find(|p| p.name == name) {
                        retries.entry(name).or_default().fail(p.interval_hours);
                    }
                    h.telemetry().log("错误", "规则集更新", &e);
                } else {
                    retries.remove(&name);
                }
            }
            if !first {
                let sources = {
                    let s = h.0.state.current.read().unwrap();
                    s.config
                        .sources
                        .iter()
                        .any(|s| !s.url.is_empty())
                        .then(|| (s.config.clone(), s.proxies.clone()))
                };
                if let Some((mut cfg, pm)) = sources {
                    let result = match update_sources(&mut cfg, h.0.upstream, &pm).await {
                        Ok(true) => h.publish(cfg, Some(&pm)).await.map(|_| ()),
                        Ok(false) => Ok(()),
                        Err(e) => Err(e),
                    };
                    if let Err(e) = result {
                        h.telemetry().log("错误", "定时更新", &e)
                    }
                }
            }
        }
        first = false;
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

async fn update_sources(cfg: &mut Config, upstream: SocketAddr, pm: &ProxyManager) -> Result<bool> {
    use crate::sub;
    let now = unix_time();
    let mut changed = false;
    for src in &mut cfg.sources {
        if src.url.is_empty()
            || src.interval_hours == 0
            || now.saturating_sub(src.updated_at) < i64::from(src.interval_hours) * 3600
        {
            continue;
        }
        let via = src
            .options
            .via_proxy
            .then(|| pm.resolve(&cfg.default_group, "").0);
        let (raw, usage) =
            sub::fetch_https(&src.url, &src.options, upstream, via.as_deref()).await?;
        let bundle = sub::parse_with_providers(&raw, upstream, via.as_deref()).await?;
        src.nameserver_policy = bundle.nameserver_policy;
        let (mut nodes, _) =
            sub::filter_nodes_by_regex(bundle.nodes, &src.include_filter, &src.exclude_filter);
        if nodes.is_empty() {
            return Err("订阅没有可用节点".into());
        }
        for node in &mut nodes {
            node.source_id = Some(src.id.clone())
        }
        src.nodes = nodes;
        src.usage = usage;
        src.updated_at = now;
        changed = true;
    }
    Ok(changed)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Node, SubscriptionSource},
        inbound::FlowRoute,
        netutil::TargetAddr,
    };
    #[tokio::test]
    async fn host_geoip_overrides_classical_and_direct_rules() {
        #[derive(Debug)]
        struct Exact;
        impl GeoIpMatcher for Exact {
            fn matches(&self, c: &str, ip: std::net::IpAddr) -> Option<bool> {
                (c == "CN").then(|| ip.to_string() == "2001:db8::1")
            }
        }
        let mut cfg = Config {
            standard: true,
            groups: vec![],
            default_group: "DIRECT".into(),
            enabled: true,
            mode: crate::config::RunMode::Rule,
            ..Default::default()
        };
        cfg.rules.providers.push(crate::config::RuleProviderConfig {
            name: "cn".into(),
            url: String::new(),
            behavior: "classical".into(),
            interval_hours: 1,
            updated_at: 0,
            count: 0,
        });
        cfg.local_providers
            .insert("cn".into(), "GEOIP,CN,no-resolve".into());
        cfg.rules.custom_rules = ["RULE-SET,cn,REJECT", "GEOIP,CN,REJECT", "MATCH,DIRECT"]
            .into_iter()
            .map(|s| crate::sub::parse_clash_rule_line(s).unwrap())
            .collect();
        let h = Engine::builder(cfg.clone())
            .geo_ip_matcher(Arc::new(Exact))
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        for i in 0..2 {
            if i == 1 {
                cfg.rules.custom_rules.remove(0);
                h.reload(cfg.clone()).await.unwrap();
            }
            let rules = h.0.state.current.read().unwrap().rules.clone();
            let route = |ip: &str| {
                rules
                    .evaluate("", Some(ip.parse().unwrap()), 443, None, None)
                    .target
            };
            assert_eq!(route("2001:db8::1"), "REJECT");
            assert_eq!(route("14.1.1.1"), "DIRECT");
            assert!(rules.providers["cn"].matches(
                "",
                Some("2001:db8::1".parse().unwrap()),
                443,
                None,
                None
            ));
        }
        h.shutdown().await;
    }
    #[tokio::test(start_paused = true)]
    async fn provider_deadlines_and_reload() {
        let mut cfg = Config::default();
        let p = crate::config::RuleProviderConfig {
            name: "list".into(),
            url: "https://127.0.0.1/rules".into(),
            behavior: "domain".into(),
            interval_hours: 1,
            updated_at: 100,
            count: 0,
        };
        cfg.rules.providers.push(p);
        cfg.local_providers
            .insert("list".into(), "payload:\n  - example.org\n".into());
        assert!(due(&cfg, 3699, &HashMap::new()).is_empty());
        assert_eq!(due(&cfg, 3700, &HashMap::new()), ["list"]);
        let mut retry = Retry::default();
        for delay in [60, 120, 240, 480, 960, 1920, 3600, 3600] {
            retry.fail(1);
            assert_eq!(retry.delay, delay);
        }
        cfg.local_providers.clear();
        // Loopback is rejected by the HTTPS policy before connecting.
        let h = Engine::builder(cfg.clone())
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        let tick = |seconds| async move {
            tokio::time::advance(Duration::from_secs(seconds)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        };
        tick(0).await;
        let failures = || {
            h.telemetry()
                .get_events(0)
                .iter()
                .filter(|e| e.stage == "规则集更新")
                .count()
        };
        assert_eq!(failures(), 1);
        tick(60).await;
        assert_eq!(failures(), 2);
        tick(60).await;
        assert_eq!(failures(), 2);
        h.reload(Config::default()).await.unwrap();
        tick(0).await;
        tick(120).await;
        assert_eq!(failures(), 2);
        h.reload(cfg).await.unwrap();
        tick(0).await;
        assert_eq!(failures(), 3);
        h.shutdown().await;
        tick(120).await;
        assert_eq!(failures(), 3);
    }
    // Exercise real mixed listeners and hot reload. Only the dial destination
    // is synthetic; this test transport never resolves or opens any socket.
    #[cfg(feature = "yaml")]
    #[tokio::test]
    async fn live_mixed_relays_survive_reload_and_only_changed_flow_closes() {
        use crate::outbound::{DialFuture, Outbound};
        use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
        use tokio::net::TcpStream;
        struct MemoryDial(tokio::sync::mpsc::UnboundedSender<DuplexStream>);
        impl Outbound for MemoryDial {
            fn name(&self) -> &str {
                "DIRECT"
            }
            fn kind(&self) -> &str {
                "test-memory"
            }
            fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> DialFuture<'a> {
                Box::pin(async move {
                    let (client, server) = tokio::io::duplex(256);
                    self.0.send(server).expect("mock reader");
                    Ok(Box::new(client) as crate::transport::BoxStream)
                })
            }
        }
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let yaml = format!("mixed-port: {}\nrules: ['MATCH,DIRECT']", addr.port());
        let cfg = Config::from_yaml(&yaml).unwrap();
        let mut engine = Engine::builder(cfg.clone()).build().unwrap();
        let (opened, mut peers) = tokio::sync::mpsc::unbounded_channel();
        Arc::get_mut(&mut engine.1.proxies)
            .unwrap()
            .outbounds
            .insert("DIRECT".into(), Arc::new(MemoryDial(opened)));
        let h = engine.start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            assert_eq!(
                h.listener_health().await.get(&(Listener::Mixed, addr)),
                Some(&true)
            );
            let mut http = TcpStream::connect(addr).await.unwrap();
            http.write_all(b"CONNECT a.example:443 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let mut a = peers.recv().await.unwrap();
            let mut buf = [0; 128];
            let l = http.read(&mut buf).await.unwrap();
            assert!(buf[..l].starts_with(b"HTTP/1.1 200"));
            let mut socks = TcpStream::connect(addr).await.unwrap();
            socks.write_all(&[5, 1, 0]).await.unwrap();
            socks.read_exact(&mut buf[..2]).await.unwrap();
            assert_eq!(&buf[..2], &[5, 0]);
            socks
                .write_all(b"\x05\x01\x00\x03\x09b.example\x01\xbb")
                .await
                .unwrap();
            let mut b = peers.recv().await.unwrap();
            socks.read_exact(&mut buf[..10]).await.unwrap();
            assert_eq!(buf[1], 0);
            for _ in 0..100 {
                assert_eq!(h.reload(cfg.clone()).await.unwrap(), 0);
            }
            a.write_all(b"a").await.unwrap();
            assert_eq!(http.read_u8().await.unwrap(), b'a');
            http.write_all(b"x").await.unwrap();
            assert_eq!(a.read_u8().await.unwrap(), b'x');
            let flows = h.telemetry().snapshot_flows();
            assert_eq!(flows.len(), 2);
            let row = flows.iter().find(|f| f.host == "a.example").unwrap();
            assert_eq!(row.network, "tcp");
            assert_eq!(row.port, 443);
            assert!(row.up >= 1 && row.down >= 1);
            assert_eq!(row.chains, ["DIRECT"]);
            let changed = Config::from_yaml(
                &yaml.replace("'MATCH,DIRECT'", "'DOMAIN,a.example,REJECT','MATCH,DIRECT'"),
            )
            .unwrap();
            assert_eq!(h.reload(changed).await.unwrap(), 1);
            assert_eq!(http.read(&mut buf).await.unwrap(), 0);
            b.write_all(b"b").await.unwrap();
            assert_eq!(socks.read_u8().await.unwrap(), b'b');
            h.shutdown().await;
            assert!(h.telemetry().snapshot_flows().is_empty());
            assert!(!h.healthy().await);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn group_relay_reload() {
        let mut cfg = Config {
            groups: vec![crate::config::ProxyGroupConfig {
                name: "relay".into(),
                proxies: vec!["a".into(), "b".into()],
                selected: Some("a".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        cfg.sources.push(SubscriptionSource {
            id: "local".into(),
            nodes: ["a", "b", "c", "d"]
                .map(|n| Node {
                    name: n.into(),
                    kind: "http".into(),
                    server: "example.org".into(),
                    port: 443,
                    dialer_proxy: match n {
                        "c" => Some("relay".into()),
                        "d" => Some("c".into()),
                        _ => None,
                    },
                    ..Default::default()
                })
                .to_vec(),
            ..Default::default()
        });
        cfg.mixed.use_rules = false;
        cfg.mixed.exit_target = "d".into();
        let h = Engine::builder(cfg.clone())
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        let route = FlowRoute::mixed(
            &h.0.state,
            TargetAddr::Domain("test.example".into(), 443),
            "127.0.0.1:1234".parse().unwrap(),
        );
        let (_, chain) = h.proxies().resolve("d", "");
        assert_eq!(chain, ["d", "a"]);
        let (_, _, _, rx) =
            h.telemetry()
                .register_flow(route, chain, "d".into(), String::new(), String::new());
        cfg.sources[0].nodes[1].port = 80;
        assert_eq!(h.reload(cfg.clone()).await.unwrap(), 0);
        cfg.groups[0].selected = Some("b".into());
        assert_eq!(h.reload(cfg).await.unwrap(), 1);
        rx.await.unwrap();
        assert_eq!(h.proxies().resolve("d", "").1, ["d", "b"]);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn same_name_new_endpoint_invalidates_only_affected_chains() {
        let mut cfg = Config::default();
        cfg.sources.push(SubscriptionSource {
            id: "test".into(),
            nodes: ["a", "b", "c"]
                .map(|name| Node {
                    name: name.into(),
                    kind: "http".into(),
                    server: "example.org".into(),
                    port: 443,
                    dialer_proxy: (name == "c").then(|| "a".into()),
                    ..Default::default()
                })
                .to_vec(),
            ..Default::default()
        });
        cfg.mixed.use_rules = false;
        cfg.mixed.exit_target = "c".into();
        let h = Engine::builder(cfg.clone())
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        let mut channels = Vec::new();
        for _ in 0..20 {
            let route = FlowRoute::mixed(
                &h.0.state,
                TargetAddr::Domain("test.example".into(), 443),
                "127.0.0.1:1234".parse().unwrap(),
            );
            let (_, _, _, rx) = h.telemetry().register_flow(
                route,
                vec!["c".into()],
                "c".into(),
                String::new(),
                String::new(),
            );
            channels.push(rx);
        }
        cfg.sources[0].nodes[1].port = 80;
        assert_eq!(h.reload(cfg.clone()).await.unwrap(), 0);
        cfg.sources[0].nodes[0].port = 80;
        assert_eq!(h.reload(cfg.clone()).await.unwrap(), 20);
        for rx in channels {
            rx.await.unwrap()
        }
        assert_eq!(h.reload(cfg).await.unwrap(), 0);
        h.shutdown().await;
    }
}

#[cfg(test)]
mod mark_tests {
    use super::*;
    #[tokio::test]
    async fn separate_marks() {
        assert!(Engine::builder(Config::default())
            .routing_mark(Some(0))
            .build()
            .is_err());
        async fn check(value: Option<u32>) {
            let h = Engine::builder(Config::default())
                .routing_mark(value)
                .build()
                .unwrap()
                .start()
                .await
                .unwrap();
            h.with_roots(async {
                tokio::task::yield_now().await;
                assert_eq!(tls::spawn(async { tls::context().1 }).await.unwrap(), value);
            })
            .await;
            if value.is_some() {
                assert!(h.reload(Config::default()).await.is_err());
            }
            h.shutdown().await;
        }
        tokio::join!(check(Some(354)), check(Some(355)), check(None));
        assert_eq!(tls::context().1, None);
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "isolated network namespace with CAP_NET_ADMIN"]
    async fn kernel_mark() {
        let h = Engine::builder(Config::default())
            .routing_mark(Some(354))
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        h.with_roots(async {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let t = crate::netutil::connect_socket(l.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(socket2::SockRef::from(&t).mark().unwrap(), 354);
            let u = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            crate::netutil::mark(&u).unwrap();
            assert_eq!(socket2::SockRef::from(&u).mark().unwrap(), 354);
        })
        .await;
        h.shutdown().await;
    }
}
