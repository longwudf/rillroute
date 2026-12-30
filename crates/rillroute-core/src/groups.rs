use crate::atomic::AtomicU64;
use crate::config::{AppConfig, GroupKind, LoadBalanceStrategy, ProxyGroupConfig};
use crate::outbound::{build_outbound, probe_with_dns, DialContext, Outbound};
use regex_lite::Regex;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct GroupSnapshot {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: GroupKind,
    pub now: String,
    pub all: Vec<String>,
    pub interval: u32,
    pub tolerance: u32,
    pub url: String,
    pub lazy: bool,
    pub strategy: LoadBalanceStrategy,
    pub last_check: u64,
    pub healthy: usize,
    pub config: ProxyGroupConfig,
}

struct GroupRelay {
    name: String,
    current: Arc<RwLock<String>>,
    members: HashMap<String, Arc<dyn Outbound>>,
}
impl GroupRelay {
    fn active(&self) -> &dyn Outbound {
        self.members[self.current.read().unwrap().as_str()].as_ref()
    }
}
impl Outbound for GroupRelay {
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> &str {
        "group"
    }
    fn dial_tcp<'a>(
        &'a self,
        t: &'a crate::netutil::TargetAddr,
    ) -> crate::outbound::DialFuture<'a> {
        self.active().dial_tcp(t)
    }
    #[cfg(feature = "udp")]
    fn supports_udp(&self) -> bool {
        self.active().supports_udp()
    }
    #[cfg(feature = "udp")]
    fn dial_udp<'a>(&'a self, t: &'a crate::netutil::TargetAddr) -> crate::udp::Dial<'a> {
        self.active().dial_udp(t)
    }
}
pub struct ProxyManager {
    dialers: HashMap<String, String>,
    pub outbounds: HashMap<String, Arc<dyn Outbound>>,
    pub groups: HashMap<String, GroupRuntime>,
    pub group_order: Vec<String>,
    pub latencies: Arc<RwLock<HashMap<String, i64>>>, // -1 = failed/timeout, >=0 = ms
    upstream_dns: SocketAddr,
    probe_slots: Arc<Semaphore>,
    aliases: HashMap<String, HashMap<String, String>>,
}

pub struct GroupRuntime {
    pub config: ProxyGroupConfig,
    pub members: Vec<String>,
    pub current: Arc<RwLock<String>>,
    pub rr_counter: AtomicUsize,
    pub last_check: RwLock<u64>,
    pub interval: u32,
    pub tolerance: u32,
    pub healthy: AtomicUsize,
    last_used: AtomicU64,
    checking: Mutex<()>,
}

impl ProxyManager {
    pub fn build(cfg: &AppConfig, upstream_dns: SocketAddr) -> Result<Self, String> {
        let mut outbounds: HashMap<String, Arc<dyn Outbound>> = HashMap::new();

        // Built-in virtual outbounds
        let direct_node = crate::config::Node {
            name: "DIRECT".into(),
            kind: "direct".into(),
            ..Default::default()
        };
        let reject_node = crate::config::Node {
            name: "REJECT".into(),
            kind: "reject".into(),
            ..Default::default()
        };
        let reject_drop_node = crate::config::Node {
            name: "REJECT-DROP".into(),
            kind: "reject-drop".into(),
            ..Default::default()
        };
        outbounds.insert(
            "DIRECT".into(),
            build_outbound(
                direct_node,
                DialContext {
                    nameserver_policy: Default::default(),
                    upstream_dns,
                    family: String::new(),
                    pinned_sha256: None,
                    skip_verify: false,
                    relay: None,
                },
            )
            .unwrap(),
        );
        outbounds.insert(
            "REJECT".into(),
            build_outbound(
                reject_node,
                DialContext {
                    nameserver_policy: Default::default(),
                    upstream_dns,
                    family: String::new(),
                    pinned_sha256: None,
                    skip_verify: false,
                    relay: None,
                },
            )
            .unwrap(),
        );
        outbounds.insert(
            "REJECT-DROP".into(),
            build_outbound(
                reject_drop_node,
                DialContext {
                    nameserver_policy: Default::default(),
                    upstream_dns,
                    family: String::new(),
                    pinned_sha256: None,
                    skip_verify: false,
                    relay: None,
                },
            )
            .unwrap(),
        );

        // Pass 1: build all non-chained nodes
        let mut chained = Vec::new();
        let mut all_node_names = Vec::new();
        let mut owners = HashMap::new();
        let mut aliases = HashMap::<String, HashMap<String, String>>::new();
        for src in &cfg.sources {
            for node in &src.nodes {
                owners.insert(node.name.as_str(), src.id.as_str());
            }
        }
        for src in &cfg.sources {
            let policy = Arc::new(src.nameserver_policy.clone());
            for node in &src.nodes {
                // Keep the existing unqualified name for the last owner. Give
                // earlier owners a distinct key so scoped groups never dial a
                // same-named node belonging to another subscription.
                let mut key = node.name.clone();
                if owners[node.name.as_str()] != src.id {
                    key = format!("{} [{}]", node.name, src.id);
                    while owners.contains_key(key.as_str()) || outbounds.contains_key(&key) {
                        key.push('_');
                    }
                    aliases
                        .entry(src.id.clone())
                        .or_default()
                        .insert(node.name.clone(), key.clone());
                }
                all_node_names.push((&src.id, &node.name, key.clone()));
                if node.dialer_proxy.is_some() {
                    chained.push((src, node, key, policy.clone()));
                    continue;
                }
                let ctx = DialContext {
                    nameserver_policy: policy.clone(),
                    upstream_dns,
                    family: node
                        .family
                        .clone()
                        .unwrap_or_else(|| src.options.family.clone()),
                    pinned_sha256: cfg.effective_pin(src, node),
                    skip_verify: cfg.skip_verify_active(src, node),
                    relay: None,
                };
                let mut named = node.clone();
                named.name = key.clone();
                #[cfg(feature = "wireguard")]
                if let Some(w) = named.wireguard.as_mut() {
                    w.budget = cfg.budget.clone()
                }
                outbounds.insert(key, build_outbound(named, ctx)?);
            }
        }

        let known: HashSet<_> = outbounds
            .keys()
            .cloned()
            .chain(chained.iter().map(|(_, _, k, _)| k.clone()))
            .collect();
        let mut dialers = HashMap::new();
        // Build Proxy Groups with dynamic include-all + filter + exclude-filter
        let group_names: HashSet<String> = cfg.groups.iter().map(|g| g.name.clone()).collect();
        let mut groups = HashMap::new();
        let mut group_order = Vec::new();

        for g in &cfg.groups {
            let mut members = Vec::new();
            let mut seen = HashSet::new();
            for m in g.proxies.iter().filter(|_| g.source_id.is_none()) {
                if (known.contains(m) || group_names.contains(m)) && seen.insert(m.clone()) {
                    members.push(m.clone());
                }
            }
            if g.source_id.is_some() || g.include_all || g.proxies.is_empty() {
                let re_inc = g.filter.as_deref().and_then(|p| Regex::new(p).ok());
                let re_exc = g.exclude_filter.as_deref().and_then(|p| Regex::new(p).ok());
                for (id, original, name) in &all_node_names {
                    if g.source_id.as_ref().is_some_and(|wanted| wanted != *id) {
                        continue;
                    }
                    if !known.contains(name) {
                        continue;
                    }
                    if let Some(ref re) = re_inc {
                        if !re.is_match(original) {
                            continue;
                        }
                    }
                    if let Some(ref re) = re_exc {
                        if re.is_match(original) {
                            continue;
                        }
                    }
                    if seen.insert(name.clone()) {
                        members.push(name.clone());
                    }
                }
            }
            if cfg.standard && members.is_empty() {
                return Err(format!("策略组为空: {}", g.name));
            }
            // Never send a scoped pool's traffic to another source or DIRECT
            // if its subscription is removed or the filter becomes empty.
            let empty_exit = if g.source_id.is_some()
                || matches!(g.kind, GroupKind::UrlTest | GroupKind::Fallback)
            {
                "REJECT"
            } else {
                "DIRECT"
            };
            let initial = g
                .selected
                .as_deref()
                .filter(|s| members.iter().any(|m| m == s))
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    members
                        .first()
                        .cloned()
                        .unwrap_or_else(|| empty_exit.into())
                });
            group_order.push(g.name.clone());
            groups.insert(
                g.name.clone(),
                GroupRuntime {
                    config: g.clone(),
                    members,
                    current: Arc::new(RwLock::new(initial)),
                    rr_counter: AtomicUsize::new(0),
                    last_check: RwLock::new(0),
                    interval: if cfg.urltest_interval > 0 {
                        cfg.urltest_interval
                    } else {
                        g.interval
                    }
                    .max(1),
                    tolerance: if cfg.urltest_tolerance > 0 {
                        cfg.urltest_tolerance
                    } else {
                        g.tolerance
                    },
                    healthy: AtomicUsize::new(0),
                    last_used: AtomicU64::new(0),
                    checking: Mutex::new(()),
                },
            );
        }

        // Pass 2: build dialer-proxy chained nodes (Clash relay support!)
        // Resolve dependencies before dependants, independent of YAML order.
        while !chained.is_empty() {
            let last = chained.len();
            let pending = std::mem::take(&mut chained);
            for (src, node, key, policy) in pending {
                let relay_name = node.dialer_proxy.as_deref().unwrap_or("");
                let relay_key = aliases
                    .get(&src.id)
                    .and_then(|names| names.get(relay_name))
                    .map(String::as_str)
                    .unwrap_or(relay_name);
                let relay = if let Some(ob) = outbounds.get(relay_key) {
                    Some(ob.clone())
                } else if let Some(group) = groups.get(relay_key) {
                    if group.members.is_empty() || group.config.kind == GroupKind::LoadBalance {
                        return Err("dialer-proxy 需要单一活动成员".into());
                    }
                    let Some(members) = group
                        .members
                        .iter()
                        .map(|m| Some((m.clone(), outbounds.get(m)?.clone())))
                        .collect::<Option<HashMap<_, _>>>()
                    else {
                        chained.push((src, node, key, policy));
                        continue;
                    };
                    Some(Arc::new(GroupRelay {
                        current: group.current.clone(),
                        members,
                        name: relay_key.to_owned(),
                    }) as Arc<dyn Outbound>)
                } else {
                    chained.push((src, node, key, policy));
                    continue;
                };
                dialers.insert(key.clone(), relay_key.to_owned());
                let ctx = DialContext {
                    nameserver_policy: policy,
                    upstream_dns,
                    family: node
                        .family
                        .clone()
                        .unwrap_or_else(|| src.options.family.clone()),
                    pinned_sha256: cfg.effective_pin(src, node),
                    skip_verify: cfg.skip_verify_active(src, node),
                    relay,
                };
                let mut named = node.clone();
                named.name = key.clone();
                #[cfg(feature = "wireguard")]
                if let Some(w) = named.wireguard.as_mut() {
                    w.budget = cfg.budget.clone()
                }
                outbounds.insert(key, build_outbound(named, ctx)?);
            }

            if last == chained.len() {
                return Err("dialer-proxy 节点缺失或循环引用".into());
            }
        }
        Ok(Self {
            outbounds,
            dialers,
            groups,
            group_order,
            latencies: Arc::new(RwLock::new(HashMap::new())),
            upstream_dns,
            probe_slots: Arc::new(Semaphore::new(4)),
            aliases,
        })
    }

    pub fn node_key<'a>(&'a self, source: &str, name: &'a str) -> &'a str {
        self.aliases
            .get(source)
            .and_then(|names| names.get(name))
            .map(String::as_str)
            .unwrap_or(name)
    }

    /// Resolve a target (group or node name) down to a concrete Outbound + resolution chain.
    pub fn resolve(&self, target: &str, host_hint: &str) -> (Arc<dyn Outbound>, Vec<String>) {
        self.resolve_route(target, host_hint, None)
    }

    // Revalidating an existing flow must never advance a round-robin group.
    pub fn resolve_route(
        &self,
        target: &str,
        host_hint: &str,
        previous: Option<&[String]>,
    ) -> (Arc<dyn Outbound>, Vec<String>) {
        let mut chain = Vec::with_capacity(4);
        let mut cur = target.to_string();
        let mut visited = HashSet::new();

        for _ in 0..8 {
            if !visited.insert(cur.clone()) {
                break;
            }
            chain.push(cur.clone());
            if let Some(ob) = self.outbounds.get(&cur) {
                let mut node = &cur;
                while let Some(via) = self.dialers.get(node) {
                    if let Some(g) = self.groups.get(via) {
                        let active = g.current.read().unwrap();
                        let Some((member, _)) = self.outbounds.get_key_value(&*active) else {
                            break;
                        };
                        chain.push(member.clone());
                        node = member;
                    } else {
                        node = via;
                    }
                }
                return (ob.clone(), chain);
            }
            if let Some(grp) = self.groups.get(&cur) {
                let next = match grp.config.kind {
                    GroupKind::LoadBalance => {
                        let prior = previous.and_then(|path| {
                            path.windows(2)
                                .find(|pair| pair[0] == cur)
                                .map(|pair| &pair[1])
                        });
                        self.pick_load_balance(grp, host_hint, previous.is_some(), prior)
                    }
                    _ => grp.current.read().unwrap().clone(),
                };
                cur = next;
                continue;
            }
            break;
        }
        (self.outbounds["DIRECT"].clone(), vec!["DIRECT".into()])
    }

    fn pick_load_balance(
        &self,
        grp: &GroupRuntime,
        host_hint: &str,
        recheck: bool,
        prior: Option<&String>,
    ) -> String {
        let lats = self.latencies.read().unwrap();
        let healthy: Vec<&String> = grp
            .members
            .iter()
            .filter(|m| lats.get(*m).copied().unwrap_or(0) >= 0)
            .collect();
        let pool: Vec<&String> = if healthy.is_empty() {
            grp.members.iter().collect()
        } else {
            healthy
        };
        if pool.is_empty() {
            return grp.current.read().unwrap().clone();
        }
        match grp.config.strategy {
            LoadBalanceStrategy::RoundRobin => {
                if let Some(member) = prior.filter(|m| pool.contains(m)) {
                    return member.clone();
                }
                let idx = if recheck {
                    grp.rr_counter.load(Ordering::Relaxed)
                } else {
                    grp.rr_counter.fetch_add(1, Ordering::Relaxed)
                } % pool.len();
                pool[idx].clone()
            }
            LoadBalanceStrategy::ConsistentHashing => {
                let key = etld_plus_one(host_hint);
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for b in key.as_bytes() {
                    h ^= *b as u64;
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
                pool[(h as usize) % pool.len()].clone()
            }
        }
    }

    // Mode changes rebuild the manager. Keep runtime selections for unchanged
    // groups, including automatic failover and controller-only overrides.
    pub fn inherit_runtime(&self, previous: &Self) {
        for (name, group) in &self.groups {
            let Some(old) = previous.groups.get(name) else {
                continue;
            };
            if old.config.kind != group.config.kind || old.config.selected != group.config.selected
            {
                continue;
            }
            let member = old.current.read().unwrap().clone();
            if group.members.contains(&member) {
                *group.current.write().unwrap() = member;
            }
            group
                .rr_counter
                .store(old.rr_counter.load(Ordering::Relaxed), Ordering::Relaxed);
            group
                .last_used
                .store(old.last_used.load(Ordering::Relaxed), Ordering::Relaxed);
            if old.members == group.members
                && old.config.url == group.config.url
                && old.config.source_id == group.config.source_id
                && old.tolerance == group.tolerance
            {
                *group.last_check.write().unwrap() = *old.last_check.read().unwrap();
                group
                    .healthy
                    .store(old.healthy.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
    }

    pub fn select_in_group(&self, group_name: &str, member: &str) -> Result<(), String> {
        let grp = self
            .groups
            .get(group_name)
            .ok_or_else(|| format!("未找到策略组: {group_name}"))?;
        if !grp.members.iter().any(|m| m == member) {
            return Err(format!("策略组 {group_name} 不包含成员 {member}"));
        }
        *grp.current.write().unwrap() = member.to_string();
        Ok(())
    }

    pub fn snapshots(&self) -> Vec<GroupSnapshot> {
        self.group_order
            .iter()
            .filter_map(|name| self.groups.get(name))
            .map(|g| GroupSnapshot {
                name: g.config.name.clone(),
                kind: g.config.kind,
                now: g.current.read().unwrap().clone(),
                all: g.members.clone(),
                interval: g.interval,
                tolerance: g.tolerance,
                url: g.config.url.clone(),
                lazy: g.config.lazy,
                strategy: g.config.strategy,
                last_check: *g.last_check.read().unwrap(),
                healthy: g.healthy.load(Ordering::Relaxed),
                config: g.config.clone(),
            })
            .collect()
    }

    pub fn record_latency(&self, name: &str, ms: i64) {
        self.latencies.write().unwrap().insert(name.to_string(), ms);
    }

    pub fn get_latencies(&self) -> HashMap<String, i64> {
        self.latencies.read().unwrap().clone()
    }

    pub fn note_use(&self, chain: &[String]) {
        let now = now_secs();
        for name in chain {
            if let Some(g) = self.groups.get(name) {
                g.last_used.store(now, Ordering::Relaxed);
            }
        }
    }

    // Lazy groups are eligible while selected (including nested AUTO) or
    // when a device/application rule used them in the last interval.
    pub fn due_groups(&self, target: &str) -> Vec<String> {
        let now = now_secs();
        let (_, active) = self.resolve_route(target, "", Some(&[]));
        self.group_order
            .iter()
            .filter(|name| {
                let g = &self.groups[*name];
                let interval = u64::from(g.interval);
                matches!(g.config.kind, GroupKind::UrlTest | GroupKind::Fallback)
                    && !g.members.is_empty()
                    && now.saturating_sub(*g.last_check.read().unwrap()) >= interval
                    && (!g.config.lazy
                        || active.contains(name)
                        || now.saturating_sub(g.last_used.load(Ordering::Relaxed)) <= interval + 1)
                    && g.checking.try_lock().is_ok()
            })
            .cloned()
            .collect()
    }

    pub async fn health_check_group(
        &self,
        group_name: &str,
        default_url: &str,
    ) -> Result<HashMap<String, i64>, String> {
        let g = self.groups.get(group_name).ok_or("未找到策略组")?;
        let _guard = g.checking.try_lock().map_err(|_| "该策略组正在测速")?;
        let url = if g.config.url.is_empty() {
            default_url
        } else {
            &g.config.url
        };
        let mut results = HashMap::new();
        let mut tasks = JoinSet::new();
        for member in &g.members {
            if matches!(member.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP") {
                continue;
            }
            let (ob, _) = self.resolve_route(member, "", Some(&[]));
            if matches!(ob.kind(), "direct" | "reject" | "reject-drop") {
                continue;
            }
            let name = member.clone();
            let url = url.to_owned();
            let dns = self.upstream_dns;
            // One shared budget across background and manual group checks.
            let slot = self
                .probe_slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| "测速已停止")?;
            tasks.spawn(
                crate::tls::ROOTS.scope(crate::tls::root_store(), async move {
                    let _slot = slot;
                    let ms = match tokio::time::timeout(
                        Duration::from_secs(10),
                        probe_with_dns(ob.as_ref(), &url, Some(dns)),
                    )
                    .await
                    {
                        Ok(Ok(probe)) => probe.millis as i64,
                        _ => -1,
                    };
                    (name, ms)
                }),
            );
            if tasks.len() >= 4 {
                let (name, ms) = tasks
                    .join_next()
                    .await
                    .unwrap()
                    .map_err(|_| "测速任务异常")?;
                results.insert(name, ms);
            }
        }
        while let Some(result) = tasks.join_next().await {
            let (name, ms) = result.map_err(|_| "测速任务异常")?;
            results.insert(name, ms);
        }
        self.latencies
            .write()
            .unwrap()
            .extend(results.iter().map(|(name, ms)| (name.clone(), *ms)));
        g.finish_check(&results);
        Ok(results)
    }
}

impl GroupRuntime {
    fn finish_check(&self, results: &HashMap<String, i64>) {
        let mut current = self.current.write().unwrap();
        let mut available = self.members.iter().filter_map(|name| {
            results
                .get(name)
                .filter(|ms| **ms >= 0)
                .map(|ms| (name, *ms))
        });
        let healthy = available.clone().count();
        let first_success = self.healthy.swap(healthy, Ordering::Relaxed) == 0;
        match self.config.kind {
            GroupKind::UrlTest => {
                if let Some((best, ms)) = available.min_by_key(|(_, ms)| *ms) {
                    let old = results.get(&*current).copied().unwrap_or(-1);
                    if first_success || old < 0 || old - ms > i64::from(self.tolerance) {
                        *current = best.clone();
                    }
                }
            }
            GroupKind::Fallback => {
                if let Some((first, _)) = available.next() {
                    *current = first.clone();
                }
            }
            _ => {}
        }
        // With no successful response retain the existing exit and retry next round.
        *self.last_check.write().unwrap() = now_secs();
    }
}

fn etld_plus_one(host: &str) -> &str {
    let h = host.trim_end_matches('.');
    let mut dots = 0usize;
    for (idx, b) in h.bytes().enumerate().rev() {
        if b == b'.' {
            dots += 1;
            if dots == 2 {
                return &h[idx + 1..];
            }
        }
    }
    h
}
