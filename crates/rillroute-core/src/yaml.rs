use crate::{config::*, rules::CompiledRule, sub};
use serde_yaml_ng::Value;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::Path,
};
type Result<T> = std::result::Result<T, String>;
fn flag(v: &Value, k: &str, d: bool) -> Result<bool> {
    v.get(k).map_or(Ok(d), |x| {
        x.as_bool().ok_or_else(|| format!("{k} 需要布尔值"))
    })
}
fn text<'a>(v: &'a Value, k: &str, d: &'a str) -> Result<&'a str> {
    v.get(k).map_or(Ok(d), |x| {
        x.as_str().ok_or_else(|| format!("{k} 需要字符串"))
    })
}
fn list<'a>(v: &'a Value, k: &str) -> Result<&'a [Value]> {
    v.get(k).map_or(Ok(&[][..]), |x| {
        x.as_sequence()
            .map(Vec::as_slice)
            .ok_or_else(|| format!("{k} 需要列表"))
    })
}
fn strings(v: &Value, k: &str) -> Result<Vec<String>> {
    list(v, k)?
        .iter()
        .map(|x| {
            x.as_str()
                .map(String::from)
                .ok_or_else(|| format!("{k} 列表含非字符串"))
        })
        .collect()
}
fn addr(s: &str) -> Result<SocketAddr> {
    s.parse().map_err(|_| format!("无效监听地址 {s}"))
}
impl AppConfig {
    pub fn from_yaml(raw: &str) -> Result<Self> {
        Self::from_yaml_in(raw, Path::new("."))
    }
    pub fn from_yaml_in(raw: &str, dir: &Path) -> Result<Self> {
        if raw.len() > MAX_CONFIG_BYTES {
            return Err("配置超过 2 MiB".into());
        }
        let v: Value = serde_yaml_ng::from_str(raw)
            .map_err(|e| format!("YAML 解析失败 {:?}", e.location()))?;
        let top = v.as_mapping().ok_or("配置需要映射")?;
        for key in top.keys() {
            let k = key.as_str().ok_or("配置键无效")?;
            if !matches!(
                k,
                "mixed-port"
                    | "routing-mark"
                    | "tun"
                    | "udp"
                    | "udp-max-sessions"
                    | "udp-timeout"
                    | "socks-port"
                    | "port"
                    | "redir-port"
                    | "tproxy-port"
                    | "allow-lan"
                    | "bind-address"
                    | "authentication"
                    | "mode"
                    | "log-level"
                    | "ipv6"
                    | "external-controller-cors"
                    | "external-controller"
                    | "secret"
                    | "proxies"
                    | "proxy-groups"
                    | "proxy-providers"
                    | "rules"
                    | "rule-providers"
                    | "dns"
                    | "hosts"
                    | "sniffer"
            ) {
                return Err(format!("暂不支持配置项 {k}"));
            }
        }
        let bundle = sub::parse_doc(&v)?;
        let nodes = list(&v, "proxies")?;
        let mut nodes: Vec<_> = nodes.iter().collect();
        if let Some(map) = v.get("proxy-providers").and_then(Value::as_mapping) {
            for provider in map.values() {
                nodes.extend(list(provider, "payload")?)
            }
        }
        if nodes.len() != bundle.nodes.len() {
            return Err("proxies 含无效、重复、受限地址或超限节点".into());
        }
        for (i, (n, item)) in bundle.nodes.iter().zip(nodes).enumerate() {
            if ["flow", "client-fingerprint"]
                .iter()
                .any(|k| item.get(k).is_some_and(|v| !v.is_string()))
            {
                return Err(format!(
                    "proxies[{i}] flow 和 client-fingerprint 必须是字符串"
                ));
            }
            if matches!(n.network.as_deref(), Some("ws" | "httpupgrade")) {
                crate::transport::ws_options(n).map_err(|e| format!("proxies[{i}] {e}"))?;
            }
            if n.kind == "wireguard" && !cfg!(feature = "wireguard") {
                return Err("FeatureDisabled: wireguard".into());
            }
            crate::outbound::vless::validate(n).map_err(|e| format!("proxies[{i}] {e}"))?;
            if item.get("fingerprint").is_some() && n.fingerprint.is_none() {
                return Err(format!("proxies[{i}] 证书指纹无效"));
            }
            if matches!(&*n.kind, "ss" | "trojan" | "anytls" | "tuic" | "hysteria2")
                && n.password.as_deref().is_none_or(str::is_empty)
            {
                return Err(format!("proxies[{i}] 缺少密码"));
            }
            if n.kind == "hysteria2" {
                for k in ["obfs", "obfs-password"] {
                    if item.get(k).is_some_and(|v| !v.is_null() && !v.is_string()) {
                        return Err(format!("proxies[{i}] invalid {k}"));
                    }
                }
                sub::hy2_obfs(n).map_err(|e| format!("proxies[{i}] {e}"))?;
            }
            if !cfg!(feature = "quic") && matches!(&*n.kind, "tuic" | "hysteria2") {
                return Err("需要 quic feature".into());
            }
        }
        let groups = list(&v, "proxy-groups")?;
        if groups.len() != bundle.groups.len() {
            return Err("proxy-groups 类型、名称或数量无效".into());
        }
        for g in groups {
            strings(g, "proxies")?;
        }
        let lines = strings(&v, "rules")?;
        if lines.len() != bundle.rules.len() {
            return Err("rules 语法或数量无效".into());
        }
        for (line, rule) in lines.iter().zip(&bundle.rules) {
            let count = if rule.kind == "MATCH" {
                2
            } else {
                3 + usize::from(rule.no_resolve)
            };
            if line.split(',').count() != count {
                return Err(format!("无效规则 {line}"));
            }
        }
        let mut cfg = Self {
            routing_mark: v
                .get("routing-mark")
                .map(|m| {
                    m.as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|v| *v != 0)
                        .ok_or("routing-mark 必须为非零 u32")
                })
                .transpose()?,
            standard: true,
            enabled: true,
            mode: match text(&v, "mode", "rule")?.to_ascii_lowercase().as_str() {
                "global" => RunMode::Global,
                "direct" => RunMode::Direct,
                "rule" => RunMode::Rule,
                _ => return Err("mode 无效".into()),
            },
            default_group: bundle
                .groups
                .first()
                .map_or("DIRECT".into(), |g| g.name.clone()),
            groups: bundle.groups,
            sources: vec![SubscriptionSource {
                id: "yaml".into(),
                nodes: bundle.nodes,
                nameserver_policy: bundle.nameserver_policy,
                ..Default::default()
            }],
            controller_secret: text(&v, "secret", "")?.into(),
            log_level: text(&v, "log-level", "info")?.into(),
            ..Default::default()
        };
        if !matches!(
            cfg.log_level.as_str(),
            "debug" | "info" | "warning" | "error" | "silent"
        ) {
            return Err("log-level 无效".into());
        }
        let mut enabled_tun = false;
        if let Some(t) = v.get("tun") {
            if !t.is_mapping() {
                return Err("tun 需要映射".into());
            }
            enabled_tun = flag(t, "enable", false)?;
            if enabled_tun {
                #[cfg(not(feature = "tun"))]
                return Err("FeatureDisabled: tun".into());
                #[cfg(feature = "tun")]
                {
                    cfg.tun = Some(
                        serde_yaml_ng::from_value(t.clone()).map_err(|e| format!("tun: {e}"))?,
                    );
                }
            }
        }
        cfg.udp = flag(&v, "udp", enabled_tun)?;
        if let Some(x) = v.get("udp-timeout") {
            cfg.udp_timeout = x.as_u64().ok_or("udp-timeout 无效")?;
        }
        if let Some(x) = v.get("udp-max-sessions") {
            cfg.udp_max_sessions = Some(
                x.as_u64()
                    .and_then(|i| usize::try_from(i).ok())
                    .ok_or("udp-max-sessions 无效")?,
            );
        }
        cfg.rules.custom_rules = bundle.rules;
        if let Some(p) = v.get("rule-providers") {
            let map = p.as_mapping().ok_or("rule-providers 需要映射")?;
            if map.len() > 32 {
                return Err("规则集超过 32".into());
            }
            for (k, x) in map {
                let name = k.as_str().ok_or("规则集名称无效")?.to_owned();
                let behavior = text(x, "behavior", "domain")?.to_owned();
                if !matches!(&*behavior, "classical" | "ipcidr" | "domain") {
                    return Err(format!("规则集 {name} 类型无效"));
                }
                let url = match text(x, "type", "http")? {
                    "file" => {
                        let path = dir.join(text(x, "path", "")?);
                        if path.metadata().map_err(|e| e.to_string())?.len()
                            > MAX_CONFIG_BYTES as u64
                        {
                            return Err("规则集超过 2 MiB".into());
                        }
                        let raw = std::fs::read_to_string(&path)
                            .map_err(|e| format!("{}: {e}", path.display()))?;
                        cfg.local_providers.insert(name.clone(), raw.into());
                        String::new()
                    }
                    "http" => {
                        let u = text(x, "url", "")?;
                        if !u.starts_with("https://") || url::Url::parse(u).is_err() {
                            return Err("规则集需要 HTTPS URL".into());
                        }
                        u.to_owned()
                    }
                    _ => return Err("规则集 type 无效".into()),
                };
                cfg.rules.providers.push(RuleProviderConfig {
                    name,
                    url,
                    behavior,
                    interval_hours: (x.get("interval").and_then(Value::as_u64).unwrap_or(86400)
                        / 3600)
                        .clamp(1, 168) as u32,
                    updated_at: 0,
                    count: 0,
                });
            }
        }
        let lan = flag(&v, "allow-lan", false)?;
        let bind = text(&v, "bind-address", "*")?;
        let ip: IpAddr = match bind {
            "*" if lan => "0.0.0.0",
            "*" => "127.0.0.1",
            other => other,
        }
        .parse()
        .map_err(|_| "bind-address 无效")?;
        if !lan && !ip.is_loopback() {
            return Err("非本机监听需要 allow-lan".into());
        }
        for (key, kind) in [
            ("mixed-port", Listener::Mixed),
            ("port", Listener::Http),
            ("socks-port", Listener::Socks),
            ("redir-port", Listener::Redirect),
            ("tproxy-port", Listener::Tproxy),
        ] {
            if let Some(x) = v.get(key) {
                let port = x
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(|| format!("{key} 无效"))?;
                if port == 0 {
                    continue;
                }
                cfg.listeners.push((kind, SocketAddr::new(ip, port)));
                if kind == Listener::Tproxy {
                    cfg.udp = flag(&v, "udp", true)?;
                } else if kind != Listener::Redirect {
                    cfg.mixed.enabled = true;
                    cfg.mixed.port = port;
                }
            }
        }
        let mut users = HashMap::new();
        for pair in strings(&v, "authentication")? {
            let (u, p) = pair
                .split_once(':')
                .ok_or("authentication 需要 user:pass")?;
            if u.is_empty()
                || p.is_empty()
                || users
                    .insert(u.into(), crate::tls::sha256_hex(p.as_bytes()))
                    .is_some()
            {
                return Err("认证用户名或密码无效".into());
            }
        }
        cfg.mixed.require_auth = !users.is_empty();
        cfg.mixed.users = users.into();
        if v.get("external-controller").is_some() {
            let a = addr(text(&v, "external-controller", "")?)?;
            if a.port() == 0 || (!a.ip().is_loopback() && cfg.controller_secret.is_empty()) {
                return Err("控制器端口无效或非本地控制器缺少 secret".into());
            }
            cfg.controller = Some(a);
        }
        if let Some(cors) = v.get("external-controller-cors") {
            if !cors.is_mapping() {
                return Err("external-controller-cors 需要映射".into());
            }
            cfg.cors.private_network = flag(cors, "allow-private-network", false)?;
            cfg.cors.origins = strings(cors, "allow-origins")?;
            for origin in &cfg.cors.origins {
                let u = url::Url::parse(origin).map_err(|_| "无效的 CORS 来源")?;
                if !matches!(u.scheme(), "http" | "https")
                    || u.origin().ascii_serialization() != *origin
                {
                    return Err("需要精确的 HTTP(S) 来源".into());
                }
            }
        }
        cfg.dns.filter_ipv6 = !flag(&v, "ipv6", true)?;
        if let Some(d) = v.get("dns") {
            if !d.is_mapping() {
                return Err("dns 需要映射".into());
            }
            if flag(d, "enable", false)? {
                cfg.listeners
                    .push((Listener::Dns, addr(text(d, "listen", "127.0.0.1:7874")?)?))
            }
            cfg.dns.fake_ip = match text(d, "enhanced-mode", "redir-host")? {
                "fake-ip" => true,
                "redir-host" => false,
                _ => return Err("DNS 模式无效".into()),
            };
            cfg.dns.filter_ipv6 = !flag(d, "ipv6", !cfg.dns.filter_ipv6)?;
            cfg.dns.custom_upstreams = strings(d, "nameserver")?;
            cfg.dns.fallback_upstreams = strings(d, "fallback")?;
            if d.get("fake-ip-filter").is_some() {
                cfg.dns.fake_ip_filter = strings(d, "fake-ip-filter")?
            }
            cfg.dns.fake_ip_filter_mode = text(d, "fake-ip-filter-mode", "blacklist")?.into();
            if let Some(p) = d.get("nameserver-policy") {
                for (k, x) in p.as_mapping().ok_or("nameserver-policy 需要映射")? {
                    cfg.dns.nameserver_policy.insert(
                        k.as_str().ok_or("策略域名无效")?.into(),
                        x.as_str()
                            .or_else(|| x.as_sequence()?.first()?.as_str())
                            .ok_or("策略上游不能为空")?
                            .into(),
                    );
                }
            }
        }
        for spec in cfg
            .dns
            .custom_upstreams
            .iter()
            .chain(&cfg.dns.fallback_upstreams)
            .chain(cfg.sources[0].nameserver_policy.values().flatten())
        {
            if crate::netutil::dot_addr(spec).is_some() {
                continue;
            }
            let raw = spec
                .strip_prefix("udp://")
                .or_else(|| spec.strip_prefix("tcp://"))
                .unwrap_or(spec);
            if raw != spec && crate::netutil::dns_address(raw, 53).is_some() {
                continue;
            }
            if raw.parse::<IpAddr>().is_err()
                && !raw.parse::<SocketAddr>().is_ok_and(|a| a.port() > 0)
                && !url::Url::parse(spec)
                    .is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some())
            {
                return Err("DNS 上游地址无效".into());
            }
        }
        if let Some(hosts) = v.get("hosts") {
            if hosts
                .as_mapping()
                .is_none_or(|m| m.len() != bundle.hosts.len())
                || bundle
                    .hosts
                    .values()
                    .any(|ip| ip.parse::<IpAddr>().is_err())
            {
                return Err("hosts 需要域名到 IP 的映射".into());
            }
        }
        cfg.dns.hosts = bundle.hosts;
        if let Some(s) = v.get("sniffer") {
            cfg.sniff.enabled = flag(s, "enable", false)?;
            cfg.sniff.override_destination = flag(s, "override-destination", true)?;
            cfg.sniff.skip_domains = strings(s, "skip-domain")?;
        }
        if cfg.listeners.is_empty() && cfg.controller.is_none() && !enabled_tun {
            return Err("未配置监听器".into());
        }
        cfg.validate()?;
        Ok(cfg)
    }
}
pub(crate) fn validate(cfg: &AppConfig) -> Result<()> {
    let mut names = HashSet::from(["DIRECT", "REJECT", "REJECT-DROP"]);
    let nodes = cfg.all_nodes();
    for n in &nodes {
        if n.kind == "tuic"
            && n.udp_relay_mode
                .as_deref()
                .is_some_and(|mode| !matches!(mode, "native" | "quic"))
        {
            return Err("TUIC udp-relay-mode 仅支持 native 或 quic".into());
        }
        let mut relay = n.dialer_proxy.as_deref();
        let mut seen = HashSet::new();
        while let Some(name) = relay {
            if !seen.insert(name) || seen.len() > 8 {
                return Err("dialer-proxy 循环或层级过深".into());
            }
            if matches!(name, "DIRECT" | "REJECT" | "REJECT-DROP") {
                break;
            }
            relay = nodes
                .iter()
                .find(|n| n.name == name)
                .ok_or_else(|| format!("未知 dialer-proxy {name}"))?
                .dialer_proxy
                .as_deref();
        }
        if !names.insert(&n.name) {
            return Err(format!("节点重名 {}", n.name));
        }
    }
    let mut graph = HashMap::new();
    for g in &cfg.groups {
        if g.name.is_empty() || !names.insert(&g.name) {
            return Err(format!("组名无效或重复 {}", g.name));
        }
        for pattern in [&g.filter, &g.exclude_filter].into_iter().flatten() {
            regex_lite::Regex::new(pattern).map_err(|_| "策略组正则无效")?;
        }
        graph.insert(g.name.as_str(), g.proxies.as_slice());
    }
    fn visit<'a>(
        key: &'a str,
        graph: &HashMap<&'a str, &'a [String]>,
        names: &HashSet<&str>,
        path: &mut Vec<&'a str>,
        done: &mut HashMap<&'a str, usize>,
    ) -> Result<usize> {
        if !names.contains(key) {
            return Err(format!("未知目标 {key}"));
        }
        if path.len() >= 8 || path.contains(&key) {
            return Err(format!("循环引用或层级过深 {key}"));
        }
        if let Some(&d) = done.get(key) {
            return Ok(d);
        }
        let mut depth = 1;
        if let Some(edges) = graph.get(key) {
            path.push(key);
            for edge in *edges {
                depth = depth.max(1 + visit(edge, graph, names, path, done)?);
            }
            path.pop();
        }
        if depth > 8 {
            return Err("嵌套组超过 8 层".into());
        }
        done.insert(key, depth);
        Ok(depth)
    }
    let mut done = HashMap::new();
    for g in &cfg.groups {
        visit(&g.name, &graph, &names, &mut Vec::new(), &mut done)?;
    }
    for r in &cfg.rules.custom_rules {
        if !names.contains(&*r.target) || CompiledRule::compile(r).is_none() {
            return Err(format!("无效规则或目标 {} {}", r.kind, r.target));
        }
        if r.kind == "RULE-SET" && !cfg.rules.providers.iter().any(|p| p.name == r.value) {
            return Err(format!("未定义规则集 {}", r.value));
        }
        if r.kind == "GEOSITE" && !cfg!(feature = "embedded-geosite") {
            return Err("需要 embedded-geosite feature".into());
        }
    }
    Ok(())
}

#[test]
fn tproxy_gate() {
    let cfg = crate::Config::from_yaml("tproxy-port: 7893\nrules: ['MATCH,DIRECT']");
    if !cfg!(target_os = "linux") {
        assert!(cfg.err().unwrap().contains("UnsupportedPlatform"))
    } else if !cfg!(feature = "tproxy") {
        assert!(cfg.err().unwrap().contains("FeatureDisabled"))
    } else {
        assert!(cfg.unwrap().udp)
    }
}

#[test]
fn hysteria2_obfs_validation() {
    let input = "mixed-port: 7890\nproxies:\n  - {name: hy, type: hysteria2, server: example.org, port: 443, password: test, obfs: unknown, obfs-password: test}\nrules: ['MATCH,DIRECT']";
    let valid = input.replace("unknown", "salamander");
    #[cfg(feature = "quic")]
    crate::Config::from_yaml(&valid).unwrap();
    assert!(crate::Config::from_yaml(&valid.replace(", obfs-password: test", "")).is_err());
    let Err(error) = crate::Config::from_yaml(input) else {
        panic!("unsupported obfs was accepted")
    };
    assert!(error.contains("unsupported Hysteria2 obfs"));
}

#[test]
fn transport_and_policy() {
    let raw="mixed-port: 7890\ndns:\n  nameserver-policy:\n    '+.example': ['tcp://dns.example:8080','udp://127.0.0.1:53']\nproxies:\n  - {type: trojan, password: test, name: a, server: node.example, port: 443, network: ws, ws-opts: {path: /x, max-early-data: 2048, early-data-header-name: X-First}}\nrules: ['MATCH,a']";
    let cfg = AppConfig::from_yaml(raw).unwrap();
    assert_eq!(cfg.sources[0].nameserver_policy["+.example"].len(), 2);
    assert_eq!(
        crate::transport::ws_options(&cfg.sources[0].nodes[0]).unwrap(),
        ("/x".into(), 2048, "X-First")
    );
    assert!(AppConfig::from_yaml(&raw.replace("X-First", "Connection")).is_err());
    assert!(AppConfig::from_yaml(&raw.replace("2048", "8193")).is_err());
}

#[cfg(test)]
#[test]
fn yaml_mark() {
    let raw = "mixed-port: 7890\nrouting-mark: 354\nrules: ['MATCH,DIRECT']";
    assert_eq!(AppConfig::from_yaml(raw).unwrap().routing_mark, Some(354));
    for bad in ["0", "4294967296", "-1", "null"] {
        assert!(AppConfig::from_yaml(&raw.replace("354", bad)).is_err());
    }
}
