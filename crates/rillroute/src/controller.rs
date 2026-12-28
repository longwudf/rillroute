use rillroute_core::{
    config::{GroupKind, RunMode},
    EngineHandle,
};
use serde_json::{json, Value};
use std::{io, sync::atomic::Ordering};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot},
};
#[cfg(feature = "controller-ws")]
mod ws;
#[cfg(feature = "controller-ws")]
#[derive(Clone)]
pub(crate) struct WsSlots(std::sync::Arc<tokio::sync::Semaphore>);
#[cfg(feature = "controller-ws")]
impl Default for WsSlots {
    fn default() -> Self {
        Self(std::sync::Arc::new(tokio::sync::Semaphore::new(8)))
    }
}

fn header_value(value: &str) -> Option<&str> {
    (!value.bytes().any(|b| b.is_ascii_control())).then(|| value.trim_matches(' '))
}

#[cfg(feature = "controller-ws")]
fn websocket_token<'a>(auth: Option<&'a str>, query: Option<&'a str>) -> Option<&'a str> {
    match (
        auth.filter(|s| !s.is_empty()),
        query.filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(q)) => a
            .strip_prefix("Bearer ")
            .filter(|b| bool::from(b.as_bytes().ct_eq(q.as_bytes()))),
        (Some(a), _) => a.strip_prefix("Bearer "),
        (_, q) => Some(q.unwrap_or("")),
    }
}

type Reload = mpsc::Sender<oneshot::Sender<Result<(), String>>>;
use tokio::time::{timeout, timeout_at, Duration, Instant};
async fn reply(s: &mut TcpStream, cors: &str, code: u16, v: Value) -> io::Result<()> {
    let body = if code == 204 {
        vec![]
    } else {
        serde_json::to_vec(&v)?
    };
    let status = match code {
        200 => "OK",
        204 => "No Content",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    timeout(Duration::from_secs(10),async{
    s.write_all(format!("HTTP/1.1 {code} {status}\r\n{cors}Content-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",body.len()).as_bytes()).await?;
    s.write_all(&body).await}).await?
}
pub async fn serve(
    mut stream: TcpStream,
    h: EngineHandle,
    tx: Reload,
    _permit: tokio::sync::OwnedSemaphorePermit,
    #[cfg(feature = "controller-ws")] ws_slots: WsSlots,
) -> io::Result<()> {
    let mut raw = Vec::new();
    let mut chunk = [0; 1024];
    let deadline = Instant::now() + Duration::from_secs(15);
    let end = loop {
        let n = timeout_at(deadline, stream.read(&mut chunk)).await??;
        if n == 0 || raw.len() + n > 16384 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(i) = raw.windows(4).position(|x| x == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let mut lines = std::str::from_utf8(&raw[..end]).unwrap_or("").split("\r\n");
    let mut request = lines.next().unwrap_or("").split_whitespace();
    let method = request.next().unwrap_or("");
    let uri = request.next().unwrap_or("");
    #[cfg(feature = "controller-ws")]
    let mut upgrade = ws::Upgrade::default();
    let mut authorization = None;
    let mut length = 0;
    let mut origin = None;
    let mut private = false;
    let mut host = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.to_ascii_lowercase().as_str() {
                #[cfg(feature = "controller-ws")]
                k @ ("upgrade" | "connection" | "sec-websocket-version" | "sec-websocket-key") => {
                    upgrade.header(k, v.trim())
                }
                "authorization" => {
                    if authorization.replace(v.trim()).is_some() {
                        return reply(&mut stream, "", 401, json!({})).await;
                    }
                }
                "content-length" => length = v.trim().parse::<usize>().unwrap_or(usize::MAX),
                "transfer-encoding" => return Ok(()),
                "access-control-request-private-network" => private = v.trim() == "true",
                "origin" | "host" => {
                    let Some(value) = header_value(v) else {
                        return reply(&mut stream, "", 400, json!({})).await;
                    };
                    let slot = if k.eq_ignore_ascii_case("host") {
                        &mut host
                    } else {
                        &mut origin
                    };
                    if slot.replace(value).is_some() {
                        return reply(&mut stream, "", 400, json!({})).await;
                    }
                }
                _ => {}
            }
        }
    }
    let host = host.unwrap_or("");
    let token = authorization
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let (secret, cfg) = h.controller_policy();
    let mut cors = String::new();
    if let Some(o) = origin {
        let same = o.strip_prefix("http://") == Some(host);
        let local = host
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| a.ip().is_loopback())
            || host.split(':').next() == Some("localhost");
        if !(same && (local || !secret.is_empty())
            || !secret.is_empty() && cfg.origins.iter().any(|v| v == o))
        {
            return reply(&mut stream, "", 403, json!({})).await;
        }
        cors=format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n");
        if method == "OPTIONS" && private && cfg.private_network && !secret.is_empty() {
            cors.push_str("Access-Control-Allow-Private-Network: true\r\n");
        }
    }
    if method == "OPTIONS" {
        return reply(&mut stream, &cors, 204, Value::Null).await;
    }
    if length > 65536 {
        return reply(&mut stream, &cors, 400, json!({})).await;
    }
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    #[cfg(feature = "controller-ws")]
    let query_token = ws::param(query, "token").map(decode);
    #[cfg(feature = "controller-ws")]
    let token = if upgrade.requested {
        let Some(token) = websocket_token(authorization, query_token.as_deref()) else {
            return reply(&mut stream, &cors, 401, json!({})).await;
        };
        token
    } else {
        token
    };
    if !secret.is_empty() && !bool::from(secret.as_bytes().ct_eq(token.as_bytes())) {
        return reply(&mut stream, &cors, 401, json!({})).await;
    }
    #[cfg(feature = "controller-ws")]
    if upgrade.requested {
        if method != "GET"
            || request.next() != Some("HTTP/1.1")
            || host.is_empty()
            || length != 0
            || raw.len() != end
            || !upgrade.valid()
            || !matches!(path, "/traffic" | "/memory" | "/connections" | "/logs")
        {
            return reply(&mut stream, &cors, 400, json!({})).await;
        }
        let Ok(_slot) = ws_slots.0.try_acquire_owned() else {
            return reply(&mut stream, &cors, 503, json!({})).await;
        };
        drop(_permit);
        return upgrade.run(stream, h, path, query, &cors, &secret).await;
    }
    let mut body = raw[end..].to_vec();
    let n = body.len().min(length);
    body.resize(length, 0);
    timeout(Duration::from_secs(15), stream.read_exact(&mut body[n..])).await??;
    if h.controller_secret() != secret {
        return reply(&mut stream, "", 401, json!({})).await;
    }
    let result = dispatch(method, path, query, &body, &h, tx).await;
    let (code, value) = result.unwrap_or_else(|e| (400, json!({"message":e})));
    reply(&mut stream, &cors, code, value).await
}
fn decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}
async fn dispatch(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    h: &EngineHandle,
    tx: Reload,
) -> Result<(u16, Value), String> {
    let t = h.telemetry();
    let ok = (204, Value::Null);
    let missing = (404, json!({"message":"Not found"}));
    let field = |k: &str| {
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v[k].as_str().map(String::from))
            .ok_or_else(|| format!("缺少 {k}"))
    };
    let value = match (method, path) {
        ("GET", "/version") => {
            json!({"meta":true,"version":concat!("RillRoute ",env!("CARGO_PKG_VERSION"))})
        }
        ("GET", "/health") => {
            let alive = h.healthy().await;
            return Ok((if alive { 200 } else { 503 }, json!({"ok":alive})));
        }
        ("GET", "/configs") => {
            let cfg = h.config();
            let mut v = json!({"mode":cfg.mode,"log-level":cfg.log_level,"allow-lan":false});
            for (kind, a) in cfg.listeners {
                use rillroute_core::config::Listener::*;
                let k = match kind {
                    Mixed => "mixed-port",
                    Http => "port",
                    Socks => "socks-port",
                    Redirect => "redir-port",
                    Tproxy => "tproxy-port",
                    Dns => continue,
                };
                v[k] = json!(a.port());
                if !a.ip().is_loopback() {
                    v["allow-lan"] = json!(true)
                }
            }
            v
        }
        ("PATCH", "/configs") => {
            let mut cfg = h.config();
            cfg.mode = match field("mode")?.to_ascii_lowercase().as_str() {
                "direct" => RunMode::Direct,
                "global" => RunMode::Global,
                "rule" => RunMode::Rule,
                _ => return Err("mode 无效".into()),
            };
            h.reload(cfg).await?;
            return Ok(ok);
        }
        ("PUT", "/configs") => {
            if !body.is_empty() && serde_json::from_slice::<Value>(body).ok() != Some(json!({})) {
                return Err("仅允许重载启动配置文件".into());
            }
            let (reply, rx) = oneshot::channel();
            tx.try_send(reply).map_err(|_| "重载队列已满")?;
            rx.await.map_err(|_| "引擎已停止")??;
            return Ok(ok);
        }
        ("GET", "/rules") => {
            json!({"rules":h.config().rules.custom_rules.iter().map(|r|json!({"type":r.kind,"payload":r.value,"proxy":r.target})).collect::<Vec<_>>()})
        }
        #[cfg(feature = "dns")]
        ("POST", "/cache/fakeip/flush") => {
            let (cache, fakeip) = h.flush_fakeip();
            json!({"cache":cache,"fakeip":fakeip,"flushed":cache+fakeip})
        }
        ("PUT", p) if p.starts_with("/providers/rules/") => {
            let name = decode(&p["/providers/rules/".len()..]);
            if !h.config().rules.providers.iter().any(|r| r.name == name) {
                return Ok(missing);
            }
            let closed = h.refresh_rule_provider(&name).await?;
            json!({"name":name,"closed":closed})
        }
        ("GET", "/providers/rules") => {
            let mut p = json!({});
            for r in h.config().rules.providers {
                p[&r.name] = json!({"name":r.name,"behavior":r.behavior,"ruleCount":r.count,"updatedAt":r.updated_at});
            }
            json!({"providers":p})
        }
        ("GET", "/connections") => connections(h),
        ("DELETE", "/connections") => {
            t.disconnect_all();
            return Ok(ok);
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            return Ok(
                if t.disconnect_flow(p[13..].parse().map_err(|_| "ID 无效")?) {
                    ok
                } else {
                    missing
                },
            )
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            h.select_proxy(&decode(&p[9..]), &field("name")?)?;
            return Ok(ok);
        }
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") && p.len() > 15 => {
            let url = query
                .split('&')
                .find_map(|s| s.strip_prefix("url="))
                .map(decode)
                .unwrap_or_else(|| h.config().test_url);
            let delay = h.delay(&decode(&p[9..p.len() - 6]), &url).await?;
            json!({"delay":delay})
        }
        ("GET", p) if p == "/proxies" || p.starts_with("/proxies/") => {
            let pm = h.proxies();
            let mut map = json!({});
            for (name, out) in &pm.outbounds {
                #[cfg(feature = "udp")]
                let udp = out.supports_udp();
                #[cfg(not(feature = "udp"))]
                let udp = false;
                map[name] = json!({"name":name,"type":out.kind(),"udp":udp,"history":[]});
            }
            for g in pm.snapshots() {
                let kind = match g.kind {
                    GroupKind::Select => "Selector",
                    GroupKind::Fallback => "Fallback",
                    GroupKind::UrlTest => "URLTest",
                    GroupKind::LoadBalance => "LoadBalance",
                };
                map[&g.name] =
                    json!({"name":g.name,"type":kind,"now":g.now,"all":g.all,"history":[]});
            }
            if p == "/proxies" {
                json!({"proxies":map})
            } else {
                let name = decode(&p[9..]);
                if map[&name].is_null() {
                    return Ok(missing);
                }
                map[&name].take()
            }
        }
        _ => return Ok(missing),
    };
    Ok((200, value))
}

// UTC Gregorian date from a Unix timestamp.
fn timestamp(t: u64) -> String {
    let z = t / 86400 + 719468;
    let era = z / 146097;
    let d = z % 146097;
    let y = (d - d / 1460 + d / 36524 - d / 146096) / 365;
    let day = d - (365 * y + y / 4 - y / 100);
    let mp = (5 * day + 2) / 153;
    let dd = day - (153 * mp + 2) / 5 + 1;
    let mm = (mp + 2) % 12 + 1;
    let yyyy = y + era * 400 + u64::from(mm <= 2);
    format!(
        "{yyyy:04}-{mm:02}-{dd:02}T{:02}:{:02}:{:02}Z",
        t / 3600 % 24,
        t / 60 % 60,
        t % 60
    )
}
pub(crate) fn connections(h: &EngineHandle) -> Value {
    let t = h.telemetry();
    let rows = t
        .snapshot_flows()
        .into_iter()
        .map(|f| {
            let desc = f.rule.split(" → ").next().unwrap_or("");
            let (rule, payload) = desc.split_once(',').unwrap_or((desc, ""));
            json!({
                "id": f.id.to_string(),
                "metadata": {
                    "network": f.network, "type": f.via,
                    "sourceIP": f.client, "sourcePort": f.source_port.to_string(),
                    "destinationIP": f.destination_ip, "destinationPort": f.port.to_string(),
                    "host": f.host
                },
                "upload": f.up, "download": f.down, "start": timestamp(f.start),
                "chains": f.chains, "rule": rule, "rulePayload": payload
            })
        })
        .collect::<Vec<_>>();
    json!({
        "uploadTotal":t.up_total.load(Ordering::Relaxed),
        "downloadTotal":t.down_total.load(Ordering::Relaxed),
        "connections":rows
    })
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    #[test]
    fn reject_controls_before_trimming_headers() {
        assert_eq!(header_value(" localhost:9090 "), Some("localhost:9090"));
        for b in [0u8, 9, 10, 13, 31, 127] {
            assert!(header_value(&format!("http://localhost{}", b as char)).is_none());
        }
    }
    #[cfg(feature = "controller-ws")]
    #[test]
    fn independent_slots_and_unambiguous_tokens() {
        let a = WsSlots::default();
        let b = WsSlots::default();
        let all = a.0.try_acquire_many(8).unwrap();
        assert!(a.0.try_acquire().is_err());
        assert!(b.0.try_acquire().is_ok());
        drop(all);
        assert_eq!(websocket_token(Some("Bearer good"), Some("wrong")), None);
        assert_eq!(websocket_token(Some("invalid"), Some("good")), None);
        assert_eq!(
            websocket_token(Some("Bearer good"), Some("good")),
            Some("good")
        );
        assert_eq!(websocket_token(None, Some("good")), Some("good"));
    }
}
