use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha1::{Digest, Sha1};
use tokio::net::tcp::{ReadHalf, WriteHalf};

const PING_INTERVAL: Duration = Duration::from_secs(30);
const PONG_TIMEOUT: Duration = Duration::from_secs(15);
struct Heartbeat {
    deadline: Instant,
    nonce: u64,
    awaiting: bool,
}
impl Heartbeat {
    fn new(now: Instant) -> Self {
        Self {
            deadline: now + PING_INTERVAL,
            nonce: 0,
            awaiting: false,
        }
    }
    fn ping(&mut self, now: Instant) -> Option<[u8; 8]> {
        if self.awaiting {
            return None;
        }
        self.nonce = self.nonce.wrapping_add(1);
        self.awaiting = true;
        self.deadline = now + PONG_TIMEOUT;
        Some(self.nonce.to_be_bytes())
    }
    fn pong(&mut self, now: Instant, reply: &[u8]) {
        if self.awaiting && reply == self.nonce.to_be_bytes() {
            self.awaiting = false;
            self.deadline = now + PING_INTERVAL;
        }
    }
}

#[derive(Default)]
pub(super) struct Upgrade<'a> {
    pub requested: bool,
    websocket: bool,
    connection: bool,
    version: bool,
    key: Option<&'a str>,
    duplicate: bool,
}
pub(super) fn param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|x| x.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}
impl<'a> Upgrade<'a> {
    pub fn header(&mut self, k: &str, v: &'a str) {
        match k {
            "upgrade" => {
                self.requested = true;
                self.websocket = v.eq_ignore_ascii_case("websocket")
            }
            "connection" => {
                self.connection |= v
                    .split(',')
                    .any(|s| s.trim().eq_ignore_ascii_case("upgrade"))
            }
            "sec-websocket-version" => self.version = v == "13",
            "sec-websocket-key" => self.duplicate |= self.key.replace(v).is_some(),
            _ => {}
        }
    }
    pub fn valid(&self) -> bool {
        self.websocket
            && self.connection
            && self.version
            && !self.duplicate
            && self
                .key
                .is_some_and(|k| STANDARD.decode(k).is_ok_and(|b| b.len() == 16))
    }
    pub async fn run(
        self,
        mut stream: TcpStream,
        h: EngineHandle,
        path: &str,
        query: &str,
        cors: &str,
        secret: &str,
    ) -> io::Result<()> {
        let accept = STANDARD.encode(
            Sha1::new()
                .chain_update(self.key.unwrap())
                .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                .finalize(),
        );
        let response=format!("HTTP/1.1 101 Switching Protocols\r\n{cors}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
        timeout(
            Duration::from_secs(5),
            stream.write_all(response.as_bytes()),
        )
        .await??;
        let (mut reader, mut writer) = stream.split();
        let interval = match path {
            "/connections" => param(query, "interval")
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(1000)
                .clamp(100, 60000),
            "/logs" => 250,
            _ => 1000,
        };
        let mut tick = tokio::time::interval(Duration::from_millis(interval));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut since = 0;
        let counters = || {
            let t = h.telemetry();
            (
                t.up_total.load(Ordering::Relaxed),
                t.down_total.load(Ordering::Relaxed),
                Instant::now(),
            )
        };
        let mut last = counters();
        let min = rank(param(query, "level").unwrap_or("info"));
        let telemetry = h.telemetry();
        if path == "/logs" && min <= 1 {
            send(
                &mut writer,
                1,
                &serde_json::to_vec(&json!({"type":"info","payload":"RillRoute 控制器已连接"}))?,
            )
            .await?;
        }
        let mut pending = Box::pin(control(&mut reader));
        let mut heartbeat = Heartbeat::new(Instant::now());
        loop {
            if h.controller_secret() != secret {
                return send(&mut writer, 8, &1008u16.to_be_bytes()).await;
            }
            let input = tokio::select! {
                biased;
                _=tokio::time::sleep_until(heartbeat.deadline)=>{
                    let Some(nonce) = heartbeat.ping(Instant::now()) else {
                        return send(&mut writer, 8, &1001u16.to_be_bytes()).await;
                    };
                    send(&mut writer,9,&nonce).await?;
                    continue;
                }
                result=&mut pending=>Some(result?),
                _=tick.tick()=>None,
            };
            if let Some((op, body)) = input {
                match op {
                    8 => return send(&mut writer, 8, &body).await,
                    9 => send(&mut writer, 10, &body).await?,
                    10 => heartbeat.pong(Instant::now(), &body),
                    _ => return send(&mut writer, 8, &1002u16.to_be_bytes()).await,
                }
                drop(pending);
                pending = Box::pin(control(&mut reader));
                continue;
            }
            let v = match path {
                "/traffic" => {
                    let now = counters();
                    let elapsed = (now.2 - last.2).as_secs_f64().max(0.001);
                    let rate = |n: u64, prev: u64| (n.saturating_sub(prev) as f64 / elapsed) as u64;
                    let v = json!({"up":rate(now.0,last.0),"down":rate(now.1,last.1)});
                    last = now;
                    v
                }
                "/memory" => memory(),
                "/connections" => connections(&h),
                _ => {
                    for e in telemetry.get_events(since) {
                        since = since.max(e.id);
                        let n = rank(&e.level);
                        if n >= min {
                            let ty = ["debug", "info", "warning", "error", "silent"][n];
                            let event =
                                json!({"type":ty,"payload":format!("[{}] {}",e.stage,e.message)});
                            send(&mut writer, 1, &serde_json::to_vec(&event)?).await?
                        }
                    }
                    continue;
                }
            };
            send(&mut writer, 1, &serde_json::to_vec(&v)?).await?
        }
    }
}
fn rank(level: &str) -> usize {
    match level {
        "debug" => 0,
        "warning" | "warn" | "警告" => 2,
        "error" | "错误" => 3,
        "silent" => 4,
        _ => 1,
    }
}
// Only control frames are accepted on these server-push endpoints. Preserve
// partial reads across timer ticks, and cap the time after the first byte.
async fn control(r: &mut ReadHalf<'_>) -> io::Result<(u8, Vec<u8>)> {
    let op = r.read_u8().await?;
    timeout(Duration::from_secs(10), async {
        let len = r.read_u8().await?;
        if !(0x88..=0x8a).contains(&op) || !(128..=253).contains(&len) {
            return Ok((0, vec![]));
        }
        let mut mask = [0; 4];
        r.read_exact(&mut mask).await?;
        let mut data = vec![0; (len & 127) as usize];
        r.read_exact(&mut data).await?;
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i % 4]
        }
        if op == 0x88
            && data.len() >= 2
            && !matches!(u16::from_be_bytes([data[0],data[1]]),1000..=1003|1007..=1014|3000..=4999)
        {
            return Ok((0, vec![]));
        }
        if op == 0x88
            && !data.is_empty()
            && (data.len() < 2 || std::str::from_utf8(&data[2..]).is_err())
        {
            return Ok((0, vec![]));
        }
        Ok((op & 15, data))
    })
    .await?
}
async fn send(w: &mut WriteHalf<'_>, op: u8, data: &[u8]) -> io::Result<()> {
    let mut header = vec![128 | op];
    match data.len() {
        0..=125 => header.push(data.len() as u8),
        126..=65535 => {
            header.push(126);
            header.extend((data.len() as u16).to_be_bytes())
        }
        _ => {
            header.push(127);
            header.extend((data.len() as u64).to_be_bytes())
        }
    }
    timeout(Duration::from_secs(5), async {
        w.write_all(&header).await?;
        w.write_all(data).await
    })
    .await?
}
fn memory() -> Value {
    #[cfg(target_os = "linux")]
    let (used, limit) = {
        let used = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|l| {
                    l.strip_prefix("VmRSS:")?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
            })
            .unwrap_or(0)
            * 1024;
        let limit = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        (used, limit)
    };
    #[cfg(windows)]
    let (used, limit) = {
        use windows_sys::Win32::System::{
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::GetCurrentProcess,
        };
        // SAFETY: current process pseudo handle and a writable, correctly sized structure.
        unsafe {
            let mut info: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut info,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            );
            (info.WorkingSetSize, 0)
        }
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    let (used, limit) = (0, 0);
    json!({"inuse":used,"oslimit":limit})
}

#[cfg(test)]
mod heartbeat_tests {
    use super::*;
    #[test]
    fn only_matching_pong_renews_deadline() {
        let t = Instant::now();
        let mut h = Heartbeat::new(t);
        assert_eq!(h.deadline, t + PING_INTERVAL);
        let ping = h.ping(h.deadline).unwrap();
        let expires = h.deadline;
        h.pong(expires, b"wrong");
        assert!(h.ping(expires).is_none());
        h.pong(expires, &ping);
        assert_eq!(h.deadline, expires + PING_INTERVAL);
        assert_ne!(ping, h.ping(h.deadline).unwrap());
    }
}
