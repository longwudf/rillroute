#![cfg(all(feature = "controller", feature = "yaml"))]
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::Duration,
};
struct Server(Child, std::path::PathBuf);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = fs::remove_file(&self.1);
    }
}
#[test]
fn authenticated_controller_reload() {
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let path = std::env::temp_dir().join(format!("rr-admin-{}.yaml", std::process::id()));
    let yaml=format!("external-controller: {addr}\nsecret: test\nexternal-controller-cors:\n  allow-origins: [https://panel.example]\n  allow-private-network: true\nproxy-groups: [{{name: G, type: select, proxies: [DIRECT, REJECT]}}]\nrules: [\"MATCH,G\"]\n");
    fs::write(&path, &yaml).unwrap();
    let _child = Server(
        Command::new(env!("CARGO_BIN_EXE_rillroute"))
            .arg("-f")
            .arg(&path)
            .spawn()
            .unwrap(),
        path.clone(),
    );
    let request = |method: &str, key: &str, body: &str| {
        let mut stream = (0..60)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(20));
                TcpStream::connect(addr).ok()
            })
            .expect("controller startup");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(stream,"{method} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
        let mut s = String::new();
        stream.read_to_string(&mut s).unwrap();
        s
    };
    assert!(request("GET /version", "bad", "").starts_with("HTTP/1.1 401"));
    assert!(request("GET /version", "test", "").contains(r#""meta":true"#));
    assert!(request("PUT /providers/rules/missing", "test", "").starts_with("HTTP/1.1 404"));
    assert!(request("POST /cache/fakeip/flush", "bad", "").starts_with("HTTP/1.1 401"));
    #[cfg(feature = "dns")]
    assert!(request("POST /cache/fakeip/flush", "test", "").contains(r#""flushed":0"#));
    let preflight = |origin: &str, pna: bool| {
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s,"OPTIONS /version HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Private-Network: {pna}\r\n\r\n").unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).unwrap();
        response
    };
    let ok = preflight("https://panel.example", true);
    assert!(
        ok.contains("204 No Content")
            && ok.contains("Access-Control-Allow-Private-Network: true")
            && ok.contains("Access-Control-Allow-Origin: https://panel.example")
    );
    assert!(!preflight("https://panel.example", false).contains("Allow-Private-Network"));
    assert!(preflight("https://other.example", true).contains("403 Forbidden"));
    for p in [
        "health",
        "proxies",
        "proxies/G",
        "rules",
        "configs",
        "providers/rules",
        "connections",
        "version",
    ] {
        assert!(
            request(&format!("GET /{p}"), "test", "").starts_with("HTTP/1.1 200"),
            "{p}"
        )
    }
    assert!(request("PUT /proxies/G", "test", r#"{"name":"REJECT"}"#).contains("204 No Content"));
    assert!(request("GET /proxies/G", "test", "").contains(r#""now":"REJECT""#));
    fs::write(
        &path,
        format!("{yaml}mixed-port: {}", busy.local_addr().unwrap().port()),
    )
    .unwrap();
    assert!(request("PUT /configs", "test", "").contains("400 Bad Request"));
    assert!(request("GET /health", "test", "").contains("200 OK"));
    fs::write(&path, format!("{yaml}mode: direct")).unwrap();
    assert!(request("PUT /configs", "test", "{}").contains("204 No Content"));
    assert!(request("GET /configs", "test", "").contains(r#""mode":"direct""#));
}

#[cfg(all(feature = "controller-ws", feature = "udp"))]
#[test]
fn live_websockets() {
    use serde_json::Value;
    use std::{
        io::{BufRead, BufReader},
        net::UdpSocket,
    };
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let addr = free();
    let mixed = free();
    let path = std::env::temp_dir().join(format!("rr-ws-{}.yaml", std::process::id()));
    fs::write(&path,format!("mixed-port: {}\nudp: true\nexternal-controller: {addr}\nsecret: test\nhosts: {{echo.example: 127.0.0.1}}\nrules: ['DST-PORT,1,REJECT','MATCH,DIRECT']\n",mixed.port())).unwrap();
    let _server = Server(
        Command::new(env!("CARGO_BIN_EXE_rillroute"))
            .arg("-f")
            .arg(&path)
            .spawn()
            .unwrap(),
        path,
    );
    let open = |uri: &str, auth: &str, code: u16| {
        let mut s = (0..100)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(20));
                TcpStream::connect(addr).ok()
            })
            .unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        write!(s,"GET {uri} HTTP/1.1\r\nHost: {addr}\r\n{auth}Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
        let mut r = BufReader::new(s);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(r.read_line(&mut head).unwrap(), 0);
        }
        assert!(head.starts_with(&format!("HTTP/1.1 {code} ")), "{head}");
        if code == 101 {
            assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="))
        }
        r
    };
    let pongs = std::cell::Cell::new(0usize);
    let frame = |r: &mut BufReader<TcpStream>, op: u8| loop {
        let mut b = [0; 2];
        r.read_exact(&mut b).unwrap();
        let received = b[0];
        assert!(received == (128 | op) || received == 137);
        let n = match b[1] {
            126 => {
                r.read_exact(&mut b).unwrap();
                u16::from_be_bytes(b) as usize
            }
            n if n < 126 => n as usize,
            _ => panic!(),
        };
        let mut v = vec![0; n];
        r.read_exact(&mut v).unwrap();
        if received == 137 {
            assert!(n <= 125);
            let mask = [1u8, 2, 3, 4];
            let mut pong = vec![0x8a, 0x80 | n as u8];
            pong.extend(mask);
            pong.extend(v.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
            r.get_mut().write_all(&pong).unwrap();
            pongs.set(pongs.get() + 1);
            continue;
        }
        break v;
    };
    let json =
        |r: &mut BufReader<TcpStream>| serde_json::from_slice::<Value>(&frame(r, 1)).unwrap();
    open("/traffic?token=wrong", "", 401);
    open(
        "/traffic?token=wrong",
        "Authorization: Bearer test\r\n",
        401,
    );
    open("/traffic", "Authorization: Bearer bad\r\n", 401);
    let mut traffic = open("/traffic", "Authorization: Bearer test\r\n", 101);
    assert!(json(&mut traffic)["up"].is_number());
    let memory = json(&mut open("/memory?token=t%65st", "", 101));
    assert!(memory["inuse"].is_number() && memory["oslimit"].is_number());
    assert_eq!(
        json(&mut open("/logs?level=info&token=test", "", 101))["type"],
        "info"
    );
    let mut logs = open("/logs?level=error&token=test", "", 101);
    logs.get_mut()
        .write_all(&[137, 129, 1, 2, 3, 4, 43])
        .unwrap();
    assert_eq!(frame(&mut logs, 10), [42]);
    let mut ctrl = TcpStream::connect(mixed).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    ctrl.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut ack = [0; 12];
    ctrl.read_exact(&mut ack).unwrap();
    let relay = ("127.0.0.1", u16::from_be_bytes([ack[10], ack[11]]));
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    for s in [&client, &echo] {
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap()
    }
    let mut v = vec![0, 0, 0, 1, 127, 0, 0, 1];
    v.extend(echo.local_addr().unwrap().port().to_be_bytes());
    v.extend(b"packet");
    client.send_to(&v, relay).unwrap();
    let mut buf = [0; 64];
    let (n, src) = echo.recv_from(&mut buf).unwrap();
    echo.send_to(&buf[..n], src).unwrap();
    client.recv_from(&mut buf).unwrap();

    // Production policy forbids mixed DIRECT TCP to a private static host.
    // Successful TCP forwarding, hot reload and counters are covered by the
    // core live mixed relay test, without relaxing the production policy.
    let mut tcp = TcpStream::connect(mixed).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(b"\x05\x01\x00\x05\x01\x00\x03\x0cecho.example\x01\xbb")
        .unwrap();
    tcp.read_exact(&mut ack).unwrap();
    assert_eq!(&ack[..4], &[5, 0, 5, 5]);
    let mut con = open("/connections?interval=100&token=test", "", 101);
    let check = |snapshot: Value| {
        let rows = snapshot["connections"].as_array().unwrap();
        assert!(rows.iter().all(|f| f["metadata"]["network"] != "tcp"));
        let (net, port) = ("udp", echo.local_addr().unwrap().port());
        let f = rows
            .iter()
            .find(|f| f["metadata"]["network"] == net)
            .unwrap();
        let m = &f["metadata"];
        for k in [
            "id",
            "upload",
            "download",
            "start",
            "chains",
            "rule",
            "rulePayload",
        ] {
            assert!(!f[k].is_null(), "{k} {f}")
        }
        for k in [
            "type",
            "sourceIP",
            "sourcePort",
            "destinationIP",
            "destinationPort",
            "host",
        ] {
            assert!(m[k].is_string(), "{k} {f}")
        }
        assert_eq!(m["network"], net);
        assert_eq!(m["destinationPort"], port.to_string());
        assert_eq!(f["start"].as_str().unwrap().len(), 20);
        assert!(f["start"].as_str().unwrap().ends_with('Z'));
    };
    check(json(&mut con));
    check(json(&mut con));
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /connections HTTP/1.1\r\nAuthorization: Bearer test\r\n\r\n")
        .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    check(serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap());
    client
        .send_to(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 1, 42], relay)
        .unwrap();
    let event = json(&mut logs);
    assert_eq!(event["type"], "error");
    assert!(event["payload"].as_str().unwrap().contains("UDP"));
    let sample = json(&mut traffic);
    assert!(sample["down"].as_u64().unwrap() > 0);
    if std::env::var_os("RILLROUTE_LONG_WS").is_some() {
        for _ in 0..35 {
            assert!(json(&mut traffic)["up"].is_number())
        }
        assert!(
            pongs.get() > 0,
            "a long-lived stream must answer the server heartbeat"
        );
    }
    traffic
        .get_mut()
        .write_all(&[136, 128, 0, 0, 0, 0])
        .unwrap();
    assert!(frame(&mut traffic, 8).is_empty());
}
