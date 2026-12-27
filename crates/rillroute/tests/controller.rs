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
