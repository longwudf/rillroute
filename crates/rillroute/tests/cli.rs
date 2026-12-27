#![cfg(feature = "yaml")]
use std::{fs, net::TcpListener, process::Command};
#[test]
fn offline_validation_and_exit_codes() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let path = std::env::temp_dir().join(format!("rr-test-{}.yaml", std::process::id()));
    let port = socket.local_addr().unwrap().port();
    let run = |x: &str, test: bool| {
        fs::write(&path, format!("mixed-port: {port}\n{x}")).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_rillroute"));
        if test {
            c.arg("-t");
        }
        c.arg("-f").arg(&path).output().unwrap().status.success()
    };
    assert!(run("rules: [\"MATCH,DIRECT\"]", true));
    assert!(!run("", false));
    for invalid in [
        "mode: invalid",
        "rules: [\"MATCH,missing\"]",
        "proxies: [",
        "proxies: [{type: fake}]",
        "proxy-groups: [{name: G, type: select, proxies: [G]}]",
        "tun: {enable: true}",
        "socks-port: 65536",
        "rules: [\"BOGUS,xyz,DIRECT\"]",
    ] {
        assert!(!run(invalid, true), "{invalid}")
    }
    fs::remove_file(path).unwrap();
}
