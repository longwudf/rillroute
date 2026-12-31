#![cfg(feature = "yaml")]
use rillroute_core::{Config, Engine};

#[cfg(all(feature = "quic", feature = "dns", feature = "embedded-geosite"))]
#[test]
fn all_protocols_build_offline() {
    let cfg=Config::from_yaml(r#"
mixed-port: 7890
authentication: ["alice:test","bob:test"]
proxies:
 - {name: S, type: socks5, server: socks.example.org, port: 1080, dialer-proxy: H}
 - {name: H, type: http, server: http.example.org, port: 8080, dialer-proxy: SS}
 - {name: SS, type: ss, server: ss.example.org, port: 443, cipher: aes-128-gcm, password: test}
 - {name: T, type: trojan, server: t.example.org, port: 443, password: test}
 - {name: VM, type: vmess, server: vm.example.org, port: 443, uuid: 99999999-0000-4000-8000-000000000001, cipher: auto}
 - {name: VL, type: vless, server: vl.example.org, port: 443, uuid: 99999999-0000-4000-8000-000000000002}
 - {name: A, type: anytls, server: a.example.org, port: 443, password: test}
 - {name: HY, type: hysteria2, server: hy.example.org, port: 443, password: test}
 - {name: TU, type: tuic, server: tu.example.org, port: 443, uuid: 99999999-0000-4000-8000-000000000003, password: test}
proxy-groups:
 - {name: G, type: select, proxies: [Auto, Fallback, Pool, DIRECT, REJECT, REJECT-DROP]}
 - {name: Auto, type: url-test, include-all: true}
 - {name: Fallback, type: fallback, include-all: true}
 - {name: Pool, type: load-balance, include-all: true}
dns:
 enable: true
 listen: 127.0.0.1:7874
 enhanced-mode: fake-ip
 nameserver: [https://example.org/dns-query, tcp://1.1.1.1]
 nameserver-policy: {"*.example.org": "udp://1.1.1.1:53"}
rule-providers:
 sample: {type: http, behavior: domain, url: "https://example.org/provider.yaml"}
rules:
 - RULE-SET,sample,G
 - GEOSITE,cn,DIRECT
 - MATCH,G
"#).unwrap();
    assert_eq!(cfg.all_nodes().len(), 9);
    assert_eq!(cfg.groups.len(), 4);
    Engine::builder(cfg).build().unwrap();
}
#[test]
fn invalid_chains_and_dns_are_rejected() {
    for line in [
        "dns: {nameserver: [not-an-ip]}",
        "proxies: [{name: A, type: http, server: a.example.org, port: 8080, dialer-proxy: A}]",
        "authentication: [bad]",
        "rules: [\"RULE-SET,unknown,DIRECT\"]",
    ] {
        assert!(
            Config::from_yaml(&format!("port: 7890\n{line}")).is_err(),
            "{line}"
        );
    }
}
#[test]
fn local_provider_relative_to_config() {
    let dir = std::env::temp_dir().join(format!("rr-rules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.yaml");
    std::fs::write(&path, "payload:\n - '+.example.org'\n").unwrap();
    let cfg=Config::from_yaml_in("port: 7890\nrule-providers:\n sample: {type: file, behavior: domain, path: sample.yaml}\nrules:\n - RULE-SET,sample,REJECT",&dir).unwrap();
    Engine::builder(cfg).build().unwrap();
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn vless_feature_gates_and_parameters() {
    let proxy = |extra: &str| {
        Config::from_yaml(&format!("mixed-port: 7799\nproxies:\n - {{name: test, type: vless, server: node.example, servername: origin.example, port: 443, uuid: 99999999-0000-4000-8000-000000000002, tls: true, {extra}}}\nrules: ['MATCH,test']"))
    };
    let ro="reality-opts: {public-key: 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc', short-id: 'ab12'}";
    let flow = "flow: xtls-rprx-vision";
    for (extra, enabled, feature) in [
        (ro, cfg!(feature = "reality"), "reality"),
        (flow, cfg!(feature = "vision"), "vision"),
    ] {
        let result = proxy(extra);
        if enabled {
            Engine::builder(result.unwrap()).build().unwrap();
        } else {
            assert!(result
                .err()
                .unwrap()
                .contains(&format!("FeatureDisabled: {feature}")))
        }
    }
    if cfg!(feature = "reality") {
        let cfg = proxy(&format!("{ro}, skip-cert-verify: true")).unwrap();
        assert!(!cfg.all_nodes()[0].skip_cert_verify_requested);
        Engine::builder(cfg).build().unwrap();
    }
    for bad in [
        "flow: xtls-other",
        "reality-opts: {}",
        "reality-opts: {public-key: bad}",
        &ro.replace("ab12", "123"),
        &ro.replace("ab12", "gg"),
        &ro.replace("ab12", "123456781234567812"),
        &format!("{ro}, fingerprint: {}", "ab".repeat(32)),
        &format!("{flow}, network: ws"),
        &format!("{ro}, client-fingerprint: unknown"),
    ] {
        assert!(proxy(bad).is_err(), "{bad}")
    }
    if cfg!(all(feature = "vision", feature = "reality")) {
        let cfg = proxy(&format!("{ro}, {flow}, client-fingerprint: firefox")).unwrap();
        let nodes = cfg.all_nodes();
        assert_eq!(nodes[0].reality_short_id.as_deref(), Some("ab12"));
        assert_eq!(nodes[0].client_fingerprint.as_deref(), Some("firefox"));
        Engine::builder(cfg).build().unwrap();
    }
}

#[test]
fn wireguard_yaml() {
    let y = r#"mixed-port: 7890
proxies:
 - name: wg
   type: wireguard
   server: vpn.example.org
   port: 51820
   ip: 10.50.1.2
   ipv6: fd88::2
   private-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
   public-key: pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=
   reserved: [9,8,7]
   mtu: 1420
   remote-dns-resolve: true
   dns: [10.50.1.1]
   udp: true
rules: ['MATCH,wg']
"#;
    let build = |text: &str| Config::from_yaml(text).and_then(|c| Engine::builder(c).build());
    if cfg!(feature = "wireguard") {
        build(y).unwrap();
        for bad in [
            y.replace("1420", "42"),
            y.replace("[9,8,7]", "[9,8,256]"),
            y.replace("[10.50.1.1]", "[]"),
            y.replace("AgICAg", "bad"),
        ] {
            assert!(build(&bad).is_err())
        }
    } else {
        assert!(build(y).err().unwrap().contains("FeatureDisabled"))
    }
}
