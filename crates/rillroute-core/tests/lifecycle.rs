use rillroute_core::{config::Listener, Config, Engine};
use tokio::net::TcpListener;
async fn local() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
#[tokio::test]
async fn independent_engines_and_rollback() {
    let busy = local().await;
    let first = local().await.local_addr().unwrap();
    let mut cfg = Config::default();
    cfg.mixed.enabled = true;
    cfg.listeners.push((Listener::Mixed, first));
    let a = Engine::builder(cfg.clone())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let b = Engine::builder(Config::default())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    assert!(a.healthy().await && b.healthy().await);
    cfg.listeners
        .push((Listener::Http, busy.local_addr().unwrap()));
    assert!(a.reload(cfg).await.is_err());
    assert_eq!(a.config().listeners.len(), 1);
    assert!(a.healthy().await);
    a.shutdown().await;
    assert!(TcpListener::bind(first).await.is_ok());
    assert!(b.healthy().await);
    b.shutdown().await;
}

#[cfg(feature = "yaml")]
#[tokio::test]
async fn mixed_direct_rejects_non_public_static_host() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };
    let private = local().await;
    let addr = local().await.local_addr().unwrap();
    let cfg = Config::from_yaml(&format!(
        "mixed-port: {}\nhosts: {{fixture.example: 127.0.0.1}}\nrules: ['MATCH,DIRECT']",
        addr.port()
    ))
    .unwrap();
    let h = Engine::builder(cfg).build().unwrap().start().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!(
                "CONNECT fixture.example:{} HTTP/1.1\r\n\r\n",
                private.local_addr().unwrap().port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert!(out.starts_with(b"HTTP/1.1 502"));
    })
    .await
    .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), private.accept())
            .await
            .is_err()
    );
    h.shutdown().await;
}
