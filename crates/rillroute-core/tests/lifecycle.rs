use rillroute_core::{Config,Engine,config::Listener};
use tokio::net::TcpListener;
async fn local()->TcpListener{TcpListener::bind("127.0.0.1:0").await.unwrap()}
#[tokio::test]
async fn independent_engines_and_rollback(){
 let busy=local().await;
 let first=local().await.local_addr().unwrap();
 let mut cfg=Config::default();
 cfg.mixed.enabled=true;
 cfg.listeners.push((Listener::Mixed,first));
 let a=Engine::builder(cfg.clone()).build().unwrap().start().await.unwrap();
 let b=Engine::builder(Config::default()).build().unwrap().start().await.unwrap();
 assert!(a.healthy().await && b.healthy().await);
 cfg.listeners.push((Listener::Http,busy.local_addr().unwrap()));
 assert!(a.reload(cfg).await.is_err());
 assert_eq!(a.config().listeners.len(),1);
 assert!(a.healthy().await);
 a.shutdown().await;
 assert!(TcpListener::bind(first).await.is_ok());
 assert!(b.healthy().await);
 b.shutdown().await;
}
