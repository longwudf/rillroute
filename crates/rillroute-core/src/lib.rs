pub mod config;
#[cfg(feature = "dns")]
pub mod dns;
mod engine;
pub mod geosite;
pub mod groups;
pub mod health;
pub mod host;
pub mod inbound;
#[cfg(any(feature = "wireguard", feature = "tun"))]
mod netstack;
pub mod netutil;
pub mod outbound;
#[cfg(feature = "quic")]
pub mod quic_crypto;
#[cfg(any(feature = "reality", feature = "vision"))]
mod reality;
pub mod rules;
mod state;
pub mod sub;
pub mod telemetry;
pub mod tls;
#[cfg(all(target_os = "linux", feature = "tproxy"))]
mod tproxy;
pub mod transport;
#[cfg(feature = "tun")]
pub mod tun;
#[cfg(feature = "udp")]
pub mod udp;
mod upstream;
#[cfg(feature = "yaml")]
mod yaml;
pub use config::AppConfig as Config;
pub use engine::{Engine, EngineBuilder, EngineHandle};

mod atomic {
    #[cfg(not(target_has_atomic = "64"))]
    pub use portable_atomic::{AtomicI64, AtomicU64};
    #[cfg(target_has_atomic = "64")]
    pub use std::sync::atomic::{AtomicI64, AtomicU64};
}
