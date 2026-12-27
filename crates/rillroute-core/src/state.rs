use crate::{
    config::AppConfig, groups::ProxyManager, host::DeviceResolver, rules::RuleEngine,
    telemetry::Telemetry,
};
use std::sync::{Arc, RwLock};
pub struct Snapshot {
    pub config: AppConfig,
    pub rules: Arc<RuleEngine>,
    pub proxies: Arc<ProxyManager>,
}
pub struct State {
    #[cfg(feature = "udp")]
    pub(crate) nat: crate::udp::Nat,
    pub stop: tokio::sync::watch::Sender<bool>,
    pub current: RwLock<Snapshot>,
    pub slots: Arc<tokio::sync::Semaphore>,
    pub devices: Arc<dyn DeviceResolver>,
    pub telemetry: Arc<Telemetry>,
    #[cfg(feature = "dns")]
    pub dns: Arc<crate::dns::DnsServerState>,
}
