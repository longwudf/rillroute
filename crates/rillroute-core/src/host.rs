use std::net::IpAddr;
pub trait DeviceResolver: Send + Sync {
    /// Cached lookup only. Never block the forwarding task.
    fn lookup_mac(&self, ip: IpAddr) -> Option<String>;
}
pub trait HostReporter: Send + Sync {
    /// Send to a bounded queue or drop if the host is busy.
    fn try_report(&self, active: i64, up: u64, down: u64);
}
pub trait ResourceProvider: Send + Sync {
    fn memory_kib(&self) -> Option<u64>;
    fn slots(&self) -> usize {
        match self.memory_kib() {
            Some(n) if n < 360 * 1024 => 64,
            Some(n) if n >= 768 * 1024 => 256,
            _ => 160,
        }
    }
}
pub trait ConfigStore: Send + Sync {
    fn load(&self) -> Result<crate::config::AppConfig, String>;
    fn save(&self, config: &crate::config::AppConfig) -> Result<(), String>;
}
pub struct NoHost;
impl DeviceResolver for NoHost {
    fn lookup_mac(&self, _: IpAddr) -> Option<String> {
        None
    }
}
impl HostReporter for NoHost {
    fn try_report(&self, _: i64, _: u64, _: u64) {}
}
impl ResourceProvider for NoHost {
    fn memory_kib(&self) -> Option<u64> {
        None
    }
}

/// Called on a blocking worker after a successful, committed provider update.
pub trait ProviderCache: Send + Sync {
    fn store(
        &self,
        provider: &crate::config::RuleProviderConfig,
        text: &str,
    ) -> std::io::Result<()>;
}

/// Return Some(false) for a definitive miss. None delegates to built-in data.
/// Called on the routing path, so implementations must never block.
pub trait GeoIpMatcher: Send + Sync + std::fmt::Debug {
    fn matches(&self, code: &str, ip: IpAddr) -> Option<bool>;
}
