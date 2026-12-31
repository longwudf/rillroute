use rillroute_core::{
    config::RuleProviderConfig as Provider, host::ProviderCache, rules::parse_rule_provider,
    sub::MAX_SOURCE_BYTES, Config,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Cache(pub PathBuf, pub Option<u32>);

impl Cache {
    fn path(&self, p: &Provider) -> PathBuf {
        let mut key = Sha256::new();
        for field in [&p.name, &p.url, &p.behavior] {
            key.update((field.len() as u64).to_be_bytes());
            key.update(field);
        }
        self.0.join(format!("{:x}", key.finalize()))
    }
    fn directory(&self) -> bool {
        self.0.symlink_metadata().is_ok_and(|m| m.is_dir())
    }
    pub fn load(&self, path: &Path) -> Result<Config, String> {
        let mut cfg = super::load(path)?;
        cfg.routing_mark = self.1.or(cfg.routing_mark);
        if self.directory() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            for p in &mut cfg.rules.providers {
                if p.url.starts_with("https://") {
                    if let Some((ts, body)) = self.read(p, now) {
                        p.updated_at = ts;
                        cfg.local_providers.insert(p.name.clone(), body.into());
                    }
                }
            }
        }
        Ok(cfg)
    }
    fn read(&self, p: &Provider, now: i64) -> Option<(i64, String)> {
        let path = self.path(p);
        let meta = path.symlink_metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_SOURCE_BYTES as u64 + 40 {
            return None;
        }
        let mut file = fs::File::open(path).ok()?;
        let mut header = [0; 40];
        file.read_exact(&mut header).ok()?;
        let ts = i64::from_be_bytes(header[..8].try_into().ok()?);
        if ts <= 0 || ts > now || now - ts >= i64::from(p.interval_hours.max(1)) * 3600 {
            return None;
        }
        let mut body = String::new();
        file.take(MAX_SOURCE_BYTES as u64 + 1)
            .read_to_string(&mut body)
            .ok()?;
        if body.len() > MAX_SOURCE_BYTES
            || Sha256::digest(body.as_bytes())[..] != header[8..]
            || parse_rule_provider(&p.behavior, &body).entry_count() == 0
        {
            return None;
        }
        Some((ts, body))
    }
}

impl ProviderCache for Cache {
    fn store(&self, p: &Provider, body: &str) -> io::Result<()> {
        if body.len() > MAX_SOURCE_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        fs::create_dir_all(&self.0)?;
        if !self.directory() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let path = self.path(p);
        let tmp = path.with_extension(format!(
            "{}-{}.tmp",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut file = fs::File::create_new(&tmp)?;
        let result = (|| {
            file.write_all(&p.updated_at.to_be_bytes())?;
            file.write_all(&Sha256::digest(body.as_bytes()))?;
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}

#[cfg(all(test, feature = "yaml"))]
#[test]
fn offline_cache() {
    let dir = std::env::temp_dir().join(format!(
        "rr-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let cache = Cache(dir.join("providers"), None);
    let path = dir.join("config.yaml");
    fs::write(&path,"port: 7890\nrule-providers:\n  '../escape': {type: http, url: 'https://example.org/list', interval: 3600}\nrules: ['MATCH,DIRECT']").unwrap();
    let mut p = cache.load(&path).unwrap().rules.providers.remove(0);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    p.updated_at = ts;
    let body = "payload:\n  - example.net\n";
    cache.store(&p, body).unwrap();
    assert_eq!(cache.path(&p).parent(), Some(cache.0.as_path()));
    assert_eq!(&*cache.load(&path).unwrap().local_providers[&p.name], body);
    assert!(cache.read(&p, ts + 3600).is_none());
    let mut other = p.clone();
    other.url.push('2');
    assert!(cache.read(&other, ts).is_none());
    cache.store(&p, "payload:\n  - updated.net\n").unwrap();
    assert!(cache.read(&p, ts).unwrap().1.contains("updated.net"));
    fs::File::create(cache.path(&p))
        .unwrap()
        .set_len(MAX_SOURCE_BYTES as u64 + 41)
        .unwrap();
    assert!(cache.read(&p, ts).is_none());
    fs::remove_dir_all(dir).unwrap();
}
