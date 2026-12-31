use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::io::BufReader;
use std::sync::{Arc, OnceLock};
use x509_parser::prelude::*;
pub(crate) type Context = (Arc<RootCertStore>, Option<u32>);
tokio::task_local! {pub(crate) static ROOTS: Context;}
pub(crate) fn context() -> Context {
    ROOTS
        .try_with(Clone::clone)
        .unwrap_or_else(|_| (root_store(), None))
}
pub fn roots(pem: &[u8]) -> Result<Arc<RootCertStore>, String> {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !pem.is_empty() {
        let mut count = 0;
        for cert in rustls_pemfile::certs(&mut &pem[..]) {
            store
                .add(cert.map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            count += 1;
        }
        if count == 0 {
            return Err("CA 文件不含证书".into());
        }
    }
    Ok(Arc::new(store))
}
pub fn root_store() -> Arc<RootCertStore> {
    static DEFAULT: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .try_with(|c| c.0.clone())
        .unwrap_or_else(|_| DEFAULT.get_or_init(|| roots(&[]).unwrap()).clone())
}
pub(crate) fn spawn<F: std::future::Future + Send + 'static>(
    task: F,
) -> tokio::task::JoinHandle<F::Output>
where
    F::Output: Send + 'static,
{
    tokio::spawn(ROOTS.scope(context(), task))
}
pub fn normalize_fingerprint(raw: &str) -> Result<String, String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("证书指纹必须为 64 位 SHA-256 十六进制字符串".into());
    }
    Ok(clean)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LeafCertInfo {
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub expires: String,
    pub not_before: String,
}

pub fn inspect_leaf_pem(pem_text: &str) -> Result<LeafCertInfo, String> {
    let trimmed = pem_text.trim();
    if trimmed.len() > 32 * 1024 {
        return Err("证书文件超过 32 KiB 上限".into());
    }
    if trimmed.contains("PRIVATE KEY") {
        return Err("禁止提交私钥，请只提供公钥 PEM 叶证书".into());
    }
    let mut reader = BufReader::new(trimmed.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "无法解析 PEM 证书格式".to_string())?;
    if certs.len() != 1 {
        return Err("仅支持单张服务器叶证书（不支持多证书链）".into());
    }
    let der = certs[0].as_ref();
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| "X.509 证书结构无效".to_string())?;
    if cert.is_ca() {
        return Err("检测到 CA 证书，请提交服务器叶证书而非 CA 根证书".into());
    }
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    if now_ts > 0 && (now_ts < nb || now_ts > na) {
        return Err("证书已过期或尚未生效".into());
    }
    Ok(LeafCertInfo {
        fingerprint: sha256_hex(der),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.to_string(),
        expires: cert.validity().not_after.to_string(),
    })
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_hex: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let got = sha256_hex(end_entity.as_ref());
        if got == self.expected_hex {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "certificate fingerprints do not match".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct SkipCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for SkipCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let provider = rustls_rustcrypto::provider();
            #[cfg(feature = "quic")]
            let provider = crate::quic_crypto::enable_quic_suites(provider);
            Arc::new(provider)
        })
        .clone()
}

pub fn build_tls_config(
    alpn: &[String],
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> Result<Arc<ClientConfig>, String> {
    let provider = crypto_provider();
    let mut cfg = if let Some(fp) = pinned_sha256 {
        let norm = normalize_fingerprint(fp)?;
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                expected_hex: norm,
                provider,
            }))
            .with_no_client_auth()
    } else if skip_verify {
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipCertVerifier { provider }))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 初始化失败: {e}"))?
            .with_root_certificates(root_store())
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

pub fn build_quic_tls_config(
    alpn: &[&str],
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> Result<Arc<ClientConfig>, String> {
    let provider = crypto_provider();
    let mut cfg = if let Some(fp) = pinned_sha256 {
        let norm = normalize_fingerprint(fp)?;
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                expected_hex: norm,
                provider,
            }))
            .with_no_client_auth()
    } else if skip_verify {
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipCertVerifier { provider }))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
            .with_root_certificates(root_store())
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    Ok(Arc::new(cfg))
}

// Public, deterministic loopback fixture shared by TLS tests.
#[cfg(all(test, any(feature = "dns", feature = "reality", feature = "vision")))]
pub(crate) mod test_identity {
    pub(crate) const CERT:&str="MIH/MIGyoAMCAQICAREwBQYDK2VwMBkxFzAVBgNVBAMMDm9yaWdpbi5leGFtcGxlMCAXDTIwMDEwMTAwMDAwMFoYDzIwOTkwMTAxMDAwMDAwWjAZMRcwFQYDVQQDDA5vcmlnaW4uZXhhbXBsZTAqMAUGAytlcAMhAGa+fjMsekUzMr2dCn99sFX1xe8aBq2mbZizn7aBDEc6ox0wGzAZBgNVHREEEjAQgg5vcmlnaW4uZXhhbXBsZTAFBgMrZXADQQDQkRC4YZpAtmXvkznsVSBnXh3zYVr2JF6L8iQT1Kybc003HFD4Eel9CkVE3NYV4KIXILbgfj49m7FKLMU/MVMI";
    pub(crate) const KEY: &str = "MC4CAQAwBQYDK2VwBCIEIAsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsL";
}
