use crate::cli::{DesyncMode, TlsProfile};
use crate::desync::apply_tcp_desync;
use crate::fragment::{FragmentConfig, FragmentingStream};
use crate::tls::build_registration_tls_config;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{Datelike, Utc};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use p256::SecretKey;
use rand::rngs::OsRng;
use rcgen::{date_time_ymd, CertificateParams, DistinguishedName, KeyPair, SerialNumber};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

/// Legacy placeholder value kept only to auto-upgrade old identity files seamlessly.
pub const LEGACY_PLACEHOLDER_MASQUE_SPKI_B64: &str =
    "BM89N6r3P6f7c2sX7v/0d4f5M4wJ1s2k3l4m5n6o7p8q9r0s1t2u3v4w5x6y7z8A9B0C1D2E3F4=";

/// Official Cloudflare WARP MASQUE server P-256 SPKI public key (Base64 DER).
/// Matches `CN=masque.cloudflareclient.com` (`SHA-256: 61kbNqsmumF+mDcZGMELzerjdC2252VD+UvlJNzh1VU=`).
pub const DEFAULT_MASQUE_PEER_SPKI_B64: &str =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";

/// Default Cloudflare WARP WireGuard server public key (Base64).
pub const DEFAULT_WG_PEER_PUBLIC_B64: &str =
    "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

const PRIMARY_WARP_API_HOST: &str = "api.devices.cloudflare.com";
const FALLBACK_WARP_API_HOST: &str = "api.cloudflareclient.com";
const WARP_REG_PATH: &str = "/v0a2158/reg";
const WARP_MASQUE_PATCH_PATH: &str = "/v0a4480/reg";

#[derive(Debug, Clone, Default)]
pub struct RegOverrides {
    pub api_host: Option<String>,
    pub api_sni: Option<String>,
    pub api_address: Option<String>,
    pub reg_proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub device_id: String,
    pub access_token: String,
    pub ipv4: String,
    pub ipv6: String,
    pub key_pem: String,
    pub cert_pem: String,
    pub p256_public_spki_b64: String,
    pub peer_public_key_b64: String,
    #[serde(default)]
    pub wg_device_id: String,
    #[serde(default)]
    pub wg_ipv4: String,
    #[serde(default)]
    pub wg_ipv6: String,
    #[serde(default)]
    pub wg_private_key_b64: String,
    #[serde(default = "default_wg_peer_key")]
    pub wg_peer_public_key_b64: String,
    #[serde(default)]
    pub client_id_b64: String,
    pub created_at: String,
}

fn default_wg_peer_key() -> String {
    DEFAULT_WG_PEER_PUBLIC_B64.to_string()
}

fn build_short_lived_empty_dn_cert(key_pem: &str) -> Result<String> {
    let key_pair = KeyPair::from_pem(key_pem).context("rcgen KeyPair::from_pem failed")?;
    let now = Utc::now();
    let start = now - chrono::Duration::days(1);
    let end = now + chrono::Duration::days(365);
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.serial_number = Some(SerialNumber::from(0u64));
    params.not_before = date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = date_time_ymd(end.year(), end.month() as u8, end.day() as u8);
    let cert = params
        .self_signed(&key_pair)
        .context("rcgen self-signed certificate generation failed")?;
    Ok(cert.pem())
}

#[derive(Debug, Deserialize)]
struct RegResponse {
    id: String,
    token: String,
    config: RegConfig,
}

#[derive(Debug, Deserialize)]
struct RegConfig {
    #[serde(default)]
    client_id: String,
    interface: RegInterface,
    #[serde(default)]
    peers: Vec<RegPeer>,
}

#[derive(Debug, Deserialize)]
struct RegPeer {
    #[serde(default)]
    public_key: String,
}

#[derive(Debug, Deserialize)]
struct RegInterface {
    addresses: RegAddresses,
}

#[derive(Debug, Deserialize)]
struct RegAddresses {
    v4: String,
    v6: String,
}

impl Identity {
    /// Load identity from `path`, or register a fresh dual MASQUE+WireGuard WARP device.
    pub async fn load_or_register(
        path: &Path,
        force: bool,
        overrides: &RegOverrides,
    ) -> Result<Self> {
        if !force && path.exists() {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read identity file {}", path.display()))?;
            let id: Identity = toml::from_str(&raw)
                .with_context(|| format!("failed to parse identity TOML {}", path.display()))?;
            info!(
                device_id = %id.device_id,
                ipv4 = %id.ipv4,
                ipv6 = %id.ipv6,
                "Loaded identity from {}",
                path.display()
            );
            return Ok(id);
        }

        let id = Self::register_new(overrides).await?;
        save_identity_toml(path, &id)?;
        info!(
            device_id = %id.device_id,
            ipv4 = %id.ipv4,
            ipv6 = %id.ipv6,
            "Registered and saved new dual MASQUE+WireGuard identity to {}",
            path.display()
        );
        Ok(id)
    }

    /// Import an existing TOML identity file into `dest_path`.
    pub fn import_from_file(src_path: &Path, dest_path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(src_path)
            .with_context(|| format!("failed to read source identity {}", src_path.display()))?;
        let id: Identity = toml::from_str(&raw)
            .with_context(|| format!("invalid NyxMesh identity TOML {}", src_path.display()))?;
        save_identity_toml(dest_path, &id)?;
        Ok(id)
    }

    /// Register a new dual WARP identity (dedicated P-256 MASQUE device + dedicated X25519 WireGuard device) without requiring an external VPN.
    pub async fn register_new(overrides: &RegOverrides) -> Result<Self> {
        let mut working_route: Option<RouteCandidate> = None;

        // 1. Register primary MASQUE device and enroll P-256 key.
        let throwaway_secret = X25519Secret::random_from_rng(OsRng);
        let throwaway_pub = X25519Public::from(&throwaway_secret);
        let install_id = random_alnum(22);

        let reg_body = serde_json::json!({
            "key": BASE64.encode(throwaway_pub.as_bytes()),
            "install_id": install_id,
            "fcm_token": format!("{}:APA91b{}", install_id, random_alnum(48)),
            "tos": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "model": "PC",
            "serial_number": random_alnum(12),
            "locale": "en_US",
            "type": "Android"
        })
        .to_string();

        let reg_text = warp_api_json_request(
            "POST",
            WARP_REG_PATH,
            None,
            &reg_body,
            overrides,
            &mut working_route,
        )
        .await
        .context("WARP registration POST failed")?;

        let reg: RegResponse =
            serde_json::from_str(&reg_text).context("unexpected WARP registration JSON")?;

        let enable_path = format!("{}/{}", WARP_REG_PATH, reg.id);
        let enable_body = serde_json::json!({ "warp_enabled": true }).to_string();
        warp_api_json_request(
            "PATCH",
            &enable_path,
            Some(&reg.token),
            &enable_body,
            overrides,
            &mut working_route,
        )
        .await
        .context("MASQUE warp_enabled PATCH failed")?;

        let p256_secret = SecretKey::random(&mut OsRng);
        let key_pem = p256_secret
            .to_pkcs8_pem(LineEnding::LF)
            .context("failed to encode P-256 PKCS#8 PEM")?
            .to_string();
        let spki_der = p256_secret
            .public_key()
            .to_public_key_der()
            .context("failed to encode P-256 SPKI DER")?;
        let p256_public_spki_b64 = BASE64.encode(spki_der.as_bytes());
        let cert_pem = build_short_lived_empty_dn_cert(&key_pem)?;

        let patch_path = format!("{}/{}", WARP_MASQUE_PATCH_PATH, reg.id);
        let patch_body = serde_json::json!({
            "key": p256_public_spki_b64,
            "key_type": "secp256r1",
            "tunnel_type": "masque"
        })
        .to_string();

        warp_api_json_request(
            "PATCH",
            &patch_path,
            Some(&reg.token),
            &patch_body,
            overrides,
            &mut working_route,
        )
        .await
        .context("MASQUE P-256 key enrollment PATCH failed")?;

        let ipv4 = reg
            .config
            .interface
            .addresses
            .v4
            .split('/')
            .next()
            .unwrap_or("172.16.0.2")
            .to_string();
        let ipv6 = reg
            .config
            .interface
            .addresses
            .v6
            .split('/')
            .next()
            .unwrap_or("2606:4700:110::2")
            .to_string();

        // 2. Register dedicated X25519 WireGuard/AWG device so MASQUE PATCH never invalidates WG auth.
        let wg_secret = X25519Secret::random_from_rng(OsRng);
        let wg_pub = X25519Public::from(&wg_secret);
        let wg_private_key_b64 = BASE64.encode(wg_secret.to_bytes());
        let wg_pub_b64 = BASE64.encode(wg_pub.as_bytes());
        let wg_install_id = random_alnum(22);

        let wg_reg_body = serde_json::json!({
            "key": wg_pub_b64,
            "install_id": wg_install_id,
            "fcm_token": format!("{}:APA91b{}", wg_install_id, random_alnum(48)),
            "tos": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "model": "PC",
            "serial_number": random_alnum(12),
            "locale": "en_US",
            "type": "Android"
        })
        .to_string();

        let wg_reg_text = warp_api_json_request(
            "POST",
            WARP_REG_PATH,
            None,
            &wg_reg_body,
            overrides,
            &mut working_route,
        )
        .await
        .context("WireGuard WARP registration POST failed")?;

        let wg_reg: RegResponse = serde_json::from_str(&wg_reg_text)
            .context("unexpected WireGuard WARP registration JSON")?;

        let wg_enable_path = format!("{}/{}", WARP_REG_PATH, wg_reg.id);
        warp_api_json_request(
            "PATCH",
            &wg_enable_path,
            Some(&wg_reg.token),
            &enable_body,
            overrides,
            &mut working_route,
        )
        .await
        .context("WireGuard warp_enabled PATCH failed")?;

        let wg_ipv4 = wg_reg
            .config
            .interface
            .addresses
            .v4
            .split('/')
            .next()
            .unwrap_or("172.16.0.2")
            .to_string();
        let wg_ipv6 = wg_reg
            .config
            .interface
            .addresses
            .v6
            .split('/')
            .next()
            .unwrap_or("2606:4700:110::2")
            .to_string();
        let wg_peer_public_key_b64 = wg_reg
            .config
            .peers
            .first()
            .map(|p| p.public_key.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_wg_peer_key);

        Ok(Self {
            device_id: reg.id,
            access_token: reg.token,
            ipv4,
            ipv6,
            key_pem,
            cert_pem,
            p256_public_spki_b64,
            peer_public_key_b64: DEFAULT_MASQUE_PEER_SPKI_B64.to_string(),
            wg_device_id: wg_reg.id,
            wg_ipv4,
            wg_ipv6,
            wg_private_key_b64,
            wg_peer_public_key_b64,
            client_id_b64: wg_reg.config.client_id,
            created_at: Utc::now().to_rfc3339(),
        })
    }

    pub fn sec1_private_key_b64(&self) -> Result<String> {
        let sk = SecretKey::from_pkcs8_pem(&self.key_pem)
            .context("failed to parse P-256 PKCS#8 PEM key")?;
        let sec1 = sk
            .to_sec1_der()
            .context("failed to export P-256 SEC1 DER")?;
        Ok(BASE64.encode(sec1.as_slice()))
    }

    /// Return the pinned MASQUE server SPKI DER bytes (auto-upgrading legacy placeholder values).
    pub fn pinned_masque_spki_der(&self) -> Result<Vec<u8>> {
        let b64 = if self.peer_public_key_b64.is_empty()
            || self.peer_public_key_b64 == LEGACY_PLACEHOLDER_MASQUE_SPKI_B64
        {
            DEFAULT_MASQUE_PEER_SPKI_B64
        } else {
            self.peer_public_key_b64.as_str()
        };
        BASE64
            .decode(b64.trim().as_bytes())
            .context("invalid base64 in peer_public_key_b64")
    }

    pub fn rustls_client_auth(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let cert_pem = build_short_lived_empty_dn_cert(&self.key_pem)
            .unwrap_or_else(|_| self.cert_pem.clone());
        let cert_der = decode_pem_block(&cert_pem, "CERTIFICATE")?;
        let key_der = decode_pem_block(&self.key_pem, "PRIVATE KEY")?;
        Ok((
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        ))
    }

    #[cfg(test)]
    pub fn synthetic_for_test() -> Result<Self> {
        let wg_secret = X25519Secret::random_from_rng(OsRng);
        let p256_secret = SecretKey::random(&mut OsRng);
        let key_pem = p256_secret.to_pkcs8_pem(LineEnding::LF)?.to_string();
        let spki_der = p256_secret.public_key().to_public_key_der()?;
        let p256_public_spki_b64 = BASE64.encode(spki_der.as_bytes());
        let cert_pem = build_short_lived_empty_dn_cert(&key_pem)?;
        Ok(Self {
            device_id: "00000000-0000-0000-0000-000000000000".into(),
            access_token: "test-token".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110:8000::2".into(),
            key_pem,
            cert_pem,
            p256_public_spki_b64,
            peer_public_key_b64: DEFAULT_MASQUE_PEER_SPKI_B64.into(),
            wg_device_id: "00000000-0000-0000-0000-000000000001".into(),
            wg_ipv4: "172.16.0.2".into(),
            wg_ipv6: "2606:4700:110:8000::2".into(),
            wg_private_key_b64: BASE64.encode(wg_secret.to_bytes()),
            wg_peer_public_key_b64: DEFAULT_WG_PEER_PUBLIC_B64.into(),
            client_id_b64: "AAAA".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
        })
    }
}

fn save_identity_toml(path: &Path, id: &Identity) -> Result<()> {
    let toml_text = toml::to_string_pretty(id)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create identity file {}", path.display()))?;
        file.write_all(toml_text.as_bytes())
            .with_context(|| format!("failed to write identity file {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set 0600 permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, toml_text)
            .with_context(|| format!("failed to write identity file {}", path.display()))?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RouteCandidate {
    addr: SocketAddr,
    sni: String,
    host: String,
    desync: bool,
}

async fn warp_api_json_request(
    method: &str,
    path: &str,
    auth_bearer: Option<&str>,
    body_json: &str,
    overrides: &RegOverrides,
    working_route: &mut Option<RouteCandidate>,
) -> Result<String> {
    if let Some(proxy_url) = overrides.reg_proxy.as_deref() {
        let host = overrides.api_host.as_deref().unwrap_or(PRIMARY_WARP_API_HOST);
        return reqwest_api_call(host, method, path, auth_bearer, body_json, Some(proxy_url)).await;
    }

    if let Some(route) = working_route.clone() {
        if let Ok(text) = evasion_api_call(&route, method, path, auth_bearer, body_json).await {
            return Ok(text);
        }
    }

    // Stage 1: Direct fast-path on `api.devices.cloudflare.com` (not ending in cloudflareclient.com)
    let primary_host = overrides.api_host.as_deref().unwrap_or(PRIMARY_WARP_API_HOST);
    let direct_err =
        match reqwest_api_call(primary_host, method, path, auth_bearer, body_json, None).await {
            Ok(text) => return Ok(text),
            Err(e) => e,
        };

    warn!(
        host = primary_host,
        error = %direct_err,
        "Direct WARP registration blocked or timed out; retrying with TLS Record-Split, Fragmentation & Fake-TTL Desync..."
    );

    let routes = build_registration_routes(overrides).await;
    let mut last_err = direct_err;

    for route in routes {
        debug!(
            addr = %route.addr,
            sni = %route.sni,
            host = %route.host,
            desync = route.desync,
            method,
            "Trying anti-DPI registration route"
        );
        match evasion_api_call(&route, method, path, auth_bearer, body_json).await {
            Ok(text) => {
                info!(
                    addr = %route.addr,
                    sni = %route.sni,
                    host = %route.host,
                    desync = route.desync,
                    "Zero-VPN anti-DPI WARP registration succeeded"
                );
                *working_route = Some(route);
                return Ok(text);
            }
            Err(e) => {
                debug!(addr = %route.addr, sni = %route.sni, error = %e, "Registration route failed");
                last_err = e;
            }
        }
    }

    Err(anyhow!(
        "all direct and anti-DPI registration routes failed (last error: {}). Options:\n  1) Pass `--reg-proxy socks5h://127.0.0.1:PORT`\n  2) Pass `--import-identity path/to/identity.toml`",
        last_err
    ))
}

async fn reqwest_api_call(
    api_host: &str,
    method: &str,
    path: &str,
    auth_bearer: Option<&str>,
    body_json: &str,
    proxy_url: Option<&str>,
) -> Result<String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(8));
    if let Some(p) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(p).context("invalid --reg-proxy URL")?);
    }
    let client = builder.build()?;
    let url = format!("https://{}{}", api_host, path);

    let mut req = match method {
        "POST" => client.post(&url),
        "PATCH" => client.patch(&url),
        other => anyhow::bail!("unsupported HTTP method {}", other),
    }
    .header("User-Agent", "okhttp/3.12.1")
    .header("CF-Client-Version", "a-7.21-0721")
    .header("Content-Type", "application/json")
    .body(body_json.to_string());

    if let Some(tok) = auth_bearer {
        req = req.header("Authorization", format!("Bearer {}", tok));
    }

    let resp = req.send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        anyhow::bail!("HTTP {} from WARP API: {}", status, text);
    }
    Ok(text)
}

async fn build_registration_routes(overrides: &RegOverrides) -> Vec<RouteCandidate> {
    let mut routes: Vec<RouteCandidate> = Vec::new();
    let mut seen: HashSet<RouteCandidate> = HashSet::new();
    let mut push_unique = |addr: SocketAddr, sni: &str, host: &str, desync: bool| {
        let rc = RouteCandidate {
            addr,
            sni: sni.to_string(),
            host: host.to_string(),
            desync,
        };
        if seen.insert(rc.clone()) {
            routes.push(rc);
        }
    };

    // Custom override if specified
    if let Some(addr_str) = overrides.api_address.as_deref() {
        let parsed: Option<SocketAddr> = addr_str
            .parse()
            .ok()
            .or_else(|| addr_str.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443)));
        if let Some(addr) = parsed {
            let host = overrides.api_host.as_deref().unwrap_or(PRIMARY_WARP_API_HOST);
            let sni = overrides.api_sni.as_deref().unwrap_or(host);
            push_unique(addr, sni, host, false);
            push_unique(addr, sni, host, true);
        }
    }

    let devices_ips = ["162.159.137.105:443", "162.159.138.105:443"];
    let client_ips = [
        "162.159.143.174:443",
        "172.66.3.170:443",
        "162.159.199.1:443",
        "162.159.198.2:443",
    ];

    // Stage A: Record-split + Fragmented TLS on `api.devices.cloudflare.com` (plain, then Fake-TTL)
    for desync in [false, true] {
        for addr_s in devices_ips {
            if let Ok(addr) = addr_s.parse() {
                push_unique(addr, PRIMARY_WARP_API_HOST, PRIMARY_WARP_API_HOST, desync);
            }
        }
    }

    // Dynamic DNS lookup on `api.devices.cloudflare.com`
    if let Ok(Ok(addrs)) =
        tokio::time::timeout(Duration::from_secs(3), lookup_host("api.devices.cloudflare.com:443"))
            .await
    {
        for sa in addrs {
            push_unique(sa, PRIMARY_WARP_API_HOST, PRIMARY_WARP_API_HOST, false);
            push_unique(sa, PRIMARY_WARP_API_HOST, PRIMARY_WARP_API_HOST, true);
        }
    }

    // Stage B: Record-split + Fragmented TLS + alternate SNI on `api.cloudflareclient.com`
    for desync in [false, true] {
        for addr_s in client_ips {
            if let Ok(addr) = addr_s.parse() {
                push_unique(
                    addr,
                    "consumer-masque.cloudflareclient.com",
                    FALLBACK_WARP_API_HOST,
                    desync,
                );
                push_unique(addr, FALLBACK_WARP_API_HOST, FALLBACK_WARP_API_HOST, desync);
            }
        }
    }

    routes
}

async fn evasion_api_call(
    route: &RouteCandidate,
    method: &str,
    path: &str,
    auth_bearer: Option<&str>,
    body_json: &str,
) -> Result<String> {
    let mut tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(route.addr))
        .await
        .map_err(|_| anyhow!("TCP connect timeout to {}", route.addr))??;
    let _ = tcp.set_nodelay(true);

    if route.desync {
        apply_tcp_desync(&mut tcp, DesyncMode::FakeTtl, 3, "chatgpt.com").await?;
    }

    let frag_cfg = FragmentConfig {
        min_size: 4,
        max_size: 10,
        min_delay_ms: 3,
        max_delay_ms: 9,
        record_split: true,
    };
    let frag_stream = FragmentingStream::new(tcp, frag_cfg);

    let tls_cfg = build_registration_tls_config(TlsProfile::Chrome, None)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(route.sni.clone())?;

    let mut tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(server_name, frag_stream))
        .await
        .map_err(|_| anyhow!("Anti-DPI TLS timeout to {} (SNI {})", route.addr, route.sni))??;

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: okhttp/3.12.1\r\nCF-Client-Version: a-7.21-0721\r\nContent-Type: application/json\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n",
        method,
        path,
        route.host,
        body_json.len()
    );
    if let Some(tok) = auth_bearer {
        req.push_str(&format!("Authorization: Bearer {}\r\n", tok));
    }
    req.push_str("\r\n");
    req.push_str(body_json);

    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut raw))
        .await
        .map_err(|_| anyhow!("HTTP read timeout from {}", route.addr))??;

    parse_http1_json_response(&raw)
}

/// Parse an HTTP/1.1 response supporting both `Content-Length` and `Transfer-Encoding: chunked`.
pub fn parse_http1_json_response(raw: &[u8]) -> Result<String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP/1.1 response (missing header terminator)"))?;
    let hdr_str = std::str::from_utf8(&raw[..sep]).context("non-UTF8 HTTP response headers")?;
    let body_raw = &raw[sep + 4..];

    let status_line = hdr_str
        .lines()
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line"))?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("malformed HTTP status line: {}", status_line))?
        .parse()?;

    let is_chunked = hdr_str.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });

    let body_bytes = if is_chunked {
        decode_http_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };

    let body_text = String::from_utf8(body_bytes).context("non-UTF8 HTTP response body")?;
    if !(200..300).contains(&status_code) {
        anyhow::bail!("HTTP {} from WARP API: {}", status_code, body_text);
    }
    Ok(body_text)
}

fn decode_http_chunked(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;

    while pos < data.len() {
        let rel_end = data[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("malformed chunked size line"))?;
        let size_line = std::str::from_utf8(&data[pos..pos + rel_end])?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid chunked hex size `{}`", hex_part))?;
        pos += rel_end + 2;

        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > data.len() {
            anyhow::bail!("truncated HTTP chunked body");
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len;
        if data.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }

    Ok(out)
}

fn decode_pem_block(pem: &str, expected_label: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {}-----", expected_label);
    let end = format!("-----END {}-----", expected_label);
    let start_idx = pem
        .find(&begin)
        .with_context(|| format!("missing PEM header `{}`", begin))?
        + begin.len();
    let end_idx = pem[start_idx..]
        .find(&end)
        .with_context(|| format!("missing PEM footer `{}`", end))?
        + start_idx;

    let b64: String = pem[start_idx..end_idx]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    BASE64
        .decode(b64.as_bytes())
        .with_context(|| format!("invalid base64 inside {} PEM block", expected_label))
}

fn random_alnum(len: usize) -> String {
    use rand::Rng;
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = OsRng;
    (0..len)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_sec1_and_rustls_roundtrip() {
        let id = Identity::synthetic_for_test().expect("synthetic identity");
        let sec1 = id.sec1_private_key_b64().expect("sec1 export");
        let raw_sec1 = BASE64.decode(sec1).expect("valid base64");
        assert!(!raw_sec1.is_empty());

        let (certs, _key) = id.rustls_client_auth().expect("rustls auth");
        assert_eq!(certs.len(), 1);
    }

    #[test]
    fn http1_chunked_and_plain_responses_parse() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"id\"\r\n9\r\n:\"ok123\"}\r\n0\r\n\r\n";
        let parsed = parse_http1_json_response(chunked).expect("chunked decode");
        assert_eq!(parsed, "{\"id\":\"ok123\"}");

        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let parsed2 = parse_http1_json_response(plain).expect("plain decode");
        assert_eq!(parsed2, "{\"ok\":true}");
    }
}
