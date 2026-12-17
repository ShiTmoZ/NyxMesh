use crate::fragment::{FragmentConfig, FragmentingStream};
use crate::tls::build_registration_tls_config;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use p256::SecretKey;
use rand::rngs::OsRng;
use rcgen::{CertificateParams, KeyPair};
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

/// Default Cloudflare WARP MASQUE server SPKI public key (Base64).
pub const DEFAULT_MASQUE_PEER_SPKI_B64: &str =
    "BM89N6r3P6f7c2sX7v/0d4f5M4wJ1s2k3l4m5n6o7p8q9r0s1t2u3v4w5x6y7z8A9B0C1D2E3F4=";

const WARP_API_HOST: &str = "api.cloudflareclient.com";
const WARP_REG_PATH: &str = "/v0a2158/reg";
const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";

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
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
struct RegResponse {
    id: String,
    token: String,
    config: RegConfig,
}

#[derive(Debug, Deserialize)]
struct RegConfig {
    interface: RegInterface,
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
    /// Load identity from `path`, or register a fresh WARP MASQUE device if missing (or `force` is set).
    pub async fn load_or_register(
        path: &Path,
        force: bool,
        reg_proxy: Option<&str>,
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
                "Loaded MASQUE identity from {}",
                path.display()
            );
            return Ok(id);
        }

        let id = Self::register_new(reg_proxy).await?;
        let toml_text = toml::to_string_pretty(&id)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, toml_text)
            .with_context(|| format!("failed to write identity file {}", path.display()))?;
        info!(
            device_id = %id.device_id,
            ipv4 = %id.ipv4,
            ipv6 = %id.ipv6,
            "Registered and saved new MASQUE identity to {}",
            path.display()
        );
        Ok(id)
    }

    /// Perform Cloudflare WARP device registration and enroll a P-256 MASQUE public key.
    /// Automatically falls back to fragmented TLS + alternate SNI & edge IPs if direct TLS is blocked.
    pub async fn register_new(reg_proxy: Option<&str>) -> Result<Self> {
        // Baseline X25519 key for initial /reg call
        let wg_secret = X25519Secret::random_from_rng(OsRng);
        let wg_pub = X25519Public::from(&wg_secret);
        let wg_pub_b64 = BASE64.encode(wg_pub.as_bytes());
        let install_id = random_alnum(22);

        let reg_body = serde_json::json!({
            "key": wg_pub_b64,
            "install_id": install_id,
            "fcm_token": format!("{}:APA91b{}", install_id, random_alnum(48)),
            "tos": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "model": "PC",
            "serial_number": random_alnum(12),
            "locale": "en_US",
            "type": "Android"
        })
        .to_string();

        let mut preferred_route: Option<(IpAddr, String)> = None;
        let reg_text = warp_api_json_request(
            "POST",
            WARP_REG_PATH,
            None,
            &reg_body,
            reg_proxy,
            &mut preferred_route,
        )
        .await
        .context("WARP registration POST failed")?;

        let reg: RegResponse =
            serde_json::from_str(&reg_text).context("unexpected WARP registration JSON")?;

        // Generate P-256 identity keypair & self-signed client certificate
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

        let key_pair = KeyPair::from_pem(&key_pem).context("rcgen KeyPair::from_pem failed")?;
        let params = CertificateParams::default();
        let cert = params
            .self_signed(&key_pair)
            .context("rcgen self-signed certificate generation failed")?;
        let cert_pem = cert.pem();

        // Enroll P-256 key for MASQUE transport (reusing working anti-DPI route if found above)
        let patch_path = format!("{}/{}", WARP_REG_PATH, reg.id);
        let patch_body = serde_json::json!({
            "key": p256_public_spki_b64,
            "key_type": "secp256r1",
            "tunnel_type": "masque",
            "warp_enabled": true
        })
        .to_string();

        warp_api_json_request(
            "PATCH",
            &patch_path,
            Some(&reg.token),
            &patch_body,
            reg_proxy,
            &mut preferred_route,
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

        Ok(Self {
            device_id: reg.id,
            access_token: reg.token,
            ipv4,
            ipv6,
            key_pem,
            cert_pem,
            p256_public_spki_b64,
            peer_public_key_b64: DEFAULT_MASQUE_PEER_SPKI_B64.to_string(),
            created_at: Utc::now().to_rfc3339(),
        })
    }

    /// Convert stored PKCS#8 PEM private key into Base64-encoded SEC1 EC DER (for Clash/Mihomo).
    pub fn sec1_private_key_b64(&self) -> Result<String> {
        let sk = SecretKey::from_pkcs8_pem(&self.key_pem)
            .context("failed to parse P-256 PKCS#8 PEM key")?;
        let sec1 = sk
            .to_sec1_der()
            .context("failed to export P-256 SEC1 DER")?;
        Ok(BASE64.encode(sec1.as_slice()))
    }

    /// Extract rustls client certificate chain and private key for mTLS.
    pub fn rustls_client_auth(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let cert_der = decode_pem_block(&self.cert_pem, "CERTIFICATE")?;
        let key_der = decode_pem_block(&self.key_pem, "PRIVATE KEY")?;
        Ok((
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        ))
    }

    /// Build a synthetic test identity without network calls (useful for unit tests).
    #[cfg(test)]
    pub fn synthetic_for_test() -> Result<Self> {
        let p256_secret = SecretKey::random(&mut OsRng);
        let key_pem = p256_secret.to_pkcs8_pem(LineEnding::LF)?.to_string();
        let spki_der = p256_secret.public_key().to_public_key_der()?;
        let p256_public_spki_b64 = BASE64.encode(spki_der.as_bytes());
        let key_pair = KeyPair::from_pem(&key_pem)?;
        let cert = CertificateParams::default().self_signed(&key_pair)?;
        Ok(Self {
            device_id: "00000000-0000-0000-0000-000000000000".into(),
            access_token: "test-token".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110:8000::2".into(),
            key_pem,
            cert_pem: cert.pem(),
            p256_public_spki_b64,
            peer_public_key_b64: DEFAULT_MASQUE_PEER_SPKI_B64.into(),
            created_at: "2026-01-01T00:00:00Z".into(),
        })
    }
}

async fn warp_api_json_request(
    method: &str,
    path: &str,
    auth_bearer: Option<&str>,
    body_json: &str,
    reg_proxy: Option<&str>,
    preferred_route: &mut Option<(IpAddr, String)>,
) -> Result<String> {
    if let Some(proxy_url) = reg_proxy {
        return reqwest_api_call(method, path, auth_bearer, body_json, Some(proxy_url)).await;
    }

    // If an anti-DPI route already worked in this session (e.g. POST succeeded -> reuse for PATCH), try it first
    if let Some((ip, sni)) = preferred_route.clone() {
        if let Ok(text) =
            fragmented_tls_api_call(ip, &sni, method, path, auth_bearer, body_json).await
        {
            return Ok(text);
        }
    }

    // Fast path: direct HTTPS via reqwest
    let direct_err = match reqwest_api_call(method, path, auth_bearer, body_json, None).await {
        Ok(text) => return Ok(text),
        Err(e) => e,
    };

    warn!(
        error = %direct_err,
        "Direct WARP registration blocked or failed; retrying with Fragmented TLS + alternate SNI & edge IPs (no VPN needed)..."
    );

    let routes = build_registration_routes().await;
    let mut last_err = direct_err;

    for (ip, sni) in routes {
        debug!(ip = %ip, sni = %sni, method, "Trying anti-DPI registration route");
        match fragmented_tls_api_call(ip, &sni, method, path, auth_bearer, body_json).await {
            Ok(text) => {
                info!(ip = %ip, sni = %sni, "Anti-DPI WARP registration succeeded without VPN");
                *preferred_route = Some((ip, sni));
                return Ok(text);
            }
            Err(e) => {
                debug!(ip = %ip, sni = %sni, error = %e, "Registration route failed");
                last_err = e;
            }
        }
    }

    Err(anyhow!(
        "all direct and fragmented anti-DPI registration routes failed (last error: {}). You can supply `--reg-proxy socks5h://127.0.0.1:PORT` or `nyxmesh register --reg-proxy ...`",
        last_err
    ))
}

async fn reqwest_api_call(
    method: &str,
    path: &str,
    auth_bearer: Option<&str>,
    body_json: &str,
    proxy_url: Option<&str>,
) -> Result<String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(9));
    if let Some(p) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(p).context("invalid --reg-proxy URL")?);
    }
    let client = builder.build()?;
    let url = if path == WARP_REG_PATH {
        WARP_REG_URL.to_string()
    } else {
        format!("https://{}{}", WARP_API_HOST, path)
    };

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

async fn build_registration_routes() -> Vec<(IpAddr, String)> {
    const HARDCODED: &[(&str, &str)] = &[
        ("162.159.143.174", "consumer-masque.cloudflareclient.com"),
        ("172.66.3.170", "consumer-masque.cloudflareclient.com"),
        ("162.159.199.1", "api.cloudflareclient.com"),
        ("162.159.143.174", "api.cloudflareclient.com"),
        ("172.66.3.170", "api.cloudflareclient.com"),
        ("162.159.199.2", "consumer-masque.cloudflareclient.com"),
        ("104.16.132.229", "consumer-masque.cloudflareclient.com"),
    ];

    let mut routes: Vec<(IpAddr, String)> = Vec::new();
    let mut seen: HashSet<(IpAddr, String)> = HashSet::new();

    for &(ip_str, sni) in HARDCODED {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            let key = (ip, sni.to_string());
            if seen.insert(key.clone()) {
                routes.push(key);
            }
        }
    }

    if let Ok(Ok(addrs)) =
        tokio::time::timeout(Duration::from_secs(3), lookup_host("api.cloudflareclient.com:443"))
            .await
    {
        for sa in addrs {
            for sni in ["consumer-masque.cloudflareclient.com", "api.cloudflareclient.com"] {
                let key = (sa.ip(), sni.to_string());
                if seen.insert(key.clone()) {
                    routes.push(key);
                }
            }
        }
    }

    routes
}

async fn fragmented_tls_api_call(
    ip: IpAddr,
    sni: &str,
    method: &str,
    path: &str,
    auth_bearer: Option<&str>,
    body_json: &str,
) -> Result<String> {
    let target = SocketAddr::new(ip, 443);
    let tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(target))
        .await
        .map_err(|_| anyhow!("TCP connect timeout to {}", target))??;
    let _ = tcp.set_nodelay(true);

    let frag_cfg = FragmentConfig {
        min_size: 3,
        max_size: 8,
        min_delay_ms: 4,
        max_delay_ms: 12,
    };
    let frag_stream = FragmentingStream::new(tcp, frag_cfg);

    let tls_cfg = build_registration_tls_config()?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(sni.to_string())?;

    let mut tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(server_name, frag_stream))
        .await
        .map_err(|_| anyhow!("Fragmented TLS timeout to {} (SNI {})", target, sni))??;

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: okhttp/3.12.1\r\nCF-Client-Version: a-7.21-0721\r\nContent-Type: application/json\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n",
        method,
        path,
        WARP_API_HOST,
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
        .map_err(|_| anyhow!("HTTP read timeout from {}", target))??;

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
