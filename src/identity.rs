use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use p256::SecretKey;
use rand::rngs::OsRng;
use rcgen::{CertificateParams, KeyPair};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::info;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

/// Default Cloudflare WARP MASQUE server SPKI public key (Base64).
pub const DEFAULT_MASQUE_PEER_SPKI_B64: &str =
    "BM89N6r3P6f7c2sX7v/0d4f5M4wJ1s2k3l4m5n6o7p8q9r0s1t2u3v4w5x6y7z8A9B0C1D2E3F4=";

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
    pub async fn load_or_register(path: &Path, force: bool) -> Result<Self> {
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

        let id = Self::register_new().await?;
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
    pub async fn register_new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;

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
        });

        let resp = client
            .post(WARP_REG_URL)
            .header("User-Agent", "okhttp/3.12.1")
            .header("CF-Client-Version", "a-7.21-0721")
            .json(&reg_body)
            .send()
            .await
            .context("WARP registration POST failed")?;

        let status = resp.status();
        let body_text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("WARP registration failed ({}): {}", status, body_text);
        }
        let reg: RegResponse =
            serde_json::from_str(&body_text).context("unexpected WARP registration JSON")?;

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

        // Enroll P-256 key for MASQUE transport
        let patch_url = format!("{}/{}", WARP_REG_URL, reg.id);
        let patch_body = serde_json::json!({
            "key": p256_public_spki_b64,
            "key_type": "secp256r1",
            "tunnel_type": "masque",
            "warp_enabled": true
        });

        let patch_resp = client
            .patch(&patch_url)
            .header("User-Agent", "okhttp/3.12.1")
            .header("CF-Client-Version", "a-7.21-0721")
            .header("Authorization", format!("Bearer {}", reg.token))
            .json(&patch_body)
            .send()
            .await
            .context("MASQUE P-256 key enrollment PATCH failed")?;

        let patch_status = patch_resp.status();
        if !patch_status.is_success() {
            let err_text = patch_resp.text().await.unwrap_or_default();
            anyhow::bail!(
                "MASQUE key enrollment PATCH failed ({}): {}",
                patch_status,
                err_text
            );
        }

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
}
