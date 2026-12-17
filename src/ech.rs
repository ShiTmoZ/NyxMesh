use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{aead::Aead as _, aead::Payload as ChaPayload, ChaCha20Poly1305, KeyInit};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use rustls::client::{EchConfig, EchGreaseConfig, EchMode};
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use rustls::Error as TlsError;
use rustls_pki_types::EchConfigListBytes;
use sha2::Sha256;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

type HmacSha256 = Hmac<Sha256>;

const KEM_SUITE_ID: &[u8] = b"KEM\x00\x20";

/// Pure-Rust RFC 9180 HPKE implementation: `DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` + `AES-128-GCM`.
pub static HPKE_X25519_SHA256_AES128GCM: &dyn Hpke = &PureRustHpke {
    aead: AeadKind::Aes128Gcm,
};

/// Pure-Rust RFC 9180 HPKE implementation: `DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` + `ChaCha20Poly1305`.
pub static HPKE_X25519_SHA256_CHACHA20: &dyn Hpke = &PureRustHpke {
    aead: AeadKind::ChaCha20Poly1305,
};

pub static ALL_HPKE_SUITES: &[&dyn Hpke] = &[
    HPKE_X25519_SHA256_AES128GCM,
    HPKE_X25519_SHA256_CHACHA20,
];

#[derive(Debug, Clone, Copy)]
enum AeadKind {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl AeadKind {
    fn aead_id(self) -> HpkeAead {
        match self {
            AeadKind::Aes128Gcm => HpkeAead::AES_128_GCM,
            AeadKind::ChaCha20Poly1305 => HpkeAead::CHACHA20_POLY_1305,
        }
    }

    fn key_len(self) -> usize {
        match self {
            AeadKind::Aes128Gcm => 16,
            AeadKind::ChaCha20Poly1305 => 32,
        }
    }

    fn hpke_suite_id(self) -> [u8; 10] {
        let mut id = [0u8; 10];
        id[0..4].copy_from_slice(b"HPKE");
        id[4..6].copy_from_slice(&0x0020u16.to_be_bytes());
        id[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        let aead_u16 = u16::from(self.aead_id());
        id[8..10].copy_from_slice(&aead_u16.to_be_bytes());
        id
    }
}

#[derive(Debug)]
struct PureRustHpke {
    aead: AeadKind,
}

impl PureRustHpke {
    fn setup_context(&self, shared_secret: &[u8], info: &[u8]) -> (Vec<u8>, [u8; 12]) {
        let suite_id = self.aead.hpke_suite_id();
        let psk_id_hash = labeled_extract(&suite_id, &[], b"psk_id_hash", &[]);
        let info_hash = labeled_extract(&suite_id, &[], b"info_hash", info);

        let mut ks_context = Vec::with_capacity(65);
        ks_context.push(0x00); // mode_base
        ks_context.extend_from_slice(&psk_id_hash);
        ks_context.extend_from_slice(&info_hash);

        let secret = labeled_extract(&suite_id, shared_secret, b"secret", &[]);
        let key = labeled_expand(&suite_id, &secret, b"key", &ks_context, self.aead.key_len());
        let nonce_vec = labeled_expand(&suite_id, &secret, b"base_nonce", &ks_context, 12);
        let mut base_nonce = [0u8; 12];
        base_nonce.copy_from_slice(&nonce_vec[..12]);
        (key, base_nonce)
    }
}

impl Hpke for PureRustHpke {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> std::result::Result<(EncapsulatedSecret, Vec<u8>), TlsError> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        let ct = sealer.seal(aad, plaintext)?;
        Ok((enc, ct))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> std::result::Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), TlsError> {
        let pk_r_bytes: [u8; 32] = pub_key
            .0
            .as_slice()
            .try_into()
            .map_err(|_| TlsError::General("invalid X25519 HPKE public key length".into()))?;
        let pk_r = X25519Public::from(pk_r_bytes);

        let sk_e = X25519Secret::random_from_rng(OsRng);
        let pk_e = X25519Public::from(&sk_e);
        let dh = sk_e.diffie_hellman(&pk_r);

        let mut kem_ctx = [0u8; 64];
        kem_ctx[0..32].copy_from_slice(pk_e.as_bytes());
        kem_ctx[32..64].copy_from_slice(pk_r.as_bytes());

        let eae_prk = labeled_extract(KEM_SUITE_ID, &[], b"eae_prk", dh.as_bytes());
        let shared_secret =
            labeled_expand(KEM_SUITE_ID, &eae_prk, b"shared_secret", &kem_ctx, 32);

        let (key, base_nonce) = self.setup_context(&shared_secret, info);
        Ok((
            EncapsulatedSecret(pk_e.as_bytes().to_vec()),
            Box::new(PureHpkeCipher {
                aead: self.aead,
                key,
                base_nonce,
                seq: 0,
            }),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> std::result::Result<Vec<u8>, TlsError> {
        let mut opener = self.setup_opener(enc, info, secret_key)?;
        opener.open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> std::result::Result<Box<dyn HpkeOpener + 'static>, TlsError> {
        let pk_e_bytes: [u8; 32] = enc
            .0
            .as_slice()
            .try_into()
            .map_err(|_| TlsError::General("invalid encapsulated X25519 key length".into()))?;
        let sk_r_bytes: [u8; 32] = secret_key
            .secret_bytes()
            .try_into()
            .map_err(|_| TlsError::General("invalid X25519 HPKE private key length".into()))?;

        let pk_e = X25519Public::from(pk_e_bytes);
        let sk_r = X25519Secret::from(sk_r_bytes);
        let pk_r = X25519Public::from(&sk_r);
        let dh = sk_r.diffie_hellman(&pk_e);

        let mut kem_ctx = [0u8; 64];
        kem_ctx[0..32].copy_from_slice(pk_e.as_bytes());
        kem_ctx[32..64].copy_from_slice(pk_r.as_bytes());

        let eae_prk = labeled_extract(KEM_SUITE_ID, &[], b"eae_prk", dh.as_bytes());
        let shared_secret =
            labeled_expand(KEM_SUITE_ID, &eae_prk, b"shared_secret", &kem_ctx, 32);

        let (key, base_nonce) = self.setup_context(&shared_secret, info);
        Ok(Box::new(PureHpkeCipher {
            aead: self.aead,
            key,
            base_nonce,
            seq: 0,
        }))
    }

    fn generate_key_pair(&self) -> std::result::Result<(HpkePublicKey, HpkePrivateKey), TlsError> {
        let sk = X25519Secret::random_from_rng(OsRng);
        let pk = X25519Public::from(&sk);
        Ok((
            HpkePublicKey(pk.as_bytes().to_vec()),
            HpkePrivateKey::from(sk.to_bytes().to_vec()),
        ))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: self.aead.aead_id(),
            },
        }
    }
}

#[derive(Debug)]
struct PureHpkeCipher {
    aead: AeadKind,
    key: Vec<u8>,
    base_nonce: [u8; 12],
    seq: u64,
}

impl PureHpkeCipher {
    fn next_nonce(&mut self) -> std::result::Result<[u8; 12], TlsError> {
        let mut nonce = self.base_nonce;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| TlsError::General("HPKE sequence overflow".into()))?;
        Ok(nonce)
    }
}

impl HpkeSealer for PureHpkeCipher {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> std::result::Result<Vec<u8>, TlsError> {
        let nonce_bytes = self.next_nonce()?;
        match self.aead {
            AeadKind::Aes128Gcm => {
                let unbound = UnboundKey::new(&AES_128_GCM, &self.key)
                    .map_err(|_| TlsError::General("AES-128-GCM key init failed".into()))?;
                let less_safe = LessSafeKey::new(unbound);
                let mut buf = plaintext.to_vec();
                less_safe
                    .seal_in_place_append_tag(
                        Nonce::assume_unique_for_key(nonce_bytes),
                        Aad::from(aad),
                        &mut buf,
                    )
                    .map_err(|_| TlsError::General("AES-128-GCM seal failed".into()))?;
                Ok(buf)
            }
            AeadKind::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| TlsError::General("ChaCha20 key init failed".into()))?;
                cipher
                    .encrypt(
                        (&nonce_bytes).into(),
                        ChaPayload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| TlsError::General("ChaCha20Poly1305 seal failed".into()))
            }
        }
    }
}

impl HpkeOpener for PureHpkeCipher {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> std::result::Result<Vec<u8>, TlsError> {
        let nonce_bytes = self.next_nonce()?;
        match self.aead {
            AeadKind::Aes128Gcm => {
                let unbound = UnboundKey::new(&AES_128_GCM, &self.key)
                    .map_err(|_| TlsError::General("AES-128-GCM key init failed".into()))?;
                let less_safe = LessSafeKey::new(unbound);
                let mut buf = ciphertext.to_vec();
                let pt = less_safe
                    .open_in_place(
                        Nonce::assume_unique_for_key(nonce_bytes),
                        Aad::from(aad),
                        &mut buf,
                    )
                    .map_err(|_| TlsError::General("AES-128-GCM open failed".into()))?;
                Ok(pt.to_vec())
            }
            AeadKind::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| TlsError::General("ChaCha20 key init failed".into()))?;
                cipher
                    .decrypt(
                        (&nonce_bytes).into(),
                        ChaPayload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| TlsError::General("ChaCha20Poly1305 open failed".into()))
            }
        }
    }
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let real_salt = if salt.is_empty() { &[0u8; 32] } else { salt };
    let mut mac = <HmacSha256 as Mac>::new_from_slice(real_salt).expect("hmac key size");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

fn hkdf_expand(prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("hmac key size");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        out.extend_from_slice(&block);
        prev = block.to_vec();
        counter += 1;
    }
    out.truncate(out_len);
    out
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled_ikm = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    hkdf_extract(salt, &labeled_ikm)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut labeled_info = Vec::with_capacity(9 + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&(len as u16).to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    hkdf_expand(prk, &labeled_info, len)
}

/// Resolve ECH configuration mode from CLI arguments:
/// - `ech = Some("auto")`: query DNS TYPE 65 (`HTTPS`) on `ech_domain` using `ech_dns` (`udp://1.1.1.1` or `https://...`)
/// - `ech = Some("<base64>")`: decode explicit ECHConfigList bytes
/// - `ech_grease = true`: send standards-compliant GREASE ECH extension
pub async fn resolve_ech_mode(
    ech: Option<&str>,
    ech_domain: &str,
    ech_dns: &str,
    ech_grease: bool,
) -> Result<Option<EchMode>> {
    match ech {
        Some(val) if val.eq_ignore_ascii_case("off") || val.is_empty() => {}
        Some(val) if val.eq_ignore_ascii_case("auto") => {
            match fetch_ech_config_list(ech_domain, ech_dns).await {
                Ok(raw_list) => {
                    let cfg = EchConfig::new(EchConfigListBytes::from(raw_list), ALL_HPKE_SUITES)
                        .context("server ECHConfigList has no compatible HPKE suite")?;
                    info!(domain = ech_domain, dns = ech_dns, "Resolved live ECHConfigList");
                    return Ok(Some(EchMode::from(cfg)));
                }
                Err(e) => {
                    warn!(domain = ech_domain, error = %e, "ECH auto lookup failed; falling back to ECH GREASE");
                    return Ok(Some(build_grease_ech()?));
                }
            }
        }
        Some(b64) => {
            let raw_list = BASE64
                .decode(b64.trim().as_bytes())
                .context("invalid Base64 ECHConfigList passed to --ech")?;
            let cfg = EchConfig::new(EchConfigListBytes::from(raw_list), ALL_HPKE_SUITES)
                .context("provided Base64 ECHConfigList has no compatible HPKE suite")?;
            info!("Loaded explicit ECHConfigList from --ech");
            return Ok(Some(EchMode::from(cfg)));
        }
        None => {}
    }

    if ech_grease {
        return Ok(Some(build_grease_ech()?));
    }
    Ok(None)
}

pub fn build_grease_ech() -> Result<EchMode> {
    let (pk, _) = HPKE_X25519_SHA256_AES128GCM
        .generate_key_pair()
        .map_err(|e| anyhow!("ECH GREASE keygen failed: {:?}", e))?;
    Ok(EchMode::Grease(EchGreaseConfig::new(
        HPKE_X25519_SHA256_AES128GCM,
        pk,
    )))
}

async fn fetch_ech_config_list(domain: &str, dns_spec: &str) -> Result<Vec<u8>> {
    let query = crate::netstack::build_dns_query(domain, 65)?; // TYPE 65 = HTTPS RR

    if dns_spec.starts_with("https://") {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()?;
        let resp = client
            .post(dns_spec)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(query)
            .send()
            .await?;
        let wire = resp.bytes().await?;
        return parse_https_rr_ech(&wire);
    }

    let addr_part = dns_spec.strip_prefix("udp://").unwrap_or(dns_spec);
    let target: SocketAddr = if addr_part.contains(':') {
        addr_part.parse()?
    } else {
        SocketAddr::new(addr_part.parse::<IpAddr>()?, 53)
    };

    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.send_to(&query, target).await?;
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut buf))
        .await
        .map_err(|_| anyhow!("UDP DNS HTTPS query timeout to {}", target))??;
    parse_https_rr_ech(&buf[..n])
}

/// Extract SvcParam key 5 (`ech`) ECHConfigList from a DNS wire response containing TYPE 65 (`HTTPS`) RRs.
pub fn parse_https_rr_ech(pkt: &[u8]) -> Result<Vec<u8>> {
    if pkt.len() < 12 {
        anyhow::bail!("truncated DNS packet");
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        pos = skip_name(pkt, pos)?;
        pos += 4;
        if pos > pkt.len() {
            anyhow::bail!("truncated DNS question");
        }
    }

    for _ in 0..ancount {
        pos = skip_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        let rdata = &pkt[pos..pos + rdlen];
        pos += rdlen;

        if rtype == 65 && rdata.len() >= 3 {
            // SvcPriority (2 bytes) + TargetName (DNS wire name) + SvcParams...
            let mut rp = 2usize;
            rp = skip_name(rdata, rp)?;
            while rp + 4 <= rdata.len() {
                let key = u16::from_be_bytes([rdata[rp], rdata[rp + 1]]);
                let val_len = u16::from_be_bytes([rdata[rp + 2], rdata[rp + 3]]) as usize;
                rp += 4;
                if rp + val_len > rdata.len() {
                    break;
                }
                if key == 5 && !rdata[rp..rp + val_len].is_empty() {
                    debug!(bytes = val_len, "Extracted ECH SvcParam (key=5) from HTTPS RR");
                    return Ok(rdata[rp..rp + val_len].to_vec());
                }
                rp += val_len;
            }
        }
    }

    anyhow::bail!("no HTTPS (TYPE 65) record with ECH SvcParam found in DNS reply")
}

fn skip_name(pkt: &[u8], mut pos: usize) -> Result<usize> {
    let mut steps = 0usize;
    loop {
        if pos >= pkt.len() {
            anyhow::bail!("DNS name out of bounds");
        }
        let b = pkt[pos];
        if b & 0xC0 == 0xC0 {
            if pos + 1 >= pkt.len() {
                anyhow::bail!("truncated DNS pointer");
            }
            return Ok(pos + 2);
        } else if b == 0 {
            return Ok(pos + 1);
        } else {
            pos += 1 + (b as usize);
            steps += 1;
            if steps > 64 {
                anyhow::bail!("DNS name loop");
            }
        }
    }
}

/// Pure-Rust RFC 9180 HPKE implementation using `sha2::Sha256`.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_aes_and_chacha_seal_open_roundtrip() {
        for &suite in ALL_HPKE_SUITES {
            let (pk, sk) = suite.generate_key_pair().expect("keygen");
            let info = b"tls ech\0dummy-config";
            let aad = b"client-hello-aad";
            let msg = b"secret-inner-sni-payload";
            let (enc, ct) = suite.seal(info, aad, msg, &pk).expect("seal");
            let pt = suite.open(&enc, info, aad, &ct, &sk).expect("open");
            assert_eq!(pt.as_slice(), msg);
        }
    }

    #[test]
    fn https_rr_ech_svcparam_extracts_cleanly() {
        let q = crate::netstack::build_dns_query("cloudflare-ech.com", 65).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&[0xab, 0xcd, 0x81, 0x80]);
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        resp.extend_from_slice(&q[12..]);

        // Answer: pointer 0xC00C, TYPE 65, CLASS 1, TTL 300
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 65, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C]);
        let ech_sample = b"\x00\x08\xfe\x0d\x00\x04test";
        // RDATA: priority=1 (2B), target="." (1B: 0x00), SvcParam key=5 (2B), len (2B), ech_sample
        let mut rdata = vec![0x00, 0x01, 0x00];
        rdata.extend_from_slice(&5u16.to_be_bytes());
        rdata.extend_from_slice(&(ech_sample.len() as u16).to_be_bytes());
        rdata.extend_from_slice(ech_sample);

        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);

        let extracted = parse_https_rr_ech(&resp).expect("extract ech");
        assert_eq!(extracted.as_slice(), ech_sample);
    }
}
