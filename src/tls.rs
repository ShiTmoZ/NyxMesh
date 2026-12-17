use crate::cli::TlsProfile;
use crate::identity::Identity;
use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::EchMode;
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Shared bidirectional raw-IP packet tunnel handle produced by HTTP/3, HTTP/2, or WireGuard/AWG.
pub struct ActiveTunnel {
    pub tx_to_tunnel: mpsc::Sender<Vec<u8>>,
    pub rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
    pub transport_label: String,
    pub gateway: std::net::SocketAddr,
    pub sni: String,
    pub rtt_ms: u64,
    pub max_inner_mtu: Option<u16>,
    tasks: Vec<JoinHandle<()>>,
}

impl ActiveTunnel {
    pub fn new(
        tx_to_tunnel: mpsc::Sender<Vec<u8>>,
        rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
        transport_label: String,
        gateway: std::net::SocketAddr,
        sni: String,
        rtt_ms: u64,
        tasks: Vec<JoinHandle<()>>,
    ) -> Self {
        Self {
            tx_to_tunnel,
            rx_from_tunnel,
            transport_label,
            gateway,
            sni,
            rtt_ms,
            max_inner_mtu: None,
            tasks,
        }
    }

    pub fn with_max_inner_mtu(mut self, mtu: Option<u16>) -> Self {
        self.max_inner_mtu = mtu;
        self
    }

    #[allow(clippy::type_complexity)]
    pub fn into_parts(
        self,
    ) -> (
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Vec<u8>>,
        String,
        std::net::SocketAddr,
        String,
        u64,
        Vec<JoinHandle<()>>,
    ) {
        (
            self.tx_to_tunnel,
            self.rx_from_tunnel,
            self.transport_label,
            self.gateway,
            self.sni,
            self.rtt_ms,
            self.tasks,
        )
    }
}

/// Custom certificate verifier permitting arbitrary outer SNI masquerading while
/// cryptographically enforcing Cloudflare MASQUE SPKI public-key pinning and client mTLS.
#[derive(Debug)]
struct PinnedMasqueVerifier {
    pinned_spki_der: Vec<u8>,
    insecure: bool,
    schemes: Vec<SignatureScheme>,
}

#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    ring::default_provider()
}

pub fn provider_for_profile(profile: TlsProfile) -> Arc<CryptoProvider> {
    let mut provider = ring_provider();
    match profile {
        TlsProfile::Default => {}
        TlsProfile::Chrome => {
            provider.cipher_suites = vec![
                ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
                ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ];
            provider.kx_groups = vec![
                ring::kx_group::X25519,
                ring::kx_group::SECP256R1,
                ring::kx_group::SECP384R1,
            ];
        }
        TlsProfile::Firefox => {
            provider.cipher_suites = vec![
                ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
                ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ];
            provider.kx_groups = vec![
                ring::kx_group::X25519,
                ring::kx_group::SECP256R1,
                ring::kx_group::SECP384R1,
            ];
        }
        TlsProfile::Safari => {
            provider.cipher_suites = vec![
                ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
                ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ];
            provider.kx_groups = vec![
                ring::kx_group::X25519,
                ring::kx_group::SECP256R1,
                ring::kx_group::SECP384R1,
            ];
        }
    }
    Arc::new(provider)
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_b = data.get(1)?;
    let (hdr_len, content_len) = if len_b & 0x80 == 0 {
        (2usize, len_b as usize)
    } else {
        let num_bytes = (len_b & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &data[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_bytes, len)
    };
    let end = hdr_len.checked_add(content_len)?;
    let value = data.get(hdr_len..end)?;
    let full_tlv = &data[..end];
    let rest = &data[end..];
    Some((tag, full_tlv, value, rest))
}

/// Extract the full DER-encoded `SubjectPublicKeyInfo` TLV (`SEQUENCE`) from an X.509 certificate.
pub fn extract_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, _, cert_inner, _) = read_der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, _, mut cursor, _) = read_der_tlv(cert_inner)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional explicit [0] version field
    if let Some((t, _, _, rest)) = read_der_tlv(cursor) {
        if t == 0xA0 {
            cursor = rest;
        }
    } else {
        return None;
    }
    // Skip serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, _, rest) = read_der_tlv(cursor)?;
        cursor = rest;
    }
    let (spki_tag, spki_tlv, _, _) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(spki_tlv)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl PinnedMasqueVerifier {
    fn new(pinned_spki_der: Vec<u8>, insecure: bool) -> Self {
        let provider = ring_provider();
        Self {
            pinned_spki_der,
            insecure,
            schemes: provider
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

impl ServerCertVerifier for PinnedMasqueVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if self.insecure {
            return Ok(ServerCertVerified::assertion());
        }
        let spki = extract_spki_der(end_entity.as_ref())
            .ok_or(TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !ct_eq(spki, &self.pinned_spki_der) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Build rustls `ClientConfig` with MASQUE mTLS client cert, SPKI public-key pinning, browser TLS profile, and optional ECH.
pub fn build_masque_tls_config(
    identity: &Identity,
    alpn: &[&[u8]],
    profile: TlsProfile,
    ech_mode: Option<EchMode>,
    insecure: bool,
) -> Result<ClientConfig> {
    let (certs, key) = identity.rustls_client_auth()?;
    let pinned_spki = identity.pinned_masque_spki_der()?;
    let verifier = Arc::new(PinnedMasqueVerifier::new(pinned_spki, insecure));
    let provider = provider_for_profile(profile);

    let mut cfg = if let Some(ech) = ech_mode {
        ClientConfig::builder_with_provider(provider)
            .with_ech(ech)
            .context("failed to configure ECH on MASQUE TLS client")?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(certs, key)
            .context("failed to attach P-256 MASQUE mTLS client certificate")?
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("failed to select TLS protocol versions")?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(certs, key)
            .context("failed to attach P-256 MASQUE mTLS client certificate")?
    };

    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// Build TLS config with full WebPKI root CA and hostname verification for anti-DPI HTTP/1.1 registration.
pub fn build_registration_tls_config(
    profile: TlsProfile,
    ech_mode: Option<EchMode>,
) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let root_arc = Arc::new(roots);
    let provider = provider_for_profile(profile);

    let mut cfg = if let Some(ech) = ech_mode {
        ClientConfig::builder_with_provider(provider)
            .with_ech(ech)
            .context("failed to configure ECH on registration TLS client")?
            .with_root_certificates(root_arc)
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("failed to select TLS protocol versions")?
            .with_root_certificates(root_arc)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Build standard WebPKI-verified TLS config for in-tunnel HTTPS verification.
pub fn build_webpki_tls_config() -> Result<Arc<ClientConfig>> {
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()
        .context("failed to select TLS protocol versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Encode an integer as an RFC 9000 QUIC Variable-Length Integer.
pub fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = (val & 0x3FFF_FFFF_FFFF_FFFF) | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Decode an RFC 9000 QUIC Variable-Length Integer. Returns `(value, bytes_consumed)`.
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let &first = buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

/// Encode an RFC 9297 DATAGRAM capsule (`type=0x00`, `context_id=0x00`) wrapping an IP packet.
#[allow(dead_code)]
pub fn encode_datagram_capsule(ip_packet: &[u8]) -> Vec<u8> {
    let payload_len = 1 + ip_packet.len();
    let mut out = Vec::with_capacity(4 + payload_len);
    encode_varint(0x00, &mut out);
    encode_varint(payload_len as u64, &mut out);
    encode_varint(0x00, &mut out);
    out.extend_from_slice(ip_packet);
    out
}

/// Encode an HTTP/2 Cloudflare MASQUE DATAGRAM capsule (`type=0x00`, raw IP payload with no `context_id` byte).
pub fn encode_h2_datagram_capsule(ip_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + ip_packet.len());
    encode_varint(0x00, &mut out);
    encode_varint(ip_packet.len() as u64, &mut out);
    out.extend_from_slice(ip_packet);
    out
}

/// Attempt to consume one RFC 9297 capsule from `buf`.
pub fn decode_capsule(buf: &[u8]) -> Result<Option<(u64, &[u8], usize)>> {
    let Some((cap_type, t_len)) = decode_varint(buf) else {
        return Ok(None);
    };
    let Some((cap_len, l_len)) = decode_varint(&buf[t_len..]) else {
        return Ok(None);
    };
    let header_len = t_len + l_len;
    let total_len = header_len + cap_len as usize;
    if buf.len() < total_len {
        return Ok(None);
    }
    Ok(Some((cap_type, &buf[header_len..total_len], total_len)))
}

/// Encode QPACK static-table header block for HTTP/3 Extended `CONNECT` (`connect-ip`).
pub fn encode_connect_ip_qpack() -> Vec<u8> {
    let mut block = Vec::with_capacity(96);
    block.push(0x00);
    block.push(0x00);
    block.push(0xCF);
    block.push(0xD7);
    block.push(0xC1);

    push_qpack_literal(&mut block, b":authority", b"cloudflareaccess.com");
    push_qpack_literal(&mut block, b":protocol", b"cf-connect-ip");
    push_qpack_literal(&mut block, b"capsule-protocol", b"?1");
    push_qpack_literal(&mut block, b"user-agent", b"");
    block
}

fn push_qpack_prefix_int(out: &mut Vec<u8>, first_byte_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_byte_mask | (val as u8));
    } else {
        out.push(first_byte_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7F) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn push_qpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    push_qpack_prefix_int(out, 0x20, 3, name.len());
    out.extend_from_slice(name);
    push_qpack_prefix_int(out, 0x00, 7, value.len());
    out.extend_from_slice(value);
}

fn read_qpack_prefix_int(buf: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let &first = buf.first()?;
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (first as usize) & max_prefix;
    let mut idx = 1usize;
    if val < max_prefix {
        return Some((val, idx));
    }
    let mut shift = 0usize;
    loop {
        let &b = buf.get(idx)?;
        idx += 1;
        val += ((b & 0x7F) as usize) << shift;
        if b & 0x80 == 0 {
            return Some((val, idx));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

/// Extract HTTP `:status` code from a QPACK response header block.
pub fn decode_qpack_status(block: &[u8]) -> Option<u16> {
    if block.len() < 2 {
        return None;
    }
    let (_, c1) = read_qpack_prefix_int(block, 8)?;
    let (_, c2) = read_qpack_prefix_int(block.get(c1..)?, 7)?;
    let mut pos = c1 + c2;

    while pos < block.len() {
        let b = block[pos];
        if b & 0x80 != 0 {
            let static_table = (b & 0x40) != 0;
            let (idx, used) = read_qpack_prefix_int(&block[pos..], 6)?;
            pos += used;
            if static_table {
                if let Some(status) = static_status_for_index(idx) {
                    return Some(status);
                }
            }
        } else if b & 0x40 != 0 {
            let static_table = (b & 0x10) != 0;
            let (name_idx, used) = read_qpack_prefix_int(&block[pos..], 4)?;
            pos += used;
            let huff = (*block.get(pos)? & 0x80) != 0;
            let (vlen, vused) = read_qpack_prefix_int(block.get(pos..)?, 7)?;
            pos += vused;
            let val = block.get(pos..pos + vlen)?;
            pos += vlen;
            if static_table && is_static_status_index(name_idx) && !huff {
                if let Ok(code) = std::str::from_utf8(val).ok()?.parse::<u16>() {
                    return Some(code);
                }
            }
        } else if b & 0x20 != 0 {
            let name_huff = (b & 0x08) != 0;
            let (nlen, nused) = read_qpack_prefix_int(&block[pos..], 3)?;
            pos += nused;
            let name = block.get(pos..pos + nlen)?;
            pos += nlen;
            let val_huff = (*block.get(pos)? & 0x80) != 0;
            let (vlen, vused) = read_qpack_prefix_int(block.get(pos..)?, 7)?;
            pos += vused;
            let val = block.get(pos..pos + vlen)?;
            pos += vlen;
            if !name_huff && !val_huff && name == b":status" {
                if let Ok(code) = std::str::from_utf8(val).ok()?.parse::<u16>() {
                    return Some(code);
                }
            }
        } else if b & 0x10 != 0 {
            let (_, used) = read_qpack_prefix_int(&block[pos..], 4)?;
            pos += used;
        } else {
            let (_, used) = read_qpack_prefix_int(&block[pos..], 3)?;
            pos += used;
            let (vlen, vused) = read_qpack_prefix_int(block.get(pos..)?, 7)?;
            pos += vused;
            pos += vlen;
        }
    }
    None
}

fn static_status_for_index(idx: usize) -> Option<u16> {
    match idx {
        24 => Some(103),
        25 => Some(200),
        26 => Some(304),
        27 => Some(404),
        28 => Some(503),
        63 => Some(100),
        64 => Some(204),
        65 => Some(206),
        66 => Some(302),
        67 => Some(400),
        68 => Some(403),
        69 => Some(421),
        70 => Some(425),
        71 => Some(500),
        _ => None,
    }
}

fn is_static_status_index(idx: usize) -> bool {
    matches!(idx, 24..=28 | 63..=71)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_all_widths() {
        for &v in &[0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 9_999_999_999]
        {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (decoded, used) = decode_varint(&buf).expect("decode varint");
            assert_eq!(decoded, v);
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn datagram_capsule_roundtrip_and_partial() {
        let ip = vec![0x45, 0x00, 0x00, 0x20, 0xaa, 0xbb];
        let encoded = encode_datagram_capsule(&ip);
        assert!(decode_capsule(&encoded[..encoded.len() - 1])
            .unwrap()
            .is_none());
        let (cap_type, payload, consumed) = decode_capsule(&encoded).unwrap().unwrap();
        assert_eq!(cap_type, 0x00);
        assert_eq!(consumed, encoded.len());
        let (ctx, ctx_len) = decode_varint(payload).unwrap();
        assert_eq!(ctx, 0);
        assert_eq!(&payload[ctx_len..], ip.as_slice());
    }

    #[test]
    fn h2_datagram_capsule_has_no_context_id() {
        let ip = vec![0x45, 0x00, 0x00, 0x20, 0xaa, 0xbb];
        let encoded = encode_h2_datagram_capsule(&ip);
        let (cap_type, payload, consumed) = decode_capsule(&encoded).unwrap().unwrap();
        assert_eq!(cap_type, 0x00);
        assert_eq!(consumed, encoded.len());
        assert_eq!(payload, ip.as_slice());
    }

    #[test]
    fn qpack_connect_ip_and_status_decode() {
        let req = encode_connect_ip_qpack();
        assert_eq!(&req[0..5], &[0x00, 0x00, 0xCF, 0xD7, 0xC1]);
        assert!(req
            .windows(b"cf-connect-ip".len())
            .any(|w| w == b"cf-connect-ip"));

        assert_eq!(decode_qpack_status(&[0x00, 0x00, 0xD9]), Some(200));
        assert_eq!(decode_qpack_status(&[0x00, 0x00, 0xFF, 0x05]), Some(403));
        let mut lit = vec![0x00, 0x00];
        push_qpack_literal(&mut lit, b":status", b"200");
        assert_eq!(decode_qpack_status(&lit), Some(200));
    }

    #[test]
    fn spki_extraction_and_pinning_accepts_match_and_rejects_mitm() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let id1 = Identity::synthetic_for_test().expect("id1");
        let id2 = Identity::synthetic_for_test().expect("id2");
        let (certs1, _) = id1.rustls_client_auth().expect("auth1");
        let (certs2, _) = id2.rustls_client_auth().expect("auth2");
        let expected_spki = BASE64.decode(&id1.p256_public_spki_b64).expect("spki1");

        let extracted1 = extract_spki_der(certs1[0].as_ref()).expect("extract spki1");
        assert_eq!(extracted1, expected_spki.as_slice());

        let verifier = PinnedMasqueVerifier::new(expected_spki, false);
        let sni = ServerName::try_from("chatgpt.com".to_string()).unwrap();
        assert!(verifier
            .verify_server_cert(&certs1[0], &[], &sni, &[], UnixTime::now())
            .is_ok());
        assert!(verifier
            .verify_server_cert(&certs2[0], &[], &sni, &[], UnixTime::now())
            .is_err());
    }

    #[test]
    fn legacy_placeholder_spki_auto_upgrades_to_real_key() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let mut id = Identity::synthetic_for_test().expect("id");
        id.peer_public_key_b64 = crate::identity::LEGACY_PLACEHOLDER_MASQUE_SPKI_B64.to_string();
        let resolved = id.pinned_masque_spki_der().expect("resolve");
        let real = BASE64
            .decode(crate::identity::DEFAULT_MASQUE_PEER_SPKI_B64)
            .expect("decode real spki");
        assert_eq!(resolved, real);
    }
}
