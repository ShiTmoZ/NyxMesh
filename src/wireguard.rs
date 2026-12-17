use crate::cli::NoiseProfile;
use crate::identity::Identity;
use crate::opener::build_noise_packet;
use crate::tls::ActiveTunnel;
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use blake2::{digest::consts::U16, digest::Mac, Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::{aead::Aead, aead::Payload, ChaCha20Poly1305, KeyInit};
use rand::rngs::OsRng;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tracing::debug;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";

#[derive(Debug, Clone)]
pub struct AwgConfig {
    pub jc: u8,
    pub jmin: usize,
    pub jmax: usize,
    pub s1: usize,
    pub s2: usize,
    pub h1: u32,
    pub h2: u32,
    #[allow(dead_code)]
    pub h3: u32,
    pub h4: u32,
}

impl Default for AwgConfig {
    fn default() -> Self {
        Self {
            jc: 4,
            jmin: 48,
            jmax: 192,
            s1: 0,
            s2: 0,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
        }
    }
}

pub(crate) struct HandshakeKeys {
    ephemeral_secret: X25519Secret,
    chaining_key: [u8; 32],
    hash: [u8; 32],
    sender_index: u32,
}

struct SessionCipher {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    receiver_index: u32,
    send_counter: AtomicU64,
}

/// Connect via userspace WireGuard (optionally with AmneziaWG junk/header obfuscation and WARP `reserved` client_id).
pub async fn connect_wireguard(
    target: SocketAddr,
    identity: &Identity,
    peer_pub_override: Option<&str>,
    awg: &AwgConfig,
    noise: NoiseProfile,
    use_awg: bool,
    timeout: Duration,
) -> Result<ActiveTunnel> {
    let started = Instant::now();

    let priv_b64 = if identity.wg_private_key_b64.is_empty() {
        anyhow::bail!("identity has no wg_private_key_b64; run `nyxmesh register --force`");
    } else {
        identity.wg_private_key_b64.as_str()
    };
    let priv_raw: [u8; 32] = BASE64
        .decode(priv_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid WireGuard private key length"))?;
    let static_secret = X25519Secret::from(priv_raw);

    let peer_pub_b64 = peer_pub_override.unwrap_or(&identity.wg_peer_public_key_b64);
    let peer_raw: [u8; 32] = BASE64
        .decode(peer_pub_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid WireGuard peer public key length"))?;
    let peer_public = X25519Public::from(peer_raw);

    let reserved = decode_client_id_reserved(&identity.client_id_b64);

    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    sock.connect(target).await?;

    // Send AmneziaWG / noise junk opener packets on exact 5-tuple before Initiation
    let junk_count = if use_awg {
        awg.jc.max(1)
    } else {
        match noise {
            NoiseProfile::Off => 0,
            NoiseProfile::Light => 2,
            NoiseProfile::Firewall => 3,
            NoiseProfile::Gfw => 5,
            NoiseProfile::Aggressive => 7,
        }
    };
    for _ in 0..junk_count {
        let len = rand::thread_rng().gen_range(awg.jmin.max(16)..=awg.jmax.max(awg.jmin + 16));
        let mut junk = vec![0u8; len];
        rand::RngCore::fill_bytes(&mut OsRng, &mut junk);
        junk[0] &= 0x3F;
        let _ = sock.send(&junk).await;
        tokio::time::sleep(Duration::from_millis(18)).await;
    }

    let (init_pkt, hs_state) =
        build_handshake_initiation(&static_secret, &peer_public, reserved, awg)?;

    let mut recv_buf = [0u8; 2048];
    let mut session: Option<SessionCipher> = None;

    for attempt in 0..3 {
        sock.send(&init_pkt).await?;
        let wait = (timeout / 3).max(Duration::from_secs(2));
        if let Ok(Ok(n)) = tokio::time::timeout(wait, sock.recv(&mut recv_buf)).await {
            match process_handshake_response(&recv_buf[..n], &static_secret, &hs_state, awg) {
                Ok(sess) => {
                    session = Some(sess);
                    break;
                }
                Err(e) => {
                    debug!(attempt, n, error = %e, "WireGuard response parse error");
                }
            }
        }
        debug!(attempt, target = %target, "Retrying WireGuard handshake initiation");
    }

    let sess = Arc::new(session.ok_or_else(|| {
        anyhow!(
            "WireGuard handshake timed out or rejected by peer {}",
            target
        )
    })?);

    let rtt_ms = started.elapsed().as_millis() as u64;
    let label = if use_awg { "awg" } else { "wg" }.to_string();
    debug!(target = %target, label = %label, rtt_ms, "WireGuard Noise_IK session established");

    let (tx_to_tunnel, mut rx_out) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_in, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(2048);

    // Outbound pump + periodic keepalive + optional mid-flow noise
    let sock_out = sock.clone();
    let sess_out = sess.clone();
    let h4 = awg.h4;
    let out_task = tokio::spawn(async move {
        let mut pkt_idx = 0u64;
        loop {
            tokio::select! {
                maybe_ip = rx_out.recv() => {
                    match maybe_ip {
                        Some(ip_pkt) => {
                            if let Ok(wire) = build_transport_data(&sess_out, &ip_pkt, reserved, h4) {
                                let _ = sock_out.send(&wire).await;
                                pkt_idx += 1;
                                match noise {
                                    NoiseProfile::Gfw if pkt_idx % 24 == 0 => {
                                        let decoy = build_noise_packet();
                                        let _ = sock_out.send(&decoy).await;
                                    }
                                    NoiseProfile::Aggressive if pkt_idx % 10 == 0 => {
                                        let decoy = build_noise_packet();
                                        let _ = sock_out.send(&decoy).await;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(12)) => {
                    if let Ok(ka) = build_transport_data(&sess_out, &[], reserved, h4) {
                        let _ = sock_out.send(&ka).await;
                    }
                }
            }
        }
    });

    // Inbound pump: decrypt WireGuard type 4 data -> strip zero padding -> raw IPv4/IPv6 packet
    let sock_in = sock.clone();
    let sess_in = sess.clone();
    let rekey_lock = Arc::new(Mutex::new(()));
    let in_task = tokio::spawn(async move {
        let _keep = rekey_lock;
        let mut buf = [0u8; 4096];
        while let Ok(n) = sock_in.recv(&mut buf).await {
            if let Some(ip_pkt) = decrypt_transport_data(&sess_in, &buf[..n], h4) {
                if !ip_pkt.is_empty() && tx_in.send(ip_pkt).await.is_err() {
                    break;
                }
            }
        }
    });

    Ok(ActiveTunnel::new(
        tx_to_tunnel,
        rx_from_tunnel,
        label,
        target,
        "wireguard".into(),
        rtt_ms,
        vec![out_task, in_task],
    ))
}

pub fn decode_client_id_reserved(client_id_b64: &str) -> [u8; 3] {
    if let Ok(bytes) = BASE64.decode(client_id_b64.trim().as_bytes()) {
        if bytes.len() >= 3 {
            return [bytes[0], bytes[1], bytes[2]];
        }
    }
    [0, 0, 0]
}

fn b2s_mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(key)
        .expect("BLAKE2s MAC key length <= 32");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn b2s_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac_b2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    let mut kbuf = [0u8; 64];
    if key.len() > 64 {
        let hk = b2s_hash(&[key]);
        kbuf[..32].copy_from_slice(&hk);
    } else {
        kbuf[..key.len()].copy_from_slice(key);
    }
    for i in 0..64 {
        ipad[i] ^= kbuf[i];
        opad[i] ^= kbuf[i];
    }
    let inner = b2s_hash(&[&ipad, data]);
    b2s_hash(&[&opad, &inner])
}

fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    let prk = hmac_b2s(key, input);
    hmac_b2s(&prk, &[0x01])
}

fn kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_b2s(key, input);
    let t1 = hmac_b2s(&prk, &[0x01]);
    let mut in2 = Vec::with_capacity(33);
    in2.extend_from_slice(&t1);
    in2.push(0x02);
    let t2 = hmac_b2s(&prk, &in2);
    (t1, t2)
}

fn kdf3(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_b2s(key, input);
    let t1 = hmac_b2s(&prk, &[0x01]);
    let mut in2 = Vec::with_capacity(33);
    in2.extend_from_slice(&t1);
    in2.push(0x02);
    let t2 = hmac_b2s(&prk, &in2);
    let mut in3 = Vec::with_capacity(33);
    in3.extend_from_slice(&t2);
    in3.push(0x03);
    let t3 = hmac_b2s(&prk, &in3);
    (t1, t2, t3)
}

fn aead_encrypt(key: &[u8; 32], counter: u64, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)?;
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt((&nonce).into(), Payload { msg: pt, aad })
        .map_err(|_| anyhow!("WireGuard AEAD encrypt failed"))
}

fn aead_decrypt(key: &[u8; 32], counter: u64, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)?;
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    cipher
        .decrypt((&nonce).into(), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("WireGuard AEAD decrypt failed"))
}

fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs().wrapping_add(0x4000_0000_0000_000au64);
    let nanos = now.subsec_nanos();
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

pub(crate) fn build_handshake_initiation(
    static_secret: &X25519Secret,
    peer_public: &X25519Public,
    reserved: [u8; 3],
    awg: &AwgConfig,
) -> Result<(Vec<u8>, HandshakeKeys)> {
    let static_public = X25519Public::from(static_secret);

    let mut c = b2s_hash(&[WG_CONSTRUCTION]);
    let mut h = b2s_hash(&[&c, WG_IDENTIFIER]);
    h = b2s_hash(&[&h, peer_public.as_bytes()]);

    let e_secret = X25519Secret::random_from_rng(OsRng);
    let e_public = X25519Public::from(&e_secret);
    c = kdf1(&c, e_public.as_bytes());
    h = b2s_hash(&[&h, e_public.as_bytes()]);

    let es = e_secret.diffie_hellman(peer_public);
    let (new_c, k) = kdf2(&c, es.as_bytes());
    c = new_c;
    let enc_static = aead_encrypt(&k, 0, static_public.as_bytes(), &h)?;
    h = b2s_hash(&[&h, &enc_static]);

    let ss = static_secret.diffie_hellman(peer_public);
    let (new_c, k2) = kdf2(&c, ss.as_bytes());
    c = new_c;
    let tai = tai64n_now();
    let enc_ts = aead_encrypt(&k2, 0, &tai, &h)?;
    h = b2s_hash(&[&h, &enc_ts]);

    let sender_index: u32 = rand::thread_rng().gen();

    let mut body = Vec::with_capacity(awg.s1 + 148);
    if awg.s1 > 0 {
        let mut pad = vec![0u8; awg.s1];
        rand::RngCore::fill_bytes(&mut OsRng, &mut pad);
        body.extend_from_slice(&pad);
    }
    let msg_start = body.len();
    body.extend_from_slice(&awg.h1.to_le_bytes());
    body.extend_from_slice(&sender_index.to_le_bytes());
    body.extend_from_slice(e_public.as_bytes());
    body.extend_from_slice(&enc_static);
    body.extend_from_slice(&enc_ts);

    let mac1_key = b2s_hash(&[WG_LABEL_MAC1, peer_public.as_bytes()]);
    let mac1 = b2s_mac16(&mac1_key, &body[msg_start..]);
    body.extend_from_slice(&mac1);
    body.extend_from_slice(&[0u8; 16]); // mac2 = zeros

    // Embed WARP 3-byte client_id into reserved bytes [1..4] after mac1 (matching wireguard-go/sing-box transport wrapper).
    if awg.h1 == 1 {
        body[msg_start + 1..msg_start + 4].copy_from_slice(&reserved);
    }

    Ok((
        body,
        HandshakeKeys {
            ephemeral_secret: e_secret,
            chaining_key: c,
            hash: h,
            sender_index,
        },
    ))
}

fn process_handshake_response(
    pkt: &[u8],
    static_secret: &X25519Secret,
    hs: &HandshakeKeys,
    awg: &AwgConfig,
) -> Result<SessionCipher> {
    if pkt.len() < awg.s2 + 92 {
        anyhow::bail!("truncated WireGuard handshake response");
    }
    let msg = &pkt[awg.s2..];
    let msg_type = u32::from_le_bytes(msg[0..4].try_into().unwrap());
    let expected_base = awg.h2;
    if msg_type != expected_base && (awg.h2 != 2 || (msg_type & 0xff) != 2) {
        anyhow::bail!("unexpected handshake response type 0x{:08x}", msg_type);
    }

    let sender_idx = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    let receiver_idx = u32::from_le_bytes(msg[8..12].try_into().unwrap());
    if receiver_idx != hs.sender_index {
        anyhow::bail!("handshake response sender index mismatch");
    }

    let e_resp_bytes: [u8; 32] = msg[12..44].try_into().unwrap();
    let e_resp = X25519Public::from(e_resp_bytes);
    let enc_empty = &msg[44..60];

    let mut c = kdf1(&hs.chaining_key, e_resp.as_bytes());
    let mut h = b2s_hash(&[&hs.hash, e_resp.as_bytes()]);

    let ee = hs.ephemeral_secret.diffie_hellman(&e_resp);
    c = kdf1(&c, ee.as_bytes());

    let se = static_secret.diffie_hellman(&e_resp);
    c = kdf1(&c, se.as_bytes());

    let (new_c, tau, k) = kdf3(&c, &[0u8; 32]); // psk = all zeros for standard/WARP
    c = new_c;
    h = b2s_hash(&[&h, &tau]);
    let _empty = aead_decrypt(&k, 0, enc_empty, &h)?;

    let (send_key, recv_key) = kdf2(&c, &[]);
    Ok(SessionCipher {
        send_key,
        recv_key,
        receiver_index: sender_idx,
        send_counter: AtomicU64::new(0),
    })
}

fn build_transport_data(
    sess: &SessionCipher,
    ip_pkt: &[u8],
    reserved: [u8; 3],
    h4: u32,
) -> Result<Vec<u8>> {
    // Pad payload to 16-byte multiple (WireGuard spec §5.4.6)
    let padded_len = if ip_pkt.is_empty() {
        0
    } else {
        (ip_pkt.len() + 15) & !15
    };
    let mut plain = vec![0u8; padded_len];
    plain[..ip_pkt.len()].copy_from_slice(ip_pkt);

    let counter = sess.send_counter.fetch_add(1, Ordering::Relaxed);
    let ct = aead_encrypt(&sess.send_key, counter, &plain, &[])?;

    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(&h4.to_le_bytes());
    if h4 == 4 {
        out[1..4].copy_from_slice(&reserved);
    }
    out.extend_from_slice(&sess.receiver_index.to_le_bytes());
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_transport_data(sess: &SessionCipher, pkt: &[u8], h4: u32) -> Option<Vec<u8>> {
    if pkt.len() < 32 {
        return None;
    }
    let msg_type = u32::from_le_bytes(pkt[0..4].ok_into()?);
    if msg_type != h4 && (h4 != 4 || (msg_type & 0xff) != 4) {
        return None;
    }
    let counter = u64::from_le_bytes(pkt[8..16].ok_into()?);
    let plain = aead_decrypt(&sess.recv_key, counter, &pkt[16..], &[]).ok()?;
    if plain.is_empty() {
        return Some(Vec::new());
    }
    let ver = plain[0] >> 4;
    let actual_len = match ver {
        4 if plain.len() >= 20 => u16::from_be_bytes([plain[2], plain[3]]) as usize,
        6 if plain.len() >= 40 => 40 + (u16::from_be_bytes([plain[4], plain[5]]) as usize),
        _ => return None,
    };
    if actual_len > plain.len() || actual_len == 0 {
        return None;
    }
    Some(plain[..actual_len].to_vec())
}

trait SliceExt<const N: usize> {
    fn ok_into(&self) -> Option<[u8; N]>;
}
impl<const N: usize> SliceExt<N> for [u8] {
    fn ok_into(&self) -> Option<[u8; N]> {
        self.try_into().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_initiation_and_awg_s1_h1_framing() {
        let sk = X25519Secret::random_from_rng(OsRng);
        let peer_sk = X25519Secret::random_from_rng(OsRng);
        let peer_pk = X25519Public::from(&peer_sk);

        let std_cfg = AwgConfig::default();
        let (pkt, _) =
            build_handshake_initiation(&sk, &peer_pk, [0xAA, 0xBB, 0xCC], &std_cfg).unwrap();
        assert_eq!(pkt.len(), 148);
        assert_eq!(pkt[0], 1);
        assert_eq!(&pkt[1..4], &[0xAA, 0xBB, 0xCC]);

        let awg_cfg = AwgConfig {
            s1: 24,
            h1: 0x1122_3344,
            ..Default::default()
        };
        let (awg_pkt, _) =
            build_handshake_initiation(&sk, &peer_pk, [1, 2, 3], &awg_cfg).unwrap();
        assert_eq!(awg_pkt.len(), 148 + 24);
        assert_eq!(&awg_pkt[24..28], &0x1122_3344u32.to_le_bytes());
        assert_ne!(
            b2s_mac16(&[0u8; 32], b"test").as_slice(),
            &hmac_b2s(&[0u8; 32], b"test")[..16]
        );
    }

    #[test]
    fn wireguard_transport_aead_roundtrip() {
        let key = [0x42u8; 32];
        let sess = SessionCipher {
            send_key: key,
            recv_key: key,
            receiver_index: 7,
            send_counter: AtomicU64::new(0),
        };
        // Valid minimal 20-byte IPv4 header
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&20u16.to_be_bytes());
        let wire = build_transport_data(&sess, &ip, [9, 8, 7], 4).unwrap();
        let out = decrypt_transport_data(&sess, &wire, 4).unwrap();
        assert_eq!(out, ip);
    }
}
