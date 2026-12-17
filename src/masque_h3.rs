use crate::cli::{NoiseProfile, OpenerKind, TlsProfile};
use crate::identity::Identity;
use crate::opener;
use crate::quic_socket::ObfuscatedUdpSocket;
use crate::tls::{
    build_masque_tls_config, decode_qpack_status, decode_varint, encode_connect_ip_qpack,
    encode_varint, ActiveTunnel,
};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use quinn::Runtime;
use rustls::client::EchMode;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

const H3_STREAM_CONTROL: u64 = 0x00;
const H3_STREAM_QPACK_ENCODER: u64 = 0x02;
const H3_STREAM_QPACK_DECODER: u64 = 0x03;

const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;

const H3_SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_SETTING_H3_DATAGRAM: u64 = 0x33;
const H3_SETTING_H3_DATAGRAM_00: u64 = 0x0276;
const H3_SETTING_ENABLE_DATAGRAMS_DRAFT: u64 = 0x00ff_d277;

/// Establish a MASQUE CONNECT-IP tunnel over HTTP/3 (QUIC/UDP) with opener, padding/noise socket, TLS profile & optional ECH.
#[allow(clippy::too_many_arguments)]
pub async fn connect_h3(
    target: SocketAddr,
    sni: &str,
    opener_mode: OpenerKind,
    noise_profile: NoiseProfile,
    quic_split_initial: bool,
    tls_profile: TlsProfile,
    ech_mode: Option<EchMode>,
    identity: &Identity,
    insecure: bool,
    _mtu: u16,
    timeout: Duration,
) -> Result<ActiveTunnel> {
    let started = Instant::now();

    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let udp_sock = UdpSocket::bind(bind_addr)
        .with_context(|| format!("failed to bind UDP socket for H3 -> {}", target))?;

    // Send pre-handshake opener on the exact bound socket (same 5-tuple as QUIC)
    opener::send_opener(&udp_sock, target, opener_mode).await?;

    let tls_cfg = build_masque_tls_config(identity, &[b"h3"], tls_profile, ech_mode, insecure)?;
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .context("failed to wrap rustls config for QUIC")?;

    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .expect("valid idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.initial_mtu(1200);
    if quic_split_initial {
        transport.mtu_discovery_config(None);
    }
    client_cfg.transport_config(Arc::new(transport));

    let runtime = Arc::new(quinn::TokioRuntime);
    let wrapped_sock = runtime
        .wrap_udp_socket(udp_sock)
        .context("failed to wrap UDP socket for QUIC")?;
    let obfs_sock = Arc::new(ObfuscatedUdpSocket::new(wrapped_sock, noise_profile));

    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        obfs_sock,
        runtime,
    )
    .context("failed to initialize obfuscated QUIC endpoint")?;

    let connecting = endpoint
        .connect_with(client_cfg, target, sni)
        .with_context(|| format!("QUIC connect_with failed for {} (SNI {})", target, sni))?;

    let conn = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| anyhow!("QUIC handshake timeout after {:?} to {}", timeout, target))?
        .with_context(|| format!("QUIC handshake error with {} (SNI {})", target, sni))?;

    if conn.max_datagram_size().is_none() {
        warn!(target = %target, "peer did not advertise max_datagram_frame_size; datagram sends may fail");
    }

    let mut ctrl_stream = tokio::time::timeout(timeout, conn.open_uni())
        .await
        .map_err(|_| anyhow!("open_uni control stream timeout"))??;
    let ctrl_payload = build_h3_control_settings();
    ctrl_stream.write_all(&ctrl_payload).await?;

    let mut qpack_enc = conn.open_uni().await?;
    let mut enc_hdr = Vec::new();
    encode_varint(H3_STREAM_QPACK_ENCODER, &mut enc_hdr);
    qpack_enc.write_all(&enc_hdr).await?;

    let mut qpack_dec = conn.open_uni().await?;
    let mut dec_hdr = Vec::new();
    encode_varint(H3_STREAM_QPACK_DECODER, &mut dec_hdr);
    qpack_dec.write_all(&dec_hdr).await?;

    let (mut req_send, mut req_recv) = tokio::time::timeout(timeout, conn.open_bi())
        .await
        .map_err(|_| anyhow!("open_bi connect-ip stream timeout"))??;

    let stream_id = u64::from(req_send.id());
    let quarter_stream_id = stream_id / 4;

    let qpack_block = encode_connect_ip_qpack();
    let mut frame = Vec::with_capacity(8 + qpack_block.len());
    encode_varint(H3_FRAME_HEADERS, &mut frame);
    encode_varint(qpack_block.len() as u64, &mut frame);
    frame.extend_from_slice(&qpack_block);
    req_send.write_all(&frame).await?;

    let status = tokio::time::timeout(timeout, read_h3_response_status(&mut req_recv))
        .await
        .map_err(|_| anyhow!("connect-ip response timeout from {}", target))??;

    if status != 200 {
        anyhow::bail!(
            "MASQUE connect-ip rejected by {} (SNI {}) with HTTP status {}",
            target,
            sni,
            status
        );
    }

    let rtt_ms = started.elapsed().as_millis() as u64;
    debug!(
        target = %target,
        sni,
        opener = %opener_mode,
        split_initial = quic_split_initial,
        rtt_ms,
        quarter_stream_id,
        "MASQUE HTTP/3 CONNECT-IP 200 OK"
    );

    let eff_inner_mtu = conn
        .max_datagram_size()
        .map(|m| m.saturating_sub(4).clamp(1100, 1400) as u16);

    let (tx_to_tunnel, mut rx_out) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_in, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(2048);

    let conn_out = conn.clone();
    let out_task = tokio::spawn(async move {
        let mut prefix = Vec::with_capacity(4);
        encode_varint(quarter_stream_id, &mut prefix);
        encode_varint(0x00, &mut prefix);

        while let Some(pkt) = rx_out.recv().await {
            let mut dgram = Vec::with_capacity(prefix.len() + pkt.len());
            dgram.extend_from_slice(&prefix);
            dgram.extend_from_slice(&pkt);
            match conn_out.send_datagram(Bytes::from(dgram)) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::TooLarge) => {
                    trace!("H3 datagram exceeded max_datagram_size; skipping packet");
                    continue;
                }
                Err(e) => {
                    trace!(error = %e, "H3 send_datagram stopped");
                    break;
                }
            }
        }
    });

    let conn_in = conn.clone();
    let in_task = tokio::spawn(async move {
        loop {
            match conn_in.read_datagram().await {
                Ok(dgram) => {
                    let Some((qsid, l1)) = decode_varint(&dgram) else {
                        continue;
                    };
                    if qsid != quarter_stream_id {
                        continue;
                    }
                    let Some((ctx_id, l2)) = decode_varint(&dgram[l1..]) else {
                        continue;
                    };
                    if ctx_id != 0 {
                        continue;
                    }
                    let ip_slice = &dgram[l1 + l2..];
                    if !ip_slice.is_empty() && tx_in.send(ip_slice.to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    trace!(error = %e, "H3 read_datagram closed");
                    break;
                }
            }
        }
    });

    let keepalive_task = tokio::spawn(async move {
        let _endpoint = endpoint;
        let _ctrl = ctrl_stream;
        let _qenc = qpack_enc;
        let _qdec = qpack_dec;
        let _send = req_send;
        let mut buf = [0u8; 2048];
        while let Ok(Some(n)) = req_recv.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });

    Ok(ActiveTunnel::new(
        tx_to_tunnel,
        rx_from_tunnel,
        format!("h3+{}", opener_mode),
        target,
        sni.to_string(),
        rtt_ms,
        vec![out_task, in_task, keepalive_task],
    )
    .with_max_inner_mtu(eff_inner_mtu))
}

fn build_h3_control_settings() -> Vec<u8> {
    let mut settings = Vec::with_capacity(24);
    encode_varint(H3_SETTING_ENABLE_CONNECT_PROTOCOL, &mut settings);
    encode_varint(1, &mut settings);
    encode_varint(H3_SETTING_H3_DATAGRAM, &mut settings);
    encode_varint(1, &mut settings);
    encode_varint(H3_SETTING_H3_DATAGRAM_00, &mut settings);
    encode_varint(1, &mut settings);
    encode_varint(H3_SETTING_ENABLE_DATAGRAMS_DRAFT, &mut settings);
    encode_varint(1, &mut settings);

    let mut out = Vec::with_capacity(8 + settings.len());
    encode_varint(H3_STREAM_CONTROL, &mut out);
    encode_varint(H3_FRAME_SETTINGS, &mut out);
    encode_varint(settings.len() as u64, &mut out);
    out.extend_from_slice(&settings);
    out
}

async fn read_h3_response_status(recv: &mut quinn::RecvStream) -> Result<u16> {
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 512];

    loop {
        let n = recv
            .read(&mut tmp)
            .await?
            .ok_or_else(|| anyhow!("H3 CONNECT-IP stream closed before response headers"))?;
        buf.extend_from_slice(&tmp[..n]);

        let mut offset = 0usize;
        while let Some((frame_type, t_len)) = decode_varint(&buf[offset..]) {
            let Some((frame_len, l_len)) = decode_varint(&buf[offset + t_len..]) else {
                break;
            };
            let hdr_len = t_len + l_len;
            let end = offset + hdr_len + frame_len as usize;
            if buf.len() < end {
                break;
            }
            let payload = &buf[offset + hdr_len..end];
            if frame_type == H3_FRAME_HEADERS {
                let status = decode_qpack_status(payload)
                    .ok_or_else(|| anyhow!("failed to decode :status from H3 HEADERS frame"))?;
                return Ok(status);
            }
            offset = end;
        }
        if offset > 0 {
            buf.drain(..offset);
        }
        if buf.len() > 16_384 {
            anyhow::bail!("unexpectedly large non-HEADERS H3 response preamble");
        }
    }
}
