use crate::cli::{DesyncMode, TlsProfile};
use crate::desync::apply_tcp_desync;
use crate::fragment::{FragmentConfig, FragmentingStream};
use crate::identity::Identity;
use crate::tls::{build_masque_tls_config, decode_capsule, ActiveTunnel};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use rustls::client::EchMode;
use rustls_pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tracing::{debug, trace};

/// Establish a MASQUE CONNECT-IP tunnel over HTTP/2 (TCP/TLS) with optional TCP desync,
/// TLS record-layer splitting, ClientHello fragmentation, TLS profile, and ECH.
#[allow(clippy::too_many_arguments)]
pub async fn connect_h2(
    target: SocketAddr,
    sni: &str,
    fragment: Option<FragmentConfig>,
    desync: DesyncMode,
    fake_ttl: u32,
    fake_sni: &str,
    tls_profile: TlsProfile,
    ech_mode: Option<EchMode>,
    identity: &Identity,
    insecure: bool,
    timeout: Duration,
) -> Result<ActiveTunnel> {
    let started = Instant::now();

    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(target))
        .await
        .map_err(|_| anyhow!("TCP connect timeout after {:?} to {}", timeout, target))?
        .with_context(|| format!("TCP connect failed to {}", target))?;
    let _ = tcp.set_nodelay(true);

    if desync != DesyncMode::Off {
        apply_tcp_desync(&mut tcp, desync, fake_ttl, fake_sni).await?;
    }

    let effective_frag = match (fragment, desync) {
        (Some(cfg), _) => Some(cfg),
        (None, DesyncMode::SplitSni) => Some(FragmentConfig {
            min_size: 4,
            max_size: 10,
            min_delay_ms: 2,
            max_delay_ms: 8,
            record_split: true,
        }),
        _ => None,
    };

    let tls_cfg = Arc::new(build_masque_tls_config(
        identity,
        &[b"h2"],
        tls_profile,
        ech_mode,
        insecure,
    )?);
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(sni.to_string())
        .with_context(|| format!("invalid SNI hostname `{}`", sni))?;

    let mode_tag = if !matches!(desync, DesyncMode::Off) {
        "h2+desync"
    } else if effective_frag.map(|f| f.record_split).unwrap_or(false) {
        "h2+rec-frag"
    } else if effective_frag.is_some() {
        "h2+fragment"
    } else {
        "h2+plain"
    };

    if let Some(frag_cfg) = effective_frag {
        let frag_stream = FragmentingStream::new(tcp, frag_cfg);
        finish_h2_handshake(
            frag_stream,
            connector,
            server_name,
            target,
            sni,
            mode_tag,
            timeout,
            started,
        )
        .await
    } else {
        finish_h2_handshake(
            tcp,
            connector,
            server_name,
            target,
            sni,
            mode_tag,
            timeout,
            started,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_h2_handshake<S>(
    stream: S,
    connector: TlsConnector,
    server_name: ServerName<'static>,
    target: SocketAddr,
    sni: &str,
    mode_tag: &str,
    timeout: Duration,
    started: Instant,
) -> Result<ActiveTunnel>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("TLS handshake timeout to {} (SNI {})", target, sni))?
        .with_context(|| format!("TLS handshake failed with {} (SNI {})", target, sni))?;

    let (client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(16 * 1024 * 1024)
        .initial_connection_window_size(32 * 1024 * 1024)
        .max_frame_size(64 * 1024)
        .handshake::<_, Bytes>(tls_stream)
        .await
        .with_context(|| format!("HTTP/2 handshake failed with {}", target))?;

    let conn_task = tokio::spawn(async move {
        if let Err(e) = h2_conn.await {
            trace!(error = %e, "H2 connection driver ended");
        }
    });

    let mut client = tokio::time::timeout(timeout, client.ready())
        .await
        .map_err(|_| anyhow!("H2 client ready timeout"))??;

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri("cloudflareaccess.com:443")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
        .context("failed to build CONNECT-IP request")?;

    let (resp_fut, mut send_stream) = client
        .send_request(req, false)
        .context("failed to send H2 CONNECT-IP request")?;

    let response = tokio::time::timeout(timeout, resp_fut)
        .await
        .map_err(|_| anyhow!("H2 CONNECT-IP response timeout from {}", target))?
        .context("H2 CONNECT-IP response error")?;

    if response.status() != StatusCode::OK {
        conn_task.abort();
        anyhow::bail!(
            "MASQUE H2 CONNECT-IP rejected by {} (SNI {}) with status {}",
            target,
            sni,
            response.status()
        );
    }

    let rtt_ms = started.elapsed().as_millis() as u64;
    debug!(target = %target, sni, mode_tag, rtt_ms, "MASQUE HTTP/2 CONNECT-IP 200 OK");

    let mut recv_body = response.into_body();
    let (tx_to_tunnel, mut rx_out) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_in, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(2048);

    let out_task = tokio::spawn(async move {
        let _keep_client = client;
        while let Some(pkt) = rx_out.recv().await {
            let capsule = crate::tls::encode_h2_datagram_capsule(&pkt);
            send_stream.reserve_capacity(capsule.len());
            if let Err(e) = send_stream.send_data(Bytes::from(capsule), false) {
                trace!(error = %e, "H2 send_data stopped");
                break;
            }
        }
    });

    let in_task = tokio::spawn(async move {
        let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
        while let Some(chunk_res) = recv_body.data().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(e) => {
                    trace!(error = %e, "H2 recv body error");
                    break;
                }
            };
            let _ = recv_body.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);

            let mut consumed_total = 0usize;
            loop {
                match decode_capsule(&buf[consumed_total..]) {
                    Ok(Some((cap_type, payload, used))) => {
                        if cap_type == 0x00 && !payload.is_empty() {
                            let ver = payload[0] >> 4;
                            let ip_pkt = if ver == 4 || ver == 6 {
                                payload
                            } else if payload.len() > 1
                                && payload[0] == 0
                                && ((payload[1] >> 4) == 4 || (payload[1] >> 4) == 6)
                            {
                                &payload[1..]
                            } else {
                                &[]
                            };
                            if !ip_pkt.is_empty() && tx_in.send(ip_pkt.to_vec()).await.is_err() {
                                return;
                            }
                        }
                        consumed_total += used;
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            if consumed_total > 0 {
                buf.drain(..consumed_total);
            }
            if buf.len() > 512 * 1024 {
                buf.clear();
            }
        }
    });

    Ok(ActiveTunnel::new(
        tx_to_tunnel,
        rx_from_tunnel,
        mode_tag.to_string(),
        target,
        sni.to_string(),
        rtt_ms,
        vec![conn_task, out_task, in_task],
    ))
}
