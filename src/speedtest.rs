use crate::netstack::TunnelStackHandle;
use crate::tls::build_webpki_tls_config;
use anyhow::{anyhow, Context, Result};
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone)]
pub struct TraceInfo {
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub warp: String,
}

#[derive(Debug, Clone)]
pub struct UploadReport {
    pub http_status: u16,
    pub bytes_sent: usize,
    pub elapsed_secs: f64,
    pub mbps: f64,
}

/// Fetch Cloudflare `/cdn-cgi/trace` over HTTPS through `TunnelStackHandle` to confirm end-to-end WARP exit.
pub async fn fetch_trace(stack: &TunnelStackHandle, timeout: Duration) -> Result<TraceInfo> {
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let tcp = tokio::time::timeout(timeout, stack.connect_tcp(target))
        .await
        .map_err(|_| anyhow!("trace TCP connect timeout"))??;
    run_https_trace(tcp, "1.1.1.1", timeout).await
}

/// Fetch `/cdn-cgi/trace` over HTTPS via an already-running local SOCKS5 proxy.
pub async fn fetch_trace_via_socks5(socks_addr: SocketAddr, timeout: Duration) -> Result<TraceInfo> {
    let tcp = socks5_connect(socks_addr, "www.cloudflare.com", 443, timeout).await?;
    run_https_trace(tcp, "www.cloudflare.com", timeout).await
}

async fn run_https_trace<S>(stream: S, host: &str, timeout: Duration) -> Result<TraceInfo>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_cfg = build_webpki_tls_config()?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(host.to_string())?;
    let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("trace TLS handshake timeout with {}", host))?
        .with_context(|| format!("trace TLS handshake failed with {}", host))?;

    let req = format!(
        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: nyxmesh/1.0\r\n\r\n",
        host
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut resp_bytes = Vec::with_capacity(2048);
    let mut buf = [0u8; 1024];
    let read_fut = async {
        loop {
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            resp_bytes.extend_from_slice(&buf[..n]);
            if resp_bytes.len() > 16_384 {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    let _ = tokio::time::timeout(timeout, read_fut).await;

    let text = String::from_utf8_lossy(&resp_bytes);
    parse_trace_body(&text)
}

fn parse_trace_body(text: &str) -> Result<TraceInfo> {
    let body = text.split("\r\n\r\n").nth(1).unwrap_or(text);
    let mut kv = HashMap::new();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let ip = kv
        .get("ip")
        .cloned()
        .ok_or_else(|| anyhow!("missing `ip=` in /cdn-cgi/trace response"))?;
    Ok(TraceInfo {
        ip,
        loc: kv.get("loc").cloned().unwrap_or_else(|| "-".into()),
        colo: kv.get("colo").cloned().unwrap_or_else(|| "-".into()),
        warp: kv.get("warp").cloned().unwrap_or_else(|| "off".into()),
    })
}

/// Run an upload throughput test over HTTPS (`https://speed.cloudflare.com/__up`) via `TunnelStackHandle`.
pub async fn run_upload_test(
    stack: &TunnelStackHandle,
    total_bytes: usize,
    timeout: Duration,
) -> Result<UploadReport> {
    let ips = tokio::time::timeout(Duration::from_secs(6), stack.resolve_dns("speed.cloudflare.com"))
        .await
        .map_err(|_| anyhow!("DNS timeout resolving speed.cloudflare.com"))??;
    let target_ip = *ips
        .first()
        .ok_or_else(|| anyhow!("no IP returned for speed.cloudflare.com"))?;

    let tcp = tokio::time::timeout(Duration::from_secs(10), stack.connect_tcp(SocketAddr::new(target_ip, 443)))
        .await
        .map_err(|_| anyhow!("TCP connect timeout to speed.cloudflare.com"))??;

    run_https_upload(tcp, total_bytes, timeout).await
}

/// Run an upload throughput test via an already-running local SOCKS5 proxy.
pub async fn run_upload_test_via_socks5(
    socks_addr: SocketAddr,
    total_bytes: usize,
    timeout: Duration,
) -> Result<UploadReport> {
    let tcp = socks5_connect(socks_addr, "speed.cloudflare.com", 443, Duration::from_secs(10)).await?;
    run_https_upload(tcp, total_bytes, timeout).await
}

async fn run_https_upload<S>(stream: S, total_bytes: usize, timeout: Duration) -> Result<UploadReport>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_cfg = build_webpki_tls_config()?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from("speed.cloudflare.com".to_string())?;

    let started = Instant::now();
    let mut tls = tokio::time::timeout(Duration::from_secs(12), connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("TLS handshake timeout with speed.cloudflare.com"))?
        .context("TLS handshake failed with speed.cloudflare.com")?;

    let hdr = format!(
        "POST /__up HTTP/1.1\r\nHost: speed.cloudflare.com\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: nyxmesh/1.0\r\n\r\n",
        total_bytes
    );

    let upload_fut = async {
        tls.write_all(hdr.as_bytes()).await?;
        let chunk = vec![0x5Au8; 32 * 1024];
        let mut remaining = total_bytes;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            tls.write_all(&chunk[..n]).await?;
            remaining -= n;
        }
        tls.flush().await?;

        let mut resp_buf = [0u8; 1024];
        let mut raw = Vec::new();
        loop {
            let n = tls.read(&mut resp_buf).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&resp_buf[..n]);
            if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() >= 2048 {
                break;
            }
        }
        let status = parse_http_status(&raw)?;
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let mbps = (total_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);
        Ok::<UploadReport, anyhow::Error>(UploadReport {
            http_status: status,
            bytes_sent: total_bytes,
            elapsed_secs: elapsed,
            mbps,
        })
    };

    tokio::time::timeout(timeout, upload_fut)
        .await
        .map_err(|_| anyhow!("upload test timed out after {:?}", timeout))?
}

fn parse_http_status(raw: &[u8]) -> Result<u16> {
    let text = String::from_utf8_lossy(raw);
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| anyhow!("empty HTTP response"))?;
    let code_str = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("malformed HTTP status line: {}", first_line))?;
    let code: u16 = code_str.parse()?;
    Ok(code)
}

/// Minimal SOCKS5 TCP client helper for `nyxmesh speedtest --socks ...`.
async fn socks5_connect(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    let mut s = tokio::time::timeout(timeout, TcpStream::connect(proxy))
        .await
        .map_err(|_| anyhow!("SOCKS5 proxy {} unreachable", proxy))?
        .with_context(|| format!("failed to connect to SOCKS5 proxy {}", proxy))?;

    // Greeting: VER=5, NMETHODS=1, NOAUTH=0
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet_resp = [0u8; 2];
    s.read_exact(&mut greet_resp).await?;
    if greet_resp != [0x05, 0x00] {
        anyhow::bail!("unexpected SOCKS5 greeting reply {:?}", greet_resp);
    }

    // CONNECT request with domain name (ATYP=0x03)
    let host_bytes = host.as_bytes();
    if host_bytes.len() > 255 {
        anyhow::bail!("hostname too long for SOCKS5");
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    tokio::time::timeout(timeout, s.read_exact(&mut hdr))
        .await
        .map_err(|_| anyhow!("SOCKS5 connect timeout"))??;
    if hdr[1] != 0x00 {
        anyhow::bail!("SOCKS5 CONNECT failed with reply code 0x{:02x}", hdr[1]);
    }
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            s.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).await?;
        }
        other => anyhow::bail!("unknown SOCKS5 ATYP 0x{:02x}", other),
    }

    Ok(s)
}
