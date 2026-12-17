use crate::netstack::TunnelStackHandle;
use anyhow::{anyhow, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tracing::{debug, error, info, trace};

/// Shared slot allowing live seamless gateway failover without closing proxy listeners.
pub type SharedStack = Arc<RwLock<TunnelStackHandle>>;

/// Run local SOCKS5 and HTTP CONNECT proxy listeners forwarding traffic through `stack`.
pub async fn serve_proxies(
    socks_addr: SocketAddr,
    http_addr: SocketAddr,
    stack: SharedStack,
) -> Result<()> {
    let socks_listener = TcpListener::bind(socks_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener on {}", socks_addr))?;
    let http_listener = TcpListener::bind(http_addr)
        .await
        .with_context(|| format!("failed to bind HTTP proxy listener on {}", http_addr))?;

    info!("SOCKS5 proxy listening on socks5h://{}", socks_addr);
    info!("HTTP proxy listening on http://{}", http_addr);

    let stack_socks = stack.clone();
    let socks_task = tokio::spawn(async move {
        loop {
            match socks_listener.accept().await {
                Ok((client, peer)) => {
                    let st = stack_socks.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_socks5(client, st).await {
                            trace!(peer = %peer, error = %e, "SOCKS5 session ended");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "SOCKS5 accept error");
                    break;
                }
            }
        }
    });

    let stack_http = stack.clone();
    let http_task = tokio::spawn(async move {
        loop {
            match http_listener.accept().await {
                Ok((client, peer)) => {
                    let st = stack_http.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_http_proxy(client, st).await {
                            trace!(peer = %peer, error = %e, "HTTP proxy session ended");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "HTTP proxy accept error");
                    break;
                }
            }
        }
    });

    let _ = tokio::join!(socks_task, http_task);
    Ok(())
}

async fn resolve_target(stack: &SharedStack, host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let handle = { stack.read().await.clone() };
    let ips = handle.resolve_dns(host).await?;
    let ip = *ips
        .first()
        .ok_or_else(|| anyhow!("DNS resolved 0 records for {}", host))?;
    Ok(SocketAddr::new(ip, port))
}

async fn handle_socks5(mut client: TcpStream, stack: SharedStack) -> Result<()> {
    let _ = client.set_nodelay(true);

    // 1. Version / method negotiation
    let mut ver_n = [0u8; 2];
    client.read_exact(&mut ver_n).await?;
    if ver_n[0] != 0x05 {
        anyhow::bail!("unsupported SOCKS version {}", ver_n[0]);
    }
    let mut methods = vec![0u8; ver_n[1] as usize];
    client.read_exact(&mut methods).await?;
    // Respond: No Authentication Required (0x00)
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request header: VER, CMD, RSV, ATYP
    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        anyhow::bail!("unsupported SOCKS5 command {}", hdr[1]);
    }

    let host = match hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            IpAddr::V4(Ipv4Addr::from(ip)).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            client.read_exact(&mut dom).await?;
            String::from_utf8(dom)?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            IpAddr::V6(Ipv6Addr::from(ip)).to_string()
        }
        other => anyhow::bail!("unsupported SOCKS5 ATYP {}", other),
    };

    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let remote = match resolve_target(&stack, &host, port).await {
        Ok(addr) => addr,
        Err(e) => {
            let _ = client
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    let handle = { stack.read().await.clone() };
    let mut upstream = match handle.connect_tcp(remote).await {
        Ok(s) => s,
        Err(e) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    debug!(host = %host, port, remote = %remote, "SOCKS5 tunnel opened");
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, 64 * 1024, 64 * 1024).await;
    Ok(())
}

async fn handle_http_proxy(client: TcpStream, stack: SharedStack) -> Result<()> {
    let _ = client.set_nodelay(true);
    let mut reader = BufReader::new(client);

    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        anyhow::bail!("malformed HTTP proxy request line");
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line).await?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if !line.to_ascii_lowercase().starts_with("proxy-connection:") {
            headers.push(line);
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(target, 443)?;
        let remote = resolve_target(&stack, &host, port).await?;
        let handle = { stack.read().await.clone() };
        let mut upstream = handle.connect_tcp(remote).await?;

        let mut raw_client = reader.into_inner();
        raw_client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional_with_sizes(&mut raw_client, &mut upstream, 64 * 1024, 64 * 1024).await;
        return Ok(());
    }

    // Plain HTTP forward proxy (e.g. GET http://example.com/path HTTP/1.1)
    let stripped = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(target);
    let (authority, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let (host, port) = parse_host_port(authority, 80)?;
    let remote = resolve_target(&stack, &host, port).await?;
    let handle = { stack.read().await.clone() };
    let mut upstream = handle.connect_tcp(remote).await?;

    let mut forward = format!("{} {} {}\r\n", method, path, version);
    for h in headers {
        forward.push_str(&h);
    }
    forward.push_str("\r\n");
    upstream.write_all(forward.as_bytes()).await?;

    let mut raw_client = reader.into_inner();
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut raw_client, &mut upstream, 64 * 1024, 64 * 1024).await;
    Ok(())
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            if let Some(port_str) = tail.strip_prefix(':') {
                return Ok((ip.to_string(), port_str.parse()?));
            }
            return Ok((ip.to_string(), default_port));
        }
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok((host.to_string(), port));
        }
    }
    Ok((authority.to_string(), default_port))
}
