use crate::cli::DesyncMode;
use anyhow::Result;
use rand::rngs::OsRng;
use rand::RngCore;
use socket2::SockRef;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::{debug, trace, warn};

/// Construct a standards-valid synthetic TLS ClientHello containing `fake_sni`
/// for TTL-limited DPI desynchronization.
pub fn build_decoy_client_hello(fake_sni: &str) -> Vec<u8> {
    let sni_bytes = fake_sni.as_bytes();

    // SNI extension (0x0000): list_len(2) + type(1=0x00) + name_len(2) + name
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_data_len = 2 + sni_entry_len;

    // supported_versions extension (0x002b): list_len(1=2) + TLS1.3 (0x0304)
    let sv_ext_len = 4 + 3;
    let sni_ext_total_len = 4 + sni_ext_data_len;
    let extensions_len = sni_ext_total_len + sv_ext_len;

    let mut ch_body = Vec::with_capacity(96 + extensions_len);
    // Legacy version TLS 1.2
    ch_body.extend_from_slice(&[0x03, 0x03]);
    // 32 random bytes
    let mut rnd = [0u8; 32];
    OsRng.fill_bytes(&mut rnd);
    ch_body.extend_from_slice(&rnd);
    // Session ID len = 0
    ch_body.push(0x00);
    // Cipher suites (4 bytes -> 2 suites)
    ch_body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
    // Compression methods (1 null)
    ch_body.extend_from_slice(&[0x01, 0x00]);
    // Extensions length
    ch_body.extend_from_slice(&(extensions_len as u16).to_be_bytes());
    // Extension: server_name (0x0000)
    ch_body.extend_from_slice(&[0x00, 0x00]);
    ch_body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    ch_body.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    ch_body.push(0x00);
    ch_body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(sni_bytes);
    // Extension: supported_versions (0x002b) -> TLS 1.3
    ch_body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let hs_len = ch_body.len();
    let record_len = 4 + hs_len;

    let mut pkt = Vec::with_capacity(5 + record_len);
    // TLS Handshake record (0x16, TLS 1.0 legacy record version 0x0301)
    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
    pkt.extend_from_slice(&(record_len as u16).to_be_bytes());
    // Handshake Type: ClientHello (0x01) + 3-byte length
    pkt.push(0x01);
    pkt.push(((hs_len >> 16) & 0xff) as u8);
    pkt.push(((hs_len >> 8) & 0xff) as u8);
    pkt.push((hs_len & 0xff) as u8);
    pkt.extend_from_slice(&ch_body);
    pkt
}

/// Apply pre-TLS TCP desynchronization (Fake-TTL / Zero-Copy / Split-SNI) to `tcp` before handing it to TLS.
pub async fn apply_tcp_desync(
    tcp: &mut TcpStream,
    mode: DesyncMode,
    fake_ttl: u32,
    fake_sni: &str,
) -> Result<()> {
    match mode {
        DesyncMode::Off | DesyncMode::SplitSni => return Ok(()),
        DesyncMode::FakeTtl | DesyncMode::ZeroCopy => {
            if matches!(mode, DesyncMode::ZeroCopy) {
                trace!("Desync zero-copy requested; applying platform-compatible Fake-TTL + split priming");
            }
            let is_v6 = tcp.peer_addr().map(|a| a.is_ipv6()).unwrap_or(false);
            let prev_ttl = {
                let sock = SockRef::from(&*tcp);
                let prev = if is_v6 {
                    sock.unicast_hops_v6().unwrap_or(64)
                } else {
                    sock.ttl().unwrap_or(64)
                };
                let set_res = if is_v6 {
                    sock.set_unicast_hops_v6(fake_ttl.max(1))
                } else {
                    sock.set_ttl(fake_ttl.max(1))
                };
                if let Err(e) = set_res {
                    warn!(error = %e, "Failed to lower socket TTL for Fake-TTL desync");
                    return Ok(());
                }
                prev
            };

            let decoy = build_decoy_client_hello(fake_sni);
            let write_res = tcp.write_all(&decoy).await;
            let _ = tcp.flush().await;

            // Restore normal TTL immediately so the real ClientHello reaches the destination
            let restore_res = {
                let sock = SockRef::from(&*tcp);
                if is_v6 {
                    sock.set_unicast_hops_v6(prev_ttl.max(32))
                } else {
                    sock.set_ttl(prev_ttl.max(32))
                }
            };
            if let Err(e) = restore_res {
                warn!(error = %e, "Failed to restore socket TTL after Fake-TTL decoy");
            }
            if let Err(e) = write_res {
                debug!(error = %e, "Fake-TTL decoy write error");
            } else {
                debug!(fake_ttl, fake_sni, bytes = decoy.len(), "Sent TTL-limited decoy ClientHello");
            }

            tokio::time::sleep(Duration::from_millis(12)).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_client_hello_is_valid_tls_record_containing_fake_sni() {
        let pkt = build_decoy_client_hello("chatgpt.com");
        assert_eq!(&pkt[0..3], &[0x16, 0x03, 0x01]);
        let rec_len = u16::from_be_bytes([pkt[3], pkt[4]]) as usize;
        assert_eq!(rec_len + 5, pkt.len());
        assert_eq!(pkt[5], 0x01); // ClientHello
        assert!(pkt.windows(b"chatgpt.com".len()).any(|w| w == b"chatgpt.com"));
    }
}
