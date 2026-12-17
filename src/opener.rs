use crate::cli::OpenerKind;
use anyhow::Result;
use rand::rngs::OsRng;
use rand::RngCore;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;
use tracing::trace;

/// RFC 5389 STUN Magic Cookie (`0x2112A442`).
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Build a 20-byte RFC 5389 STUN Binding Request packet.
pub fn build_stun_binding_request() -> [u8; 20] {
    let mut pkt = [0u8; 20];
    // Message Type: Binding Request (0x0001)
    pkt[0] = 0x00;
    pkt[1] = 0x01;
    // Message Length: 0 (0x0000)
    pkt[2] = 0x00;
    pkt[3] = 0x00;
    // Magic Cookie
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    // 12-byte random Transaction ID
    OsRng.fill_bytes(&mut pkt[8..20]);
    pkt
}

/// Build a 1200-byte synthetic RFC 9369 QUIC v2 Initial-shaped packet (`0x6b3343cf`).
pub fn build_quic_v2_initial() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    // Long header, fixed bit = 1, QUIC v2 Initial packet type = 0b01 -> 0xD0..0xDF
    pkt[0] = 0xD3;
    // QUIC v2 Version: 0x6b3343cf
    pkt[1] = 0x6b;
    pkt[2] = 0x33;
    pkt[3] = 0x43;
    pkt[4] = 0xcf;
    // DCID len = 8
    pkt[5] = 8;
    OsRng.fill_bytes(&mut pkt[6..14]);
    // SCID len = 8
    pkt[14] = 8;
    OsRng.fill_bytes(&mut pkt[15..23]);
    // Token len = 0
    pkt[23] = 0;
    // Payload length varint (~1174 bytes -> 0x44, 0x96)
    pkt[24] = 0x44;
    pkt[25] = 0x96;
    // Fill encrypted-looking pseudo-random payload
    OsRng.fill_bytes(&mut pkt[26..]);
    pkt
}

/// Build a short non-QUIC UDP noise datagram (high bit cleared).
pub fn build_noise_packet() -> Vec<u8> {
    use rand::Rng;
    let len = OsRng.gen_range(64..=200);
    let mut pkt = vec![0u8; len];
    OsRng.fill_bytes(&mut pkt);
    pkt[0] &= 0x3F;
    pkt
}

/// Send pre-handshake UDP opener packets on the exact bound `UdpSocket` (same 5-tuple as QUIC).
pub async fn send_opener(sock: &UdpSocket, target: SocketAddr, mode: OpenerKind) -> Result<()> {
    match mode {
        OpenerKind::Off => return Ok(()),
        OpenerKind::Stun => {
            for idx in 0..2 {
                let pkt = build_stun_binding_request();
                let _ = sock.send_to(&pkt, target);
                trace!(target = %target, idx, "sent STUN Binding opener");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        OpenerKind::QuicV2 => {
            let pkt = build_quic_v2_initial();
            let _ = sock.send_to(&pkt, target);
            trace!(target = %target, "sent QUIC v2 Initial opener");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        OpenerKind::Auto => {
            let stun = build_stun_binding_request();
            let _ = sock.send_to(&stun, target);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let qv2 = build_quic_v2_initial();
            let _ = sock.send_to(&qv2, target);
            tokio::time::sleep(Duration::from_millis(25)).await;
            let stun2 = build_stun_binding_request();
            let _ = sock.send_to(&stun2, target);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        OpenerKind::Noise => {
            for idx in 0..3 {
                let pkt = build_noise_packet();
                let _ = sock.send_to(&pkt, target);
                trace!(target = %target, idx, len = pkt.len(), "sent UDP noise opener");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_packet_matches_rfc5389() {
        let pkt = build_stun_binding_request();
        assert_eq!(pkt.len(), 20);
        assert_eq!(&pkt[0..4], &[0x00, 0x01, 0x00, 0x00]);
        assert_eq!(&pkt[4..8], &STUN_MAGIC_COOKIE);
    }

    #[test]
    fn quic_v2_initial_has_expected_version_and_mtu_pad() {
        let pkt = build_quic_v2_initial();
        assert_eq!(pkt.len(), 1200);
        assert_eq!(&pkt[1..5], &[0x6b, 0x33, 0x43, 0xcf]);
    }
}
