use crate::cli::NoiseProfile;
use crate::opener::{build_noise_packet, build_stun_binding_request};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::Rng;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

/// `quinn::AsyncUdpSocket` decorator that applies RFC 9000 `PADDING` randomization to
/// QUIC Initial packets and injects decoy/noise datagrams according to `NoiseProfile`.
#[derive(Debug)]
pub struct ObfuscatedUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    noise: NoiseProfile,
    tx_counter: AtomicU64,
}

impl ObfuscatedUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, noise: NoiseProfile) -> Self {
        Self {
            inner,
            noise,
            tx_counter: AtomicU64::new(0),
        }
    }

    fn noise_cadence(&self) -> Option<u64> {
        match self.noise {
            NoiseProfile::Off | NoiseProfile::Light => None,
            NoiseProfile::Firewall => Some(64),
            NoiseProfile::Gfw => Some(16),
            NoiseProfile::Aggressive => Some(6),
        }
    }

    fn should_pad_initial(&self) -> bool {
        !matches!(self.noise, NoiseProfile::Off)
    }

    fn emit_noise(&self, destination: SocketAddr, src_ip: Option<std::net::IpAddr>) {
        let pkt = match self.noise {
            NoiseProfile::Gfw => {
                if rand::thread_rng().gen_bool(0.5) {
                    build_stun_binding_request().to_vec()
                } else {
                    build_noise_packet()
                }
            }
            NoiseProfile::Aggressive => build_noise_packet(),
            _ => build_stun_binding_request().to_vec(),
        };
        let decoy = Transmit {
            destination,
            ecn: None,
            contents: &pkt,
            segment_size: None,
            src_ip,
        };
        let _ = self.inner.try_send(&decoy);
    }
}

impl AsyncUdpSocket for ObfuscatedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let count = self.tx_counter.fetch_add(1, Ordering::Relaxed);

        // Periodic decoy packet injection for gfw / aggressive profiles
        if let Some(cadence) = self.noise_cadence() {
            if count > 0 && count % cadence == 0 {
                self.emit_noise(transmit.destination, transmit.src_ip);
            }
        }

        // Pad single-datagram QUIC Long Header Initial packets (`0xC0..0xDF`) with randomized trailing 0x00 bytes
        if self.should_pad_initial()
            && transmit.segment_size.is_none()
            && !transmit.contents.is_empty()
        {
            let first = transmit.contents[0];
            let is_long_header_initial = (first & 0xC0) == 0xC0;
            if is_long_header_initial && transmit.contents.len() < 1340 {
                let target_len = rand::thread_rng().gen_range(1220..=1340);
                if target_len > transmit.contents.len() {
                    let mut padded = Vec::with_capacity(target_len);
                    padded.extend_from_slice(transmit.contents);
                    padded.resize(target_len, 0x00);
                    let wrapped = Transmit {
                        destination: transmit.destination,
                        ecn: transmit.ecn,
                        contents: &padded,
                        segment_size: None,
                        src_ip: transmit.src_ip,
                    };
                    return self.inner.try_send(&wrapped);
                }
            }
        }

        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
