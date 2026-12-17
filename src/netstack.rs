use crate::identity::Identity;
use crate::tls::ActiveTunnel;
use anyhow::{anyhow, Result};
use rand::Rng;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tracing::debug;

const TCP_SOCK_BUF_BYTES: usize = 1024 * 1024;
const STREAM_HIGH_WATER: usize = 1024 * 1024;

/// Handle to the userspace IP stack running over an active MASQUE tunnel.
#[derive(Clone)]
pub struct TunnelStackHandle {
    cmd_tx: mpsc::Sender<StackCommand>,
    stack_notify: Arc<Notify>,
}

pub struct TunnelStack {
    pub handle: TunnelStackHandle,
    reactor_task: JoinHandle<(mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>)>,
    tunnel_tasks: Vec<JoinHandle<()>>,
    exit_tx: Option<oneshot::Sender<()>>,
    transport_label: String,
    gateway: SocketAddr,
    sni: String,
    rtt_ms: u64,
    max_inner_mtu: Option<u16>,
}

impl TunnelStack {
    /// Start the userspace IP stack bound to `identity` IPs over `tunnel`.
    pub fn start(tunnel: ActiveTunnel, identity: &Identity, mtu: u16) -> Result<Self> {
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let stack_notify = Arc::new(Notify::new());
        let (exit_tx, exit_rx) = oneshot::channel();
        let tunnel_max_mtu = tunnel.max_inner_mtu;
        let eff_mtu = tunnel_max_mtu.map_or(mtu, |m| mtu.min(m)).max(1100);

        let (
            tx_to_tunnel,
            rx_from_tunnel,
            transport_label,
            gateway,
            sni,
            rtt_ms,
            tasks,
        ) = tunnel.into_parts();

        let is_wg = transport_label.eq_ignore_ascii_case("wg")
            || transport_label.eq_ignore_ascii_case("awg");
        let v4_str = if is_wg && !identity.wg_ipv4.is_empty() {
            &identity.wg_ipv4
        } else {
            &identity.ipv4
        };
        let v6_str = if is_wg && !identity.wg_ipv6.is_empty() {
            &identity.wg_ipv6
        } else {
            &identity.ipv6
        };
        let local_v4: Ipv4Addr = v4_str.parse().unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
        let local_v6: Ipv6Addr = v6_str
            .parse()
            .unwrap_or(Ipv6Addr::new(0x2606, 0x4700, 0x0110, 0, 0, 0, 0, 2));

        let notify_clone = stack_notify.clone();
        let reactor_task = tokio::spawn(async move {
            run_reactor(
                local_v4,
                local_v6,
                eff_mtu,
                tx_to_tunnel,
                rx_from_tunnel,
                cmd_rx,
                notify_clone,
                exit_rx,
            )
            .await
        });

        Ok(Self {
            handle: TunnelStackHandle {
                cmd_tx,
                stack_notify,
            },
            reactor_task,
            tunnel_tasks: tasks,
            exit_tx: Some(exit_tx),
            transport_label,
            gateway,
            sni,
            rtt_ms,
            max_inner_mtu: tunnel_max_mtu,
        })
    }

    /// Cleanly stop the probe reactor and reclaim the live underlying tunnel without reconnecting.
    pub async fn into_tunnel(mut self) -> Result<ActiveTunnel> {
        if let Some(tx) = self.exit_tx.take() {
            let _ = tx.send(());
        }
        let reclaimed = tokio::time::timeout(Duration::from_secs(2), &mut self.reactor_task).await;
        let (tx_to_tunnel, mut rx_from_tunnel) = match reclaimed {
            Ok(Ok(ch)) => ch,
            Ok(Err(e)) => {
                for t in &self.tunnel_tasks {
                    t.abort();
                }
                anyhow::bail!("probe reactor join error: {}", e);
            }
            Err(_) => {
                self.reactor_task.abort();
                for t in &self.tunnel_tasks {
                    t.abort();
                }
                anyhow::bail!("timed out reclaiming live tunnel from probe reactor");
            }
        };

        while rx_from_tunnel.try_recv().is_ok() {}

        Ok(ActiveTunnel::new(
            tx_to_tunnel,
            rx_from_tunnel,
            self.transport_label,
            self.gateway,
            self.sni,
            self.rtt_ms,
            self.tunnel_tasks,
        )
        .with_max_inner_mtu(self.max_inner_mtu))
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.exit_tx.take() {
            let _ = tx.send(());
        }
        self.reactor_task.abort();
        for t in self.tunnel_tasks {
            t.abort();
        }
    }
}

/// Helper kept clean inline via `tunnel.into_parts()`.

impl TunnelStackHandle {
    /// Open a TCP stream through the MASQUE tunnel to `remote`.
    pub async fn connect_tcp(&self, remote: SocketAddr) -> Result<VirtualTcpStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::TcpConnect {
                remote,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow!("tunnel stack reactor closed"))?;
        self.stack_notify.notify_one();

        let stream = tokio::time::timeout(Duration::from_secs(15), reply_rx)
            .await
            .map_err(|_| anyhow!("TCP connect timeout through tunnel to {}", remote))?
            .map_err(|_| anyhow!("tunnel reactor dropped TCP connect request"))??;
        Ok(stream)
    }

    /// Send a raw UDP datagram and wait for one reply packet through the tunnel.
    pub async fn udp_exchange(&self, remote: SocketAddr, payload: Vec<u8>) -> Result<Vec<u8>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::UdpQuery {
                remote,
                payload,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow!("tunnel stack reactor closed"))?;
        self.stack_notify.notify_one();

        tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .map_err(|_| anyhow!("UDP exchange timeout to {}", remote))?
            .map_err(|_| anyhow!("tunnel reactor dropped UDP exchange"))?
    }

    /// Resolve a hostname inside the tunnel via 1.1.1.1:53 (fallback 1.0.0.1:53). Zero DNS leak.
    pub async fn resolve_dns(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let dns_servers = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 53),
        ];

        let query = build_dns_query(host, 1)?; // QTYPE A = 1
        let mut last_err = None;
        for srv in dns_servers {
            match self.udp_exchange(srv, query.clone()).await {
                Ok(resp) => {
                    let ips = parse_dns_response(&resp)?;
                    if !ips.is_empty() {
                        return Ok(ips);
                    }
                    last_err = Some(anyhow!("DNS response for {} contained 0 A records", host));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("DNS resolution failed for {}", host)))
    }
}

enum StackCommand {
    TcpConnect {
        remote: SocketAddr,
        reply: oneshot::Sender<Result<VirtualTcpStream>>,
    },
    UdpQuery {
        remote: SocketAddr,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<Vec<u8>>>,
    },
}

struct StreamShared {
    to_stack: VecDeque<u8>,
    to_app: VecDeque<u8>,
    app_closed: bool,
    peer_closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    connect_reply: Option<oneshot::Sender<Result<VirtualTcpStream>>>,
    connect_ready: bool,
    self_shared: Option<Arc<Mutex<StreamShared>>>,
    stack_notify: Arc<Notify>,
}

/// Async TCP stream backed by a `smoltcp` TCP socket inside the userspace stack.
pub struct VirtualTcpStream {
    shared: Arc<Mutex<StreamShared>>,
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = self.shared.lock().unwrap();
        if !guard.to_app.is_empty() {
            let max_copy = buf.remaining().min(guard.to_app.len());
            let slices = guard.to_app.as_slices();
            let first_len = slices.0.len().min(max_copy);
            buf.put_slice(&slices.0[..first_len]);
            let rem = max_copy - first_len;
            if rem > 0 {
                buf.put_slice(&slices.1[..rem]);
            }
            guard.to_app.drain(..max_copy);
            guard.stack_notify.notify_one();
            return Poll::Ready(Ok(()));
        }

        if guard.peer_closed {
            return Poll::Ready(Ok(()));
        }

        guard.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self.shared.lock().unwrap();
        if guard.peer_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "remote peer closed tunnel TCP socket",
            )));
        }
        if guard.to_stack.len() >= STREAM_HIGH_WATER {
            guard.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let avail = STREAM_HIGH_WATER - guard.to_stack.len();
        let n = data.len().min(avail);
        guard.to_stack.extend(&data[..n]);
        guard.stack_notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let guard = self.shared.lock().unwrap();
        guard.stack_notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.shared.lock().unwrap();
        guard.app_closed = true;
        guard.stack_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for VirtualTcpStream {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.lock() {
            guard.app_closed = true;
            guard.stack_notify.notify_one();
        }
    }
}

struct TcpEntry {
    handle: SocketHandle,
    shared: Arc<Mutex<StreamShared>>,
    created_at: Instant,
}

struct UdpEntry {
    handle: SocketHandle,
    reply: Option<oneshot::Sender<Result<Vec<u8>>>>,
    deadline: Instant,
}

struct ChannelIpDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct ChannelRxToken(Vec<u8>);
struct ChannelTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for ChannelRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl<'a> TxToken for ChannelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for ChannelIpDevice {
    type RxToken<'a> = ChannelRxToken where Self: 'a;
    type TxToken<'a> = ChannelTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((ChannelRxToken(pkt), ChannelTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_reactor(
    local_v4: Ipv4Addr,
    local_v6: Ipv6Addr,
    mtu: u16,
    tx_to_tunnel: mpsc::Sender<Vec<u8>>,
    mut rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<StackCommand>,
    stack_notify: Arc<Notify>,
    mut exit_rx: oneshot::Receiver<()>,
) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    let mut device = ChannelIpDevice {
        rx_queue: VecDeque::with_capacity(256),
        tx_queue: VecDeque::with_capacity(256),
        mtu: mtu.max(1100) as usize,
    };

    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random();
    let start_instant = Instant::now();
    let mut iface = Interface::new(cfg, &mut device, to_smol_instant(start_instant));

    let smol_v4: Ipv4Address = local_v4;
    let smol_v6: Ipv6Address = local_v6;
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(smol_v4), 32));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(smol_v6), 128));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_entries: Vec<TcpEntry> = Vec::new();
    let mut udp_entries: Vec<UdpEntry> = Vec::new();
    let mut next_ephemeral_port: u16 = rand::thread_rng().gen_range(20_000..45_000);

    let mut alloc_port = || -> u16 {
        let p = next_ephemeral_port;
        next_ephemeral_port = if next_ephemeral_port >= 60_000 {
            20_000
        } else {
            next_ephemeral_port + 1
        };
        p
    };

    loop {
        // 1. Drain inbound packets from tunnel
        while let Ok(pkt) = rx_from_tunnel.try_recv() {
            if !pkt.is_empty() {
                device.rx_queue.push_back(pkt);
            }
        }

        // 2. Process pending commands
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                StackCommand::TcpConnect { remote, reply } => {
                    let rx_buf = tcp::SocketBuffer::new(vec![0; TCP_SOCK_BUF_BYTES]);
                    let tx_buf = tcp::SocketBuffer::new(vec![0; TCP_SOCK_BUF_BYTES]);
                    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                    sock.set_nagle_enabled(false);
                    sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));

                    let remote_ep = to_smol_endpoint(remote);
                    let local_port = alloc_port();
                    let local_ip = match remote {
                        SocketAddr::V4(_) => IpAddress::Ipv4(smol_v4),
                        SocketAddr::V6(_) => IpAddress::Ipv6(smol_v6),
                    };

                    if let Err(e) = sock.connect(iface.context(), remote_ep, (local_ip, local_port)) {
                        let _ = reply.send(Err(anyhow!("smoltcp connect error: {:?}", e)));
                        continue;
                    }

                    let handle = sockets.add(sock);
                    let shared = Arc::new(Mutex::new(StreamShared {
                        to_stack: VecDeque::with_capacity(64 * 1024),
                        to_app: VecDeque::with_capacity(64 * 1024),
                        app_closed: false,
                        peer_closed: false,
                        read_waker: None,
                        write_waker: None,
                        connect_reply: Some(reply),
                        connect_ready: false,
                        self_shared: None,
                        stack_notify: stack_notify.clone(),
                    }));
                    shared.lock().unwrap().self_shared = Some(shared.clone());
                    tcp_entries.push(TcpEntry {
                        handle,
                        shared,
                        created_at: Instant::now(),
                    });
                }
                StackCommand::UdpQuery {
                    remote,
                    payload,
                    reply,
                } => {
                    let rx_buf =
                        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
                    let tx_buf =
                        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
                    let mut sock = udp::Socket::new(rx_buf, tx_buf);
                    let local_port = alloc_port();
                    let local_ip = match remote {
                        SocketAddr::V4(_) => IpAddress::Ipv4(smol_v4),
                        SocketAddr::V6(_) => IpAddress::Ipv6(smol_v6),
                    };
                    if let Err(e) = sock.bind((local_ip, local_port)) {
                        let _ = reply.send(Err(anyhow!("smoltcp UDP bind error: {:?}", e)));
                        continue;
                    }
                    let remote_ep = to_smol_endpoint(remote);
                    if let Err(e) = sock.send_slice(&payload, remote_ep) {
                        let _ = reply.send(Err(anyhow!("smoltcp UDP send error: {:?}", e)));
                        continue;
                    }
                    let handle = sockets.add(sock);
                    udp_entries.push(UdpEntry {
                        handle,
                        reply: Some(reply),
                        deadline: Instant::now() + Duration::from_secs(5),
                    });
                }
            }
        }

        // 3. Drive smoltcp state machine
        let now = to_smol_instant(start_instant);
        iface.poll(now, &mut device, &mut sockets);

        // 4. Pump TCP sockets <-> VirtualTcpStream shared buffers
        let mut idx = 0usize;
        while idx < tcp_entries.len() {
            let entry = &mut tcp_entries[idx];
            let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
            let mut drop_socket = false;

            {
                let mut guard = entry.shared.lock().unwrap();
                let state = sock.state();

                if !guard.connect_ready {
                    if state == tcp::State::Established {
                        guard.connect_ready = true;
                        let stream_shared = guard.self_shared.take().unwrap_or_else(|| entry.shared.clone());
                        if let Some(reply) = guard.connect_reply.take() {
                            let _ = reply.send(Ok(VirtualTcpStream {
                                shared: stream_shared,
                            }));
                        }
                    } else if matches!(state, tcp::State::Closed | tcp::State::TimeWait)
                        || entry.created_at.elapsed() > Duration::from_secs(12)
                    {
                        if let Some(reply) = guard.connect_reply.take() {
                            let _ = reply.send(Err(anyhow!("TCP handshake failed/timed out ({:?})", state)));
                        }
                        guard.peer_closed = true;
                        guard.app_closed = true;
                        drop_socket = true;
                    }
                }

                // Outbound: shared.to_stack -> smoltcp sock
                if sock.can_send() && !guard.to_stack.is_empty() {
                    let slices = guard.to_stack.as_slices();
                    let sent1 = sock.send_slice(slices.0).unwrap_or(0);
                    let mut total_sent = sent1;
                    if sent1 == slices.0.len() && !slices.1.is_empty() && sock.can_send() {
                        total_sent += sock.send_slice(slices.1).unwrap_or(0);
                    }
                    if total_sent > 0 {
                        guard.to_stack.drain(..total_sent);
                        if let Some(w) = guard.write_waker.take() {
                            w.wake();
                        }
                    }
                }

                if guard.app_closed && guard.to_stack.is_empty() && sock.is_open() {
                    sock.close();
                }

                // Inbound: smoltcp sock -> shared.to_app
                if sock.can_recv() && guard.to_app.len() < STREAM_HIGH_WATER {
                    let max_take = STREAM_HIGH_WATER - guard.to_app.len();
                    let mut took_any = false;
                    let _ = sock.recv(|data| {
                        let take = data.len().min(max_take);
                        guard.to_app.extend(&data[..take]);
                        if take > 0 {
                            took_any = true;
                        }
                        (take, ())
                    });
                    if took_any {
                        if let Some(w) = guard.read_waker.take() {
                            w.wake();
                        }
                    }
                }

                if guard.connect_ready
                    && (!sock.may_recv()
                        || matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait))
                {
                    if !guard.peer_closed {
                        guard.peer_closed = true;
                        if let Some(w) = guard.read_waker.take() {
                            w.wake();
                        }
                        if let Some(w) = guard.write_waker.take() {
                            w.wake();
                        }
                    }
                    if guard.app_closed && guard.to_app.is_empty() {
                        drop_socket = true;
                    }
                }
            }

            if drop_socket {
                let removed = tcp_entries.swap_remove(idx);
                sockets.remove(removed.handle);
            } else {
                idx += 1;
            }
        }

        // 5. Pump UDP queries
        let mut uidx = 0usize;
        while uidx < udp_entries.len() {
            let entry = &mut udp_entries[uidx];
            let sock = sockets.get_mut::<udp::Socket>(entry.handle);
            let mut finished = false;
            if sock.can_recv() {
                if let Ok((data, _meta)) = sock.recv() {
                    if let Some(reply) = entry.reply.take() {
                        let _ = reply.send(Ok(data.to_vec()));
                    }
                    finished = true;
                }
            } else if Instant::now() >= entry.deadline {
                if let Some(reply) = entry.reply.take() {
                    let _ = reply.send(Err(anyhow!("UDP socket timed out")));
                }
                finished = true;
            }

            if finished {
                let removed = udp_entries.swap_remove(uidx);
                sockets.remove(removed.handle);
            } else {
                uidx += 1;
            }
        }

        // Second poll so ACKs/FINs generated above are immediately emitted
        let now2 = to_smol_instant(start_instant);
        iface.poll(now2, &mut device, &mut sockets);

        // 6. Flush outbound packets -> MASQUE tunnel
        while let Some(pkt) = device.tx_queue.pop_front() {
            match tx_to_tunnel.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(pkt)) => {
                    device.tx_queue.push_front(pkt);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    debug!("tunnel outbound channel closed");
                    break;
                }
            }
        }

        // 7. Compute next wakeup deadline
        let mut poll_wait = iface
            .poll_delay(now2, &sockets)
            .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(50)))
            .unwrap_or(Duration::from_millis(50));
        if !device.tx_queue.is_empty() {
            poll_wait = poll_wait.min(Duration::from_millis(2));
        }

        tokio::select! {
            _ = &mut exit_rx => {
                debug!("netstack reactor shutting down cleanly");
                break;
            }
            maybe_pkt = rx_from_tunnel.recv() => {
                match maybe_pkt {
                    Some(pkt) => {
                        if !pkt.is_empty() {
                            device.rx_queue.push_back(pkt);
                        }
                    }
                    None => {
                        debug!("MASQUE inbound stream ended; netstack reactor exiting");
                        break;
                    }
                }
            }
            maybe_cmd = cmd_rx.recv() => {
                if let Some(cmd) = maybe_cmd {
                    // Re-process on top of loop via temporary queue? Handle inline:
                    // Pushing back isn't needed if we handle TcpConnect/UdpQuery via a small helper;
                    // Instead simply route through a local pending option or handle immediately:
                    handle_immediate_cmd(
                        cmd,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_entries,
                        &mut udp_entries,
                        &mut alloc_port,
                        smol_v4,
                        smol_v6,
                        &stack_notify,
                    );
                } else {
                    break;
                }
            }
            _ = stack_notify.notified() => {}
            _ = tokio::time::sleep(poll_wait) => {}
        }
    }

    (tx_to_tunnel, rx_from_tunnel)
}

#[allow(clippy::too_many_arguments)]
fn handle_immediate_cmd<F: FnMut() -> u16>(
    cmd: StackCommand,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    tcp_entries: &mut Vec<TcpEntry>,
    udp_entries: &mut Vec<UdpEntry>,
    alloc_port: &mut F,
    smol_v4: Ipv4Address,
    smol_v6: Ipv6Address,
    stack_notify: &Arc<Notify>,
) {
    match cmd {
        StackCommand::TcpConnect { remote, reply } => {
            let rx_buf = tcp::SocketBuffer::new(vec![0; TCP_SOCK_BUF_BYTES]);
            let tx_buf = tcp::SocketBuffer::new(vec![0; TCP_SOCK_BUF_BYTES]);
            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
            sock.set_nagle_enabled(false);
            sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));

            let remote_ep = to_smol_endpoint(remote);
            let local_port = alloc_port();
            let local_ip = match remote {
                SocketAddr::V4(_) => IpAddress::Ipv4(smol_v4),
                SocketAddr::V6(_) => IpAddress::Ipv6(smol_v6),
            };
            if let Err(e) = sock.connect(iface.context(), remote_ep, (local_ip, local_port)) {
                let _ = reply.send(Err(anyhow!("smoltcp connect error: {:?}", e)));
                return;
            }
            let handle = sockets.add(sock);
            let shared = Arc::new(Mutex::new(StreamShared {
                to_stack: VecDeque::with_capacity(64 * 1024),
                to_app: VecDeque::with_capacity(64 * 1024),
                app_closed: false,
                peer_closed: false,
                read_waker: None,
                write_waker: None,
                connect_reply: Some(reply),
                connect_ready: false,
                self_shared: None,
                stack_notify: stack_notify.clone(),
            }));
            shared.lock().unwrap().self_shared = Some(shared.clone());
            tcp_entries.push(TcpEntry {
                handle,
                shared,
                created_at: Instant::now(),
            });
        }
        StackCommand::UdpQuery {
            remote,
            payload,
            reply,
        } => {
            let rx_buf =
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
            let tx_buf =
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
            let mut sock = udp::Socket::new(rx_buf, tx_buf);
            let local_port = alloc_port();
            let local_ip = match remote {
                SocketAddr::V4(_) => IpAddress::Ipv4(smol_v4),
                SocketAddr::V6(_) => IpAddress::Ipv6(smol_v6),
            };
            if let Err(e) = sock.bind((local_ip, local_port)) {
                let _ = reply.send(Err(anyhow!("smoltcp UDP bind error: {:?}", e)));
                return;
            }
            if let Err(e) = sock.send_slice(&payload, to_smol_endpoint(remote)) {
                let _ = reply.send(Err(anyhow!("smoltcp UDP send error: {:?}", e)));
                return;
            }
            let handle = sockets.add(sock);
            udp_entries.push(UdpEntry {
                handle,
                reply: Some(reply),
                deadline: Instant::now() + Duration::from_secs(5),
            });
        }
    }
}

fn to_smol_instant(start: Instant) -> SmolInstant {
    SmolInstant::from_micros(start.elapsed().as_micros() as i64)
}

fn to_smol_endpoint(sa: SocketAddr) -> IpEndpoint {
    let ip = match sa.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    };
    IpEndpoint::new(ip, sa.port())
}

/// Build a standard RFC 1035 UDP DNS query packet.
pub fn build_dns_query(host: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    let id: u16 = rand::thread_rng().gen();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, Recursion Desired
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            anyhow::bail!("invalid DNS label `{}` in `{}`", label, host);
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(pkt)
}

/// Parse A / AAAA resource records from a DNS response packet (supports RFC 1035 name pointers).
pub fn parse_dns_response(pkt: &[u8]) -> Result<Vec<IpAddr>> {
    if pkt.len() < 12 {
        anyhow::bail!("truncated DNS header");
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos += 4; // QTYPE + QCLASS
        if pos > pkt.len() {
            anyhow::bail!("truncated DNS question");
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        match (rtype, rdlen) {
            (1, 4) => {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                )));
            }
            (28, 16) => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&pkt[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            }
            _ => {}
        }
        pos += rdlen;
    }
    Ok(ips)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0usize;
    loop {
        if pos >= pkt.len() {
            anyhow::bail!("DNS name out of bounds");
        }
        let len = pkt[pos];
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= pkt.len() {
                anyhow::bail!("truncated DNS pointer");
            }
            return Ok(pos + 2);
        } else if len == 0 {
            return Ok(pos + 1);
        } else {
            pos += 1 + (len as usize);
            jumps += 1;
            if jumps > 64 {
                anyhow::bail!("DNS name loop");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_and_pointer_response_parse() {
        let q = build_dns_query("speed.cloudflare.com", 1).expect("build dns query");
        assert!(q.len() > 20);

        // Minimal response containing 1 question + 1 A record using 0xC00C pointer
        let mut resp = Vec::new();
        resp.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]); // ID, flags
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // 1 Q, 1 AN
        // Question: speed.cloudflare.com
        resp.extend_from_slice(&q[12..]);
        // Answer: pointer 0xC00C, Type A (1), Class IN (1), TTL 60, RDLEN 4, 104.16.132.229
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        resp.extend_from_slice(&[0x00, 0x04, 104, 16, 132, 229]);

        let ips = parse_dns_response(&resp).expect("parse dns response");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))]);
    }

    #[tokio::test]
    async fn tunnel_stack_into_tunnel_reclaims_live_channels() {
        let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(16);
        let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(16);
        let id = Identity::synthetic_for_test().expect("synthetic identity");
        let tun = ActiveTunnel::new(
            tx_out,
            rx_in,
            "h3+stun".into(),
            "162.159.199.2:443".parse().unwrap(),
            "chatgpt.com".into(),
            250,
            Vec::new(),
        )
        .with_max_inner_mtu(Some(1176));

        let stack = TunnelStack::start(tun, &id, 1280).expect("start stack");
        // Seed a stale packet to verify into_tunnel() drains leftover probe packets cleanly.
        tx_in.send(vec![0x45, 0x00, 0x00, 0x14]).await.unwrap();

        let reclaimed = stack.into_tunnel().await.expect("reclaim tunnel");
        assert_eq!(reclaimed.gateway, "162.159.199.2:443".parse::<SocketAddr>().unwrap());
        assert_eq!(reclaimed.max_inner_mtu, Some(1176));

        let (tx_live, mut rx_live, ..) = reclaimed.into_parts();
        assert!(rx_live.try_recv().is_err());
        tx_live.send(vec![1, 2, 3, 4]).await.unwrap();
        assert_eq!(rx_out.recv().await.unwrap(), vec![1, 2, 3, 4]);
    }
}
