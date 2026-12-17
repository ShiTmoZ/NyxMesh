use crate::identity::Identity;
use crate::tls::ActiveTunnel;
use anyhow::Result;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

/// Configuration options for full-system Layer-3 TUN mode.
#[derive(Debug, Clone)]
pub struct TunOptions<'a> {
    pub wintun_dll: Option<&'a Path>,
    pub adapter_name: &'a str,
    pub dns: &'a str,
    pub bypass_lan: bool,
    pub mtu: u16,
}

/// Filter out non-routable local/multicast/broadcast packets before sending through tunnel.
pub fn should_forward_packet(pkt: &[u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => {
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            !(dst.is_multicast()
                || dst.is_broadcast()
                || dst.is_loopback()
                || dst.is_link_local()
                || dst.is_unspecified())
        }
        6 if pkt.len() >= 40 => {
            let dst_first_byte = pkt[24];
            let is_multicast = dst_first_byte == 0xff;
            let is_link_local = pkt[24] == 0xfe && (pkt[25] & 0xc0) == 0x80;
            let is_loopback = pkt[24..39].iter().all(|&b| b == 0) && pkt[39] == 1;
            !(is_multicast || is_link_local || is_loopback)
        }
        _ => false,
    }
}

/// Select the IPv4 client address matching the active tunnel transport.
pub fn select_tunnel_ipv4(identity: &Identity, transport_label: &str) -> Ipv4Addr {
    let is_wg =
        transport_label.eq_ignore_ascii_case("wg") || transport_label.eq_ignore_ascii_case("awg");
    let raw = if is_wg && !identity.wg_ipv4.is_empty() {
        &identity.wg_ipv4
    } else {
        &identity.ipv4
    };
    raw.parse().unwrap_or(Ipv4Addr::new(172, 16, 0, 2))
}

#[cfg(windows)]
mod win_tun {
    use super::*;
    use libloading::Library;
    use sha2::{Digest, Sha256};
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tracing::{info, warn};

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;

    const RING_CAPACITY: u32 = 0x0080_0000; // 8 MiB ring buffer

    #[cfg(embedded_wintun)]
    const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wintun.dll"));

    #[repr(C)]
    #[derive(Default)]
    struct MibIpForwardRow {
        fields: [u32; 14],
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetBestRoute(dw_dest_addr: u32, dw_source_addr: u32, p_best_route: *mut MibIpForwardRow)
            -> u32;
        fn ConvertInterfaceLuidToIndex(interface_luid: *const u64, interface_index: *mut u32) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    }

    struct TunRouteGuard {
        added_prefixes: Vec<String>,
    }

    impl TunRouteGuard {
        fn new() -> Self {
            Self {
                added_prefixes: Vec::new(),
            }
        }

        fn add_route(&mut self, prefix: &str, mask: &str, next_hop: &str, metric: u32, if_idx: u32) {
            let _ = Command::new("route").args(["delete", prefix]).output();
            let metric_s = metric.to_string();
            let if_s = if_idx.to_string();
            let out = Command::new("route")
                .args([
                    "add",
                    prefix,
                    "mask",
                    mask,
                    next_hop,
                    "metric",
                    &metric_s,
                    "if",
                    &if_s,
                ])
                .output();
            if let Ok(o) = out {
                if !o.status.success() {
                    warn!(
                        prefix,
                        stderr = %String::from_utf8_lossy(&o.stderr).trim(),
                        "route add warning"
                    );
                }
            }
            self.added_prefixes.push(prefix.to_string());
        }
    }

    impl Drop for TunRouteGuard {
        fn drop(&mut self) {
            for prefix in self.added_prefixes.iter().rev() {
                let _ = Command::new("route").args(["delete", prefix]).output();
            }
        }
    }

    pub(super) fn ensure_windows_admin() -> Result<()> {
        let status = Command::new("net")
            .arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match status {
            Ok(s) if s.success() => Ok(()),
            _ => anyhow::bail!(
                "Full-system TUN mode requires Administrator privileges.\n\
                 Right-click PowerShell / Terminal -> 'Run as Administrator', then run: nyxmesh.exe tun"
            ),
        }
    }

    fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.finalize().into()
    }

    fn locate_or_extract_wintun(custom: Option<&Path>) -> Result<PathBuf> {
        if let Some(p) = custom {
            if p.exists() {
                return Ok(p.to_path_buf());
            }
            anyhow::bail!("specified --wintun-dll not found at {}", p.display());
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let beside = dir.join("wintun.dll");
                if beside.exists() {
                    return Ok(beside);
                }
            }
        }
        let cwd_dll = Path::new("wintun.dll");
        if cwd_dll.exists() {
            return Ok(cwd_dll.to_path_buf());
        }

        #[cfg(embedded_wintun)]
        {
            let base = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let dir = base.join("NyxMesh");
            std::fs::create_dir_all(&dir)?;
            let dll_path = dir.join("wintun-0.14.1.dll");
            let expected_hash = sha256_bytes(EMBEDDED_WINTUN_DLL);
            let needs_write = match std::fs::read(&dll_path) {
                Ok(existing) => {
                    existing.len() != EMBEDDED_WINTUN_DLL.len()
                        || sha256_bytes(&existing) != expected_hash
                }
                Err(_) => true,
            };
            if needs_write {
                std::fs::write(&dll_path, EMBEDDED_WINTUN_DLL)?;
            }
            return Ok(dll_path);
        }

        #[cfg(not(embedded_wintun))]
        anyhow::bail!(
            "wintun.dll not found next to nyxmesh.exe and this build does not embed wintun.dll.\n\
             Use the official Windows release from GitHub Releases or place amd64/wintun.dll next to nyxmesh.exe."
        );
    }

    fn utf16_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn detect_best_physical_route(target_v4: Ipv4Addr) -> Option<(Ipv4Addr, u32)> {
        let mut row = MibIpForwardRow::default();
        let dest = u32::from_ne_bytes(target_v4.octets());
        let rc = unsafe { GetBestRoute(dest, 0, &mut row) };
        if rc == 0 {
            let next_hop = Ipv4Addr::from(row.fields[3].to_ne_bytes());
            let if_idx = row.fields[4];
            if if_idx != 0 {
                return Some((next_hop, if_idx));
            }
        }
        detect_default_v4_route_fallback()
    }

    fn detect_default_v4_route_fallback() -> Option<(Ipv4Addr, u32)> {
        let out = Command::new("route")
            .args(["print", "-4", "0.0.0.0"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
                if let Ok(gw) = cols[2].parse::<Ipv4Addr>() {
                    if let Ok(row) = {
                        let mut r = MibIpForwardRow::default();
                        let rc = unsafe {
                            GetBestRoute(u32::from_ne_bytes([1, 1, 1, 1]), 0, &mut r)
                        };
                        if rc == 0 {
                            Ok(r.fields[4])
                        } else {
                            Err(())
                        }
                    } {
                        return Some((gw, row));
                    }
                }
            }
        }
        None
    }

    pub async fn run_wintun_bridge(
        tunnel: ActiveTunnel,
        identity: &Identity,
        opts: TunOptions<'_>,
    ) -> Result<()> {
        ensure_windows_admin()?;
        let dll_path = locate_or_extract_wintun(opts.wintun_dll)?;
        let gateway_ip = tunnel.gateway.ip();
        let eff_mtu = tunnel
            .max_inner_mtu
            .map_or(opts.mtu, |m| opts.mtu.min(m))
            .clamp(1100, 1420);
        let local_v4 = select_tunnel_ipv4(identity, &tunnel.transport_label);
        let local_v4_str = local_v4.to_string();

        let (tx_to_tunnel, mut rx_from_tunnel, _lbl, _gw, _sni, _rtt, tasks) =
            tunnel.into_parts();

        let adapter_name = opts.adapter_name;
        let lib = unsafe { Library::new(&dll_path) }?;

        unsafe {
            let create_adapter: libloading::Symbol<
                unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> WintunAdapterHandle,
            > = lib.get(b"WintunCreateAdapter\0")?;
            let open_adapter: libloading::Symbol<
                unsafe extern "system" fn(*const u16) -> WintunAdapterHandle,
            > = lib.get(b"WintunOpenAdapter\0")?;
            let close_adapter: libloading::Symbol<unsafe extern "system" fn(WintunAdapterHandle)> =
                lib.get(b"WintunCloseAdapter\0")?;
            let get_luid: libloading::Symbol<
                unsafe extern "system" fn(WintunAdapterHandle, *mut u64),
            > = lib.get(b"WintunGetAdapterLUID\0")?;
            let start_session: libloading::Symbol<
                unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle,
            > = lib.get(b"WintunStartSession\0")?;
            let end_session: libloading::Symbol<unsafe extern "system" fn(WintunSessionHandle)> =
                lib.get(b"WintunEndSession\0")?;
            let get_read_event: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle) -> *mut c_void,
            > = lib.get(b"WintunGetReadWaitEvent\0")?;
            let receive_packet: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *const u8,
            > = lib.get(b"WintunReceivePacket\0")?;
            let release_packet: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, *const u8),
            > = lib.get(b"WintunReleaseReceivePacket\0")?;
            let alloc_send: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8,
            > = lib.get(b"WintunAllocateSendPacket\0")?;
            let send_packet: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, *const u8),
            > = lib.get(b"WintunSendPacket\0")?;

            let w_name = utf16_null(adapter_name);
            let w_type = utf16_null("NyxMesh");

            // Close any leftover adapter from an ungraceful crash before recreating
            let stale = open_adapter(w_name.as_ptr());
            if !stale.is_null() {
                close_adapter(stale);
            }

            let adapter = create_adapter(w_name.as_ptr(), w_type.as_ptr(), std::ptr::null());
            if adapter.is_null() {
                anyhow::bail!("WintunCreateAdapter failed for '{}'", adapter_name);
            }

            let mut luid: u64 = 0;
            get_luid(adapter, &mut luid);
            let mut wintun_if_idx: u32 = 0;
            let luid_rc = ConvertInterfaceLuidToIndex(&luid, &mut wintun_if_idx);
            if luid_rc != 0 || wintun_if_idx == 0 {
                close_adapter(adapter);
                anyhow::bail!("ConvertInterfaceLuidToIndex failed (rc={})", luid_rc);
            }

            // Detect physical route BEFORE adding default routes on Wintun
            let target_v4 = match gateway_ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => Ipv4Addr::new(1, 1, 1, 1),
            };
            let phys_route = detect_best_physical_route(target_v4);

            // Configure static IPv4, clamped MTU, and DNS without blocking validation probes
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "address",
                    &format!("name={}", wintun_if_idx),
                    "source=static",
                    &format!("addr={}", local_v4_str),
                    "mask=255.255.255.255",
                ])
                .output();
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    &wintun_if_idx.to_string(),
                    &format!("mtu={}", eff_mtu),
                    "store=active",
                ])
                .output();

            let dns_list: Vec<&str> = opts
                .dns
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(primary_dns) = dns_list.first() {
                let _ = Command::new("netsh")
                    .args([
                        "interface",
                        "ipv4",
                        "set",
                        "dnsservers",
                        &format!("name={}", wintun_if_idx),
                        "source=static",
                        &format!("address={}", primary_dns),
                        "register=none",
                        "validate=no",
                    ])
                    .output();
                for extra_dns in dns_list.iter().skip(1) {
                    let _ = Command::new("netsh")
                        .args([
                            "interface",
                            "ipv4",
                            "add",
                            "dnsservers",
                            &format!("name={}", wintun_if_idx),
                            &format!("address={}", extra_dns),
                            "validate=no",
                        ])
                        .output();
                }
            }

            let mut route_guard = TunRouteGuard::new();
            if let Some((phys_gw, phys_if)) = phys_route {
                let phys_gw_s = phys_gw.to_string();
                if let IpAddr::V4(gw_v4) = gateway_ip {
                    route_guard.add_route(
                        &gw_v4.to_string(),
                        "255.255.255.255",
                        &phys_gw_s,
                        3,
                        phys_if,
                    );
                }
                if opts.bypass_lan {
                    route_guard.add_route("10.0.0.0", "255.0.0.0", &phys_gw_s, 3, phys_if);
                    route_guard.add_route("192.168.0.0", "255.255.0.0", &phys_gw_s, 3, phys_if);
                }
            } else {
                warn!("Could not resolve physical gateway via GetBestRoute; outer bypass skipped");
            }

            route_guard.add_route("0.0.0.0", "128.0.0.0", "0.0.0.0", 5, wintun_if_idx);
            route_guard.add_route("128.0.0.0", "128.0.0.0", "0.0.0.0", 5, wintun_if_idx);

            let session = start_session(adapter, RING_CAPACITY);
            if session.is_null() {
                drop(route_guard);
                close_adapter(adapter);
                anyhow::bail!("WintunStartSession failed");
            }
            let read_event = get_read_event(session);

            info!(
                adapter = adapter_name,
                if_index = wintun_if_idx,
                ip = %local_v4_str,
                mtu = eff_mtu,
                dns = opts.dns,
                "Full-system Windows TUN active. Press Ctrl+C to disconnect cleanly."
            );

            let running = Arc::new(AtomicBool::new(true));
            let tx_bytes = Arc::new(AtomicU64::new(0));
            let rx_bytes = Arc::new(AtomicU64::new(0));

            let r_recv = running.clone();
            let tx_counter = tx_bytes.clone();
            let sess_addr = session as usize;
            let evt_addr = read_event as usize;
            let recv_fn = *receive_packet;
            let rel_fn = *release_packet;
            let tx_clone = tx_to_tunnel.clone();

            let read_thread = std::thread::spawn(move || {
                let sess = sess_addr as WintunSessionHandle;
                let evt = evt_addr as *mut c_void;
                while r_recv.load(Ordering::Relaxed) {
                    let mut size = 0u32;
                    let ptr = recv_fn(sess, &mut size);
                    if ptr.is_null() {
                        if !evt.is_null() {
                            let _ = WaitForSingleObject(evt, 100);
                        } else {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        continue;
                    }
                    let slice = std::slice::from_raw_parts(ptr, size as usize);
                    let forward = should_forward_packet(slice);
                    let pkt = if forward { Some(slice.to_vec()) } else { None };
                    rel_fn(sess, ptr);
                    if let Some(pkt) = pkt {
                        tx_counter.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        if tx_clone.blocking_send(pkt).is_err() {
                            break;
                        }
                    }
                }
            });

            let started = Instant::now();
            let mut stats_interval = tokio::time::interval(Duration::from_secs(30));
            stats_interval.tick().await;
            let ctrl_c = tokio::signal::ctrl_c();
            tokio::pin!(ctrl_c);

            loop {
                tokio::select! {
                    _ = &mut ctrl_c => {
                        info!("Ctrl+C received; restoring routes and closing Wintun TUN cleanly...");
                        break;
                    }
                    _ = stats_interval.tick() => {
                        let tx_mb = tx_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
                        let rx_mb = rx_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
                        info!(
                            tx_mib = format!("{:.2}", tx_mb),
                            rx_mib = format!("{:.2}", rx_mb),
                            uptime_s = started.elapsed().as_secs(),
                            "TUN traffic status"
                        );
                    }
                    maybe_pkt = rx_from_tunnel.recv() => {
                        match maybe_pkt {
                            Some(pkt) if !pkt.is_empty() => {
                                rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                let out_ptr = alloc_send(session, pkt.len() as u32);
                                if !out_ptr.is_null() {
                                    std::ptr::copy_nonoverlapping(pkt.as_ptr(), out_ptr, pkt.len());
                                    send_packet(session, out_ptr);
                                }
                            }
                            Some(_) => {}
                            None => {
                                warn!("Tunnel stream closed; stopping Wintun TUN");
                                break;
                            }
                        }
                    }
                }
            }

            running.store(false, Ordering::Relaxed);
            drop(route_guard);
            end_session(session);
            let _ = read_thread.join();
            close_adapter(adapter);
        }

        for t in tasks {
            t.abort();
        }
        Ok(())
    }
}

/// Verify platform/privilege requirements immediately before hunting a TUN gateway.
pub fn preflight_check() -> Result<()> {
    #[cfg(windows)]
    {
        win_tun::ensure_windows_admin()
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("Full-system Wintun TUN is supported on Windows; on Linux run `nyxmesh run` with SOCKS5/HTTP proxy.")
    }
}

/// Attach full-system Layer-3 TUN adapter and bridge packets to the active tunnel.
pub async fn run_tun_mode(
    tunnel: ActiveTunnel,
    identity: &Identity,
    opts: TunOptions<'_>,
) -> Result<()> {
    #[cfg(windows)]
    {
        win_tun::run_wintun_bridge(tunnel, identity, opts).await
    }
    #[cfg(not(windows))]
    {
        let _ = (tunnel, identity, opts);
        anyhow::bail!("Full-system Wintun TUN is supported on Windows; on Linux run `nyxmesh run` with SOCKS5/HTTP proxy.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_filter_drops_multicast_and_broadcast() {
        let mut unicast = vec![0u8; 20];
        unicast[0] = 0x45;
        unicast[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert!(should_forward_packet(&unicast));

        let mut multicast = vec![0u8; 20];
        multicast[0] = 0x45;
        multicast[16..20].copy_from_slice(&[224, 0, 0, 251]);
        assert!(!should_forward_packet(&multicast));

        let mut bcast = vec![0u8; 20];
        bcast[0] = 0x45;
        bcast[16..20].copy_from_slice(&[255, 255, 255, 255]);
        assert!(!should_forward_packet(&bcast));

        let mut v6_uni = vec![0u8; 40];
        v6_uni[0] = 0x60;
        v6_uni[24] = 0x26;
        assert!(should_forward_packet(&v6_uni));

        let mut v6_ll = vec![0u8; 40];
        v6_ll[0] = 0x60;
        v6_ll[24] = 0xfe;
        v6_ll[25] = 0x80;
        assert!(!should_forward_packet(&v6_ll));
    }

    #[test]
    fn select_tunnel_ipv4_prefers_wg_for_wireguard() {
        let mut id = Identity::synthetic_for_test().expect("synthetic identity");
        id.ipv4 = "172.16.0.2".to_string();
        id.wg_ipv4 = "172.16.0.9".to_string();
        assert_eq!(
            select_tunnel_ipv4(&id, "h3+stun"),
            Ipv4Addr::new(172, 16, 0, 2)
        );
        assert_eq!(
            select_tunnel_ipv4(&id, "awg"),
            Ipv4Addr::new(172, 16, 0, 9)
        );
    }
}
