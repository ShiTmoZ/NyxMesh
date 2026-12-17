use crate::identity::Identity;
use crate::tls::ActiveTunnel;
use anyhow::Result;
use std::net::SocketAddr;
use std::path::Path;

#[cfg(windows)]
mod win_tun {
    use super::*;
    use libloading::Library;
    use std::ffi::c_void;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tracing::{info, warn};

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;

    const RING_CAPACITY: u32 = 0x40_0000; // 4 MiB ring buffer

    fn locate_wintun(custom: Option<&Path>) -> Result<std::path::PathBuf> {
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
        anyhow::bail!(
            "wintun.dll not found next to nyxmesh.exe or in current directory.\n\
             Download wintun-0.14.1.zip from https://www.wintun.net/ and place amd64/wintun.dll beside nyxmesh.exe, \
             or run without --tun using local SOCKS5/HTTP (--sysproxy)."
        );
    }

    fn utf16_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub async fn run_wintun_bridge(
        tunnel: ActiveTunnel,
        identity: &Identity,
        wintun_path: Option<&Path>,
    ) -> Result<()> {
        let dll_path = locate_wintun(wintun_path)?;
        let gateway_ip = tunnel.gateway.ip();
        let (tx_to_tunnel, mut rx_from_tunnel, _lbl, _gw, _sni, _rtt, tasks) =
            tunnel.into_parts();

        let adapter_name = "NyxMesh";
        let lib = unsafe { Library::new(&dll_path) }?;

        unsafe {
            let create_adapter: libloading::Symbol<
                unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> WintunAdapterHandle,
            > = lib.get(b"WintunCreateAdapter\0")?;
            let close_adapter: libloading::Symbol<unsafe extern "system" fn(WintunAdapterHandle)> =
                lib.get(b"WintunCloseAdapter\0")?;
            let start_session: libloading::Symbol<
                unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle,
            > = lib.get(b"WintunStartSession\0")?;
            let end_session: libloading::Symbol<unsafe extern "system" fn(WintunSessionHandle)> =
                lib.get(b"WintunEndSession\0")?;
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
            let w_type = utf16_null("WireGuard");
            let adapter = create_adapter(w_name.as_ptr(), w_type.as_ptr(), std::ptr::null());
            if adapter.is_null() {
                anyhow::bail!(
                    "WintunCreateAdapter failed (ensure you are running as Administrator)"
                );
            }

            // Configure interface IP and bypass route for gateway
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ip",
                    "set",
                    "address",
                    adapter_name,
                    "static",
                    &identity.ipv4,
                    "255.255.255.255",
                ])
                .output();
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ip",
                    "set",
                    "dnsservers",
                    adapter_name,
                    "static",
                    "1.1.1.1",
                    "primary",
                ])
                .output();

            // Detect default physical gateway so outer tunnel packets do not loop
            if let Some(phys_gw) = detect_default_v4_gateway() {
                if let std::net::IpAddr::V4(gw_v4) = gateway_ip {
                    let _ = Command::new("route")
                        .args(["add", &gw_v4.to_string(), "mask", "255.255.255.255", &phys_gw])
                        .output();
                }
            }
            let _ = Command::new("route")
                .args(["add", "0.0.0.0", "mask", "128.0.0.0", &identity.ipv4, "metric", "5"])
                .output();
            let _ = Command::new("route")
                .args(["add", "128.0.0.0", "mask", "128.0.0.0", &identity.ipv4, "metric", "5"])
                .output();

            let session = start_session(adapter, RING_CAPACITY);
            if session.is_null() {
                close_adapter(adapter);
                anyhow::bail!("WintunStartSession failed");
            }

            info!(adapter = adapter_name, ip = %identity.ipv4, "Windows Wintun TUN active. Press Ctrl+C to stop.");

            let running = Arc::new(AtomicBool::new(true));
            let r_recv = running.clone();

            // Blocking read thread from Wintun ring -> MASQUE tunnel channel
            let sess_addr = session as usize;
            let recv_fn = *receive_packet;
            let rel_fn = *release_packet;
            let tx_clone = tx_to_tunnel.clone();
            let read_thread = std::thread::spawn(move || {
                let sess = sess_addr as WintunSessionHandle;
                while r_recv.load(Ordering::Relaxed) {
                    let mut size = 0u32;
                    let ptr = recv_fn(sess, &mut size);
                    if ptr.is_null() {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                    let pkt = std::slice::from_raw_parts(ptr, size as usize).to_vec();
                    rel_fn(sess, ptr);
                    if !pkt.is_empty() && tx_clone.blocking_send(pkt).is_err() {
                        break;
                    }
                }
            });

            // Pump inbound tunnel packets -> Wintun ring
            let ctrl_c = tokio::signal::ctrl_c();
            tokio::pin!(ctrl_c);
            loop {
                tokio::select! {
                    _ = &mut ctrl_c => {
                        info!("Ctrl+C received; tearing down Wintun TUN cleanly...");
                        break;
                    }
                    maybe_pkt = rx_from_tunnel.recv() => {
                        match maybe_pkt {
                            Some(pkt) if !pkt.is_empty() => {
                                let out_ptr = alloc_send(session, pkt.len() as u32);
                                if !out_ptr.is_null() {
                                    std::ptr::copy_nonoverlapping(pkt.as_ptr(), out_ptr, pkt.len());
                                    send_packet(session, out_ptr);
                                }
                            }
                            Some(_) => {}
                            None => {
                                warn!("MASQUE tunnel closed; stopping TUN");
                                break;
                            }
                        }
                    }
                }
            }

            running.store(false, Ordering::Relaxed);
            let _ = Command::new("route").args(["delete", "0.0.0.0", "mask", "128.0.0.0"]).output();
            let _ = Command::new("route").args(["delete", "128.0.0.0", "mask", "128.0.0.0"]).output();
            if let std::net::IpAddr::V4(gw_v4) = gateway_ip {
                let _ = Command::new("route").args(["delete", &gw_v4.to_string()]).output();
            }
            end_session(session);
            let _ = read_thread.join();
            close_adapter(adapter);
        }

        for t in tasks {
            t.abort();
        }
        Ok(())
    }

    fn detect_default_v4_gateway() -> Option<String> {
        let out = Command::new("route")
            .args(["print", "-4", "0.0.0.0"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
                return Some(cols[2].to_string());
            }
        }
        None
    }
}

pub async fn run_tun_mode(
    tunnel: ActiveTunnel,
    identity: &Identity,
    wintun_dll: Option<&Path>,
    _gateway: SocketAddr,
) -> Result<()> {
    #[cfg(windows)]
    {
        win_tun::run_wintun_bridge(tunnel, identity, wintun_dll).await
    }
    #[cfg(not(windows))]
    {
        let _ = (tunnel, identity, wintun_dll);
        anyhow::bail!("--tun is currently supported on Windows (via wintun.dll); use local SOCKS5/HTTP proxy on Unix")
    }
}
