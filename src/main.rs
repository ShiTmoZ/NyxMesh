mod cli;
mod desync;
mod ech;
mod exporter;
mod fragment;
mod hunter;
mod identity;
mod masque_h2;
mod masque_h3;
mod netstack;
mod opener;
mod pool;
mod proxy;
mod quic_socket;
mod speedtest;
mod sysproxy;
mod tls;
mod tun;
mod wireguard;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands, TransportArgs};
use exporter::{export_clash_yaml, generate_server_bundle, render_ios_export};
use hunter::{establish_best_tunnel, format_scoreboard, hunt_gateways, GatewayCache};
use identity::{Identity, RegOverrides};
use netstack::TunnelStack;
use proxy::{serve_proxies, SharedStack};
use speedtest::{fetch_trace, fetch_trace_via_socks5, run_upload_test, run_upload_test_via_socks5};
use std::sync::Arc;
use std::time::Duration;
use sysproxy::SystemProxyGuard;
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

fn reg_overrides_from_common(common: &TransportArgs) -> RegOverrides {
    RegOverrides {
        api_host: common.api_host.clone(),
        api_sni: common.api_sni.clone(),
        api_address: common.api_address.clone(),
        reg_proxy: common.reg_proxy.clone(),
    }
}

#[tokio::main]
#[allow(deprecated)]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    let default_level = if cli.verbose { "debug" } else { "info" };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();

    match cli.command {
        Commands::Register(args) => {
            let id = if let Some(src) = args.import_identity.as_deref() {
                Identity::import_from_file(src, &args.identity)?
            } else {
                let ov = RegOverrides {
                    api_host: args.api_host,
                    api_sni: args.api_sni,
                    api_address: args.api_address,
                    reg_proxy: args.reg_proxy,
                };
                Identity::load_or_register(&args.identity, args.force, &ov).await?
            };
            println!("Device ID   : {}", id.device_id);
            println!("Client IPv4 : {}", id.ipv4);
            println!("Client IPv6 : {}", id.ipv6);
            println!("Saved TOML  : {}", args.identity.display());
        }
        Commands::Hunt(args) => {
            let ov = reg_overrides_from_common(&args.common);
            let id = Identity::load_or_register(&args.common.identity, false, &ov).await?;
            let results = hunt_gateways(&args.common, &id).await?;
            println!("{}", format_scoreboard(&results));
        }
        Commands::ExportClash(args) => {
            let id =
                Identity::load_or_register(&args.identity, false, &RegOverrides::default()).await?;
            let cache = GatewayCache::load(&args.cache).unwrap_or_default();
            export_clash_yaml(&id, &cache.gateways, &args.output)?;
            println!(
                "[+] Exported Clash/Mihomo YAML with {} verified gateways to {}",
                cache.gateways.len(),
                args.output.display()
            );
        }
        Commands::ExportIos(args) => {
            let id =
                Identity::load_or_register(&args.identity, false, &RegOverrides::default()).await?;
            let cache = GatewayCache::load(&args.cache).unwrap_or_default();
            let rendered = render_ios_export(&args, &id, &cache.gateways)?;
            if let Some(out) = args.output.as_deref() {
                if let Some(p) = out.parent() {
                    if !p.as_os_str().is_empty() {
                        std::fs::create_dir_all(p)?;
                    }
                }
                std::fs::write(out, &rendered)?;
                println!("[+] Exported iOS config to {}", out.display());
            } else {
                println!("{}", rendered);
            }
        }
        Commands::ServerGen(args) => {
            let files = generate_server_bundle(&args)?;
            println!("[+] Generated standalone VPS + iOS config bundle:");
            for f in files {
                println!("    - {}", f.display());
            }
        }
        Commands::Speedtest(args) => {
            let bytes = args.size_mb.max(1) * 1024 * 1024;
            if let Some(socks_addr) = args.socks {
                println!("[*] Testing active SOCKS5 proxy at {}...", socks_addr);
                let trace = fetch_trace_via_socks5(socks_addr, Duration::from_secs(10)).await?;
                println!(
                    "[+] Exit Trace: ip={} | loc={} | colo={} | warp={}",
                    trace.ip, trace.loc, trace.colo, trace.warp
                );
                let rep =
                    run_upload_test_via_socks5(socks_addr, bytes, Duration::from_secs(75)).await?;
                println!(
                    "[+] Upload Result: HTTP={} | {}/{} MiB | {:.2}s | {:.2} Mbps",
                    rep.http_status,
                    rep.bytes_sent / (1024 * 1024),
                    args.size_mb,
                    rep.elapsed_secs,
                    rep.mbps
                );
            } else {
                let ov = reg_overrides_from_common(&args.common);
                let id = Identity::load_or_register(&args.common.identity, false, &ov).await?;
                let (tunnel, meta) = establish_best_tunnel(&args.common, &id).await?;
                let stack = TunnelStack::start(tunnel, &id, args.common.mtu)?;
                println!(
                    "[+] Tunnel Connected: {} via {} (SNI={}, RTT={}ms)",
                    meta.transport, meta.gateway, meta.sni, meta.rtt_ms
                );
                let trace = fetch_trace(&stack.handle, Duration::from_secs(10)).await?;
                println!(
                    "[+] Exit Trace: ip={} | loc={} | colo={} | warp={}",
                    trace.ip, trace.loc, trace.colo, trace.warp
                );
                let rep =
                    run_upload_test(&stack.handle, bytes, Duration::from_secs(75)).await?;
                println!(
                    "[+] Upload Result: HTTP={} | {}/{} MiB | {:.2}s | {:.2} Mbps",
                    rep.http_status,
                    rep.bytes_sent / (1024 * 1024),
                    args.size_mb,
                    rep.elapsed_secs,
                    rep.mbps
                );
                stack.shutdown();
            }
        }
        Commands::Run(args) => {
            run_engine(args).await?;
        }
        Commands::Tun(args) => {
            run_tun_engine(args).await?;
        }
    }

    Ok(())
}

async fn run_engine(args: cli::RunArgs) -> Result<()> {
    if args.tun {
        tun::preflight_check()?;
    }
    let ov = reg_overrides_from_common(&args.common);
    let identity = Identity::load_or_register(&args.common.identity, false, &ov).await?;
    let (tunnel, meta) = establish_best_tunnel(&args.common, &identity).await?;

    info!(
        gateway = %meta.gateway,
        transport = %meta.transport,
        opener = %meta.opener,
        fragment = meta.fragmented,
        sni = %meta.sni,
        rtt_ms = meta.rtt_ms,
        "Tunnel active"
    );

    if args.tun {
        return tun::run_tun_mode(
            tunnel,
            &identity,
            tun::TunOptions {
                wintun_dll: args.wintun_dll.as_deref(),
                adapter_name: "NyxMesh",
                dns: "1.1.1.1,1.0.0.1",
                bypass_lan: true,
                mtu: args.common.mtu,
            },
        )
        .await;
    }

    let stack = TunnelStack::start(tunnel, &identity, args.common.mtu)?;
    if let Ok(trace) = fetch_trace(&stack.handle, Duration::from_secs(8)).await {
        info!(
            ip = %trace.ip,
            loc = %trace.loc,
            colo = %trace.colo,
            warp = %trace.warp,
            "Verified exit location"
        );
    }

    let shared_stack: SharedStack = Arc::new(RwLock::new(stack.handle.clone()));
    let current_stack = Arc::new(tokio::sync::Mutex::new(Some(stack)));

    let proxy_guard = if args.sysproxy {
        Some(SystemProxyGuard::enable(args.http)?)
    } else {
        None
    };

    let proxy_stack = shared_stack.clone();
    let socks_addr = args.socks;
    let http_addr = args.http;
    let proxy_task = tokio::spawn(async move {
        if let Err(e) = serve_proxies(socks_addr, http_addr, proxy_stack).await {
            error!(error = %e, "Local proxy server stopped");
        }
    });

    let wd_args = args.common.clone();
    let wd_id = identity.clone();
    let wd_shared = shared_stack.clone();
    let wd_holder = current_stack.clone();
    let watchdog_task = tokio::spawn(async move {
        let mut consecutive_failures = 0u8;
        loop {
            tokio::time::sleep(Duration::from_secs(45)).await;
            let handle = { wd_shared.read().await.clone() };
            match fetch_trace(&handle, Duration::from_secs(8)).await {
                Ok(_) => {
                    consecutive_failures = 0;
                }
                Err(e) => {
                    consecutive_failures += 1;
                    warn!(
                        failures = consecutive_failures,
                        error = %e,
                        "Tunnel health check failed"
                    );
                    if consecutive_failures >= 2 {
                        warn!("Triggering automatic gateway failover...");
                        match establish_best_tunnel(&wd_args, &wd_id).await {
                            Ok((new_tunnel, new_meta)) => {
                                match TunnelStack::start(new_tunnel, &wd_id, wd_args.mtu) {
                                    Ok(new_stack) => {
                                        let new_handle = new_stack.handle.clone();
                                        *wd_shared.write().await = new_handle;
                                        if let Some(old) = wd_holder.lock().await.replace(new_stack)
                                        {
                                            old.shutdown();
                                        }
                                        consecutive_failures = 0;
                                        info!(
                                            gateway = %new_meta.gateway,
                                            transport = %new_meta.transport,
                                            sni = %new_meta.sni,
                                            "Failover complete"
                                        );
                                    }
                                    Err(se) => warn!(error = %se, "Failover stack start failed"),
                                }
                            }
                            Err(he) => warn!(error = %he, "Failover hunt failed; will retry"),
                        }
                    }
                }
            }
        }
    });

    info!("NyxMesh is running. Press Ctrl+C to stop cleanly.");
    tokio::signal::ctrl_c().await?;
    info!("Shutting down NyxMesh...");

    watchdog_task.abort();
    proxy_task.abort();
    if let Some(guard) = proxy_guard {
        guard.restore();
    }
    if let Some(st) = current_stack.lock().await.take() {
        st.shutdown();
    }
    Ok(())
}

async fn run_tun_engine(args: cli::TunArgs) -> Result<()> {
    tun::preflight_check()?;
    let ov = reg_overrides_from_common(&args.common);
    let identity = Identity::load_or_register(&args.common.identity, false, &ov).await?;
    let (tunnel, meta) = establish_best_tunnel(&args.common, &identity).await?;

    info!(
        gateway = %meta.gateway,
        transport = %meta.transport,
        opener = %meta.opener,
        fragment = meta.fragmented,
        sni = %meta.sni,
        rtt_ms = meta.rtt_ms,
        "TUN transport ready"
    );

    tun::run_tun_mode(
        tunnel,
        &identity,
        tun::TunOptions {
            wintun_dll: args.wintun_dll.as_deref(),
            adapter_name: &args.adapter_name,
            dns: &args.dns,
            bypass_lan: args.bypass_lan,
            mtu: args.common.mtu,
        },
    )
    .await
}
