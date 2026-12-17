use crate::cli::{OpenerKind, TransportArgs, TransportMode};
use crate::fragment::FragmentConfig;
use crate::identity::Identity;
use crate::masque_h2::connect_h2;
use crate::masque_h3::connect_h3;
use crate::netstack::TunnelStack;
use crate::pool::{build_candidate_pool, parse_sni_list, Candidate};
use crate::speedtest::{fetch_trace, run_upload_test};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedGateway {
    pub gateway: SocketAddr,
    pub sni: String,
    pub transport: String,
    pub opener: String,
    pub fragmented: bool,
    pub rtt_ms: u64,
    pub upload_passed: bool,
    pub upload_mbps: f64,
    pub exit_ip: String,
    pub colo: String,
    pub verified_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GatewayCache {
    pub gateways: Vec<VerifiedGateway>,
}

impl GatewayCache {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read gateway cache {}", path.display()))?;
        let cache: GatewayCache = toml::from_str(&raw)
            .with_context(|| format!("failed to parse gateway cache {}", path.display()))?;
        Ok(cache)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, raw)
            .with_context(|| format!("failed to save gateway cache {}", path.display()))?;
        Ok(())
    }
}

/// Hunt across candidate pools using real end-to-end trace and upload verification.
pub async fn hunt_gateways(
    args: &TransportArgs,
    identity: &Identity,
) -> Result<Vec<VerifiedGateway>> {
    let snis = parse_sni_list(&args.sni);
    let frag_cfg = FragmentConfig::from_ranges(&args.fragment_size, &args.fragment_delay)?;

    let pool = build_candidate_pool(
        args.ip,
        &snis,
        args.endpoints_file.as_deref(),
        args.hunt_candidates,
    )
    .await?;

    let passes: Vec<(&'static str, bool)> = match args.transport {
        TransportMode::H3 => vec![("h3", false)],
        TransportMode::H2 => vec![("h2", args.fragment)],
        TransportMode::Auto => vec![("h3", false), ("h2", true)],
    };

    let mut all_verified: Vec<VerifiedGateway> = Vec::new();
    for (transport_mode, use_frag) in passes {
        info!(
            transport = transport_mode,
            opener = %args.opener,
            fragment = use_frag,
            candidates = pool.len(),
            verify_kb = args.hunt_verify_kb,
            "Starting upload-aware MASQUE gateway hunt..."
        );

        let results = run_probe_pass(
            &pool,
            transport_mode,
            args.opener,
            if use_frag { Some(frag_cfg) } else { None },
            identity,
            args.mtu,
            args.hunt_verify_kb,
            args.concurrency.max(1),
        )
        .await;

        let upload_clean_count = results.iter().filter(|g| g.upload_passed).count();
        all_verified.extend(results);

        // In auto mode, stop early if H3 already produced upload-clean gateways
        if args.transport == TransportMode::Auto && upload_clean_count > 0 {
            break;
        }
        if args.transport == TransportMode::Auto && upload_clean_count == 0 {
            warn!("No upload-clean gateways found on H3; falling back to H2 + ClientHello fragmentation");
        }
    }

    sort_gateways(&mut all_verified);

    if !all_verified.is_empty() {
        let cache = GatewayCache {
            gateways: all_verified.clone(),
        };
        if let Err(e) = cache.save(&args.cache) {
            warn!(error = %e, "Failed to write gateway cache");
        } else {
            info!("Saved {} verified gateways to {}", all_verified.len(), args.cache.display());
        }
    }

    Ok(all_verified)
}

#[allow(clippy::too_many_arguments)]
async fn run_probe_pass(
    pool: &[Candidate],
    transport_mode: &str,
    opener: OpenerKind,
    frag_cfg: Option<FragmentConfig>,
    identity: &Identity,
    mtu: u16,
    verify_kb: usize,
    concurrency: usize,
) -> Vec<VerifiedGateway> {
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut handles = Vec::with_capacity(pool.len());

    for cand in pool.iter().cloned() {
        let permit_sem = sem.clone();
        let id_clone = identity.clone();
        let mode = transport_mode.to_string();

        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            probe_single_candidate(cand, &mode, opener, frag_cfg, &id_clone, mtu, verify_kb).await
        }));
    }

    let mut survivors = Vec::new();
    for h in handles {
        if let Ok(Some(gw)) = h.await {
            survivors.push(gw);
        }
    }
    survivors
}

async fn probe_single_candidate(
    cand: Candidate,
    transport_mode: &str,
    opener: OpenerKind,
    frag_cfg: Option<FragmentConfig>,
    identity: &Identity,
    mtu: u16,
    verify_kb: usize,
) -> Option<VerifiedGateway> {
    let connect_timeout = Duration::from_secs(7);
    let tunnel = match transport_mode {
        "h3" => connect_h3(cand.addr, &cand.sni, opener, identity, mtu, connect_timeout).await,
        "h2" => connect_h2(cand.addr, &cand.sni, frag_cfg, identity, connect_timeout).await,
        _ => return None,
    };

    let tunnel = match tunnel {
        Ok(t) => t,
        Err(e) => {
            debug!(addr = %cand.addr, sni = %cand.sni, error = %e, "candidate handshake failed");
            return None;
        }
    };

    let rtt_ms = tunnel.rtt_ms;
    let stack = match TunnelStack::start(tunnel, identity, mtu) {
        Ok(s) => s,
        Err(e) => {
            debug!(addr = %cand.addr, error = %e, "failed to start probe netstack");
            return None;
        }
    };

    // Stage 1: Verify end-to-end tunnel data plane via /cdn-cgi/trace
    let trace = match fetch_trace(&stack.handle, Duration::from_secs(7)).await {
        Ok(t) => t,
        Err(e) => {
            debug!(addr = %cand.addr, sni = %cand.sni, error = %e, "candidate trace failed");
            stack.shutdown();
            return None;
        }
    };

    // Stage 2: Verify upload path isn't packet-cut
    let (upload_passed, upload_mbps) = if verify_kb == 0 {
        (true, 0.0)
    } else {
        match run_upload_test(&stack.handle, verify_kb * 1024, Duration::from_secs(20)).await {
            Ok(rep) if rep.http_status == 200 => (true, rep.mbps),
            Ok(rep) => {
                debug!(addr = %cand.addr, status = rep.http_status, "upload check non-200");
                (false, 0.0)
            }
            Err(e) => {
                debug!(addr = %cand.addr, sni = %cand.sni, error = %e, "upload check failed (possible packet-cut)");
                (false, 0.0)
            }
        }
    };

    stack.shutdown();

    let res = VerifiedGateway {
        gateway: cand.addr,
        sni: cand.sni,
        transport: transport_mode.to_string(),
        opener: if transport_mode == "h3" {
            opener.to_string()
        } else {
            "none".to_string()
        },
        fragmented: frag_cfg.is_some(),
        rtt_ms,
        upload_passed,
        upload_mbps,
        exit_ip: trace.ip,
        colo: trace.colo,
        verified_at: Utc::now().to_rfc3339(),
    };

    info!(
        gateway = %res.gateway,
        source = cand.source,
        transport = %res.transport,
        sni = %res.sni,
        rtt_ms = res.rtt_ms,
        upload_ok = res.upload_passed,
        mbps = format!("{:.2}", res.upload_mbps),
        colo = %res.colo,
        "Verified candidate"
    );

    Some(res)
}

pub fn sort_gateways(gateways: &mut [VerifiedGateway]) {
    gateways.sort_by(|a, b| {
        b.upload_passed
            .cmp(&a.upload_passed)
            .then_with(|| {
                b.upload_mbps
                    .partial_cmp(&a.upload_mbps)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
    });
}

/// Format a scoreboard table of hunted gateways.
pub fn format_scoreboard(gateways: &[VerifiedGateway]) -> String {
    if gateways.is_empty() {
        return "No working MASQUE gateways found.".to_string();
    }
    let mut out = String::new();
    out.push_str("\n=========================================================================================\n");
    out.push_str(" NYXMESH GATEWAY HUNT SCOREBOARD (Trace + Upload Verification)\n");
    out.push_str("=========================================================================================\n");
    out.push_str("Gateway                | Proto | SNI             | RTT   | Upload     | Colo | Exit IP\n");
    out.push_str("-----------------------------------------------------------------------------------------\n");
    for g in gateways {
        let up_str = if g.upload_passed {
            format!("{:>5.2} Mbps", g.upload_mbps)
        } else {
            "PACKET-CUT".to_string()
        };
        let proto = if g.transport == "h3" {
            format!("h3/{}", g.opener)
        } else if g.fragmented {
            "h2/frg".to_string()
        } else {
            "h2".to_string()
        };
        out.push_str(&format!(
            "{:<22} | {:<5} | {:<15} | {:>4}ms | {:<10} | {:<4} | {}\n",
            g.gateway, proto, g.sni, g.rtt_ms, up_str, g.colo, g.exit_ip
        ));
    }
    out.push_str("=========================================================================================\n");
    out
}

/// Connect using either `--peer`, valid cached gateways, or a fresh upload-aware hunt.
pub async fn establish_best_tunnel(
    args: &TransportArgs,
    identity: &Identity,
) -> Result<(crate::tls::ActiveTunnel, VerifiedGateway)> {
    let frag_cfg = FragmentConfig::from_ranges(&args.fragment_size, &args.fragment_delay)?;
    let snis = parse_sni_list(&args.sni);

    // 1. Explicit pinned peer
    if let Some(peer) = args.peer {
        let sni = snis[0].clone();
        let modes: Vec<(&str, bool)> = match args.transport {
            TransportMode::H3 => vec![("h3", false)],
            TransportMode::H2 => vec![("h2", args.fragment)],
            TransportMode::Auto => vec![("h3", false), ("h2", true)],
        };
        let mut last_err = None;
        for (mode, use_frag) in modes {
            let res = match mode {
                "h3" => connect_h3(peer, &sni, args.opener, identity, args.mtu, Duration::from_secs(10)).await,
                "h2" => connect_h2(peer, &sni, if use_frag { Some(frag_cfg) } else { None }, identity, Duration::from_secs(10)).await,
                _ => unreachable!(),
            };
            match res {
                Ok(t) => {
                    let meta = VerifiedGateway {
                        gateway: peer,
                        sni: sni.clone(),
                        transport: mode.to_string(),
                        opener: args.opener.to_string(),
                        fragmented: use_frag,
                        rtt_ms: t.rtt_ms,
                        upload_passed: true,
                        upload_mbps: 0.0,
                        exit_ip: "-".into(),
                        colo: "-".into(),
                        verified_at: Utc::now().to_rfc3339(),
                    };
                    return Ok((t, meta));
                }
                Err(e) => {
                    warn!(peer = %peer, mode, error = %e, "Pinned peer attempt failed");
                    last_err = Some(e);
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| anyhow!("failed to connect to pinned peer {}", peer)));
    }

    // 2. Try cached verified gateways first unless --no-cache
    if !args.no_cache {
        if let Ok(mut cache) = GatewayCache::load(&args.cache) {
            sort_gateways(&mut cache.gateways);
            for gw in cache.gateways.into_iter().filter(|g| g.upload_passed).take(3) {
                let matches_mode = match args.transport {
                    TransportMode::Auto => true,
                    TransportMode::H3 => gw.transport == "h3",
                    TransportMode::H2 => gw.transport == "h2",
                };
                if !matches_mode {
                    continue;
                }
                info!(gateway = %gw.gateway, transport = %gw.transport, sni = %gw.sni, "Trying cached verified gateway...");
                let res = if gw.transport == "h3" {
                    connect_h3(gw.gateway, &gw.sni, args.opener, identity, args.mtu, Duration::from_secs(8)).await
                } else {
                    connect_h2(
                        gw.gateway,
                        &gw.sni,
                        if gw.fragmented || args.fragment { Some(frag_cfg) } else { None },
                        identity,
                        Duration::from_secs(8),
                    )
                    .await
                };
                if let Ok(t) = res {
                    return Ok((t, gw));
                }
            }
        }
    }

    // 3. Full dynamic hunt
    let hunted = hunt_gateways(args, identity).await?;
    for gw in hunted {
        let res = if gw.transport == "h3" {
            connect_h3(gw.gateway, &gw.sni, args.opener, identity, args.mtu, Duration::from_secs(8)).await
        } else {
            connect_h2(
                gw.gateway,
                &gw.sni,
                if gw.fragmented || args.fragment { Some(frag_cfg) } else { None },
                identity,
                Duration::from_secs(8),
            )
            .await
        };
        if let Ok(t) = res {
            return Ok((t, gw));
        }
    }

    Err(anyhow!("exhausted all candidate gateways without establishing a working MASQUE tunnel"))
}
