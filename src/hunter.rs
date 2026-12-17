use crate::cli::{DesyncMode, NoiseProfile, OpenerKind, TransportArgs, TransportMode};
use crate::ech::resolve_ech_mode;
use crate::fragment::FragmentConfig;
use crate::identity::Identity;
use crate::masque_h2::connect_h2;
use crate::masque_h3::connect_h3;
use crate::netstack::TunnelStack;
use crate::pool::{
    build_h2_candidate_pool, build_h3_candidate_pool, build_wg_candidate_pool, parse_sni_list,
    Candidate,
};
use crate::speedtest::{fetch_trace, run_upload_test};
use crate::tls::ActiveTunnel;
use crate::wireguard::{connect_wireguard, AwgConfig};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use rustls::client::EchMode;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};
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

#[derive(Debug, Clone)]
struct HuntPass {
    proto: &'static str,
    opener: OpenerKind,
    noise: NoiseProfile,
    split_initial: bool,
    frag: Option<FragmentConfig>,
    desync: DesyncMode,
    use_awg: bool,
}

fn awg_from_args(args: &TransportArgs) -> AwgConfig {
    AwgConfig {
        jc: args.awg_jc,
        jmin: args.awg_jmin,
        jmax: args.awg_jmax,
        s1: args.awg_s1,
        s2: args.awg_s2,
        h1: args.awg_h1,
        h2: args.awg_h2,
        h3: args.awg_h3,
        h4: args.awg_h4,
    }
}

/// Hunt across candidate pools using real end-to-end trace and upload verification.
pub async fn hunt_gateways(
    args: &TransportArgs,
    identity: &Identity,
) -> Result<Vec<VerifiedGateway>> {
    let snis = parse_sni_list(&args.sni);
    let base_frag = FragmentConfig::from_ranges(
        &args.fragment_size,
        &args.fragment_delay,
        args.tls_record_split,
    )?;
    let ech_mode = resolve_ech_mode(
        args.ech.as_deref(),
        &args.ech_domain,
        &args.ech_dns,
        args.ech_grease,
    )
    .await?;

    let need_h3 = matches!(args.transport, TransportMode::H3 | TransportMode::Auto);
    let need_h2 = matches!(args.transport, TransportMode::H2 | TransportMode::Auto);
    let need_wg = matches!(
        args.transport,
        TransportMode::Wg | TransportMode::Awg | TransportMode::Auto
    );

    let h3_pool = if need_h3 {
        build_h3_candidate_pool(
            args.ip,
            &snis,
            args.endpoints_file.as_deref(),
            args.hunt_candidates,
        )
        .await?
    } else {
        Vec::new()
    };
    let h2_pool = if need_h2 {
        build_h2_candidate_pool(
            args.ip,
            &snis,
            args.endpoints_file.as_deref(),
            args.hunt_candidates,
        )
        .await?
    } else {
        Vec::new()
    };
    let wg_pool = if need_wg {
        build_wg_candidate_pool(
            args.ip,
            args.endpoints_file.as_deref(),
            args.hunt_candidates,
        )
        .await?
    } else {
        Vec::new()
    };

    let passes: Vec<HuntPass> = match args.transport {
        TransportMode::H3 => vec![HuntPass {
            proto: "h3",
            opener: args.opener,
            noise: args.noize,
            split_initial: args.quic_split_initial,
            frag: None,
            desync: DesyncMode::Off,
            use_awg: false,
        }],
        TransportMode::H2 => vec![HuntPass {
            proto: "h2",
            opener: OpenerKind::Off,
            noise: NoiseProfile::Off,
            split_initial: false,
            frag: if args.fragment || args.tls_record_split {
                Some(base_frag)
            } else {
                None
            },
            desync: args.desync,
            use_awg: false,
        }],
        TransportMode::Wg => vec![HuntPass {
            proto: "wg",
            opener: OpenerKind::Off,
            noise: args.noize,
            split_initial: false,
            frag: None,
            desync: DesyncMode::Off,
            use_awg: false,
        }],
        TransportMode::Awg => vec![HuntPass {
            proto: "awg",
            opener: OpenerKind::Off,
            noise: args.noize,
            split_initial: false,
            frag: None,
            desync: DesyncMode::Off,
            use_awg: true,
        }],
        TransportMode::Auto => {
            let mut rec_frag = base_frag;
            rec_frag.record_split = true;
            vec![
                HuntPass {
                    proto: "h3",
                    opener: args.opener,
                    noise: args.noize,
                    split_initial: args.quic_split_initial,
                    frag: None,
                    desync: DesyncMode::Off,
                    use_awg: false,
                },
                HuntPass {
                    proto: "h3",
                    opener: OpenerKind::QuicV2,
                    noise: NoiseProfile::Gfw,
                    split_initial: true,
                    frag: None,
                    desync: DesyncMode::Off,
                    use_awg: false,
                },
                HuntPass {
                    proto: "h2",
                    opener: OpenerKind::Off,
                    noise: NoiseProfile::Off,
                    split_initial: false,
                    frag: Some(rec_frag),
                    desync: DesyncMode::Off,
                    use_awg: false,
                },
                HuntPass {
                    proto: "h2",
                    opener: OpenerKind::Off,
                    noise: NoiseProfile::Off,
                    split_initial: false,
                    frag: Some(rec_frag),
                    desync: DesyncMode::FakeTtl,
                    use_awg: false,
                },
                HuntPass {
                    proto: "awg",
                    opener: OpenerKind::Off,
                    noise: NoiseProfile::Gfw,
                    split_initial: false,
                    frag: None,
                    desync: DesyncMode::Off,
                    use_awg: true,
                },
            ]
        }
    };

    let mut all_verified: Vec<VerifiedGateway> = Vec::new();
    for pass in passes {
        let pool = match pass.proto {
            "h3" => &h3_pool,
            "h2" => &h2_pool,
            "wg" | "awg" => &wg_pool,
            _ => &h3_pool,
        };

        info!(
            transport = pass.proto,
            opener = %pass.opener,
            fragment = pass.frag.is_some(),
            desync = ?pass.desync,
            candidates = pool.len(),
            verify_kb = args.hunt_verify_kb,
            "Starting upload-aware gateway hunt..."
        );

        let results =
            run_probe_pass(pool, &pass, args, ech_mode.clone(), identity).await;
        let upload_clean_count = results.iter().filter(|g| g.upload_passed).count();
        all_verified.extend(results);

        if args.transport == TransportMode::Auto && upload_clean_count > 0 {
            break;
        }
        if args.transport == TransportMode::Auto && upload_clean_count == 0 {
            warn!(
                proto = pass.proto,
                "No upload-clean gateways found in this pass; cascading to next evasion tier..."
            );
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
            info!(
                "Saved {} verified gateways to {}",
                all_verified.len(),
                args.cache.display()
            );
        }
    }

    Ok(all_verified)
}

async fn run_probe_pass(
    pool: &[Candidate],
    pass: &HuntPass,
    args: &TransportArgs,
    ech_mode: Option<EchMode>,
    identity: &Identity,
) -> Vec<VerifiedGateway> {
    let sem = Arc::new(Semaphore::new(args.concurrency.max(1)));
    let mut handles = Vec::with_capacity(pool.len());

    for cand in pool.iter().cloned() {
        let permit_sem = sem.clone();
        let id_clone = identity.clone();
        let pass_clone = pass.clone();
        let args_clone = args.clone();
        let ech_clone = ech_mode.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            probe_single_candidate(cand, &pass_clone, &args_clone, ech_clone, &id_clone).await
        }));
    }

    let mut survivors = Vec::new();
    for h in handles {
        if let Ok(Some((gw, _))) = h.await {
            survivors.push(gw);
        }
    }
    survivors
}

async fn probe_single_candidate(
    cand: Candidate,
    pass: &HuntPass,
    args: &TransportArgs,
    ech_mode: Option<EchMode>,
    identity: &Identity,
) -> Option<(VerifiedGateway, Option<ActiveTunnel>)> {
    probe_candidate_inner(cand, pass, args, ech_mode, identity, false).await
}

async fn probe_candidate_inner(
    cand: Candidate,
    pass: &HuntPass,
    args: &TransportArgs,
    ech_mode: Option<EchMode>,
    identity: &Identity,
    keep_live: bool,
) -> Option<(VerifiedGateway, Option<ActiveTunnel>)> {
    let connect_timeout = Duration::from_secs(8);
    let awg = awg_from_args(args);

    let tunnel = match pass.proto {
        "h3" => {
            connect_h3(
                cand.addr,
                &cand.sni,
                pass.opener,
                pass.noise,
                pass.split_initial,
                args.tls_profile,
                ech_mode,
                identity,
                args.insecure,
                args.mtu,
                connect_timeout,
            )
            .await
        }
        "h2" => {
            connect_h2(
                cand.addr,
                &cand.sni,
                pass.frag,
                pass.desync,
                args.fake_ttl,
                &args.fake_sni,
                args.tls_profile,
                ech_mode,
                identity,
                args.insecure,
                connect_timeout,
            )
            .await
        }
        "wg" | "awg" => {
            connect_wireguard(
                cand.addr,
                identity,
                args.wg_peer_key.as_deref(),
                &awg,
                pass.noise,
                pass.use_awg,
                connect_timeout,
            )
            .await
        }
        _ => return None,
    };

    let tunnel = match tunnel {
        Ok(t) => t,
        Err(e) => {
            debug!(addr = %cand.addr, sni = %cand.sni, proto = pass.proto, error = %e, "candidate handshake failed");
            return None;
        }
    };

    let rtt_ms = tunnel.rtt_ms;
    let stack = match TunnelStack::start(tunnel, identity, args.mtu) {
        Ok(s) => s,
        Err(e) => {
            debug!(addr = %cand.addr, error = %e, "failed to start probe netstack");
            return None;
        }
    };

    let trace = match fetch_trace(&stack.handle, Duration::from_secs(9)).await {
        Ok(t) => t,
        Err(e) => {
            debug!(addr = %cand.addr, sni = %cand.sni, error = %e, "candidate trace failed");
            stack.shutdown();
            return None;
        }
    };

    let (upload_passed, upload_mbps) = if args.hunt_verify_kb == 0 {
        (true, 0.0)
    } else {
        match run_upload_test(
            &stack.handle,
            args.hunt_verify_kb * 1024,
            Duration::from_secs(20),
        )
        .await
        {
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

    if keep_live && !upload_passed {
        stack.shutdown();
        return None;
    }

    let live_tunnel = if keep_live {
        match stack.into_tunnel().await {
            Ok(t) => Some(t),
            Err(e) => {
                debug!(addr = %cand.addr, error = %e, "failed to reclaim live verified tunnel");
                return None;
            }
        }
    } else {
        stack.shutdown();
        None
    };

    let res = VerifiedGateway {
        gateway: cand.addr,
        sni: cand.sni,
        transport: pass.proto.to_string(),
        opener: if pass.proto == "h3" {
            pass.opener.to_string()
        } else {
            "none".to_string()
        },
        fragmented: pass.frag.is_some(),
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

    Some((res, live_tunnel))
}

async fn hunt_and_connect_live(
    args: &TransportArgs,
    identity: &Identity,
) -> Result<(ActiveTunnel, VerifiedGateway)> {
    let snis = parse_sni_list(&args.sni);
    let base_frag = FragmentConfig::from_ranges(
        &args.fragment_size,
        &args.fragment_delay,
        args.tls_record_split,
    )?;
    let ech_mode = resolve_ech_mode(
        args.ech.as_deref(),
        &args.ech_domain,
        &args.ech_dns,
        args.ech_grease,
    )
    .await?;

    let need_h3 = matches!(args.transport, TransportMode::H3 | TransportMode::Auto);
    let need_h2 = matches!(args.transport, TransportMode::H2 | TransportMode::Auto);
    let need_wg = matches!(
        args.transport,
        TransportMode::Wg | TransportMode::Awg | TransportMode::Auto
    );

    let h3_pool = if need_h3 {
        build_h3_candidate_pool(
            args.ip,
            &snis,
            args.endpoints_file.as_deref(),
            args.hunt_candidates,
        )
        .await?
    } else {
        Vec::new()
    };
    let h2_pool = if need_h2 {
        build_h2_candidate_pool(
            args.ip,
            &snis,
            args.endpoints_file.as_deref(),
            args.hunt_candidates,
        )
        .await?
    } else {
        Vec::new()
    };
    let wg_pool = if need_wg {
        build_wg_candidate_pool(
            args.ip,
            args.endpoints_file.as_deref(),
            args.hunt_candidates,
        )
        .await?
    } else {
        Vec::new()
    };

    let passes: Vec<HuntPass> = match args.transport {
        TransportMode::H3 => vec![HuntPass {
            proto: "h3",
            opener: args.opener,
            noise: args.noize,
            split_initial: args.quic_split_initial,
            frag: None,
            desync: DesyncMode::Off,
            use_awg: false,
        }],
        TransportMode::H2 => vec![HuntPass {
            proto: "h2",
            opener: OpenerKind::Off,
            noise: NoiseProfile::Off,
            split_initial: false,
            frag: if args.fragment || args.tls_record_split {
                Some(base_frag)
            } else {
                None
            },
            desync: args.desync,
            use_awg: false,
        }],
        TransportMode::Wg => vec![HuntPass {
            proto: "wg",
            opener: OpenerKind::Off,
            noise: args.noize,
            split_initial: false,
            frag: None,
            desync: DesyncMode::Off,
            use_awg: false,
        }],
        TransportMode::Awg => vec![HuntPass {
            proto: "awg",
            opener: OpenerKind::Off,
            noise: args.noize,
            split_initial: false,
            frag: None,
            desync: DesyncMode::Off,
            use_awg: true,
        }],
        TransportMode::Auto => {
            let mut rec_frag = base_frag;
            rec_frag.record_split = true;
            vec![
                HuntPass {
                    proto: "h3",
                    opener: args.opener,
                    noise: args.noize,
                    split_initial: args.quic_split_initial,
                    frag: None,
                    desync: DesyncMode::Off,
                    use_awg: false,
                },
                HuntPass {
                    proto: "h3",
                    opener: OpenerKind::QuicV2,
                    noise: NoiseProfile::Gfw,
                    split_initial: true,
                    frag: None,
                    desync: DesyncMode::Off,
                    use_awg: false,
                },
                HuntPass {
                    proto: "h2",
                    opener: OpenerKind::Off,
                    noise: NoiseProfile::Off,
                    split_initial: false,
                    frag: Some(rec_frag),
                    desync: DesyncMode::Off,
                    use_awg: false,
                },
                HuntPass {
                    proto: "h2",
                    opener: OpenerKind::Off,
                    noise: NoiseProfile::Off,
                    split_initial: false,
                    frag: Some(rec_frag),
                    desync: DesyncMode::FakeTtl,
                    use_awg: false,
                },
                HuntPass {
                    proto: "awg",
                    opener: OpenerKind::Off,
                    noise: NoiseProfile::Gfw,
                    split_initial: false,
                    frag: None,
                    desync: DesyncMode::Off,
                    use_awg: true,
                },
            ]
        }
    };

    for pass in passes {
        let pool = match pass.proto {
            "h3" => &h3_pool,
            "h2" => &h2_pool,
            "wg" | "awg" => &wg_pool,
            _ => &h3_pool,
        };

        info!(
            transport = pass.proto,
            opener = %pass.opener,
            fragment = pass.frag.is_some(),
            desync = ?pass.desync,
            candidates = pool.len(),
            verify_kb = args.hunt_verify_kb,
            "Starting live upload-aware gateway hunt..."
        );

        let sem = Arc::new(Semaphore::new(args.concurrency.max(1)));
        let (win_tx, mut win_rx) = mpsc::channel::<(VerifiedGateway, ActiveTunnel)>(16);
        let mut handles = Vec::with_capacity(pool.len());

        for cand in pool.iter().cloned() {
            let permit_sem = sem.clone();
            let id_clone = identity.clone();
            let pass_clone = pass.clone();
            let args_clone = args.clone();
            let ech_clone = ech_mode.clone();
            let tx = win_tx.clone();

            handles.push(tokio::spawn(async move {
                let Ok(_permit) = permit_sem.acquire_owned().await else {
                    return;
                };
                if let Some((gw, Some(tun))) = probe_candidate_inner(
                    cand,
                    &pass_clone,
                    &args_clone,
                    ech_clone,
                    &id_clone,
                    true,
                )
                .await
                {
                    let _ = tx.send((gw, tun)).await;
                }
            }));
        }
        drop(win_tx);

        if let Some((gw, live_tun)) = win_rx.recv().await {
            for h in &handles {
                h.abort();
            }
            while let Ok((_extra_gw, extra_tun)) = win_rx.try_recv() {
                for t in extra_tun.into_parts().6 {
                    t.abort();
                }
            }
            let cache = GatewayCache {
                gateways: vec![gw.clone()],
            };
            let _ = cache.save(&args.cache);
            info!(
                gateway = %gw.gateway,
                transport = %gw.transport,
                sni = %gw.sni,
                mbps = format!("{:.2}", gw.upload_mbps),
                "Using verified live tunnel directly (zero-reconnect)"
            );
            return Ok((live_tun, gw));
        }

        if args.transport == TransportMode::Auto {
            warn!(
                proto = pass.proto,
                "No upload-clean gateways found in this pass; cascading to next evasion tier..."
            );
        }
    }

    Err(anyhow!(
        "exhausted all candidate gateways without establishing a working tunnel"
    ))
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

pub fn format_scoreboard(gateways: &[VerifiedGateway]) -> String {
    if gateways.is_empty() {
        return "No working gateways found.".to_string();
    }
    let mut out = String::new();
    out.push_str("\n=========================================================================================\n");
    out.push_str(" NYXMESH GATEWAY HUNT SCOREBOARD (Trace + Upload Verification)\n");
    out.push_str("=========================================================================================\n");
    out.push_str("Gateway                | Proto  | SNI             | RTT   | Upload     | Colo | Exit IP\n");
    out.push_str("-----------------------------------------------------------------------------------------\n");
    for g in gateways {
        let up_str = if g.upload_passed {
            format!("{:>5.2} Mbps", g.upload_mbps)
        } else {
            "PACKET-CUT".to_string()
        };
        let proto = if g.transport == "h3" {
            format!("h3/{}", g.opener)
        } else if g.transport == "h2" && g.fragmented {
            "h2/frg".to_string()
        } else {
            g.transport.clone()
        };
        out.push_str(&format!(
            "{:<22} | {:<6} | {:<15} | {:>4}ms | {:<10} | {:<4} | {}\n",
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
) -> Result<(ActiveTunnel, VerifiedGateway)> {
    let base_frag = FragmentConfig::from_ranges(
        &args.fragment_size,
        &args.fragment_delay,
        args.tls_record_split,
    )?;
    let ech_mode = resolve_ech_mode(
        args.ech.as_deref(),
        &args.ech_domain,
        &args.ech_dns,
        args.ech_grease,
    )
    .await?;
    let snis = parse_sni_list(&args.sni);
    let awg = awg_from_args(args);

    if let Some(peer) = args.peer {
        let sni = snis[0].clone();
        let modes: Vec<&str> = match args.transport {
            TransportMode::H3 => vec!["h3"],
            TransportMode::H2 => vec!["h2"],
            TransportMode::Wg => vec!["wg"],
            TransportMode::Awg => vec!["awg"],
            TransportMode::Auto => vec!["h3", "h2", "awg"],
        };
        let mut last_err = None;
        for mode in modes {
            let res = match mode {
                "h3" => {
                    connect_h3(
                        peer,
                        &sni,
                        args.opener,
                        args.noize,
                        args.quic_split_initial,
                        args.tls_profile,
                        ech_mode.clone(),
                        identity,
                        args.insecure,
                        args.mtu,
                        Duration::from_secs(10),
                    )
                    .await
                }
                "h2" => {
                    let mut frag = base_frag;
                    if args.transport == TransportMode::Auto {
                        frag.record_split = true;
                    }
                    let frag_opt = if args.fragment
                        || args.tls_record_split
                        || args.transport == TransportMode::Auto
                    {
                        Some(frag)
                    } else {
                        None
                    };
                    connect_h2(
                        peer,
                        &sni,
                        frag_opt,
                        args.desync,
                        args.fake_ttl,
                        &args.fake_sni,
                        args.tls_profile,
                        ech_mode.clone(),
                        identity,
                        args.insecure,
                        Duration::from_secs(10),
                    )
                    .await
                }
                "wg" | "awg" => {
                    connect_wireguard(
                        peer,
                        identity,
                        args.wg_peer_key.as_deref(),
                        &awg,
                        args.noize,
                        mode == "awg",
                        Duration::from_secs(10),
                    )
                    .await
                }
                _ => unreachable!(),
            };
            match res {
                Ok(t) => {
                    let meta = VerifiedGateway {
                        gateway: peer,
                        sni: sni.clone(),
                        transport: mode.to_string(),
                        opener: args.opener.to_string(),
                        fragmented: args.fragment || args.tls_record_split,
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

    if !args.no_cache {
        if let Ok(mut cache) = GatewayCache::load(&args.cache) {
            sort_gateways(&mut cache.gateways);
            for gw in cache.gateways.into_iter().filter(|g| g.upload_passed).take(2) {
                let matches_mode = match args.transport {
                    TransportMode::Auto => true,
                    TransportMode::H3 => gw.transport == "h3",
                    TransportMode::H2 => gw.transport == "h2",
                    TransportMode::Wg => gw.transport == "wg",
                    TransportMode::Awg => gw.transport == "awg",
                };
                if !matches_mode {
                    continue;
                }
                info!(gateway = %gw.gateway, transport = %gw.transport, sni = %gw.sni, "Trying cached verified gateway...");
                if let Ok(t) = connect_verified(
                    &gw,
                    args,
                    base_frag,
                    ech_mode.clone(),
                    &awg,
                    identity,
                    Duration::from_secs(6),
                )
                .await
                {
                    return Ok((t, gw));
                }
            }
        }
    }

    hunt_and_connect_live(args, identity).await
}

async fn connect_verified(
    gw: &VerifiedGateway,
    args: &TransportArgs,
    base_frag: FragmentConfig,
    ech_mode: Option<EchMode>,
    awg: &AwgConfig,
    identity: &Identity,
    timeout: Duration,
) -> Result<ActiveTunnel> {
    let parsed_opener = match gw.opener.as_str() {
        "stun" => OpenerKind::Stun,
        "quic-v2" => OpenerKind::QuicV2,
        "auto" => OpenerKind::Auto,
        "noise" => OpenerKind::Noise,
        "off" => OpenerKind::Off,
        _ => args.opener,
    };
    match gw.transport.as_str() {
        "h3" => {
            connect_h3(
                gw.gateway,
                &gw.sni,
                parsed_opener,
                args.noize,
                args.quic_split_initial,
                args.tls_profile,
                ech_mode,
                identity,
                args.insecure,
                args.mtu,
                timeout,
            )
            .await
        }
        "h2" => {
            let frag_opt = if gw.fragmented || args.fragment || args.tls_record_split {
                Some(base_frag)
            } else {
                None
            };
            connect_h2(
                gw.gateway,
                &gw.sni,
                frag_opt,
                args.desync,
                args.fake_ttl,
                &args.fake_sni,
                args.tls_profile,
                ech_mode,
                identity,
                args.insecure,
                timeout,
            )
            .await
        }
        "wg" | "awg" => {
            connect_wireguard(
                gw.gateway,
                identity,
                args.wg_peer_key.as_deref(),
                awg,
                args.noize,
                gw.transport == "awg",
                timeout,
            )
            .await
        }
        other => anyhow::bail!("unknown transport {}", other),
    }
}
