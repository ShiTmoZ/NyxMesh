use crate::cli::IpFamily;
use anyhow::{Context, Result};
use rand::seq::SliceRandom;
use rand::Rng;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use tokio::net::lookup_host;
use tracing::debug;

/// Curated SNI rotation pool spanning widely reachable domains.
pub const DEFAULT_SNIS: &[&str] = &[
    "chatgpt.com",
    "www.chess.com",
    "grok.com",
    "github.com",
    "speedtest.net",
    "npmjs.com",
    "discord.com",
    "sciencedirect.com",
];

/// Primary Cloudflare Anycast MASQUE IPv4 prefixes (`AS13335` / `AS209242`).
pub const PRIMARY_MASQUE_V4_PREFIXES: &[([u8; 3], u8, u8)] = &[
    ([162, 159, 198], 1, 254),
    ([162, 159, 199], 1, 254),
];

/// Extended Cloudflare Anycast MASQUE IPv4 prefixes.
#[allow(dead_code)]
pub const EXTENDED_MASQUE_V4_PREFIXES: &[([u8; 3], u8, u8)] = &[
    ([162, 159, 196], 1, 254),
    ([162, 159, 197], 1, 254),
];

/// Cloudflare WireGuard IPv4 prefixes (`162.159.192.0/24`, `.193`, `.195`, `188.114.96.0/22`).
pub const WG_V4_PREFIXES: &[([u8; 3], u8, u8)] = &[
    ([162, 159, 192], 1, 254),
    ([162, 159, 193], 1, 254),
    ([162, 159, 195], 1, 254),
    ([188, 114, 96], 1, 254),
    ([188, 114, 97], 1, 254),
    ([188, 114, 98], 1, 254),
    ([188, 114, 99], 1, 254),
];

/// Cloudflare MASQUE IPv6 /48 bases (`2606:4700:103::/48`, `2606:4700:104::/48`).
pub const MASQUE_V6_BASES: &[u16] = &[0x0103, 0x0104];

/// Verified priority IPv4 anycast anchors ordered by empirical reliability.
pub const PRIORITY_V4_ANCHORS: &[Ipv4Addr] = &[
    Ipv4Addr::new(162, 159, 198, 2),
    Ipv4Addr::new(162, 159, 199, 1),
    Ipv4Addr::new(162, 159, 199, 2),
    Ipv4Addr::new(162, 159, 198, 1),
];

/// Verified priority WireGuard IPv4 anchors.
pub const PRIORITY_WG_V4_ANCHORS: &[Ipv4Addr] = &[
    Ipv4Addr::new(162, 159, 192, 1),
    Ipv4Addr::new(162, 159, 193, 1),
    Ipv4Addr::new(162, 159, 195, 1),
    Ipv4Addr::new(188, 114, 96, 1),
    Ipv4Addr::new(188, 114, 97, 1),
];

/// Verified priority IPv6 anycast anchors.
pub const PRIORITY_V6_ANCHORS: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, 2),
    Ipv6Addr::new(0x2606, 0x4700, 0x0104, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2606, 0x4700, 0x0104, 0, 0, 0, 0, 2),
];

/// Standard MASQUE ports ordered by empirical reliability (443 carries highest weight).
pub const MASQUE_PORTS: &[u16] = &[443, 8443, 4500, 500, 1701, 4443, 8095];

/// Standard Cloudflare WARP WireGuard ports.
pub const WG_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 946, 1843, 2371, 4177, 7156,
];

#[derive(Debug, Clone)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub sni: String,
    pub source: &'static str,
}

pub fn parse_sni_list(csv: &str) -> Vec<String> {
    let mut out: Vec<String> = csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if out.is_empty() {
        out = DEFAULT_SNIS.iter().map(|s| (*s).to_string()).collect();
    }
    out
}

pub fn load_endpoints_file(path: &Path) -> Result<Vec<(IpAddr, Option<u16>)>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read endpoints file {}", path.display()))?;
    Ok(parse_endpoints_str(&text))
}

pub fn parse_endpoints_str(text: &str) -> Vec<(IpAddr, Option<u16>)> {
    let mut list = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(sock) = line.parse::<SocketAddr>() {
            list.push((sock.ip(), Some(sock.port())));
            continue;
        }
        let cleaned = line.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            list.push((ip, None));
        }
    }
    list
}

pub async fn discover_dns_endpoints_for(hosts: &[&str], ip_family: IpFamily) -> Vec<IpAddr> {
    let mut found = HashSet::new();
    for host in hosts {
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(std::time::Duration::from_secs(4), lookup_host(*host)).await
        {
            for sa in addrs {
                let ip = sa.ip();
                let matches = match ip_family {
                    IpFamily::V4 => ip.is_ipv4(),
                    IpFamily::V6 => ip.is_ipv6(),
                    IpFamily::Dual => true,
                };
                if matches {
                    found.insert(ip);
                }
            }
        }
    }
    debug!("DNS discovery yielded {} unique edge IPs", found.len());
    found.into_iter().collect()
}

pub async fn discover_dns_endpoints(ip_family: IpFamily) -> Vec<IpAddr> {
    const HOSTS: &[&str] = &[
        "consumer-masque.cloudflareclient.com:443",
        "engage.cloudflareclient.com:443",
    ];
    discover_dns_endpoints_for(HOSTS, ip_family).await
}

pub async fn discover_masque_dns_endpoints(ip_family: IpFamily) -> Vec<IpAddr> {
    discover_dns_endpoints_for(&["consumer-masque.cloudflareclient.com:443"], ip_family).await
}

/// Build an H3-specialized candidate pool: custom endpoints + UDP anchors × MASQUE ports × every SNI.
pub async fn build_h3_candidate_pool(
    ip_family: IpFamily,
    snis: &[String],
    endpoints_file: Option<&Path>,
    count: usize,
) -> Result<Vec<Candidate>> {
    let mut raw: Vec<(SocketAddr, String, &'static str)> = Vec::new();
    let chess_sni = snis
        .iter()
        .find(|s| s.eq_ignore_ascii_case("www.chess.com"))
        .cloned();
    let ordered_snis_for = |is_v6: bool| -> Vec<String> {
        let mut out = snis.to_vec();
        if is_v6 {
            if let Some(ref c) = chess_sni {
                out.retain(|s| !s.eq_ignore_ascii_case(c));
                out.insert(0, c.clone());
            }
        }
        if out.is_empty() {
            out.push("chatgpt.com".to_string());
        }
        out
    };

    if let Some(path) = endpoints_file {
        let custom = load_endpoints_file(path)?;
        for (ip, opt_port) in custom {
            if !family_matches(ip, ip_family) {
                continue;
            }
            let ports: &[u16] = match opt_port {
                Some(ref p) => std::slice::from_ref(p),
                None => &[443, 8443],
            };
            for &port in ports {
                for sni in ordered_snis_for(ip.is_ipv6()) {
                    raw.push((SocketAddr::new(ip, port), sni, "file-h3"));
                }
            }
        }
    }

    let mut anchor_ips: Vec<(IpAddr, &'static str)> = Vec::new();
    if matches!(ip_family, IpFamily::V4 | IpFamily::Dual) {
        for &v4 in PRIORITY_V4_ANCHORS {
            anchor_ips.push((IpAddr::V4(v4), "anchor-h3-v4"));
        }
    }
    if matches!(ip_family, IpFamily::V6 | IpFamily::Dual) {
        for &v6 in PRIORITY_V6_ANCHORS {
            anchor_ips.push((IpAddr::V6(v6), "anchor-h3-v6"));
        }
    }
    for ip in discover_masque_dns_endpoints(ip_family).await {
        anchor_ips.push((ip, "dns-h3"));
    }

    // First pass: all anchors on port 443 across all requested SNIs
    for &(ip, src) in &anchor_ips {
        for sni in ordered_snis_for(ip.is_ipv6()) {
            raw.push((SocketAddr::new(ip, 443), sni, src));
        }
    }
    // Second pass: remaining MASQUE UDP ports across all requested SNIs
    for &port in &MASQUE_PORTS[1..] {
        for &(ip, src) in &anchor_ips {
            for sni in ordered_snis_for(ip.is_ipv6()) {
                raw.push((SocketAddr::new(ip, port), sni, src));
            }
        }
    }

    let mut seen: HashSet<(SocketAddr, String)> = HashSet::new();
    let mut out = Vec::new();
    for (addr, sni, source) in raw {
        if seen.insert((addr, sni.clone())) {
            out.push(Candidate { addr, sni, source });
        }
    }
    out.truncate(count.max(1));
    Ok(out)
}

/// Build an H2-specialized candidate pool: TCP port 443 only across anchors and `162.159.198-199.0/24`.
pub async fn build_h2_candidate_pool(
    ip_family: IpFamily,
    snis: &[String],
    endpoints_file: Option<&Path>,
    count: usize,
) -> Result<Vec<Candidate>> {
    let mut raw: Vec<(SocketAddr, &'static str)> = Vec::new();

    if let Some(path) = endpoints_file {
        let custom = load_endpoints_file(path)?;
        for (ip, opt_port) in custom {
            if !family_matches(ip, ip_family) {
                continue;
            }
            raw.push((SocketAddr::new(ip, opt_port.unwrap_or(443)), "file-h2"));
        }
    }

    for ip in discover_masque_dns_endpoints(ip_family).await {
        raw.push((SocketAddr::new(ip, 443), "dns-h2"));
    }

    let mut rng = rand::thread_rng();
    if matches!(ip_family, IpFamily::V4 | IpFamily::Dual) {
        for &v4 in PRIORITY_V4_ANCHORS {
            raw.push((SocketAddr::new(IpAddr::V4(v4), 443), "anchor-h2-v4"));
        }
        let sample_target = count.max(36);
        for _ in 0..sample_target {
            let &(prefix, start, end) = PRIMARY_MASQUE_V4_PREFIXES.choose(&mut rng).unwrap();
            let host = rng.gen_range(start..=end);
            let ip = IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], host));
            raw.push((SocketAddr::new(ip, 443), "cidr-h2-v4"));
        }
    }

    if matches!(ip_family, IpFamily::V6 | IpFamily::Dual) {
        for &v6 in PRIORITY_V6_ANCHORS {
            raw.push((SocketAddr::new(IpAddr::V6(v6), 443), "anchor-h2-v6"));
        }
        let sample_target = (count / 2).max(16);
        for i in 0..sample_target {
            let net_word = MASQUE_V6_BASES[i % MASQUE_V6_BASES.len()];
            let ip = IpAddr::V6(Ipv6Addr::new(
                0x2606,
                0x4700,
                net_word,
                rng.gen(),
                rng.gen(),
                rng.gen(),
                rng.gen(),
                rng.gen_range(1..=0xfffe),
            ));
            raw.push((SocketAddr::new(ip, 443), "cidr-h2-v6"));
        }
    }

    let mut seen_addrs = HashSet::new();
    let mut deduped = Vec::new();
    for item in raw {
        if seen_addrs.insert(item.0) {
            deduped.push(item);
        }
    }

    let chess_sni = snis
        .iter()
        .find(|s| s.eq_ignore_ascii_case("www.chess.com"))
        .cloned();
    let mut candidates = Vec::new();
    for (idx, (addr, source)) in deduped.into_iter().enumerate() {
        let primary_sni = if addr.is_ipv6() {
            chess_sni
                .clone()
                .unwrap_or_else(|| snis[idx % snis.len()].clone())
        } else {
            snis[idx % snis.len()].clone()
        };
        candidates.push(Candidate {
            addr,
            sni: primary_sni.clone(),
            source,
        });
        if snis.len() > 1 && source != "cidr-h2-v4" && source != "cidr-h2-v6" {
            let alt_sni = snis[(idx + 1) % snis.len()].clone();
            if alt_sni != primary_sni {
                candidates.push(Candidate {
                    addr,
                    sni: alt_sni,
                    source,
                });
            }
        }
    }

    let split_at = candidates.len().min(12);
    candidates[split_at..].shuffle(&mut rng);
    candidates.truncate(count.max(1));
    Ok(candidates)
}

/// Build a randomized, deduplicated MASQUE candidate pool combining custom endpoints, DNS, anchors, and CIDRs.
#[allow(dead_code)]
pub async fn build_candidate_pool(
    ip_family: IpFamily,
    snis: &[String],
    endpoints_file: Option<&Path>,
    count: usize,
) -> Result<Vec<Candidate>> {
    let mut raw: Vec<(SocketAddr, &'static str)> = Vec::new();

    if let Some(path) = endpoints_file {
        let custom = load_endpoints_file(path)?;
        for (ip, opt_port) in custom {
            if !family_matches(ip, ip_family) {
                continue;
            }
            if let Some(port) = opt_port {
                raw.push((SocketAddr::new(ip, port), "file"));
            } else {
                raw.push((SocketAddr::new(ip, 443), "file"));
                raw.push((SocketAddr::new(ip, 8443), "file"));
            }
        }
    }

    for ip in discover_dns_endpoints(ip_family).await {
        raw.push((SocketAddr::new(ip, 443), "dns"));
        raw.push((SocketAddr::new(ip, 8443), "dns"));
    }

    let mut rng = rand::thread_rng();

    if matches!(ip_family, IpFamily::V4 | IpFamily::Dual) {
        for &v4 in PRIORITY_V4_ANCHORS {
            raw.push((SocketAddr::new(IpAddr::V4(v4), 443), "anchor-v4"));
        }
        for &v4 in &PRIORITY_V4_ANCHORS[..3] {
            for &port in &MASQUE_PORTS[1..] {
                raw.push((SocketAddr::new(IpAddr::V4(v4), port), "anchor-v4-port"));
            }
        }
        for &(prefix, _, _) in PRIMARY_MASQUE_V4_PREFIXES {
            for anchor in [3u8, 4] {
                let ip = IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], anchor));
                raw.push((SocketAddr::new(ip, 443), "cidr-anchor"));
            }
        }

        let sample_target = count.max(24);
        for _ in 0..sample_target {
            let use_extended = rng.gen_bool(0.2);
            let table = if use_extended {
                EXTENDED_MASQUE_V4_PREFIXES
            } else {
                PRIMARY_MASQUE_V4_PREFIXES
            };
            let &(prefix, start, end) = table.choose(&mut rng).unwrap();
            let host = rng.gen_range(start..=end);
            let ip = IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], host));
            let port = pick_weighted_port(&mut rng);
            raw.push((SocketAddr::new(ip, port), "cidr-v4"));
        }
    }

    if matches!(ip_family, IpFamily::V6 | IpFamily::Dual) {
        for &v6 in PRIORITY_V6_ANCHORS {
            raw.push((SocketAddr::new(IpAddr::V6(v6), 443), "anchor-v6"));
        }
        for &v6 in &PRIORITY_V6_ANCHORS[..2] {
            for &port in &MASQUE_PORTS[1..] {
                raw.push((SocketAddr::new(IpAddr::V6(v6), port), "anchor-v6-port"));
            }
        }

        let sample_target = (count / 2).max(16);
        for i in 0..sample_target {
            let net_word = MASQUE_V6_BASES[i % MASQUE_V6_BASES.len()];
            let ip = IpAddr::V6(Ipv6Addr::new(
                0x2606,
                0x4700,
                net_word,
                rng.gen(),
                rng.gen(),
                rng.gen(),
                rng.gen(),
                rng.gen_range(1..=0xfffe),
            ));
            let port = pick_weighted_port(&mut rng);
            raw.push((SocketAddr::new(ip, port), "cidr-v6"));
        }
    }

    let mut seen_addrs = HashSet::new();
    let mut deduped = Vec::new();
    for item in raw {
        if seen_addrs.insert(item.0) {
            deduped.push(item);
        }
    }

    let chess_sni = snis
        .iter()
        .find(|s| s.eq_ignore_ascii_case("www.chess.com"))
        .cloned();
    let mut candidates = Vec::new();
    for (idx, (addr, source)) in deduped.into_iter().enumerate() {
        let primary_sni = if addr.is_ipv6() {
            chess_sni
                .clone()
                .unwrap_or_else(|| snis[idx % snis.len()].clone())
        } else {
            snis[idx % snis.len()].clone()
        };
        candidates.push(Candidate {
            addr,
            sni: primary_sni.clone(),
            source,
        });
        if addr.port() == 443 && snis.len() > 1 && candidates.len() < count {
            let alt_sni = snis[(idx + 1) % snis.len()].clone();
            if alt_sni != primary_sni {
                candidates.push(Candidate {
                    addr,
                    sni: alt_sni,
                    source,
                });
            }
        }
    }

    let split_at = candidates.len().min(12);
    candidates[split_at..].shuffle(&mut rng);
    candidates.truncate(count.max(1));
    Ok(candidates)
}

/// Build a deduplicated WireGuard / AmneziaWG candidate pool across Cloudflare WARP CIDRs and ports.
pub async fn build_wg_candidate_pool(
    ip_family: IpFamily,
    endpoints_file: Option<&Path>,
    count: usize,
) -> Result<Vec<Candidate>> {
    let mut raw: Vec<(SocketAddr, &'static str)> = Vec::new();

    if let Some(path) = endpoints_file {
        let custom = load_endpoints_file(path)?;
        for (ip, opt_port) in custom {
            if !family_matches(ip, ip_family) {
                continue;
            }
            raw.push((SocketAddr::new(ip, opt_port.unwrap_or(2408)), "file-wg"));
        }
    }

    for ip in discover_dns_endpoints(ip_family).await {
        raw.push((SocketAddr::new(ip, 2408), "dns-wg"));
        raw.push((SocketAddr::new(ip, 946), "dns-wg"));
    }

    let mut rng = rand::thread_rng();

    if matches!(ip_family, IpFamily::V4 | IpFamily::Dual) {
        for &v4 in PRIORITY_WG_V4_ANCHORS {
            raw.push((SocketAddr::new(IpAddr::V4(v4), 2408), "anchor-wg"));
            raw.push((SocketAddr::new(IpAddr::V4(v4), 946), "anchor-wg"));
            raw.push((SocketAddr::new(IpAddr::V4(v4), 1843), "anchor-wg"));
            raw.push((SocketAddr::new(IpAddr::V4(v4), 500), "anchor-wg"));
        }
        let target = count.max(24);
        for _ in 0..target {
            let &(prefix, s, e) = WG_V4_PREFIXES.choose(&mut rng).unwrap();
            let host = rng.gen_range(s..=e);
            let ip = IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], host));
            let port = *WG_PORTS.choose(&mut rng).unwrap_or(&2408);
            raw.push((SocketAddr::new(ip, port), "cidr-wg-v4"));
        }
    }

    if matches!(ip_family, IpFamily::V6 | IpFamily::Dual) {
        for net in [0x00d0u16, 0x00d1] {
            for i in 1u16..=4 {
                let ip = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, net, 0, 0, 0, 0, i));
                raw.push((SocketAddr::new(ip, 2408), "anchor-wg-v6"));
            }
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (addr, source) in raw {
        if seen.insert(addr) {
            out.push(Candidate {
                addr,
                sni: "wireguard".to_string(),
                source,
            });
        }
    }

    let keep = out.len().min(10);
    out[keep..].shuffle(&mut rng);
    out.truncate(count.max(1));
    Ok(out)
}

#[allow(dead_code)]
fn pick_weighted_port<R: Rng>(rng: &mut R) -> u16 {
    let roll: u8 = rng.gen_range(0..100);
    if roll < 60 {
        443
    } else if roll < 75 {
        8443
    } else {
        *MASQUE_PORTS[2..].choose(rng).unwrap_or(&443)
    }
}

fn family_matches(ip: IpAddr, family: IpFamily) -> bool {
    match family {
        IpFamily::V4 => ip.is_ipv4(),
        IpFamily::V6 => ip.is_ipv6(),
        IpFamily::Dual => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoints_handles_comments_and_v6() {
        let sample = r#"
            # Main gateways
            162.159.199.2:443
            162.159.198.1 # default ports
            [2606:4700:103::1]:8443
            2606:4700:104::2
        "#;
        let parsed = parse_endpoints_str(sample);
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].1, Some(443));
        assert_eq!(parsed[1].1, None);
        assert!(parsed[2].0.is_ipv6());
        assert_eq!(parsed[2].1, Some(8443));
        assert!(parsed[3].0.is_ipv6());
        assert_eq!(parsed[3].1, None);
    }

    #[tokio::test]
    async fn pool_respects_count_and_v4_family() {
        let snis = parse_sni_list("chatgpt.com,grok.com");
        let pool = build_candidate_pool(IpFamily::V4, &snis, None, 20)
            .await
            .expect("pool build");
        assert!(!pool.is_empty());
        assert!(pool.len() <= 20);
        assert!(pool.iter().all(|c| c.addr.is_ipv4()));
        assert!(pool.iter().any(|c| c.addr.port() == 443));
        assert!(pool[..pool.len().min(12)]
            .iter()
            .any(|c| c.addr == "162.159.198.2:443".parse::<SocketAddr>().unwrap()));
        assert!(pool[..pool.len().min(12)]
            .iter()
            .any(|c| c.addr == "162.159.199.1:443".parse::<SocketAddr>().unwrap()));
    }

    #[tokio::test]
    async fn pool_v6_prioritizes_anchors_and_chess_sni() {
        let snis = parse_sni_list("chatgpt.com,www.chess.com");
        let pool = build_candidate_pool(IpFamily::V6, &snis, None, 16)
            .await
            .expect("pool build v6");
        assert!(!pool.is_empty());
        assert!(pool.iter().all(|c| c.addr.is_ipv6()));
        assert!(pool[..pool.len().min(12)]
            .iter()
            .any(|c| c.addr == "[2606:4700:103::1]:443".parse::<SocketAddr>().unwrap()));
        assert_eq!(pool[0].sni, "www.chess.com");
    }

    #[tokio::test]
    async fn wg_pool_yields_warp_endpoints() {
        let wg_pool = build_wg_candidate_pool(IpFamily::V4, None, 16)
            .await
            .expect("wg pool");
        assert!(!wg_pool.is_empty());
        assert!(wg_pool.iter().all(|c| c.addr.is_ipv4()));
    }

    #[tokio::test]
    async fn h3_pool_covers_anchors_ports_and_snis() {
        let snis = parse_sni_list("chatgpt.com,www.chess.com,grok.com");
        let pool = build_h3_candidate_pool(IpFamily::V4, &snis, None, 32)
            .await
            .expect("h3 pool");
        assert!(!pool.is_empty());
        assert!(pool.len() <= 32);
        assert!(pool.iter().any(|c| c.addr == "162.159.198.2:443".parse::<SocketAddr>().unwrap() && c.sni == "chatgpt.com"));
        assert!(pool.iter().any(|c| c.addr == "162.159.198.2:443".parse::<SocketAddr>().unwrap() && c.sni == "grok.com"));
        assert!(pool.iter().any(|c| c.addr.port() == 8443));
    }

    #[tokio::test]
    async fn h2_pool_uses_tcp_443_only() {
        let snis = parse_sni_list("chatgpt.com,grok.com");
        let pool = build_h2_candidate_pool(IpFamily::V4, &snis, None, 24)
            .await
            .expect("h2 pool");
        assert!(!pool.is_empty());
        assert!(pool.len() <= 24);
        assert!(pool.iter().all(|c| c.addr.port() == 443));
    }
}
