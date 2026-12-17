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

/// Primary Cloudflare Anycast MASQUE IPv4 prefixes (AS13335 / AS209242).
pub const PRIMARY_MASQUE_V4_PREFIXES: &[([u8; 3], u8, u8)] = &[
    ([162, 159, 198], 1, 254),
    ([162, 159, 199], 1, 254),
];

/// Extended Cloudflare Anycast MASQUE IPv4 prefixes.
pub const EXTENDED_MASQUE_V4_PREFIXES: &[([u8; 3], u8, u8)] = &[
    ([162, 159, 196], 1, 254),
    ([162, 159, 197], 1, 254),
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

/// Verified priority IPv6 anycast anchors.
pub const PRIORITY_V6_ANCHORS: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, 2),
    Ipv6Addr::new(0x2606, 0x4700, 0x0104, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2606, 0x4700, 0x0104, 0, 0, 0, 0, 2),
];

/// Standard MASQUE ports ordered by empirical reliability (443 carries highest weight).
pub const MASQUE_PORTS: &[u16] = &[443, 8443, 4500, 500, 1701, 4443, 8095];

#[derive(Debug, Clone)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub sni: String,
    pub source: &'static str,
}

/// Parse comma-separated SNI string, falling back to `DEFAULT_SNIS` if empty.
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

/// Parse a custom endpoints file (`ip`, `ip:port`, `[ipv6]`, or `[ipv6]:port`; `#` comments allowed).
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

/// Discover dynamic MASQUE endpoints via DNS resolution of Cloudflare client hostnames.
pub async fn discover_dns_endpoints(ip_family: IpFamily) -> Vec<IpAddr> {
    const HOSTS: &[&str] = &[
        "consumer-masque.cloudflareclient.com:443",
        "engage.cloudflareclient.com:443",
    ];
    let mut found = HashSet::new();
    for host in HOSTS {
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

/// Build a randomized, deduplicated candidate pool combining DNS, custom endpoints, and CIDR ranges.
pub async fn build_candidate_pool(
    ip_family: IpFamily,
    snis: &[String],
    endpoints_file: Option<&Path>,
    count: usize,
) -> Result<Vec<Candidate>> {
    let mut raw: Vec<(SocketAddr, &'static str)> = Vec::new();

    // 1. Custom endpoints file (highest priority)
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

    // 2. Dynamic DNS discovery
    for ip in discover_dns_endpoints(ip_family).await {
        raw.push((SocketAddr::new(ip, 443), "dns"));
        raw.push((SocketAddr::new(ip, 8443), "dns"));
    }

    let mut rng = rand::thread_rng();

    // 3. Verified priority IPv4 anycast anchors across all 7 MASQUE ports + random CIDR samples
    if matches!(ip_family, IpFamily::V4 | IpFamily::Dual) {
        // Port 443 first on all 4 verified anchors
        for &v4 in PRIORITY_V4_ANCHORS {
            raw.push((SocketAddr::new(IpAddr::V4(v4), 443), "anchor-v4"));
        }
        // All secondary verified MASQUE ports on top 3 anchors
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

    // Deduplicate SocketAddrs preserving priority order for files/DNS/anchors, then shuffle tail
    let mut seen_addrs = HashSet::new();
    let mut deduped = Vec::new();
    for item in raw {
        if seen_addrs.insert(item.0) {
            deduped.push(item);
        }
    }

    // Pair with SNIs while prioritizing port 443 and `www.chess.com` on IPv6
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
        // Also test the second SNI on port-443 anchors if pool is still below target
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

    // Keep priority items near the front, shuffle remainder
    let split_at = candidates.len().min(12);
    candidates[split_at..].shuffle(&mut rng);
    candidates.truncate(count.max(1));
    Ok(candidates)
}

fn pick_weighted_port<R: Rng>(rng: &mut R) -> u16 {
    // 60% port 443, 15% 8443, 25% spread across secondary MASQUE ports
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
}
