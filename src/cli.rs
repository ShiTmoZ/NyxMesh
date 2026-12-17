use clap::{Args, Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "nyxmesh",
    version,
    about = "Adaptive MASQUE (HTTP/3 & HTTP/2) tunneling engine with upload-aware gateway hunting and DPI evasion"
)]
pub struct Cli {
    /// Enable verbose diagnostic logging
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Connect to MASQUE tunnel and expose local SOCKS5 / HTTP CONNECT proxies
    Run(RunArgs),

    /// Hunt Cloudflare MASQUE gateways and verify real upload throughput
    Hunt(HuntArgs),

    /// Run a tunnel trace and upload throughput test
    Speedtest(SpeedtestArgs),

    /// Provision or inspect local WARP MASQUE device credentials
    Register(RegisterArgs),

    /// Export credentials and verified gateways to Clash/Mihomo YAML format
    ExportClash(ExportClashArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Try HTTP/3 with flow opener first, automatically fall back to HTTP/2 with ClientHello fragmentation
    Auto,
    /// Force MASQUE over HTTP/3 (QUIC/UDP)
    H3,
    /// Force MASQUE over HTTP/2 (TCP/TLS)
    H2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    V4,
    V6,
    Dual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenerKind {
    Stun,
    QuicV2,
    Auto,
    Noise,
    Off,
}

impl std::fmt::Display for TransportMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportMode::Auto => write!(f, "auto"),
            TransportMode::H3 => write!(f, "h3"),
            TransportMode::H2 => write!(f, "h2"),
        }
    }
}

impl std::fmt::Display for OpenerKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenerKind::Stun => write!(f, "stun"),
            OpenerKind::QuicV2 => write!(f, "quic-v2"),
            OpenerKind::Auto => write!(f, "auto"),
            OpenerKind::Noise => write!(f, "noise"),
            OpenerKind::Off => write!(f, "off"),
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct TransportArgs {
    /// Tunnel transport protocol selection
    #[arg(long, value_enum, default_value_t = TransportMode::Auto)]
    pub transport: TransportMode,

    /// IP family for outer gateway connections
    #[arg(long, value_enum, default_value_t = IpFamily::V4)]
    pub ip: IpFamily,

    /// Pre-handshake UDP flow opener mode for HTTP/3
    #[arg(long, value_enum, default_value_t = OpenerKind::Stun)]
    pub opener: OpenerKind,

    /// Comma-separated SNI rotation pool
    #[arg(
        long,
        default_value = "chatgpt.com,www.chess.com,grok.com,github.com,speedtest.net,npmjs.com"
    )]
    pub sni: String,

    /// Enable TLS ClientHello fragmentation on HTTP/2 (enabled automatically in auto fallback)
    #[arg(long)]
    pub fragment: bool,

    /// ClientHello fragment size range in bytes (min-max)
    #[arg(long, default_value = "8-16")]
    pub fragment_size: String,

    /// ClientHello inter-fragment delay range in milliseconds (min-max)
    #[arg(long, default_value = "2-10")]
    pub fragment_delay: String,

    /// Optional path to custom IP/IP:port endpoint list
    #[arg(long)]
    pub endpoints_file: Option<PathBuf>,

    /// Pin a specific gateway endpoint (ip:port) and bypass hunting
    #[arg(long)]
    pub peer: Option<SocketAddr>,

    /// Upload payload size in KB used to detect packet-cut throttling during hunt
    #[arg(long, default_value_t = 512)]
    pub hunt_verify_kb: usize,

    /// Number of candidate endpoint/SNI combinations to sample during hunt
    #[arg(long, default_value_t = 48)]
    pub hunt_candidates: usize,

    /// Maximum parallel probe concurrency during gateway hunt
    #[arg(long, default_value_t = 12)]
    pub concurrency: usize,

    /// Path to device identity TOML file
    #[arg(long, default_value = "nyxmesh-identity.toml")]
    pub identity: PathBuf,

    /// Path to verified gateway cache TOML file
    #[arg(long, default_value = "nyxmesh-cache.toml")]
    pub cache: PathBuf,

    /// Ignore cached gateways and force a fresh hunt
    #[arg(long)]
    pub no_cache: bool,

    /// Optional proxy URL (e.g. socks5h://127.0.0.1:1080) used only for initial WARP registration
    #[arg(long)]
    pub reg_proxy: Option<String>,

    /// Inner tunnel MTU
    #[arg(long, default_value_t = 1280)]
    pub mtu: u16,
}

#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    #[command(flatten)]
    pub common: TransportArgs,

    /// Local SOCKS5 listen address
    #[arg(long, default_value = "127.0.0.1:1080")]
    pub socks: SocketAddr,

    /// Local HTTP CONNECT proxy listen address
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub http: SocketAddr,

    /// Configure OS system HTTP proxy (Windows WinINET with *.ir & LAN bypass; restored on Ctrl+C)
    #[arg(long)]
    pub sysproxy: bool,
}

#[derive(Debug, Clone, Args)]
pub struct HuntArgs {
    #[command(flatten)]
    pub common: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct SpeedtestArgs {
    #[command(flatten)]
    pub common: TransportArgs,

    /// Test against an already-running local SOCKS5 proxy instead of opening a fresh tunnel
    #[arg(long)]
    pub socks: Option<SocketAddr>,

    /// Upload payload size in MiB
    #[arg(long, default_value_t = 12)]
    pub size_mb: usize,
}

#[derive(Debug, Clone, Args)]
pub struct RegisterArgs {
    /// Path to device identity TOML file
    #[arg(long, default_value = "nyxmesh-identity.toml")]
    pub identity: PathBuf,

    /// Force registering a fresh device identity even if the file already exists
    #[arg(long)]
    pub force: bool,

    /// Optional proxy URL (e.g. socks5h://127.0.0.1:1080) used only for initial WARP registration
    #[arg(long)]
    pub reg_proxy: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct ExportClashArgs {
    /// Path to device identity TOML file
    #[arg(long, default_value = "nyxmesh-identity.toml")]
    pub identity: PathBuf,

    /// Path to verified gateway cache TOML file
    #[arg(long, default_value = "nyxmesh-cache.toml")]
    pub cache: PathBuf,

    /// Output Clash/Mihomo YAML file path
    #[arg(short, long, default_value = "nyxmesh-clash.yaml")]
    pub output: PathBuf,
}
