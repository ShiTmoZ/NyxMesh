use clap::{Args, Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "nyxmesh",
    version,
    about = "Adaptive MASQUE (HTTP/3 & HTTP/2) & WireGuard/AmneziaWG tunneling engine with upload-aware gateway hunting, native ECH, and DPI evasion"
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
    /// Connect to tunnel and expose local SOCKS5 / HTTP CONNECT proxies (or --tun virtual NIC)
    Run(RunArgs),

    /// Connect full-system Layer-3 VPN tunnel (routes all Windows TCP/UDP/ICMP traffic via embedded Wintun)
    Tun(TunArgs),

    /// Hunt gateways across MASQUE H3/H2 & WireGuard/AWG and verify real upload throughput
    Hunt(HuntArgs),

    /// Run a tunnel trace and upload throughput test
    Speedtest(SpeedtestArgs),

    /// Provision, inspect, or import local WARP device credentials
    Register(RegisterArgs),

    /// Export credentials and verified gateways to Clash/Mihomo YAML format
    ExportClash(ExportClashArgs),

    /// Export standalone iOS client config / share URIs (Sing-box, Streisand, V2Box, Shadowrocket)
    ExportIos(ExportIosArgs),

    /// Generate standalone VPS server + matching iOS client configs (VLESS+REALITY, XHTTP, Hysteria2, TUIC)
    ServerGen(ServerGenArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Cascade automatically: H3+STUN -> H3+QUICv2 -> H2+RecordSplit+Fragment -> H2+Desync -> WG/AWG
    Auto,
    /// Force MASQUE over HTTP/3 (QUIC/UDP)
    H3,
    /// Force MASQUE over HTTP/2 (TCP/TLS)
    H2,
    /// Force WireGuard over UDP (with optional noise)
    Wg,
    /// Force AmneziaWG obfuscated WireGuard over UDP
    Awg,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoiseProfile {
    Off,
    Light,
    Firewall,
    Gfw,
    Aggressive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsProfile {
    Default,
    Chrome,
    Firefox,
    Safari,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesyncMode {
    Off,
    FakeTtl,
    SplitSni,
    ZeroCopy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IosFormat {
    Uri,
    Singbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IosProto {
    WarpWg,
    VlessReality,
    Xhttp,
    Hysteria2,
    Tuic,
}

impl std::fmt::Display for TransportMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportMode::Auto => write!(f, "auto"),
            TransportMode::H3 => write!(f, "h3"),
            TransportMode::H2 => write!(f, "h2"),
            TransportMode::Wg => write!(f, "wg"),
            TransportMode::Awg => write!(f, "awg"),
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

    /// UDP obfuscation & QUIC Initial padding profile (H3, WG, AWG)
    #[arg(long, value_enum, default_value_t = NoiseProfile::Firewall)]
    pub noize: NoiseProfile,

    /// Split QUIC Initial packet coalescing & clamp initial MTU to 1200 bytes
    #[arg(long)]
    pub quic_split_initial: bool,

    /// Comma-separated SNI rotation pool
    #[arg(
        long,
        default_value = "chatgpt.com,www.chess.com,grok.com,github.com,speedtest.net,npmjs.com"
    )]
    pub sni: String,

    /// TLS cipher/group browser mimicry profile
    #[arg(long, value_enum, default_value_t = TlsProfile::Chrome)]
    pub tls_profile: TlsProfile,

    /// Encrypted Client Hello mode: "auto", "off", or Base64 ECHConfigList
    #[arg(long)]
    pub ech: Option<String>,

    /// DNS resolver used for --ech auto HTTPS (TYPE 65) queries (udp://ip or https://doh)
    #[arg(long, default_value = "udp://1.1.1.1")]
    pub ech_dns: String,

    /// Domain whose HTTPS RR supplies the ECH key for --ech auto
    #[arg(long, default_value = "cloudflare-ech.com")]
    pub ech_domain: String,

    /// Send a GREASE ECH extension when real ECH is not configured
    #[arg(long)]
    pub ech_grease: bool,

    /// Enable TLS ClientHello TCP fragmentation on HTTP/2 (enabled automatically in auto fallback)
    #[arg(long)]
    pub fragment: bool,

    /// Split the TLS ClientHello across multiple valid TLS Handshake records (0x16)
    #[arg(long)]
    pub tls_record_split: bool,

    /// ClientHello fragment size range in bytes (min-max)
    #[arg(long, default_value = "8-16")]
    pub fragment_size: String,

    /// ClientHello inter-fragment delay range in milliseconds (min-max)
    #[arg(long, default_value = "2-10")]
    pub fragment_delay: String,

    /// Pre-TLS TCP desynchronization mode (fake-ttl / split-sni / zero-copy)
    #[arg(long, value_enum, default_value_t = DesyncMode::Off)]
    pub desync: DesyncMode,

    /// Hop limit / TTL used by Fake-TTL decoy ClientHello packet
    #[arg(long, default_value_t = 3)]
    pub fake_ttl: u32,

    /// Decoy SNI placed inside Fake-TTL desync packets
    #[arg(long, default_value = "chatgpt.com")]
    pub fake_sni: String,

    /// Optional custom WireGuard peer public key (Base64) for --transport wg/awg
    #[arg(long)]
    pub wg_peer_key: Option<String>,

    /// AmneziaWG junk packet count before handshake
    #[arg(long, default_value_t = 4)]
    pub awg_jc: u8,

    /// AmneziaWG minimum junk packet size
    #[arg(long, default_value_t = 48)]
    pub awg_jmin: usize,

    /// AmneziaWG maximum junk packet size
    #[arg(long, default_value_t = 192)]
    pub awg_jmax: usize,

    /// AmneziaWG handshake initiation junk prefix size (S1)
    #[arg(long, default_value_t = 0)]
    pub awg_s1: usize,

    /// AmneziaWG handshake response junk prefix size (S2)
    #[arg(long, default_value_t = 0)]
    pub awg_s2: usize,

    /// AmneziaWG H1 Initiation header type
    #[arg(long, default_value_t = 1)]
    pub awg_h1: u32,

    /// AmneziaWG H2 Response header type
    #[arg(long, default_value_t = 2)]
    pub awg_h2: u32,

    /// AmneziaWG H3 Cookie header type
    #[arg(long, default_value_t = 3)]
    pub awg_h3: u32,

    /// AmneziaWG H4 Transport header type
    #[arg(long, default_value_t = 4)]
    pub awg_h4: u32,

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

    /// Override WARP API hostname (default: api.devices.cloudflare.com)
    #[arg(long)]
    pub api_host: Option<String>,

    /// Override WARP API TLS SNI
    #[arg(long)]
    pub api_sni: Option<String>,

    /// Override WARP API IP[:port] address
    #[arg(long)]
    pub api_address: Option<String>,

    /// Optional proxy URL (e.g. socks5h://127.0.0.1:1080) used only for initial WARP registration
    #[arg(long)]
    pub reg_proxy: Option<String>,

    /// Inner tunnel MTU
    #[arg(long, default_value_t = 1280)]
    pub mtu: u16,

    /// Disable MASQUE server SPKI public-key pinning (NOT recommended; debugging only)
    #[arg(long)]
    pub insecure: bool,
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

    /// Attach full-system Layer-3 virtual TUN NIC (Windows requires wintun.dll & Administrator)
    #[arg(long)]
    pub tun: bool,

    /// Optional path to wintun.dll for --tun mode
    #[arg(long)]
    pub wintun_dll: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct TunArgs {
    #[command(flatten)]
    pub common: TransportArgs,

    /// Optional custom path to wintun.dll (release Windows binaries embed signed wintun.dll automatically)
    #[arg(long)]
    pub wintun_dll: Option<PathBuf>,

    /// Virtual TUN adapter interface name
    #[arg(long, default_value = "NyxMesh")]
    pub adapter_name: String,

    /// Comma-separated DNSv4 servers assigned to the TUN interface
    #[arg(long, default_value = "1.1.1.1,1.0.0.1")]
    pub dns: String,

    /// Keep private LAN subnets (10.0.0.0/8, 192.168.0.0/16) on physical adapter
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub bypass_lan: bool,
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

    /// Import an existing WARP MASQUE TOML identity file into --identity path
    #[arg(long)]
    pub import_identity: Option<PathBuf>,

    /// Force registering a fresh device identity even if the file already exists
    #[arg(long)]
    pub force: bool,

    /// Override WARP API hostname
    #[arg(long)]
    pub api_host: Option<String>,

    /// Override WARP API TLS SNI
    #[arg(long)]
    pub api_sni: Option<String>,

    /// Override WARP API IP[:port] address
    #[arg(long)]
    pub api_address: Option<String>,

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

#[derive(Debug, Clone, Args)]
pub struct ExportIosArgs {
    /// Output format (uri or singbox JSON)
    #[arg(long, value_enum, default_value_t = IosFormat::Singbox)]
    pub format: IosFormat,

    /// Protocol template to export for iOS apps (Streisand, V2Box, Shadowrocket, Sing-box SFI)
    #[arg(long, value_enum, default_value_t = IosProto::WarpWg)]
    pub protocol: IosProto,

    /// Path to device identity TOML file (used for warp-wg export)
    #[arg(long, default_value = "nyxmesh-identity.toml")]
    pub identity: PathBuf,

    /// Path to verified gateway cache TOML file
    #[arg(long, default_value = "nyxmesh-cache.toml")]
    pub cache: PathBuf,

    /// Target server IP or domain (required for vless-reality / xhttp / hysteria2 / tuic)
    #[arg(long)]
    pub server: Option<String>,

    /// Target server port
    #[arg(long, default_value_t = 443)]
    pub port: u16,

    /// Client UUID (VLESS / TUIC)
    #[arg(long)]
    pub uuid: Option<String>,

    /// REALITY public key (pbk)
    #[arg(long)]
    pub pbk: Option<String>,

    /// Outer SNI (e.g. www.speedtest.net or chatgpt.com)
    #[arg(long, default_value = "chatgpt.com")]
    pub sni: String,

    /// Password (Hysteria2 / TUIC)
    #[arg(long)]
    pub password: Option<String>,

    /// Output file path (prints to stdout if omitted)
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct ServerGenArgs {
    /// Server IP or domain for generated iOS share links
    #[arg(long, default_value = "YOUR_SERVER_IP")]
    pub server: String,

    /// Masquerade SNI for REALITY / Hysteria2 / TUIC
    #[arg(long, default_value = "www.microsoft.com")]
    pub sni: String,

    /// Directory where server & client config bundles will be written
    #[arg(short, long, default_value = "nyxmesh-server-bundle")]
    pub output_dir: PathBuf,
}
