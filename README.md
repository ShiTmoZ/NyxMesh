<div align="center">

# NyxMesh

**Adaptive MASQUE (HTTP/3 & HTTP/2) & WireGuard / AmneziaWG Tunneling Engine**

*Full-System Windows CLI TUN · Userspace SOCKS5 / HTTP Proxy · Upload-Aware Gateway Hunting · Native ECH*

[![Release](https://img.shields.io/github/v/release/ShiTmoZ/NyxMesh?style=for-the-badge&color=0ea5e9)](https://github.com/ShiTmoZ/NyxMesh/releases/latest)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20(x86__64)-10b981?style=for-the-badge)](#quick-start)
[![Rust](https://img.shields.io/badge/Built%20with-Pure%20Rust-f97316?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)

</div>

---

## Overview & Architecture

**NyxMesh** is a standalone, pure-Rust censorship circumvention and adaptive WARP tunneling engine compiled into a single dependency-free binary (`nyxmesh.exe` on Windows, `nyxmesh` on Linux).

It operates in two seamless modes from the same binary:

1. **Full-System Layer-3 VPN Tunnel (Windows — `nyxmesh.exe tun`):**
   - Official Windows releases embed the signed **Wintun** driver DLL (`wintun.dll`, extracted automatically into `%LOCALAPPDATA%\NyxMesh` on first run) — **zero external installers, DLLs, or prerequisites required**.
   - Captures all system TCP, UDP, and ICMP traffic via the `NyxMesh` virtual adapter, injects clean gateway/LAN bypass routes using Windows `GetBestRoute`, clamps MTU dynamically from QUIC `max_datagram_size()`, configures DNS (`1.1.1.1`, `1.0.0.1`), and restores every route cleanly on `Ctrl+C`.
2. **Userspace Proxy Mode (Windows & Linux — `nyxmesh run`):**
   - Bridges local `socks5h://127.0.0.1:1080` and `http://127.0.0.1:8080` listeners (and optional Windows WinINET `--sysproxy` with `*.ir` & LAN bypass) directly into the encrypted tunnel through a custom pure-Rust **`smoltcp`** TCP/IP stack (`64 KiB` proxy copy buffers, `1 MiB` TCP windows), requiring **no Administrator/root privileges**.

Instead of trusting naive ICMP ping or handshake checks that often pass DPI-throttled ("packet-cut") nodes, NyxMesh runs **upload-aware active hunting**: every candidate gateway/SNI/port combination must pass both a live HTTPS `/cdn-cgi/trace` verification (`warp=on`) and a sustained encrypted payload upload benchmark before being selected or cached.

---

## Core Protocols & Anti-DPI Evasion Engine

| Layer / Feature | Technical Mechanism | Purpose |
| :--- | :--- | :--- |
| **MASQUE over HTTP/3 (QUIC)** | `cf-connect-ip` + `SETTINGS 0x0276` + QPACK Extended `CONNECT`, safe `1200`-byte outer initial MTU + dynamic inner MTU clamping | Multiplexed encrypted IP-over-QUIC tunneling without outer UDP fragmentation |
| **QUIC Pre-Handshake Openers** | `--opener stun` (RFC 5389 Binding Request), `quic-v2`, `noise`, or `auto` transmitted on the **exact bound 5-tuple** before QUIC Initial | Primes stateful ISP firewalls and opens NAT/UDP fast-path states ahead of DPI inspection |
| **QUIC Noise & Split Initial** | `ObfuscatedUdpSocket` (`--noize off\|light\|firewall\|gfw\|aggressive`) randomized padding (`1220..1340` B) + periodic decoys + `--quic-split-initial` | Prevents packet-length fingerprinting and QUIC Initial CRYPTO SNI extraction |
| **MASQUE over HTTP/2 (TCP/TLS)** | Standard `CONNECT cloudflareaccess.com:443` (`cf-connect-proto: cf-connect-ip`, `pq-enabled: false`) with raw capsule framing | Reliable TCP fallback over port `443` on networks where UDP/QUIC is blocked |
| **TLS Mimicry, Record Split & Frag** | `--tls-profile chrome\|firefox\|safari`, `--tls-record-split` (multi-record `0x16`), `--fragment` (`8-16` B / `2-10` ms delays) | Imitates browser cipher/extension order and splits ClientHello SNI across records & TCP segments |
| **Native ECH & ECH GREASE** | Pure-Rust RFC 9180 HPKE (`X25519` + `HKDF-SHA256` + `AES-128-GCM`/`ChaCha20Poly1305`) + RFC 9460 DNS `HTTPS` (`TYPE 65`) + `--ech-grease` | Encrypts the true SNI inside ClientHello when edge infrastructure supports ECH |
| **TCP Desynchronization** | `--desync fake-ttl\|split-sni\|zero-copy` with configurable `--fake-ttl` and `--fake-sni` | Confuses stateless DPI reassemblers with short-lived decoy ClientHello packets |
| **WireGuard & AmneziaWG** | Pure-Rust `Noise_IKpsk2` (`X25519`, `ChaCha20Poly1305`, keyed `BLAKE2s-128` `mac1`, 3-byte `reserved` `client_id`), `Jc/Jmin/Jmax` junk packets, `S1/S2`, `H1..H4` | Fast, low-latency UDP tunnel for mobile/cellular links where WireGuard outperforms QUIC |
| **Dual-Device Zero-VPN Provisioning** | Registers independent **P-256 MASQUE** & **X25519 WireGuard** credentials automatically via `api.devices.cloudflare.com` (with TLS-fragmented fallback & `--reg-proxy`) | Provisions credentials directly from filtered ISPs with no prior VPN needed |
| **Upload-Aware Gateway Hunter** | Dedicated H3 pool (UDP anchors × 7 MASQUE ports × SNIs), H2 pool (TCP/443 `/24` sweep), WG/AWG pool (`162.159.192-195.x`, `188.114.96.0/22`), 3× reconnect retries, local `nyxmesh-cache.toml` | Eliminates dead or packet-cut gateways automatically and reconnects reliably |
| **Exporters & Interoperability** | `export-clash` (Clash/Mihomo YAML), `export-ios` (Sing-box SFI, Streisand, V2Box, Shadowrocket URIs), `server-gen` (`VLESS+REALITY`, `XHTTP`, `Hysteria2`, `TUIC v5`) | Shares configs and personal server templates with mobile clients |

---

## Quick Start

### 1. Windows — Full-System VPN Tunnel (`tun` Mode, Zero Prerequisites)

1. Download **`nyxmesh-windows-x86_64.zip`** from the [Latest Release](https://github.com/ShiTmoZ/NyxMesh/releases/latest) and extract **`nyxmesh.exe`**.  
   *(No installers, no external `wintun.dll` download, and no runtimes required — the official signed Wintun driver is embedded inside the release binary.)*
2. Open **PowerShell as Administrator** inside that folder and run:

```powershell
.\nyxmesh.exe tun
```

* NyxMesh automatically creates `nyxmesh-identity.toml`, hunts the fastest upload-verified gateway (`H3 + STUN + Firewall` by default in `--transport auto`), attaches the `NyxMesh` virtual NIC, routes **all TCP/UDP/ICMP traffic** across the entire OS (while keeping LAN subnets direct), and cleans up every route when you press **`Ctrl+C`**.

### 2. Windows — System Proxy Mode (No Administrator Needed)

If you prefer browser/system HTTP+SOCKS5 proxying without creating a virtual NIC:

```powershell
.\nyxmesh.exe run --sysproxy
```

* Exposes `socks5h://127.0.0.1:1080` and `http://127.0.0.1:8080`, configures Windows WinINET with `*.ir` and private LAN bypassed, and restores your previous settings on **`Ctrl+C`**.

### 3. Linux — Standalone Proxy & `systemd` Service

1. Download and extract **`nyxmesh-linux-x86_64.tar.gz`** from the [Latest Release](https://github.com/ShiTmoZ/NyxMesh/releases/latest):

```bash
tar -xzf nyxmesh-linux-x86_64.tar.gz
chmod +x nyxmesh
./nyxmesh run
```

2. Run continuously in the background with **`systemd`** (`/etc/systemd/system/nyxmesh.service`):

```ini
[Unit]
Description=NyxMesh Adaptive Tunnel Proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/nyxmesh
ExecStart=/opt/nyxmesh/nyxmesh run --socks 127.0.0.1:1080 --http 127.0.0.1:8080
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nyxmesh
```

3. Point any Linux application, bot, CLI tool, or gateway service through the DNS-safe `socks5h://` or `http://` listener:

```bash
# socks5h:// resolves hostnames inside the encrypted tunnel to prevent local DNS poisoning
export ALL_PROXY=socks5h://127.0.0.1:1080
export HTTPS_PROXY=http://127.0.0.1:8080

curl -x socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

---

## CLI Command Reference

| Command | Description |
| :--- | :--- |
| `nyxmesh tun [--dns 1.1.1.1,1.0.0.1] [--bypass-lan true]` | Launch full-system Layer-3 TUN VPN on Windows (Administrator required; signed Wintun embedded) |
| `nyxmesh run [--sysproxy] [--socks 127.0.0.1:1080] [--http 127.0.0.1:8080]` | Provision/load identity, hunt/cache verified gateway, and serve local `SOCKS5` + `HTTP` proxies |
| `nyxmesh hunt [--transport auto\|h3\|h2\|wg\|awg]` | Probe candidate pools, verify real `/cdn-cgi/trace` + sustained upload speed, and save `nyxmesh-cache.toml` |
| `nyxmesh speedtest [--socks 127.0.0.1:1080] [--size-mb 12]` | Measure end-to-end exit IP/colo and sustained HTTPS upload throughput (`speed.cloudflare.com/__up`) |
| `nyxmesh register [--force] [--reg-proxy socks5h://...]` | Provision or inspect `nyxmesh-identity.toml` (dual P-256 MASQUE + X25519 WireGuard keys) |
| `nyxmesh export-clash [-o config.yaml]` | Export verified MASQUE credentials and nodes into Clash / Mihomo YAML format |
| `nyxmesh export-ios [--proto ...] [--format uri\|singbox]` | Generate standalone iOS client URIs or Sing-box JSON profiles |
| `nyxmesh server-gen --server-host <IP> ...` | Generate matching VPS server configs & iOS share links (`VLESS+REALITY`, `XHTTP`, `Hysteria2`, `TUIC v5`) |

---

## Building from Source

```bash
git clone https://github.com/ShiTmoZ/NyxMesh.git
cd NyxMesh
cargo test
cargo build --release
```

To embed `wintun.dll` directly into a local Windows build:

```powershell
$env:NYXMESH_EMBED_WINTUN = "C:\path\to\wintun\bin\amd64\wintun.dll"
cargo build --release
```

## License

MIT License — see [LICENSE](LICENSE).
