# NyxMesh

**NyxMesh** is an independent, clean-room **MASQUE (`CONNECT-IP`, RFC 9484)** tunneling engine written in Rust for resilient, upload-verified connectivity across restrictive networks and stateful DPI firewalls.

Unlike traditional tunnels that rely solely on latency pings or initial handshake checks, NyxMesh performs **two-stage upload-aware gateway hunting**, **pre-handshake UDP flow opening** (`STUN` / `QUIC v2`), **TLS `ClientHello` fragmentation**, and **automatic HTTP/3 ↔ HTTP/2 failover** inside a zero-leak userspace TCP/IP stack (`smoltcp`).

---

## Key Capabilities

- **Dual MASQUE Transports (`HTTP/3` + `HTTP/2`)**:
  - **MASQUE-H3 (QUIC / UDP)** with QUIC Datagrams (RFC 9297 / 9484) and pre-handshake flow openers on the exact same UDP 5-tuple (`stun`, `quic-v2`, `auto`, `noise`, `off`).
  - **MASQUE-H2 (TCP / TLS)** with HTTP/2 `CONNECT-IP` Capsules and stateful **`ClientHello` fragmentation** (configurable byte chunk range & randomized millisecond jitter delays).
  - **`--transport auto` fallback**: Automatically switches from HTTP/3+STUN to HTTP/2+Fragmentation if no upload-clean H3 gateways are reachable on the current ISP.
- **Dynamic Multi-Source Gateway Pool**:
  - Combines Cloudflare Anycast IPv4/IPv6 CIDR pools (`162.159.196.0/22`, `2606:4700:103::/48`, `2606:4700:104::/48`), prioritized edge anchors (`162.159.198.2`, `162.159.199.1`, `162.159.199.2`, `162.159.198.1`, `2606:4700:103::1`, `2606:4700:103::2`), live DNS discovery (`consumer-masque.cloudflareclient.com`, `engage.cloudflareclient.com`), and optional `--endpoints-file` lists across all 7 MASQUE ports (`443, 8443, 4500, 500, 1701, 4443, 8095`).
  - Prioritizes port `443` and rotates outer SNIs (`chatgpt.com`, `www.chess.com`, `grok.com`, `github.com`, `speedtest.net`, `npmjs.com`, or custom `--sni`), automatically preferring `www.chess.com` on IPv6.
- **Upload-Aware Gateway Hunter (`nyxmesh hunt`)**:
  - Filters out packet-cut or upload-throttled edges by executing a real in-tunnel `/cdn-cgi/trace` verification **plus** a configurable HTTPS upload burst (`--hunt-verify-kb`, default `512 KB`), ranking gateways by upload survival, throughput, and RTT.
- **Zero-VPN Anti-DPI Registration**:
  - Automatically registers and persists P-256 `secp256r1` mTLS MASQUE credentials (`nyxmesh-identity.toml`). If direct HTTPS to `api.cloudflareclient.com` is interrupted by SNI filtering, NyxMesh automatically retries registration using fragmented `TLS ClientHello` chunks (`3–8` bytes) with alternate SNIs and direct edge IPs (optional `--reg-proxy` is also supported).
- **Userspace Netstack & Zero-Leak DNS**:
  - Powered by `smoltcp` (`Medium::Ip`, 256 KB per-socket TCP buffers) with in-tunnel UDP DNS resolution (`1.1.1.1:53` / `1.0.0.1:53`), exposing concurrent **SOCKS5** (`127.0.0.1:1080`) and **HTTP CONNECT** (`127.0.0.1:8080`) proxies.
- **Native Windows System Proxy Integration (`--sysproxy`)**:
  - Automatically configures WinINET proxy settings with `localhost`, RFC1918 LAN ranges, and `*.ir` bypassed, and cleanly restores prior settings via RAII on `Ctrl+C`.
- **Clash/Mihomo YAML Export**:
  - Exports verified gateways, SEC1 P-256 private key, and IPv4/IPv6 addresses cleanly via `nyxmesh export-clash`.

---

## Architecture

```mermaid
flowchart LR
    Apps["Local Apps / Browser"] -->|SOCKS5 :1080 / HTTP :8080| Proxy["Local Proxy Server"]
    Proxy -->|"TCP + In-Tunnel DNS (1.1.1.1:53)"| Stack["Userspace Netstack (smoltcp)"]
    Stack <-->|"Raw IPv4 / IPv6 Packets"| Transport{"MASQUE Transport"}
    Transport -->|"H3: QUIC Datagrams + STUN/v2 Opener"| Edge["Cloudflare Edge"]
    Transport -->|"H2: TLS Fragmentation + Capsules"| Edge
    Hunter["Upload-Aware Hunter"] -->|"Trace + Upload Burst Filter"| Transport
```

---

## Build from Source

Requires Rust `1.75+` (`rustc` and `cargo`):

```bash
git clone https://github.com/ShiTmoZ/NyxMesh.git
cd NyxMesh
cargo build --release
```

Binary output: `target/release/nyxmesh` (or `target\release\nyxmesh.exe` on Windows).

---

## Quick Usage

### 1. Hunt & Benchmark Working Gateways
Discover gateways across multi-source pools and filter out packet-cut endpoints:
```bash
nyxmesh hunt --transport auto --opener stun --ip v4
```

### 2. Run Tunnel + Local Proxies + Windows System Proxy
Start the engine, automatically hunt or reuse cached verified gateways, expose SOCKS5 (`:1080`) & HTTP (`:8080`), and enable Windows System Proxy (`*.ir` bypassed):
```bash
nyxmesh run --sysproxy
```

Force HTTP/2 with TLS ClientHello fragmentation on networks blocking UDP/QUIC:
```bash
nyxmesh run --transport h2 --fragment --fragment-size 8-16 --fragment-delay 2-10 --sni chatgpt.com,grok.com --sysproxy
```

Force IPv6 dual-stack hunting:
```bash
nyxmesh run --ip v6 --transport h2 --sni www.chess.com
```

### 3. Verify Real Upload Throughput (12 MiB Anti-Packet-Cut Check)
```bash
# Test against an already-running tunnel
nyxmesh speedtest --socks 127.0.0.1:1080 --size-mb 12

# Or spin up a standalone test tunnel
nyxmesh speedtest --size-mb 12
```

### 4. Export Clean Clash / Mihomo YAML Profile
```bash
nyxmesh export-clash --output nyxmesh-clash.yaml
```

---

## راهنمای سریع فارسی

**NyxMesh** یک موتور مستقل و متن‌باز به زبان Rust برای اتصال امن از طریق پروتکل **MASQUE (`HTTP/3` و `HTTP/2`)** است که به‌طور اختصاصی برای عبور از محدودیت‌های SNI و قطع شدن آپلود (Packet-Cut) طراحی شده است:

1. **ثبت‌نام خودکار بدون نیاز به VPN**: در اولین اجرا به‌صورت خودکار اکانت WARP MASQUE را ثبت می‌کند؛ اگر فایروال مانع ارتباط مستقیم با `api.cloudflareclient.com` شود، خودکار از `TLS Fragmentation` به‌همراه SNI جایگزین (`consumer-masque.cloudflareclient.com`) و IPهای مستقیم استفاده می‌کند (و در صورت نیاز گزینه اختیاری `--reg-proxy` هم وجود دارد).
2. **شکار هوشمند گیت‌وی (`hunt`)**: علاوه بر پینگ و هندشیک اولیه روی IPهای اولویت‌دار (`162.159.198.2`، `162.159.199.1`، `162.159.199.2`، `2606:4700:103::1..2`) و هر ۷ پورت (`443, 8443, 4500, 500, 1701, 4443, 8095`)، یک تست آپلود واقعی انجام می‌دهد تا گیت‌وی‌هایی که بعد از چند کیلوبایت قطع می‌شوند به‌طور خودکار حذف شوند.
3. **اجرای مستقیم در ویندوز (`run --sysproxy`)**: پروکسی محلی SOCKS5 (`127.0.0.1:1080`) و HTTP (`127.0.0.1:8080`) را بالا می‌آورد، پروکسی سیستم ویندوز را با بایپس دامنه‌های `.ir` فعال می‌کند و با `Ctrl+C` همه چیز را به حالت قبل برمی‌گرداند.
4. **پشتیبانی از هر دو حالت شبکه**:
   - حالت پیش‌فرض (`--transport auto`): ابتدا `HTTP/3 + STUN Opener` را تست می‌کند و در صورت عدم موفقیت خودکار به `HTTP/2 + Fragmentation` سوییچ می‌کند.
5. **تست واقعی ۱۲ مگابایت آپلود**:
   ```powershell
   .\nyxmesh.exe hunt
   .\nyxmesh.exe run --sysproxy
   .\nyxmesh.exe speedtest --socks 127.0.0.1:1080 --size-mb 12
   ```

---

## License

Licensed under the [MIT License](LICENSE).
