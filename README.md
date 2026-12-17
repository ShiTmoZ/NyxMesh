<div align="center">

# NyxMesh

**Adaptive MASQUE (HTTP/3 & HTTP/2) & WireGuard / AmneziaWG Tunneling Engine**

*Upload-Aware Gateway Hunting · Native ECH · Browser TLS Mimicry · Zero-VPN Provisioning*

[![Release](https://img.shields.io/github/v/release/ShiTmoZ/NyxMesh?style=for-the-badge&color=0ea5e9)](https://github.com/ShiTmoZ/NyxMesh/releases/latest)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20(x86__64)-10b981?style=for-the-badge)](#quick-start)
[![Rust](https://img.shields.io/badge/Built%20with-Pure%20Rust-f97316?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)

[English Documentation](#english) · [راهنمای کامل فارسی](#فارسی)

</div>

---

## English

### Overview & Architecture

**NyxMesh** is a standalone, pure-Rust censorship circumvention and adaptive WARP tunneling engine compiled into a single dependency-free executable (`nyxmesh` on Linux, `nyxmesh.exe` on Windows). It establishes encrypted **Cloudflare WARP MASQUE** (`CONNECT-IP` over HTTP/3 & HTTP/2) or **WireGuard / AmneziaWG** tunnels through a custom userspace `smoltcp` TCP/IP stack (`no kernel module or external proxy runtime required`), exposing fast local `SOCKS5` and `HTTP CONNECT` endpoints—plus optional full-system `WinINET` proxy automation or Windows Layer-3 `TUN` networking.

Instead of relying on simple ping/handshake checks that often accept DPI-throttled ("packet-cut") gateways, NyxMesh performs **upload-aware active probing**: every candidate gateway/SNI/port combination must pass both a live HTTPS `/cdn-cgi/trace` verification (`warp=on`) and a sustained encrypted payload upload benchmark before being admitted or cached.

---

### Core Protocols & Anti-DPI Evasion Engine

| Layer / Feature | Technical Mechanism | Purpose |
| :--- | :--- | :--- |
| **MASQUE over HTTP/3 (QUIC)** | `cf-connect-ip` + `SETTINGS 0x0276` + QPACK Extended `CONNECT`, `1200`-byte safe outer initial MTU + automatic inner `smoltcp` MTU clamping | High-throughput multiplexed UDP datagram tunneling with zero outer UDP fragmentation |
| **QUIC Pre-Handshake Openers** | `--opener stun` (RFC 5389 Binding Request), `quic-v2`, `noise`, `auto` sent on the **exact 5-tuple** before QUIC Initial | Primes stateful ISP firewalls and opens NAT/UDP fast-path states prior to TLS/QUIC inspection |
| **QUIC Socket Noise & Split Initial** | `ObfuscatedUdpSocket` (`--noize off\|light\|firewall\|gfw\|aggressive`) random padding (`1220..1340` B) + periodic decoys + `--quic-split-initial` | Defeats packet-size fingerprinting and QUIC Initial CRYPTO SNI extraction |
| **MASQUE over HTTP/2 (TCP/TLS)** | Standard `CONNECT cloudflareaccess.com:443` (`cf-connect-proto: cf-connect-ip`, `pq-enabled: false`) with raw capsule framing | Reliable TCP fallback over port `443` when UDP/QUIC is blocked |
| **TLS Mimicry, Record Split & Frag** | `--tls-profile chrome\|firefox\|safari`, `--tls-record-split` (multi-record `0x16`), `--fragment` (`8-16` B / `2-10` ms delays) | Imitates browser cipher/group ordering and splits SNI across TLS records & TCP segments |
| **Native ECH & ECH GREASE** | Pure-Rust RFC 9180 HPKE (`X25519` + `HKDF-SHA256` + `AES-128-GCM`/`ChaCha20Poly1305`) + RFC 9460 DNS `HTTPS` (`TYPE 65`) + `--ech-grease` | Encrypts the true SNI inside ClientHello when edge infrastructure supports ECH |
| **TCP Desynchronization** | `--desync fake-ttl\|split-sni\|zero-copy` with configurable `--fake-ttl` and `--fake-sni` | Confuses stateless DPI reassemblers with short-lived decoy ClientHello frames |
| **WireGuard & AmneziaWG** | Pure-Rust `Noise_IKpsk2` (`X25519`, `ChaCha20Poly1305`, keyed `BLAKE2s-128` `mac1`, 3-byte `reserved` `client_id`), `Jc/Jmin/Jmax` junk packets, `S1/S2`, `H1..H4` | Stable low-latency UDP tunnel for networks where WireGuard/AWG performs better than QUIC |
| **Dual-Device Zero-VPN Provisioning** | Registers independent **P-256 MASQUE** & **X25519 WireGuard** credentials automatically via `api.devices.cloudflare.com` (with TLS-fragmented edge fallback & `--reg-proxy`) | Works out of the box on filtered ISPs without needing an existing VPN to register |
| **Upload-Aware Gateway Hunter** | Dedicated H3 pool (UDP anchors × 7 MASQUE ports × SNIs), H2 pool (TCP/443 `/24` sweep), WG/AWG pool (`162.159.192-195.x`, `188.114.96.0/22`), 3× reconnect retries, local `nyxmesh-cache.toml` | Eliminates dead or packet-cut gateways automatically and reconnects reliably |
| **Proxies, System Proxy & TUN** | Dual `socks5h://127.0.0.1:1080` + `http://127.0.0.1:8080` (`64 KiB` copy buffers, `1 MiB` TCP windows), `--sysproxy` (Windows WinINET with `*.ir` bypass), `--tun` (`wintun.dll`) | Works seamlessly for browsers, CLI tools, bots, gateways, and full-device routing |
| **iOS & Server Exporters** | `export-clash`, `export-ios` (Sing-box SFI, Streisand, V2Box, Shadowrocket), `server-gen` (`VLESS+REALITY`, `XHTTP`, `Hysteria2`, `TUIC v5`) | Extends interoperability to standalone mobile clients and personal VPS deployments |

---

### Quick Start

#### Windows (`nyxmesh.exe`)

1. Download **`nyxmesh-windows-x86_64.zip`** from the [Latest Release](https://github.com/ShiTmoZ/NyxMesh/releases/latest) and extract `nyxmesh.exe`. **Zero installers, runtimes, or DLLs are needed.**
2. Open PowerShell or Terminal in that folder and run:

```powershell
.\nyxmesh.exe run --sysproxy
```

* NyxMesh automatically provisions `nyxmesh-identity.toml`, hunts the fastest upload-verified gateway (`--transport auto` starts with `H3 + STUN + Firewall`), enables Windows System Proxy (`*.ir` & LAN bypassed), and restores proxy settings cleanly when you press **`Ctrl+C`**.

#### Linux (`nyxmesh`)

1. Download and extract **`nyxmesh-linux-x86_64.tar.gz`** from the [Latest Release](https://github.com/ShiTmoZ/NyxMesh/releases/latest):

```bash
tar -xzf nyxmesh-linux-x86_64.tar.gz
chmod +x nyxmesh
./nyxmesh run
```

2. Run persistently in the background with **`systemd`** (`/etc/systemd/system/nyxmesh.service`):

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

3. Route any Linux application, bot, or gateway (such as **Hermes Telegram Gateway**, `curl`, Node/Python bots, or Docker containers) through the local DNS-safe `socks5h://` or HTTP proxy:

```bash
# DNS-safe SOCKS5 (resolves domains remotely through the tunnel; prevents DNS poisoning)
export ALL_PROXY=socks5h://127.0.0.1:1080
export HTTPS_PROXY=http://127.0.0.1:8080

# Verify Telegram Bot API connectivity through NyxMesh
curl -x socks5h://127.0.0.1:1080 https://api.telegram.org
```

---

### CLI Command Reference

| Command | Description |
| :--- | :--- |
| `nyxmesh run [--sysproxy \| --tun]` | Provision/load identity, select or hunt a verified gateway, and start `SOCKS5` (`127.0.0.1:1080`) + `HTTP` (`127.0.0.1:8080`) proxies |
| `nyxmesh hunt [--transport auto\|h3\|h2\|wg\|awg]` | Probe candidate pools, verify real `/cdn-cgi/trace` + sustained upload speed, and save `nyxmesh-cache.toml` |
| `nyxmesh speedtest [--socks 127.0.0.1:1080] [--size-mb 12]` | Measure end-to-end exit IP/colo and sustained HTTPS upload throughput (`speed.cloudflare.com/__up`) |
| `nyxmesh register [--force] [--reg-proxy socks5h://...]` | Manually provision or inspect `nyxmesh-identity.toml` (dual MASQUE + WireGuard credentials) |
| `nyxmesh export-clash [-o config.yaml]` | Export verified MASQUE credentials and nodes into Clash / Mihomo YAML format |
| `nyxmesh export-ios [--proto ...] [--format uri\|singbox]` | Generate standalone iOS client URIs or Sing-box JSON profiles |
| `nyxmesh server-gen --server-host <IP> ...` | Generate matching VPS server configs & iOS share links (`VLESS+REALITY`, `XHTTP`, `Hysteria2`, `TUIC v5`) |

---

### Building from Source

```bash
git clone https://github.com/ShiTmoZ/NyxMesh.git
cd NyxMesh
cargo test
cargo build --release
```

---
---

## فارسی

<div dir="rtl">

### معرفی و معماری هسته

**NyxMesh** یک موتور تانلینگ تطبیقی و ضدفیلترینگ نوشته‌شده با **Rust خالص** است که به‌صورت یک فایل اجرایی مستقل (`nyxmesh.exe` در ویندوز و `nyxmesh` در لینوکس) بدون هیچ وابستگی خارجی ارائه می‌شود. این هسته تونل‌های رمزنگاری‌شده **Cloudflare WARP MASQUE** (`CONNECT-IP` روی HTTP/3 و HTTP/2) و **WireGuard / AmneziaWG** را درون یک پشته شبکه `smoltcp` در فضای کاربری (Userspace TCP/IP) برقرار می‌کند و پروکسی‌های پرسرعت `SOCKS5` و `HTTP CONNECT` (و در ویندوز حالت خودکار `--sysproxy` یا کارت شبکه مجازی `--tun`) را در اختیار شما می‌گذارد.

برخلاف ابزارهایی که فقط به پینگ یا تکمیل هندشیک بسنده می‌کنند، NyxMesh تمام گیتوی‌ها را با **هانت آگاه از آپلود (Upload-Aware Probing)** می‌سنجد؛ یعنی هر کاندید علاوه بر تایید خروجی واقعی HTTPS (`warp=on`) باید یک تست آپلود پایدار را بدون قطع بسته (`PACKET-CUT`) پشت‌سر بگذارد.

---

### روش‌ها، پروتکل‌ها و تکنیک‌های ضدفیلترینگ پیاده‌سازی‌شده

| بخش / قابلیت | مکانیسم فنی پیاده‌سازی‌شده | کاربرد و مزیت |
| :--- | :--- | :--- |
| **MASQUE روی HTTP/3 (QUIC/UDP)** | ارسال هدر اختصاصی `cf-connect-ip` + تنظیم `SETTINGS 0x0276` + کپسول QPACK، شروع با MTU امن `1200` و کلمپ خودکار MTU درونی `smoltcp` | سرعت و پایداری بالا روی اینترنت فیبر مخابرات و همراه اول بدون فرگمنت‌شدن UDP |
| **اوپنرهای پیش از هندشیک QUIC** | ارسال بسته گشاینده `--opener stun` (RFC 5389)، `quic-v2`، `noise` یا `auto` دقیقاً روی همان **5-tuple** سوکت پیش از بسته QUIC Initial | عبور از فایروال‌های Stateful و بازکردن مسیر UDP پیش از بازرسی DPI |
| **نویزپاشی QUIC و Split Initial** | سوکت اختصاصی `ObfuscatedUdpSocket` (`--noize off\|light\|firewall\|gfw\|aggressive`) با پدینگ تصادفی `1220..1340` بایت + `--quic-split-initial` | مقابله با انگشت‌نگاری طول بسته و استخراج SNI از بسته QUIC Initial |
| **MASQUE روی HTTP/2 (TCP/TLS)** | متد استاندارد `CONNECT cloudflareaccess.com:443` (`cf-connect-proto: cf-connect-ip`, `pq-enabled: false`) با کپسول خام `DATAGRAM` | جایگزین TCP روی پورت `443` در شبکه‌هایی که UDP را مسدود می‌کنند |
| **شبیه‌سازی TLS، Record Split و فرگمنت** | پروفایل مرورگر (`--tls-profile chrome\|firefox\|safari`)، `--tls-record-split` (شکستن ClientHello به چند رکورد `0x16`) و `--fragment` (`8-16` بایت با تاخیر `2-10`ms) | عبور از فیلترهای مبتنی بر JA3/JA4 و جلوگیری از خواندن SNI در یک سگمنت TCP |
| **ECH واقعی و ECH GREASE** | پیاده‌سازی خالص RFC 9180 HPKE و استعلام رکورد DNS `HTTPS` (TYPE 65) در RFC 9460 (`--ech auto`) به‌همراه `--ech-grease` | رمزنگاری کامل SNI واقعی درون هندشیک TLS |
| **TCP Desync** | حالت `--desync fake-ttl\|split-sni\|zero-copy` با تنظیم `--fake-ttl` و `--fake-sni` | ارسال بسته فریبنده با TTL کوتاه برای گیج‌کردن DPIهای میانی |
| **WireGuard و AmneziaWG** | موتور خالص `Noise_IKpsk2` با `BLAKE2s-128 mac1` کلیددار استاندارد، تزریق بایت‌های `reserved` (`client_id`) کلودفلر، بسته‌های Junk (`Jc/Jmin/Jmax`) و هدرهای `S1/S2`، `H1..H4` | اتصال پایدار و کم‌تاخیر روی اپراتورهایی مثل ایرانسل که WireGuard روی آن‌ها باز است |
| **ثبت‌نام دوگانه بدون نیاز به VPN** | ثبت خودکار دو هویت مجزا (**P-256 MASQUE** و **X25519 WireGuard**) مستقیماً از `api.devices.cloudflare.com` (با مسیر جایگزین TLS فرگمنت‌شده و `--reg-proxy`) | راه‌اندازی از صفر روی اینترنت ایران بدون نیاز به هیچ VPN اولیه |
| **شکار هوشمند گیتوی + ریترای** | استخر مجزا برای H3 (انکورهای UDP × ۷ پورت × تمام SNIها)، H2 (اسکن `/24` فقط روی پورت `443`) و WG/AWG؛ ۳ بار ریترای در اتصال مجدد و کش در `nyxmesh-cache.toml` | انتخاب سریع‌ترین گیتوی سالم، حذف نودهای Packet-Cut و اتصال پایدار |
| **پروکسی محلی، System Proxy و TUN** | هم‌زمان `socks5h://127.0.0.1:1080` و `http://127.0.0.1:8080` (بافر `64 KiB` و پنجره TCP `1 MiB`)، `--sysproxy` با بایپس `*.ir` و `--tun` (`wintun.dll`) | مناسب مرورگرها، ترمینال، ربات‌ها، گیتوی‌ها و کل ترافیک سیستم |

---

### وضعیت تست‌شده روی اپراتورهای ایران (خلاصه پیشنهادی)

* **فیبر مخابرات و همراه اول (IPv4):** حالت پیش‌فرض `--transport auto` به‌طور خودکار با **`MASQUE H3 + STUN + Firewall`** متصل می‌شود (در تست آپلود ۱۲ مگابایتی، سرعت حدود `7.19 Mbps` بدون `PACKET-CUT` ثبت شده است).
* **ایرانسل:** معمولاً با **`--transport awg`** (یا `--transport wg`) بهترین پایداری و سرعت را دارد.
* **اینترنت دارای IPv6:** استفاده از فلگ `-6` (یا `--ip dual`) همراه با SNIهایی مثل `www.chess.com`.

---

### راهنمای سریع اجرا

#### ویندوز (فقط یک فایل `nyxmesh.exe`)
1. فایل **`nyxmesh-windows-x86_64.zip`** را از بخش [Releases](https://github.com/ShiTmoZ/NyxMesh/releases/latest) دانلود و اکسترکت کنید. **هیچ پیش‌نیاز، Rust یا DLL جانبی لازم نیست** (فقط حالت اختیاری `--tun` نیاز به `wintun.dll` دارد).
2. در پوشه فایل، PowerShell را باز کنید و بزنید:

```powershell
.\nyxmesh.exe run --sysproxy
```

با اجرای این دستور، ثبت‌نام، هانت گیتوی سالم، فعال‌سازی پروکسی سیستم (با بایپس دامنه‌های `*.ir` و شبکه داخلی) به‌صورت خودکار انجام می‌شود و با فشردن **`Ctrl+C`** تنظیمات ویندوز تمیز به حالت اول برمی‌گردد.

#### لینوکس و سرور (از جمله اتصال گیتوی تلگرام هرمس)
1. آرشیو **`nyxmesh-linux-x86_64.tar.gz`** را دانلود، اکسترکت و اجرا کنید:

```bash
tar -xzf nyxmesh-linux-x86_64.tar.gz
chmod +x nyxmesh
./nyxmesh run
```

2. برای اجرای دائمی در پس‌زمینه از سرویس **`systemd`** (`/etc/systemd/system/nyxmesh.service`) استفاده کنید تا همیشه پروکسی‌های `socks5h://127.0.0.1:1080` و `http://127.0.0.1:8080` در دسترس باشند.
3. برای اتصال **گیتوی تلگرام هرمس (Hermes)** یا هر اسکریپت/سرویس دیگر، کافی است متغیر محیطی پروکسی یا تنظیم Proxy آن را روی `socks5h://127.0.0.1:1080` (توصیه‌شده برای جلوگیری از مسمومیت DNS) یا `http://127.0.0.1:8080` بگذارید و اتصال به تلگرام را با دستور زیر تست کنید:

```bash
curl -x socks5h://127.0.0.1:1080 https://api.telegram.org
```

</div>
