# NyxMesh v2.0.0

**NyxMesh** is an independent, clean-room **MASQUE (`CONNECT-IP`, RFC 9484) & WireGuard/AmneziaWG** tunneling engine written in Rust for resilient, upload-verified connectivity across restrictive networks and stateful DPI firewalls.

---

## Key Capabilities

- **5-Tier Adaptive Transport Cascade (`--transport auto`)**:
  1. **MASQUE-H3 + STUN Opener + QUIC Padding (`--noize firewall`)**
  2. **MASQUE-H3 + QUIC v2 Opener + Split Initial (`--quic-split-initial --noize gfw`)**
  3. **MASQUE-H2 + TLS Record-Layer Split + ClientHello Fragmentation**
  4. **MASQUE-H2 + Fake-TTL TCP Desync + TLS Record-Split**
  5. **AmneziaWG / WireGuard (`--transport wg|awg`)** with junk openers, custom `S1/S2/H1..H4` headers, and WARP `reserved` `client_id`
- **Next-Gen TLS & QUIC Evasion**:
  - **Native RFC 9460 ECH (`--ech auto|<b64>`) & ECH GREASE (`--ech-grease`)**: Pure-Rust RFC 9180 HPKE (`DHKEM(X25519, HKDF-SHA256)` + `AES-128-GCM` / `ChaCha20Poly1305`) fetching `HTTPS` (TYPE `65`) records over UDP DNS or DoH.
  - **Browser TLS Profiles (`--tls-profile chrome|firefox|safari`)**: Mimics cipher suite & key-exchange ordering.
  - **TLS Record-Layer Splitting (`--tls-record-split`) + TCP Chunk Fragmentation (`--fragment`)**: Splits `ClientHello` across multiple valid `0x16` TLS records and randomized TCP segments (`8–16` bytes, `2–10ms` jitter).
  - **TCP Desync (`--desync fake-ttl|split-sni|zero-copy`)**: Sends TTL-limited decoy `ClientHello` packets (`--fake-ttl 3 --fake-sni chatgpt.com`) before the real handshake.
  - **Obfuscated QUIC UDP Socket (`--noize off|light|firewall|gfw|aggressive`)**: Randomizes QUIC Initial `PADDING` (`1220–1340` bytes) and injects mid-flow decoy datagrams.
- **Zero-VPN Anti-DPI WARP Registration (`api.devices.cloudflare.com` primary)**:
  - Registers dual MASQUE (`secp256r1` mTLS) + WireGuard (`X25519` + `client_id`) identities cleanly without an external VPN using Record-Split + Fragmented TLS + Fake-TTL fallback (or `--reg-proxy` / `--import-identity`).
- **Multi-Source Pool & Upload-Aware Gateway Hunter (`nyxmesh hunt`)**:
  - Combines MASQUE & WireGuard CIDR pools (`162.159.192.0/21`, `188.114.96.0/22`, `2606:4700:103::/48`, `104::/48`), prioritized edge anchors, DNS discovery, `--endpoints-file`, and all MASQUE/WG ports, rejecting packet-cut edges via real upload verification.
- **Userspace `smoltcp` Netstack + Optional Windows `Wintun` TUN (`--tun`)**:
  - Exposes zero-leak SOCKS5 (`127.0.0.1:1080`), HTTP CONNECT (`127.0.0.1:8080`), Windows System Proxy (`--sysproxy` with `*.ir` bypass), or full-system Layer-3 TUN (`--tun` with `wintun.dll`).
- **Multi-Platform Exporters & VPS Generator**:
  - `nyxmesh export-clash` (Clash/Mihomo YAML)
  - `nyxmesh export-ios` (Sing-box SFI JSON + share links for Streisand / V2Box / Shadowrocket)
  - `nyxmesh server-gen` (standalone Xray VLESS+REALITY / XHTTP + Sing-box Hysteria2 / TUIC v5 bundles)

---

## Build from Source

```bash
git clone https://github.com/ShiTmoZ/NyxMesh.git
cd NyxMesh
cargo build --release
```

---

## Quick Usage

```bash
# 1. Hunt working upload-verified gateways across H3, H2, and AWG/WG
nyxmesh hunt --transport auto -v

# 2. Run tunnel + SOCKS5/HTTP + Windows System Proxy (*.ir bypassed)
nyxmesh run --sysproxy

# 3. Full-system Layer-3 TUN (requires Administrator + wintun.dll beside nyxmesh.exe)
nyxmesh run --tun

# 4. Run with native ECH + TLS Record-Split + Fake-TTL Desync over HTTP/2
nyxmesh run --transport h2 --tls-record-split --fragment --desync fake-ttl --ech auto --sysproxy

# 5. Force AmneziaWG / WireGuard over UDP
nyxmesh run --transport awg --noize gfw --sysproxy

# 6. Verify full 12 MiB upload throughput (anti-packet-cut check)
nyxmesh speedtest --socks 127.0.0.1:1080 --size-mb 12

# 7. Export iOS Sing-box SFI config or generate standalone VPS configs
nyxmesh export-ios --protocol warp-wg --format singbox --output nyxmesh-ios.json
nyxmesh server-gen --server YOUR_VPS_IP --sni www.microsoft.com
```

---

## راهنمای سریع فارسی (نسخه ۲.۰.۰)

**NyxMesh v2.0.0** علاوه بر `MASQUE H3/H2`، اکنون تمام تکنیک‌های نسل بعدی ضد-DPI و پشتیبانی از **WireGuard / AmneziaWG**، **ECH واقعی (RFC 9460)**، **Fake-TTL Desync**، **تقسیم ریکورد TLS**، **اینترفیس `--tun` (Wintun)** و **خروجی بومی آیفون (`export-ios` و `server-gen`)** را در یک فایل واحد دارد:

1. **ثبت‌نام خودکار بدون VPN (`api.devices.cloudflare.com`)**: ابتدا روی دامنه اصلی دستگاه‌ها و سپس با زنجیره `Record-Split + Fragment + Fake-TTL` روی IPهای مستقیم کلودفلر ثبت‌نام می‌کند.
2. **شکار هوشمند ۵-لایه (`hunt`)**: به‌ترتیب `H3+STUN` → `H3+QUICv2+SplitInitial` → `H2+RecordSplit+Fragment` → `H2+FakeTTL-Desync` → `AmneziaWG/WG` را با تست آپلود واقعی بررسی می‌کند.
3. **اجرا در ویندوز**:
   ```powershell
   .\nyxmesh.exe hunt -v
   .\nyxmesh.exe run --sysproxy
   .\nyxmesh.exe speedtest --socks 127.0.0.1:1080 --size-mb 12
   ```

---

## License

Licensed under the [MIT License](LICENSE).
