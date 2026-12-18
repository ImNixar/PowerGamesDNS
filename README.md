# ⚡ PowerGamesDNS

**PowerGamesDNS** is an ultra-fast, single-binary Linux SmartDNS resolver and transparent Layer-4 SNI/HTTP Gaming Gateway (`CGO_ENABLED=0` Go binary).

Built from the ground up for **zero VPN overhead**, **403/sanction bypass**, **low-latency gaming**, **effortless client onboarding**, and **one-command Linux lifecycle management** (`install`, `update` with automatic rollback, `doctor`, and `uninstall`).

---

## 🌟 Highlights & Improvements

- **1-Click Client Onboarding (`/sub/{token}`)**:
  - **Apple `.mobileconfig` download** for native iOS & macOS Encrypted DNS (DoH / DoT).
  - **Windows `.ps1` & `.bat` 1-click scripts** (including `-Reset` to revert to DHCP).
  - **Built-in offline SVG QR codes** for Portal, DoH, and DoT.
  - **Built-in "Test My DNS & Game Ping"** live latency tester right inside the subscriber portal.
  - **Flexible IP Sync**: Choose **Secret-Protected** (`register_secret`) for resellers or **1-Tap Browser Sync** for personal ease.
  - **Multi-IP & CIDR allowlisting** per subscriber (e.g., home IP + mobile subnet).
  - **Per-client custom DNS overrides & policy overrides**.
- **Reliable Core Engine**:
  - **Multi-Protocol Upstreams**: UDP, TCP, DoT (`tls://`), and DoH (`https://`) with **circuit breakers** and **hedged racing** (`40ms` hedge delay).
  - **64-Shard LRU Cache** with negative SOA caching, serve-stale, and single-flight predictive prefetch.
  - **Layer-4 Non-MITM SNI/HTTP Relay** (`:80`, `:443`, `:5222`, `:5223`, `:2099`, `:8393` + custom ports) with TLS `ClientHello` fragmentation, `targetGuard` anti-SSRF/anti-rebinding, optional **outbound SOCKS5 proxy chaining**, and mid-relay `1 MiB` quota enforcement.
  - **In-Process Let's Encrypt ACME** (RFC 8555 HTTP-01 sharing port 80) with daily renewal and live hot-swap.
- **Super Easy Linux Operations**:
  - **Safe In-Place Updater**: `sudo pgdns update` verifies SHA-256 against GitHub Releases, keeps a `.bak` binary, restarts `systemd`, and **automatically rolls back** if the service fails to stay active.
  - **Encrypted Backups**: Download/restore `.pgdnsbak` snapshots directly from the Web UI or REST API v2.
  - **`pgdns doctor`**: Deep automated diagnostics for `systemd-resolved`, ports, DNS, and TLS.
  - **Interactive Console (`pgdns`)**: TUI over root-only Unix socket (`/run/powergamesdns/control.sock`) with full TOTP 2FA support and preset toggling.

---

## 🚀 Quick Install, Update & Uninstall (Linux)

### 1. One-Line Install
```bash
curl -fsSL https://raw.githubusercontent.com/ImNixar/PowerGamesDNS/main/scripts/install.sh | sudo bash
```
Non-interactive with domain & automatic HTTPS/DoH/DoT:
```bash
PGDNS_DOMAIN=dns.example.com PGDNS_EMAIL=you@example.com \
  curl -fsSL https://raw.githubusercontent.com/ImNixar/PowerGamesDNS/main/scripts/install.sh | sudo bash
```

### 2. Safe In-Place Update
```bash
sudo pgdns update
```

### 3. Diagnostics & Console
```bash
sudo pgdns          # Interactive TUI console
sudo pgdns doctor   # Full host, port, DNS & service audit
sudo pgdns status   # Listener & DNS probe summary
```

### 4. Clean Uninstall
```bash
sudo pgdns uninstall
# Or purge without backup:
sudo bash /opt/powergamesdns/scripts/uninstall.sh --purge
```

---

## 🐳 Docker Compose (Host Networking)
```bash
mkdir -p data certs
docker compose up -d
```

---

## 🔌 REST API v2 & Telegram Bot
- **REST API v2**: `/<admin_path>/api/v2/*` with cursor pagination, strict JSON decoding, RFC 9457 `problem+json` errors, and interactive Explorer at `/<admin_path>/api/v1/docs`.
- **Telegram Bot**: [`integrations/telegram_bot.py`](integrations/telegram_bot.py) supports inline keyboard callbacks, `/status`, `/clients`, `/add`, `/policies`, and `/flush`.
