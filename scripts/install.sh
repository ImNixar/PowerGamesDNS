#!/usr/bin/env bash
set -euo pipefail

# PowerGamesDNS One-Line Installer
# Repo: https://github.com/ImNixar/PowerGamesDNS

REPO="${PGDNS_REPO:-ImNixar/PowerGamesDNS}"
INSTALL_DIR="/opt/powergamesdns"
BIN_PATH="$INSTALL_DIR/powergamesdns"
SERVICE_FILE="/etc/systemd/system/powergamesdns.service"
VERSION_REF="${PGDNS_VERSION:-latest}"

clear 2>/dev/null || true

if [[ $EUID -ne 0 ]]; then
  echo "Error: run this installer as root (curl ... | sudo bash)." >&2
  exit 1
fi

has_tty() {
  (exec 3</dev/tty) 2>/dev/null
}

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) BIN_ARCH="amd64" ;;
  aarch64|arm64) BIN_ARCH="arm64" ;;
  *) echo "Unsupported CPU architecture: $ARCH" >&2; exit 1 ;;
esac

echo "========================================================"
echo "  ⚡ PowerGamesDNS Installer ($REPO)"
echo "========================================================"

# Upgrade-friendly check: if already installed, offer safe in-place update or backup+fresh
if [[ -f "$BIN_PATH" && -f "$INSTALL_DIR/data.db" && "${PGDNS_FRESH:-0}" != "1" ]]; then
  echo "Existing PowerGamesDNS installation detected in $INSTALL_DIR."
  ans="Y"
  if has_tty; then
    read -r -p "Update binary in-place keeping all clients & settings? [Y/n]: " ans </dev/tty || ans="Y"
    ans="${ans:-Y}"
  fi
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    echo "Running safe in-place update..."
    exec "$BIN_PATH" update
  fi
  echo "Creating pre-install archive before fresh install..."
  BAK="/root/powergamesdns-preinstall-$(date +%Y%m%d_%H%M%S).tar.gz"
  systemctl stop powergamesdns 2>/dev/null || true
  tar -czf "$BAK" -C "$INSTALL_DIR" .
  chmod 600 "$BAK"
  echo "Backup saved to $BAK"
  rm -rf "$INSTALL_DIR"
fi

mkdir -p "$INSTALL_DIR/certs" "$INSTALL_DIR/scripts"
chmod 700 "$INSTALL_DIR" "$INSTALL_DIR/certs"

# Detect Public IP
PUBLIC_IP="${PGDNS_PUBLIC_IP:-}"
if [[ -z "$PUBLIC_IP" ]]; then
  for ep in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    PUBLIC_IP="$(curl -fsS --max-time 4 "$ep" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ -n "$PUBLIC_IP" ]]; then break; fi
  done
fi

# Download binary & scripts
ASSET="powergamesdns-linux-${BIN_ARCH}"
if [[ "$VERSION_REF" == "latest" ]]; then
  BASE_DL="https://github.com/${REPO}/releases/latest/download"
  RAW_BASE="https://raw.githubusercontent.com/${REPO}/main"
else
  BASE_DL="https://github.com/${REPO}/releases/download/${VERSION_REF}"
  RAW_BASE="https://raw.githubusercontent.com/${REPO}/${VERSION_REF}"
fi

if [[ -f "./$ASSET" ]]; then
  cp "./$ASSET" "$BIN_PATH"
elif [[ -f "./powergamesdns" ]]; then
  cp "./powergamesdns" "$BIN_PATH"
else
  echo "Downloading ${ASSET} from ${BASE_DL}..."
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  if ! curl -fSL "$BASE_DL/$ASSET" -o "$TMP_DIR/$ASSET"; then
    echo "" >&2
    echo "Error: failed to download $BASE_DL/$ASSET" >&2
    echo "If you just tagged a release, wait ~1-2 minutes for GitHub Actions to finish publishing assets." >&2
    exit 1
  fi
  if curl -fSL "$BASE_DL/checksums.txt" -o "$TMP_DIR/checksums.txt" 2>/dev/null; then
    (cd "$TMP_DIR" && grep " $ASSET\$" checksums.txt | sha256sum -c -)
  fi
  mv "$TMP_DIR/$ASSET" "$BIN_PATH"
fi

chmod 755 "$BIN_PATH"
ln -sf "$BIN_PATH" /usr/local/bin/pgdns

# Install helper scripts
for sc in uninstall.sh restore.sh update.sh; do
  if [[ -f "./scripts/$sc" ]]; then
    cp "./scripts/$sc" "$INSTALL_DIR/scripts/$sc"
  else
    curl -fsSL "$RAW_BASE/scripts/$sc" -o "$INSTALL_DIR/scripts/$sc" || true
  fi
  [[ -f "$INSTALL_DIR/scripts/$sc" ]] && chmod 700 "$INSTALL_DIR/scripts/$sc"
done

# Domain & Panel Port setup
DOMAIN="${PGDNS_DOMAIN:-}"
EMAIL="${PGDNS_EMAIL:-}"
if [[ -z "$DOMAIN" ]] && has_tty; then
  read -r -p "Domain for HTTPS Panel & DoH/DoT (press Enter to skip for SSH-tunnel mode): " DOMAIN </dev/tty || DOMAIN=""
  DOMAIN="$(echo "$DOMAIN" | tr -d '[:space:]')"
  if [[ -n "$DOMAIN" ]]; then
    read -r -p "Email for Let's Encrypt notifications (optional): " EMAIL </dev/tty || EMAIL=""
    EMAIL="$(echo "$EMAIL" | tr -d '[:space:]')"
  fi
fi

# Pick clean random panel port 20000-58000
PANEL_PORT="${PGDNS_PORT:-}"
if [[ -z "$PANEL_PORT" ]]; then
  PANEL_PORT=$((20000 + RANDOM % 38000))
fi

ADMIN_PASS="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
API_KEY="pgdns_live_$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"

AUTO_CERT="false"
[[ -n "$DOMAIN" ]] && AUTO_CERT="true"

cat > "$INSTALL_DIR/config.json" <<EOF
{
  "server": {
    "public_ip": "$PUBLIC_IP",
    "bind_host": "0.0.0.0",
    "web_port": $PANEL_PORT,
    "admin_username": "admin",
    "admin_password": "$ADMIN_PASS",
    "api_key": "$API_KEY",
    "api_bind": "127.0.0.1"
  },
  "dns": {
    "enabled": true,
    "port": 53,
    "dot_port": 853,
    "doh_port": 8443,
    "upstreams": ["1.1.1.1:53", "8.8.8.8:53", "tls://1.1.1.1:853", "9.9.9.9:53"],
    "race_mode": "hedged",
    "hedge_delay_ms": 40
  },
  "sniproxy": {
    "enabled": true,
    "http_port": 80,
    "https_port": 443
  },
  "access": {
    "allow_all": false,
    "rate_limit_qps": 200
  },
  "tls": {
    "auto_cert": $AUTO_CERT,
    "domain": "$DOMAIN",
    "email": "$EMAIL"
  }
}
EOF
chmod 600 "$INSTALL_DIR/config.json"

# Free port 53 from systemd-resolved stub
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat > /etc/systemd/resolved.conf.d/powergamesdns.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
  systemctl restart systemd-resolved || true
  if [[ -L /etc/resolv.conf ]]; then
    echo "symlink:$(readlink /etc/resolv.conf)" > "$INSTALL_DIR/.resolv-backup"
    rm -f /etc/resolv.conf
  elif [[ -f /etc/resolv.conf ]]; then
    cp /etc/resolv.conf "$INSTALL_DIR/.resolv-backup.file"
    echo "file" > "$INSTALL_DIR/.resolv-backup"
  fi
  chmod 600 "$INSTALL_DIR/.resolv-backup" 2>/dev/null || true
  printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf
fi

# Open firewall ports cleanly & record added rules
: > "$INSTALL_DIR/.firewall-backup"
chmod 600 "$INSTALL_DIR/.firewall-backup"
PORTS_TCP=(53 80 443 853 2099 5222 5223 8393 8443 "$PANEL_PORT")
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 53/udp >/dev/null 2>&1 && echo "ufw:53/udp" >> "$INSTALL_DIR/.firewall-backup" || true
  for p in "${PORTS_TCP[@]}"; do
    ufw allow "$p/tcp" >/dev/null 2>&1 && echo "ufw:$p/tcp" >> "$INSTALL_DIR/.firewall-backup" || true
  done
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=53/udp >/dev/null 2>&1 && echo "fw:53/udp" >> "$INSTALL_DIR/.firewall-backup" || true
  for p in "${PORTS_TCP[@]}"; do
    firewall-cmd --permanent --add-port="$p/tcp" >/dev/null 2>&1 && echo "fw:$p/tcp" >> "$INSTALL_DIR/.firewall-backup" || true
  done
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

# Install systemd unit
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=PowerGamesDNS — Low-Latency SmartDNS & SNI Gaming Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
RuntimeDirectory=powergamesdns
RuntimeDirectoryMode=0700
ExecStart=$BIN_PATH -daemon -config $INSTALL_DIR/config.json -db $INSTALL_DIR/data.db -key $INSTALL_DIR/master.key
Restart=always
RestartSec=3s
TimeoutStopSec=15s
LimitNOFILE=65535
OOMPolicy=continue

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$SERVICE_FILE"

START_TS="$(date '+%Y-%m-%d %H:%M:%S')"
systemctl daemon-reload
systemctl enable powergamesdns
systemctl restart powergamesdns

echo "Waiting for PowerGamesDNS startup & TLS/ACME initialization..."
ADMIN_URL=""
for _ in $(seq 1 90); do
  ADMIN_URL="$(journalctl -u powergamesdns --since "$START_TS" --no-pager 2>/dev/null | grep -oE 'https?://[^ ]+/[0-9a-f]{16}/login' | tail -n 1 || true)"
  if [[ -n "$ADMIN_URL" ]]; then
    break
  fi
  if ! systemctl is-active --quiet powergamesdns; then
    sleep 1
    if ! systemctl is-active --quiet powergamesdns; then
      echo "" >&2
      echo "Error: powergamesdns exited during startup. Recent logs:" >&2
      journalctl -u powergamesdns --since "$START_TS" --no-pager -n 30 >&2 || true
      exit 1
    fi
  fi
  sleep 1
done

echo ""
echo "========================================================"
echo "  ✅ PowerGamesDNS Installed Successfully!"
echo "========================================================"
echo "  Public IP      : ${PUBLIC_IP:-auto}"
echo "  Login URL      : ${ADMIN_URL:-http://127.0.0.1:${PANEL_PORT}/<check journalctl>/login}"
if [[ -z "$DOMAIN" && -n "$PUBLIC_IP" ]]; then
  echo "  SSH Tunnel     : ssh -L ${PANEL_PORT}:127.0.0.1:${PANEL_PORT} root@${PUBLIC_IP}"
fi
echo "  Admin User     : admin"
echo "  Admin Password : $ADMIN_PASS"
echo "  Console CLI    : sudo pgdns"
echo "  Diagnostics    : sudo pgdns doctor"
echo "  Update         : sudo pgdns update"
echo "  Uninstall      : sudo pgdns uninstall"
echo "========================================================"
