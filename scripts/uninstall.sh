#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/powergamesdns"
SERVICE_FILE="/etc/systemd/system/powergamesdns.service"
PURGE=0
YES=0

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -y|--yes) YES=1 ;;
    -h|--help)
      echo "Usage: uninstall.sh [-y|--yes] [--purge]"
      exit 0
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Error: run as root." >&2
  exit 1
fi

if [[ $PURGE -eq 1 && $YES -eq 0 ]]; then
  read -r -p "Type DELETE to permanently purge PowerGamesDNS without backup: " c </dev/tty
  [[ "$c" == "DELETE" ]] || { echo "Aborted."; exit 1; }
elif [[ $YES -eq 0 ]]; then
  read -r -p "Uninstall PowerGamesDNS? A backup will be saved in /root. [y/N]: " c </dev/tty
  [[ "$c" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 1; }
fi

if [[ $PURGE -eq 0 && -d "$INSTALL_DIR" ]]; then
  BAK="/root/powergamesdns-backup-$(date +%Y%m%d_%H%M%S).tar.gz"
  tar -czf "$BAK" -C "$INSTALL_DIR" . 2>/dev/null || true
  [[ -f "$BAK" ]] && chmod 600 "$BAK" && echo "Backup saved to $BAK"
fi

systemctl stop powergamesdns 2>/dev/null || true
systemctl disable powergamesdns 2>/dev/null || true
rm -f "$SERVICE_FILE"
systemctl daemon-reload 2>/dev/null || true

if [[ -f /etc/systemd/resolved.conf.d/powergamesdns.conf ]]; then
  rm -f /etc/systemd/resolved.conf.d/powergamesdns.conf
  if [[ -f "$INSTALL_DIR/.resolv-backup" ]]; then
    STATE="$(cat "$INSTALL_DIR/.resolv-backup")"
    if [[ "$STATE" == symlink:* ]]; then
      ln -sf "${STATE#symlink:}" /etc/resolv.conf
    elif [[ "$STATE" == "file" && -f "$INSTALL_DIR/.resolv-backup.file" ]]; then
      cp "$INSTALL_DIR/.resolv-backup.file" /etc/resolv.conf
    fi
  fi
  systemctl restart systemd-resolved 2>/dev/null || true
fi

if [[ -f "$INSTALL_DIR/.firewall-backup" ]]; then
  while IFS= read -r rule; do
    [[ -z "$rule" ]] && continue
    if [[ "$rule" == ufw:* ]]; then
      ufw delete allow "${rule#ufw:}" >/dev/null 2>&1 || true
    elif [[ "$rule" == fw:* ]]; then
      firewall-cmd --permanent --remove-port="${rule#fw:}" >/dev/null 2>&1 || true
    fi
  done < "$INSTALL_DIR/.firewall-backup"
  command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 || true
fi

[[ -L /usr/local/bin/pgdns ]] && rm -f /usr/local/bin/pgdns
rm -rf "$INSTALL_DIR"

echo "PowerGamesDNS uninstalled cleanly."
