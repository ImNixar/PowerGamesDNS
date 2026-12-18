#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo bash update.sh" >&2
  exit 1
fi

if [[ -x /opt/powergamesdns/powergamesdns ]]; then
  exec /opt/powergamesdns/powergamesdns update
fi

echo "PowerGamesDNS is not installed in /opt/powergamesdns. Running installer..."
curl -fsSL "https://raw.githubusercontent.com/ImNixar/PowerGamesDNS/main/scripts/install.sh" | bash
