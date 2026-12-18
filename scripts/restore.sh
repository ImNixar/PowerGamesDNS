#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: restore.sh <backup.tar.gz> [--yes]" >&2
  exit 2
fi

ARCHIVE="$1"
YES=0
[[ "${2:-}" == "--yes" || "${2:-}" == "-y" ]] && YES=1

if [[ $EUID -ne 0 ]]; then
  echo "Error: run as root." >&2
  exit 1
fi

INSTALL_DIR="/opt/powergamesdns"

python3 - "$ARCHIVE" "$INSTALL_DIR" "$YES" <<'PY'
import os, sys, tarfile, tempfile, shutil, subprocess

archive_path, install_dir, yes_flag = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
if not os.path.isfile(archive_path):
    sys.exit(f"Archive not found: {archive_path}")

allowed = {"data.db", "master.key", "config.json"}
with tarfile.open(archive_path, "r:gz") as tf:
    members = tf.getmembers()
    if len(members) > 5000:
        sys.exit("Archive member count exceeds safety limit")
    names = set()
    for m in members:
        if m.issym() or m.islnk() or m.isdev() or m.isfifo():
            sys.exit(f"Unsafe member type: {m.name}")
        norm = os.path.normpath(m.name).replace("\\", "/")
        if norm.startswith("/") or norm.startswith("..") or "/../" in norm:
            sys.exit(f"Path traversal blocked: {m.name}")
        if not (norm in allowed or norm.startswith("certs/")):
            continue
        names.add(norm)
    if "data.db" not in names or "master.key" not in names:
        sys.exit("Archive must contain both data.db and master.key")

if not yes_flag:
    ans = input("Type RESTORE to replace live PowerGamesDNS database and keys: ").strip()
    if ans != "RESTORE":
        sys.exit("Aborted.")

subprocess.run(["systemctl", "stop", "powergamesdns"], check=False)

with tempfile.TemporaryDirectory(dir=install_dir) as stage:
    with tarfile.open(archive_path, "r:gz") as tf:
        for m in tf.getmembers():
            norm = os.path.normpath(m.name).replace("\\", "/")
            if norm in allowed or (norm.startswith("certs/") and m.isfile()):
                target = os.path.join(stage, norm)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with tf.extractfile(m) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    for item in os.listdir(stage):
        src_p = os.path.join(stage, item)
        dst_p = os.path.join(install_dir, item)
        if os.path.isdir(src_p):
            os.makedirs(dst_p, exist_ok=True)
            for f in os.listdir(src_p):
                os.replace(os.path.join(src_p, f), os.path.join(dst_p, f))
        else:
            os.chmod(src_p, 0o600)
            os.replace(src_p, dst_p)

print("Restore completed. Service left stopped for inspection; run `systemctl start powergamesdns`.")
PY
