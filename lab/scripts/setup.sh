#!/usr/bin/env bash
# Verifica e instala las dependencias del laboratorio (Ubuntu/WSL).
# Uso: sudo bash scripts/setup.sh
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [ "$(id -u)" -ne 0 ]; then
  echo "[error] ejecute con sudo" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  build-essential cmake pkg-config bison flex libfl-dev \
  libpcap-dev libpcre2-dev libdumbnet-dev zlib1g-dev uuid-dev \
  libssl-dev libhwloc-dev libluajit-5.1-dev libunwind-dev liblzma-dev \
  libdaq-dev nftables tcpdump nmap hydra sshpass openssh-server \
  python3 python3-venv python3-pip python3-yaml python3-matplotlib \
  curl jq git iproute2 net-tools iputils-ping >/dev/null

for bin in snort nft tcpdump nmap hydra curl jq python3; do
  if ! command -v "$bin" >/dev/null; then
    echo "[falta] $bin"
  fi
done

python3 - <<'PY'
import shutil
import sys

faltan = [m for m in ("yaml",) if shutil.which(m) is None]
try:
    import yaml  # noqa: F401
except Exception:
    print("[falta] PyYAML")
    sys.exit(1)
try:
    import matplotlib  # noqa: F401
except Exception:
    print("[aviso] matplotlib no está disponible: las figuras no se generarán")
PY

mkdir -p "$DATA"/{pcap,raw,alerts,meta} "$RESULTADOS" "$RUN"
ln -sfn "$ROOT" /opt/lab
echo "dependencias verificadas; /opt/lab -> $ROOT"
echo "si falta Snort 3, siga docs/INSTALACION.md"
