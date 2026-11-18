#!/usr/bin/env bash
# Utilidades comunes de los scripts del laboratorio.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="$ROOT/config"
DATA="$ROOT/data"
RESULTADOS="$ROOT/results"
RUN=/run/lab

ATACANTE=10.10.10.20
CLIENTE=10.10.10.30
VICTIMA=10.10.20.10
GESTION=10.10.30.10

mkdir -p "$DATA"/{pcap,raw,alerts,meta} "$RESULTADOS" "$RUN"/episodes

ns() {
  local espacio="$1"
  shift
  ip netns exec "$espacio" "$@"
}

limpiar_bloqueos() {
  ns gw nft flush set inet filter blocklist 2>/dev/null || true
}

esperar_topologia() {
  if ! ip netns list | awk '{print $1}' | grep -qx gw; then
    echo "[error] la topología no está levantada; ejecute: sudo bash scripts/topology.sh up" >&2
    exit 2
  fi
}

matar_proceso() {
  local pid="${1:-}"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}

snort_offline() {
  local pcap="$1" salida="$2"
  local trabajo
  trabajo="$(mktemp -d "$RUN/snort-XXXXXX")"
  (
    cd "$trabajo"
    snort -q -k none \
      -c "$CONFIG/snort_lab.lua" \
      -r "$pcap" -A alert_json >snort.log 2>&1 || true
    if [ -f alert_json.txt ]; then
      mv alert_json.txt "$salida"
    else
      : >"$salida"
    fi
  )
  rm -rf "$trabajo"
}
