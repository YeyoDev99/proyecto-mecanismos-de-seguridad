#!/usr/bin/env bash
# Tráfico legítimo generado por el cliente del segmento externo.
# Uso: bash scripts/benign_traffic.sh slow|distributed|burst [duracion_s]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

modo="${1:-slow}"
duracion="${2:-20}"

pedir() {
  local ip="$1"
  ns client curl -s -m 2 --interface "$ip" -o /dev/null "http://$VICTIMA/" || true
}

case "$modo" in
  slow)
    # Dos solicitudes separadas: tráfico de un usuario normal.
    pedir 10.10.10.30
    sleep "$duracion"
    pedir 10.10.10.30
    ;;
  distributed)
    # Seis orígenes legítimos con una sola solicitud cada uno.
    for n in 31 32 33 34 35 36; do
      pedir "10.10.10.$n"
      sleep 1
    done
    ;;
  burst)
    # Ráfaga de un panel web con muchos recursos.
    for _ in $(seq 1 8); do
      pedir 10.10.10.30
      sleep 1
    done
    ;;
  *)
    echo "modo desconocido: $modo" >&2
    exit 1
    ;;
esac
