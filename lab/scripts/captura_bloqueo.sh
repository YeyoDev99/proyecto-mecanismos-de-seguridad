#!/usr/bin/env bash
# Captura el estado del bloqueo mientras la demostración en vivo está activa.
#
# Uso (como root, con la topología levantada):
#   cd lab && bash scripts/captura_bloqueo.sh [ttl]
#
# Lanza la demostración, espera a que la dirección del atacante aparezca en el
# conjunto de nftables, guarda la salida real de nft y la respuesta HTTP del
# atacante en docs/capturas/bloqueo.txt y deja terminar la demostración para
# conservar la reversión automática.
set -euo pipefail
cd "$(dirname "$0")/.."

TTL="${1:-60}"
SALIDA="docs/capturas/bloqueo.txt"
LOG="/tmp/demo_captura_bloqueo.log"
ATACANTE="10.10.10.20"

mkdir -p docs/capturas
: > "$SALIDA"

python3 -m src.live_demo --escenario ssh_brute --ttl "$TTL" --intervalo 2 \
  --espera "$((TTL + 40))" >"$LOG" 2>&1 &
DEMO=$!

for _ in $(seq 1 240); do
  if ip netns exec gw nft list set inet filter blocklist 2>/dev/null | grep -q "$ATACANTE"; then
    break
  fi
  if ! kill -0 "$DEMO" 2>/dev/null; then
    echo "[error] la demostración terminó sin bloqueo; revisar $LOG" >&2
    tail -5 "$LOG" >&2
    exit 1
  fi
  sleep 0.5
done

if ! ip netns exec gw nft list set inet filter blocklist 2>/dev/null | grep -q "$ATACANTE"; then
  echo "[error] no se observó el bloqueo dentro del plazo" >&2
  exit 1
fi

{
  echo '$ ip netns exec gw nft list chain inet filter forward'
  ip netns exec gw nft list chain inet filter forward
  echo
  echo '$ ip netns exec gw nft list set inet filter blocklist'
  ip netns exec gw nft list set inet filter blocklist
  echo
  echo '$ ip netns exec ext curl -s -o /dev/null -m 3 -w "%{http_code}" http://10.10.20.10/; echo'
  ip netns exec ext curl -s -o /dev/null -m 3 -w "%{http_code}" http://10.10.20.10/ || true
  echo
} >"$SALIDA" 2>&1

wait "$DEMO" || true

{
  echo
  echo '$ ip netns exec gw nft list set inet filter blocklist'
  ip netns exec gw nft list set inet filter blocklist
  echo
  echo '$ ip netns exec ext curl -s -o /dev/null -m 3 -w "%{http_code}" http://10.10.20.10/; echo'
  ip netns exec ext curl -s -o /dev/null -m 3 -w "%{http_code}" http://10.10.20.10/ || true
  echo
} >>"$SALIDA" 2>&1

echo "captura en $SALIDA"
cat "$SALIDA"
