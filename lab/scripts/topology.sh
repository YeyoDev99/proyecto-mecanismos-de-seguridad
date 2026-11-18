#!/usr/bin/env bash
# Topología de laboratorio con namespaces de red.
# Uso: sudo bash scripts/topology.sh up|down|status
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ ! -e /opt/lab ]; then
  ln -s "$ROOT" /opt/lab
fi

RUN=/run/lab
mkdir -p "$RUN"

cleanup() {
  pkill -f 'http_server.py --port 80' 2>/dev/null || true
  for ns in ext client gw int; do
    # Los procesos dentro del namespace impiden que desaparezca el veth.
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
  done
  for ns in ext client gw int; do
    ip netns del "$ns" 2>/dev/null || true
  done
  for l in ext0 cli0 gwe0 gwi0 gwm0 int0 mgmt0 \
           bext0 bcli0 bgwe0 bgwi0 bgwm0 bint0 bmgmt0; do
    ip link del "$l" 2>/dev/null || true
  done
  for l in br-ext br-int br-mgmt; do
    ip link del "$l" 2>/dev/null || true
  done
  rm -f "$RUN"/*.pid
}

up() {
  cleanup
  echo "[topology] creando puentes"
  for br in br-ext br-int br-mgmt; do
    ip link add "$br" type bridge
    ip link set "$br" up
  done

  echo "[topology] creando namespaces"
  for ns in ext client gw int; do ip netns add "$ns"; done

  # --- Segmento externo: atacante 10.10.10.20 y cliente 10.10.10.30 ---
  ip link add ext0 type veth peer name bext0
  ip link set ext0 netns ext
  ip link set bext0 master br-ext up
  ip netns exec ext ip link set lo up
  ip netns exec ext ip addr add 10.10.10.20/24 dev ext0
  ip netns exec ext ip link set ext0 up
  ip netns exec ext ip route add default via 10.10.10.1

  ip link add cli0 type veth peer name bcli0
  ip link set cli0 netns client
  ip link set bcli0 master br-ext up
  ip netns exec client ip link set lo up
  ip netns exec client ip addr add 10.10.10.30/24 dev cli0
  # Direcciones secundarias para el escenario de tráfico legítimo distribuido.
  for n in 31 32 33 34 35 36; do
    ip netns exec client ip addr add "10.10.10.$n/24" dev cli0
  done
  ip netns exec client ip link set cli0 up
  ip netns exec client ip route add default via 10.10.10.1

  # --- Gateway: un pie en cada segmento ---
  ip link add gwe0 type veth peer name bgwe0
  ip link set gwe0 netns gw
  ip link set bgwe0 master br-ext up

  ip link add gwi0 type veth peer name bgwi0
  ip link set gwi0 netns gw
  ip link set bgwi0 master br-int up

  ip link add gwm0 type veth peer name bgwm0
  ip link set gwm0 netns gw
  ip link set bgwm0 master br-mgmt up

  ip netns exec gw ip link set lo up
  ip netns exec gw ip addr add 10.10.10.1/24 dev gwe0
  ip netns exec gw ip addr add 10.10.20.1/24 dev gwi0
  ip netns exec gw ip addr add 10.10.30.1/24 dev gwm0
  ip netns exec gw ip link set gwe0 up
  ip netns exec gw ip link set gwi0 up
  ip netns exec gw ip link set gwm0 up
  ip netns exec gw sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'

  # --- Segmento interno: servidor objetivo ---
  ip link add int0 type veth peer name bint0
  ip link set int0 netns int
  ip link set bint0 master br-int up
  ip netns exec int ip link set lo up
  ip netns exec int ip addr add 10.10.20.10/24 dev int0
  ip netns exec int ip link set int0 up
  ip netns exec int ip route add default via 10.10.20.1

  # --- Segmento de gestión: el host ejecuta índice y agentes ---
  ip link add mgmt0 type veth peer name bmgmt0
  ip link set bmgmt0 master br-mgmt up
  ip addr add 10.10.30.10/24 dev mgmt0 2>/dev/null || true
  ip link set mgmt0 up
  ip route add 10.10.10.0/24 via 10.10.30.1 2>/dev/null || true
  ip route add 10.10.20.0/24 via 10.10.30.1 2>/dev/null || true

  echo "[topology] nftables en el gateway"
  ip netns exec gw nft add table inet filter
  ip netns exec gw nft 'add set inet filter blocklist { type ipv4_addr; flags timeout; }'
  ip netns exec gw nft 'add chain inet filter forward { type filter hook forward priority 0; policy accept; }'
  ip netns exec gw nft 'add rule inet filter forward ip saddr @blocklist drop'

  echo "[topology] iniciando servicios del nodo interno"
  mkdir -p /run/sshd
  if ! id labuser >/dev/null 2>&1; then
    useradd -m -s /bin/bash labuser
    echo 'labuser:labpass' | chpasswd
  fi
  ssh-keygen -A >/dev/null 2>&1 || true
  ip netns exec int /usr/sbin/sshd -f /opt/lab/config/sshd_int.conf -E /tmp/sshd_int.log
  setsid nohup ip netns exec int python3 /opt/lab/services/http_server.py --port 80 \
    >/tmp/http_int.log 2>&1 </dev/null &
  sleep 1

  echo "[topology] comprobando conectividad"
  ip netns exec ext ping -c1 -W2 10.10.20.10 >/dev/null
  ip netns exec client ping -c1 -W2 10.10.20.10 >/dev/null
  ip netns exec ext curl -s -m 2 http://10.10.20.10/ >/dev/null
  echo "[topology] OK"
  echo "  atacante  : 10.10.10.20 (ns ext)"
  echo "  cliente   : 10.10.10.30 (ns client)"
  echo "  gateway   : 10.10.10.1 / 10.10.20.1 / 10.10.30.1 (ns gw)"
  echo "  servidor  : 10.10.20.10 (ns int)"
  echo "  gestión   : 10.10.30.10 (host)"
}

down() {
  cleanup
  pkill -f 'http_server.py --port 80' 2>/dev/null || true
  echo "[topology] abajo"
}

servicios() {
  mkdir -p /run/sshd
  if ! ip netns exec int ss -tln 2>/dev/null | grep -q ':22 '; then
    echo "[topology] iniciando sshd del nodo interno"
    ip netns exec int /usr/sbin/sshd -f /opt/lab/config/sshd_int.conf -E /tmp/sshd_int.log
  fi
  if ! ip netns exec int ss -tln 2>/dev/null | grep -q ':80 '; then
    echo "[topology] iniciando servidor HTTP del nodo interno"
    pkill -f 'http_server.py --port 80' 2>/dev/null || true
    setsid nohup ip netns exec int python3 /opt/lab/services/http_server.py --port 80 \
      >/tmp/http_int.log 2>&1 </dev/null &
    sleep 1
  fi
  ip netns exec int ss -tln 2>/dev/null | grep -E ':(22|80) ' || true
}

status() {
  ip netns list
  ip -br addr show mgmt0 2>/dev/null || true
  ip netns exec gw nft list set inet filter blocklist 2>/dev/null || true
}

case "${1:-up}" in
  up) up ;;
  down) down ;;
  servicios) servicios ;;
  status) status ;;
  *) echo "uso: $0 up|down|servicios|status"; exit 1 ;;
esac
