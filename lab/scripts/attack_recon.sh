#!/usr/bin/env bash
# Reconocimiento con Nmap desde el segmento externo.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

timeout 60 ip netns exec ext nmap -sS -n -Pn -p 1-200 --max-retries 1 --min-rate 300 \
  "$VICTIMA" >/dev/null 2>&1 || true
