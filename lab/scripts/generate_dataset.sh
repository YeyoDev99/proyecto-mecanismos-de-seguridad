#!/usr/bin/env bash
# Genera el conjunto de episodios del experimento de forma reanudable.
# Uso: bash scripts/generate_dataset.sh [repeticiones] [escenarios...]
# Variables: REP_INICIO y REP_FIN acotan el rango de repeticiones.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

REPS="${1:-10}"
shift || true
if [ "$#" -gt 0 ]; then
  ESCENARIOS="$*"
else
  ESCENARIOS="recon ssh_brute http_brute sqli benign noise"
fi
REP_INICIO="${REP_INICIO:-1}"
REP_FIN="${REP_FIN:-$REPS}"

if ! ip netns list | awk '{print $1}' | grep -qx gw; then
  echo "[dataset] topología ausente; levantando"
  bash "$ROOT/scripts/topology.sh" up
fi
bash "$ROOT/scripts/topology.sh" servicios >/dev/null

for rep in $(seq "$REP_INICIO" "$REP_FIN"); do
  for escenario in $ESCENARIOS; do
    if [ -f "$DATA/meta/$escenario-r$rep.json" ]; then
      echo "=== $escenario-r$rep ya existe, se omite ==="
      continue
    fi
    echo "=== repetición $rep/$REPS · $escenario ==="
    timeout 180 bash "$ROOT/scripts/run_episode.sh" "$escenario" "$rep" || {
      echo "[aviso] el episodio $escenario-$rep falló" >&2
    }
    sleep 2
  done
done

echo "episodios en $DATA/meta"
