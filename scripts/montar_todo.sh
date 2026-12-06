#!/usr/bin/env bash
# montar_todo.sh — Orquesta el montaje completo del laboratorio del artículo.
#
# Ejecuta, en orden, todo lo necesario para reproducir el experimento:
#   1. Dependencias del sistema   (lab/scripts/setup.sh)
#   2. Topología de red           (lab/scripts/topology.sh up)
#   3. Campaña de 60 episodios    (lab/scripts/generate_dataset.sh)
#   4. Normalización de alertas   (python3 -m src.ingest)
#   5. Evaluación de ambos esquemas (python3 -m src.evaluate)
#   6. Demostración en vivo       (python3 -m src.live_demo)   [opcional]
#
# Uso (dentro de WSL/Ubuntu, desde la raíz del repositorio):
#   sudo bash scripts/montar_todo.sh            # pipeline completo
#   sudo bash scripts/montar_todo.sh --demo     # completo + demo en vivo
#   sudo bash scripts/montar_todo.sh --desde evaluar   # retoma desde un paso
#
# Pasos válidos para --desde: deps | topologia | dataset | ingest | evaluar | demo
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB="$ROOT/lab"
PASOS=(deps topologia dataset ingest evaluar demo)

DESDE="deps"
MODO_DEMO=0
while [ $# -gt 0 ]; do
  case "$1" in
    --demo) MODO_DEMO=1 ;;
    --desde) DESDE="${2:-}"; shift ;;
    *) echo "[error] opción desconocida: $1" >&2; exit 1 ;;
  esac
  shift
done

idx() { local i; for i in "${!PASOS[@]}"; do [ "${PASOS[$i]}" = "$1" ] && echo "$i" && return; done; echo 99; }
INICIO=$(idx "$DESDE")
[ "$INICIO" = "99" ] && { echo "[error] paso inválido: $DESDE" >&2; exit 1; }

paso() { # muestra el paso solo si toca
  [ "$(idx "$1")" -ge "$INICIO" ] || return 1
}

cd "$LAB"

echo "==> [deps] verificando e instalando dependencias"
if paso deps; then
  sudo bash scripts/setup.sh
  command -v snort >/dev/null || {
    echo "[aviso] Snort 3 no está instalado; siga lab/docs/INSTALACION.md" >&2
  }
fi

echo "==> [topologia] levantando namespaces y servicios"
if paso topologia; then
  sudo bash scripts/topology.sh up
fi

echo "==> [dataset] generando campaña (6 escenarios x 10 repeticiones)"
if paso dataset; then
  sudo bash scripts/generate_dataset.sh
fi

echo "==> [ingest] normalizando alertas crudas"
if paso ingest; then
  python3 -m src.ingest
fi

echo "==> [evaluar] reproduciendo ambos esquemas y calculando métricas"
if paso evaluar; then
  python3 -m src.evaluate
  echo "Resultados en lab/results/ (episodios.csv, resumen.json, figuras)"
fi

if [ "$MODO_DEMO" = "1" ] && paso demo; then
  echo "==> [demo] demostración en vivo con bloqueo real en nftables"
  sudo python3 -m src.live_demo --escenario ssh_brute --ttl 25
fi

echo
echo "Montaje completo. Resultados en: $LAB/results/"
echo "Para repetir solo la evaluación:  cd $LAB && python3 -m src.evaluate"
echo "Para derribar la topología:      sudo bash $LAB/scripts/topology.sh down"
