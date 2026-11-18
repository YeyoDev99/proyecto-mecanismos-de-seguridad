#!/usr/bin/env bash
# Ejecuta un episodio completo: captura, tráfico, Snort offline y metadatos.
# Uso: bash scripts/run_episode.sh <escenario> <repeticion>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "$ROOT"

ESCENARIO="${1:?escenario requerido}"
REP="${2:?repetición requerida}"
ID="${ESCENARIO}-r${REP}"
PCAP="$DATA/pcap/$ID.pcap"
RAW="$DATA/raw/$ID.jsonl"
LOG="$RUN/episodes/$ID.log"

esperar_topologia
command -v snort >/dev/null || { echo "[error] Snort 3 no está instalado" >&2; exit 3; }

case "$ESCENARIO" in
  recon|ssh_brute|http_brute|sqli)
    ETIQUETA=attack
    ATACANTE_IP="$ATACANTE"
    BENIGN_MODE=slow
    BENIGN_IPS="$CLIENTE"
    BENIGN_JSON='["10.10.10.30"]'
    ;;
  benign)
    ETIQUETA=benign
    ATACANTE_IP=""
    BENIGN_MODE=slow
    BENIGN_IPS="$CLIENTE"
    BENIGN_JSON='["10.10.10.30"]'
    ;;
  noise)
    ETIQUETA=noise
    ATACANTE_IP=""
    BENIGN_MODE=distributed
    BENIGN_IPS="10.10.10.31,10.10.10.32,10.10.10.33,10.10.10.34,10.10.10.35,10.10.10.36"
    BENIGN_JSON='["10.10.10.31","10.10.10.32","10.10.10.33","10.10.10.34","10.10.10.35","10.10.10.36"]'
    ;;
  *)
    echo "escenario desconocido: $ESCENARIO" >&2
    exit 1
    ;;
esac

DURACION_BENIGNO=20
limpiar_bloqueos
: >"$LOG"
echo "[$ID] captura en $PCAP" | tee -a "$LOG"

# Captura en el pie externo del gateway.
ns gw tcpdump -Z root -i gwe0 -n -s 96 -U -w "$PCAP" "tcp" >/dev/null 2>&1 &
TCPDUMP_PID=$!
sleep 1

INICIO="$(date +%s.%N)"
bash "$(dirname "${BASH_SOURCE[0]}")/benign_traffic.sh" "$BENIGN_MODE" "$DURACION_BENIGNO" &
BENIGNO_PID=$!
sleep 1

case "$ESCENARIO" in
  recon) bash "$(dirname "${BASH_SOURCE[0]}")/attack_recon.sh" 2>>"$LOG" || true ;;
  ssh_brute) bash "$(dirname "${BASH_SOURCE[0]}")/attack_ssh.sh" 2>>"$LOG" || true ;;
  http_brute) bash "$(dirname "${BASH_SOURCE[0]}")/attack_http.sh" 2>>"$LOG" || true ;;
  sqli) bash "$(dirname "${BASH_SOURCE[0]}")/attack_sqli.sh" 2>>"$LOG" || true ;;
esac

wait "$BENIGNO_PID" 2>/dev/null || true
sleep 1

kill -INT "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
FIN="$(date +%s.%N)"

if [ ! -s "$PCAP" ]; then
  echo "[$ID] aviso: captura vacía" | tee -a "$LOG"
  : >"$RAW"
else
  snort_offline "$PCAP" "$RAW"
fi

PAQUETES="$(tcpdump -r "$PCAP" -nn 2>/dev/null | wc -l || echo 0)"
ALERTAS="$(wc -l <"$RAW" 2>/dev/null || echo 0)"
echo "[$ID] paquetes=$PAQUETES alertas=$ALERTAS" | tee -a "$LOG"

python3 - "$ID" "$ESCENARIO" "$ETIQUETA" "$REP" "$ATACANTE_IP" "$BENIGN_JSON" \
  "$PCAP" "$RAW" "$INICIO" "$FIN" "$PAQUETES" "$ALERTAS" <<'PY'
import json
import sys
from pathlib import Path

(id_, escenario, etiqueta, rep, atacante, benignos, pcap, raw, inicio, fin, paquetes, alertas) = sys.argv[1:13]
meta = {
    "id": id_,
    "scenario": escenario,
    "label": etiqueta,
    "rep": int(rep),
    "attacker_ip": atacante or None,
    "benign_ips": json.loads(benignos),
    "pcap": pcap,
    "raw": raw,
    "inicio_epoch": round(float(inicio), 3),
    "fin_epoch": round(float(fin), 3),
    "paquetes": int(paquetes),
    "alertas_crudas": int(alertas),
}
destino = Path("data/meta") / f"{id_}.json"
destino.parent.mkdir(parents=True, exist_ok=True)
destino.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
PY

limpiar_bloqueos
echo "[$ID] listo"
