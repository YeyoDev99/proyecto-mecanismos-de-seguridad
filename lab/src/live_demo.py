#!/usr/bin/env python3
"""Demostración en vivo: Snort, índice, agentes y bloqueo real en nftables.

Uso (como root, con la topología levantada):
    python3 -m src.live_demo --escenario ssh_brute --ttl 25
"""
from __future__ import annotations

import argparse
import json
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .aplicador import AplicadorNft
from .conector import ConectorIndice
from .correlacion import AgenteCorrelacion
from .config import cargar_config
from .decision import AgenteDecision
from .models import Alerta

RAIZ = Path(__file__).resolve().parents[1]
VIVO = Path("/run/lab/live")
VICTIMA = "10.10.20.10"
ATACANTE = "10.10.10.20"
ATAQUES = {
    "recon": "attack_recon.sh",
    "ssh_brute": "attack_ssh.sh",
    "http_brute": "attack_http.sh",
    "sqli": "attack_sqli.sh",
}


def ahora() -> datetime:
    return datetime.now(tz=timezone.utc)


def ejecutar(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def esperar_salud(conector: ConectorIndice, limite: float = 15.0) -> bool:
    fin = time.time() + limite
    while time.time() < fin:
        try:
            conector.salud()
            return True
        except Exception:
            time.sleep(0.5)
    return False


def curl_atacante() -> str:
    proc = ejecutar(
        ["ip", "netns", "exec", "ext", "curl", "-s", "-m", "2", "-o", "/dev/null",
         "-w", "%{http_code}", f"http://{VICTIMA}/"]
    )
    return (proc.stdout or "000").strip() or "000"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Demostración en vivo del lazo cerrado")
    ap.add_argument("--escenario", default="ssh_brute", choices=sorted(ATAQUES))
    ap.add_argument("--intervalo", type=float, default=2.0)
    ap.add_argument("--ttl", type=int, default=30, help="TTL de la política en la demo")
    ap.add_argument("--espera", type=float, default=90.0)
    ap.add_argument("--config", default=None)
    ap.add_argument("--puerto", type=int, default=9200)
    args = ap.parse_args(argv)

    if not shutil.which("snort"):
        print("[error] Snort 3 no está instalado", file=sys.stderr)
        return 2
    if ejecutar(["ip", "netns", "list"]).stdout.find("gw") < 0:
        print("[error] la topología no está levantada", file=sys.stderr)
        return 2

    cfg = cargar_config(args.config)
    VIVO.mkdir(parents=True, exist_ok=True)
    for ruta in VIVO.glob("*"):
        if ruta.is_file():
            ruta.unlink()

    url = f"http://127.0.0.1:{args.puerto}"
    procesos: list[subprocess.Popen] = []
    eventos: list[dict] = []
    indice = None
    tailer = None
    snort = None
    aplicador = AplicadorNft(protegidas=cfg.get("protegidas", []), log_path=RAIZ / "results" / "live_policies.jsonl")
    codigo = 0

    def anotar(tipo: str, **datos):
        evento = {"ts": ahora().isoformat(), "evento": tipo, **datos}
        eventos.append(evento)
        print(f"[{evento['ts'][11:19]}] {tipo}: " + json.dumps(datos, ensure_ascii=False))

    try:
        aplicador.limpiar()
        indice = subprocess.Popen(
            [sys.executable, "-m", "src.indexer", "--port", str(args.puerto),
             "--db", str(RAIZ / "data" / "live.db")],
            cwd=RAIZ, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        procesos.append(indice)
        conector = ConectorIndice(base_url=url)
        if not esperar_salud(conector):
            print("[error] el índice no respondió", file=sys.stderr)
            return 2
        conector.reset()

        snort = subprocess.Popen(
            ["ip", "netns", "exec", "gw", "snort", "-q", "-k", "none",
             "-c", str(RAIZ / "config" / "snort_lab.lua"),
             "-i", "gwe0", "-A", "alert_json"],
            cwd=VIVO, stdout=subprocess.DEVNULL, stderr=open(VIVO / "snort.log", "w"),
        )
        procesos.append(snort)

        tailer = subprocess.Popen(
            [sys.executable, "-m", "src.tailer", "--archivo", str(VIVO / "alert_json.txt"),
             "--url", f"{url}/alerts"],
            cwd=RAIZ, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        procesos.append(tailer)
        time.sleep(3)
        anotar("sensores_listos", snort=snort.pid, indice=indice.pid)
        anotar("conectividad_inicial", http=curl_atacante())

        corr = AgenteCorrelacion(
            ventana_s=cfg["ventana_s"],
            umbral_alertas=cfg["umbral_alertas"],
            alertas_referencia=cfg["alertas_referencia"],
            umbral_por_categoria=cfg.get("umbral_por_categoria", {}),
        )
        dec = AgenteDecision(
            pesos=cfg["pesos"],
            umbral_decision=cfg["umbral_decision"],
            umbral_observacion=cfg["umbral_observacion"],
            ttl_base_s=cfg["ttl_base_s"],
            ttl_max_s=cfg["ttl_max_s"],
            criticidad_activos=cfg.get("criticidad_activos", {}),
            criticidad_por_defecto=cfg.get("criticidad_por_defecto", 0.6),
            protegidas=cfg.get("protegidas", []),
        )

        ataque = subprocess.Popen(
            ["bash", str(RAIZ / "scripts" / ATAQUES[args.escenario])],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        procesos.append(ataque)
        anotar("ataque_iniciado", escenario=args.escenario, pid=ataque.pid)

        vistos: set[str] = set()
        politica = None
        limite = time.time() + args.espera
        while time.time() < limite:
            fin = ahora()
            inicio = fin - timedelta(seconds=cfg["ventana_s"])
            nuevas = [a for a in conector.consultar(inicio, fin) if a.id not in vistos]
            for alerta in nuevas:
                vistos.add(alerta.id)
                corr.registrar(alerta)
            if nuevas:
                anotar("alertas_nuevas", n=len(nuevas), ultima=nuevas[-1].msg,
                       origen=nuevas[-1].src_ip)
            for patron in corr.detectar(fin):
                resultado = dec.evaluar(patron, fin)
                anotar(
                    "patron",
                    src=patron.src_ip,
                    dst=patron.dst_ip,
                    categoria=patron.categoria,
                    alertas=len(patron.alertas),
                    confianza=round(patron.confianza, 3),
                    riesgo=resultado.riesgo,
                    accion=resultado.accion,
                )
                if resultado.accion == "bloquear" and resultado.politica is not None:
                    politica = resultado.politica
                    politica.ttl = args.ttl
                    aplicado = aplicador.aplicar(politica)
                    corr.marcar_bloqueado(
                        (patron.src_ip, patron.dst_ip, patron.categoria),
                        fin + timedelta(seconds=politica.ttl),
                    )
                    anotar("politica_aplicada", aplicada=aplicado, ip=politica.src_ip,
                           ttl=politica.ttl, riesgo=round(politica.riesgo, 3))
                    break
            if politica is not None:
                break
            if ataque.poll() is not None and not nuevas:
                time.sleep(args.intervalo)
            else:
                time.sleep(args.intervalo)

        if politica is None:
            anotar("sin_bloqueo", alertas=len(vistos))
            codigo = 1
        else:
            time.sleep(1)
            estado = curl_atacante()
            anotar("verificacion_bloqueo", http=estado,
                   bloqueada=aplicador.esta_bloqueada(politica.src_ip))
            anotar("esperando_expiracion", ttl=args.ttl)
            time.sleep(args.ttl + 6)
            estado = curl_atacante()
            anotar("verificacion_expiracion", http=estado,
                   bloqueada=aplicador.esta_bloqueada(politica.src_ip))
    finally:
        for proceso in reversed(procesos):
            if proceso.poll() is None:
                proceso.terminate()
                try:
                    proceso.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proceso.kill()
        aplicador.limpiar()
        salida = RAIZ / "results" / "live_demo.json"
        salida.parent.mkdir(parents=True, exist_ok=True)
        salida.write_text(json.dumps(eventos, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"eventos en {salida}")
    return codigo


if __name__ == "__main__":
    raise SystemExit(main())
