#!/usr/bin/env python3
"""Reenvía las alertas que Snort escribe en alert_json.txt al índice."""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from urllib.request import Request, urlopen

from .ingest import normalizar_linea


def enviar(url: str, registros: list[dict]) -> int:
    if not registros:
        return 0
    datos = json.dumps({"alerts": registros}).encode()
    peticion = Request(url, data=datos, headers={"Content-Type": "application/json"})
    with urlopen(peticion, timeout=5) as resp:
        return int(json.loads(resp.read().decode()).get("indexed", 0))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Tail de alert_json hacia el índice")
    ap.add_argument("--archivo", default="/run/lab/live/alert_json.txt")
    ap.add_argument("--url", default="http://127.0.0.1:9200/alerts")
    ap.add_argument("--intervalo", type=float, default=0.5)
    args = ap.parse_args(argv)

    ruta = Path(args.archivo)
    posicion = 0
    buffer = ""
    print(f"tailer: {ruta} -> {args.url}", flush=True)
    while True:
        if ruta.exists():
            with open(ruta, encoding="utf-8", errors="replace") as fh:
                fh.seek(posicion)
                nuevo = fh.read()
                posicion = fh.tell()
            if nuevo:
                buffer += nuevo
                lineas = buffer.splitlines(keepends=True)
                buffer = ""
                registros = []
                for linea in lineas:
                    if not linea.endswith("\n"):
                        buffer = linea
                        break
                    registro = normalizar_linea(linea, ruta.name)
                    if registro is not None:
                        registros.append(registro)
                if registros:
                    try:
                        enviar(args.url, registros)
                    except Exception as exc:  # el índice puede tardar en arrancar
                        print(f"tailer: {exc}", flush=True)
        else:
            posicion = 0
        time.sleep(args.intervalo)


if __name__ == "__main__":
    raise SystemExit(main())
