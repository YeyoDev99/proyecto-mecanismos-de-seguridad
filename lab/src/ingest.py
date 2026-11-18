#!/usr/bin/env python3
"""Normaliza las alertas crudas de Snort y las deja listas para evaluar."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import Alerta, normalizar_categoria, parse_timestamp

RAIZ = Path(__file__).resolve().parents[1]
DATOS = RAIZ / "data"

# Clasificación de las reglas locales del laboratorio (config/rules/local.rules).
REGLAS = {
    1000001: ("attempted-recon", 3, "LAB TCP SYN probe"),
    1000002: ("attempted-recon", 3, "LAB SSH connection attempt"),
    1000003: ("attempted-recon", 3, "LAB HTTP connection attempt"),
    1000004: ("web-application-attack", 1, "LAB SQL injection attempt"),
    1000005: ("attempted-recon", 2, "LAB admin probe"),
}


def normalizar_linea(linea: str, origen: str) -> dict | None:
    linea = linea.strip()
    if not linea:
        return None
    try:
        crudo = json.loads(linea)
    except json.JSONDecodeError:
        return None
    if not isinstance(crudo, dict):
        return None
    # Algunos episodios se indexan ya normalizados.
    if "src_ip" in crudo and "timestamp" in crudo and "categoria" in crudo:
        return crudo

    alerta = Alerta.from_record(crudo)
    categoria, prioridad, msg = REGLAS.get(
        alerta.sid, (alerta.categoria, alerta.prioridad, alerta.msg)
    )
    alerta = Alerta(
        id=alerta.id,
        timestamp=alerta.timestamp,
        src_ip=alerta.src_ip,
        dst_ip=alerta.dst_ip,
        src_port=alerta.src_port,
        dst_port=alerta.dst_port,
        proto=alerta.proto,
        gid=alerta.gid,
        sid=alerta.sid,
        rev=alerta.rev,
        msg=alerta.msg or msg,
        categoria=normalizar_categoria(categoria),
        prioridad=prioridad,
    )
    registro = alerta.to_dict()
    registro["origen"] = origen
    return registro


def procesar(origen: Path, destino: Path) -> int:
    destino.parent.mkdir(parents=True, exist_ok=True)
    vistos: set[str] = set()
    escritas = 0
    with open(origen, encoding="utf-8", errors="replace") as entrada, open(
        destino, "w", encoding="utf-8"
    ) as salida:
        for linea in entrada:
            registro = normalizar_linea(linea, origen.name)
            if registro is None or registro["id"] in vistos:
                continue
            vistos.add(registro["id"])
            salida.write(json.dumps(registro, ensure_ascii=False) + "\n")
            escritas += 1
    return escritas


def cargar_alertas(episodio: str, datos: Path = DATOS) -> list[Alerta]:
    ruta = datos / "alerts" / f"{episodio}.jsonl"
    if not ruta.exists():
        return []
    alertas = []
    with open(ruta, encoding="utf-8") as fh:
        for linea in fh:
            if linea.strip():
                alertas.append(Alerta.from_record(json.loads(linea)))
    alertas.sort(key=lambda a: a.timestamp)
    return alertas


def cargar_metas(datos: Path = DATOS) -> list[dict]:
    metas = []
    for ruta in sorted((datos / "meta").glob("*.json")):
        with open(ruta, encoding="utf-8") as fh:
            metas.append(json.load(fh))
    metas.sort(key=lambda m: (m.get("scenario", ""), int(m.get("rep", 0))))
    return metas


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Normaliza alertas de Snort")
    ap.add_argument("--datos", default=str(DATOS))
    ap.add_argument("--episodio", help="procesa solo un episodio")
    args = ap.parse_args(argv)

    datos = Path(args.datos)
    crudos = sorted((datos / "raw").glob("*.jsonl"))
    if args.episodio:
        crudos = [p for p in crudos if p.stem == args.episodio]
    if not crudos:
        print("no hay alertas crudas en", datos / "raw", file=sys.stderr)
        return 1

    total = 0
    for ruta in crudos:
        n = procesar(ruta, datos / "alerts" / f"{ruta.stem}.jsonl")
        total += n
        print(f"{ruta.stem:28s} {n:5d} alertas")
    print(f"total normalizado: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
