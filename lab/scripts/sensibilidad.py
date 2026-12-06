#!/usr/bin/env python3
"""Análisis de sensibilidad de los parámetros de los agentes.

Recorre el corpus de alertas ya normalizado y reevalúa el esquema propuesto con
una variante de configuración por fila, manteniendo intacto el corpus. No
modifica ``config/agents.yaml``: cada variante se construye en memoria a partir
de la configuración vigente, de modo que la tabla que se publica en el artículo
se puede reproducir con:

    cd lab && python3 -m scripts.sensibilidad

La salida se escribe en ``results/sensibilidad.csv``.
"""
from __future__ import annotations

import argparse
import copy
import csv
import json
import statistics
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))

from src.config import cargar_config  # noqa: E402
from src.ingest import cargar_alertas, cargar_metas  # noqa: E402
from src.replay import evaluar_episodio  # noqa: E402

ESQUEMA = "propuesto"


def variantes(base: dict) -> list[tuple[str, dict]]:
    """Devuelve pares (etiqueta, configuración) con el valor base en primer lugar."""
    salida = [("base", copy.deepcopy(base))]

    def con_umbral(categoria: str, valor: int, etiqueta: str):
        cfg = copy.deepcopy(base)
        cfg["umbral_por_categoria"] = dict(cfg.get("umbral_por_categoria", {}))
        cfg["umbral_por_categoria"][categoria] = valor
        salida.append((etiqueta, cfg))

    con_umbral("attempted-recon", 3, "recon=3")
    con_umbral("attempted-recon", 4, "recon=4")
    con_umbral("attempted-recon", 7, "recon=7")
    con_umbral("web-application-attack", 3, "sqli=3")

    for valor in (30, 120):
        cfg = copy.deepcopy(base)
        cfg["ventana_s"] = valor
        salida.append((f"ventana={valor}", cfg))

    for valor in (1, 2, 10):
        cfg = copy.deepcopy(base)
        cfg["intervalo_consulta_s"] = valor
        salida.append((f"consulta={valor}s", cfg))

    for valor in (0.5, 0.7):
        cfg = copy.deepcopy(base)
        cfg["umbral_decision"] = valor
        salida.append((f"tau={valor}", cfg))

    return salida


def evaluar(metas: list[dict], datos: Path, cfg: dict) -> dict:
    filas = []
    for meta in metas:
        alertas = cargar_alertas(meta["id"], datos)
        filas.extend(evaluar_episodio(meta, alertas, cfg))
    propias = [f for f in filas if f["scheme"] == ESQUEMA]
    tp = sum(f["tp"] for f in propias)
    fp = sum(f["fp"] for f in propias)
    fn = sum(f["fn"] for f in propias)
    tn = sum(f["tn"] for f in propias)
    mttc = [f["mttc_s"] for f in propias if f["mttc_s"] != ""]
    politicas = [f["policies"] for f in propias if f["label"] == "attack"]
    ratio = lambda num, den: (num / den) if den else 0.0  # noqa: E731
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(ratio(tp, tp + fp), 4),
        "sensibilidad": round(ratio(tp, tp + fn), 4),
        "f1": round(ratio(2 * tp, 2 * tp + fp + fn), 4),
        "fpr": round(ratio(fp, fp + tn), 4),
        "mttc_medio_s": round(statistics.fmean(mttc), 3) if mttc else "",
        "mttc_mediana_s": round(statistics.median(mttc), 3) if mttc else "",
        "politicas_medias": round(statistics.fmean(politicas), 2) if politicas else "",
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Sensibilidad de parámetros del esquema propuesto")
    ap.add_argument("--datos", default=str(LAB / "data"))
    ap.add_argument("--resultados", default=str(LAB / "results"))
    ap.add_argument("--config", default=None)
    args = ap.parse_args(argv)

    datos = Path(args.datos)
    resultados = Path(args.resultados)
    resultados.mkdir(parents=True, exist_ok=True)
    base = cargar_config(args.config)
    metas = cargar_metas(datos)
    if not metas:
        print("no hay episodios en", datos / "meta", file=sys.stderr)
        return 1

    filas = []
    for etiqueta, cfg in variantes(base):
        resumen = evaluar(metas, datos, cfg)
        filas.append({"variante": etiqueta, **resumen})
        print(
            f"{etiqueta:12s} TP={resumen['tp']:2d} FP={resumen['fp']:2d} "
            f"P={resumen['precision']:.3f} FPR={resumen['fpr']:.3f} "
            f"MTTC={resumen['mttc_medio_s']}"
        )

    with open(resultados / "sensibilidad.csv", "w", newline="", encoding="utf-8") as fh:
        escritor = csv.DictWriter(fh, fieldnames=list(filas[0].keys()))
        escritor.writeheader()
        escritor.writerows(filas)
    (resultados / "sensibilidad.json").write_text(
        json.dumps({"config_base": base, "variantes": filas}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\n{len(filas)} variantes en {resultados / 'sensibilidad.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
