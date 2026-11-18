#!/usr/bin/env python3
"""Evalúa el esquema reactivo y el propuesto sobre los episodios capturados."""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from .config import cargar_config
from .ingest import cargar_alertas, cargar_metas, procesar
from .replay import evaluar_episodio

RAIZ = Path(__file__).resolve().parents[1]
RESULTADOS = RAIZ / "results"
ESQUEMAS = ("baseline", "propuesto")
NOMBRES = {"baseline": "Reactivo", "propuesto": "Propuesto"}


def _ratio(num, den) -> float:
    return (num / den) if den else 0.0


def agregar(filas: list[dict]) -> dict:
    salida = {}
    for esquema in ESQUEMAS:
        propias = [f for f in filas if f["scheme"] == esquema]
        tp = sum(f["tp"] for f in propias)
        fp = sum(f["fp"] for f in propias)
        fn = sum(f["fn"] for f in propias)
        tn = sum(f["tn"] for f in propias)
        mttc = [f["mttc_s"] for f in propias if f["mttc_s"] != ""]
        politicas = [f["policies"] for f in propias if f["label"] == "attack"]
        salida[esquema] = {
            "episodios": len(propias),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(_ratio(tp, tp + fp), 4),
            "sensibilidad": round(_ratio(tp, tp + fn), 4),
            "f1": round(_ratio(2 * tp, 2 * tp + fp + fn), 4),
            "fpr": round(_ratio(fp, fp + tn), 4),
            "tasa_resolucion": round(_ratio(sum(f["resolved"] for f in propias), len(propias)), 4),
            "mttc_medio_s": round(statistics.fmean(mttc), 3) if mttc else None,
            "mttc_mediana_s": round(statistics.median(mttc), 3) if mttc else None,
            "mttc_max_s": round(max(mttc), 3) if mttc else None,
            "politicas_medias": round(statistics.fmean(politicas), 2) if politicas else None,
            "bloqueos_por_episodio": round(statistics.fmean([f["policies"] for f in propias]), 2),
        }
    return salida


def agregar_por_escenario(filas: list[dict]) -> dict:
    salida = defaultdict(dict)
    escenarios = sorted({f["scenario"] for f in filas})
    for escenario in escenarios:
        for esquema in ESQUEMAS:
            propias = [f for f in filas if f["scenario"] == escenario and f["scheme"] == esquema]
            if not propias:
                continue
            mttc = [f["mttc_s"] for f in propias if f["mttc_s"] != ""]
            salida[escenario][esquema] = {
                "episodios": len(propias),
                "alertas_medio": round(statistics.fmean([f["alerts"] for f in propias]), 1),
                "tp": sum(f["tp"] for f in propias),
                "fp": sum(f["fp"] for f in propias),
                "resueltos": sum(f["resolved"] for f in propias),
                "mttc_medio_s": round(statistics.fmean(mttc), 3) if mttc else None,
            }
    return dict(salida)


def _num(valor, decimales=2, vacio="---") -> str:
    if valor is None or valor == "":
        return vacio
    texto = f"{float(valor):.{decimales}f}"
    return texto.replace(".", "{,}")


def tabla_latex(resumen: dict, escenarios: dict, ruta: Path):
    lineas = [
        r"\begin{table}[!t]",
        r"\centering",
        r"\caption{Resultados agregados por esquema sobre los episodios ejecutados.}",
        r"\label{tab:resultados}",
        r"\begin{tabular}{lccccccc}",
        r"\hline",
        r"Esquema & TP & FP & FN & Precisi\'on & Sensibilidad & F1 & FPR \\",
        r"\hline",
    ]
    for esquema in ESQUEMAS:
        r = resumen[esquema]
        lineas.append(
            f"{NOMBRES[esquema]} & {r['tp']} & {r['fp']} & {r['fn']} & "
            f"{_num(r['precision'], 3)} & {_num(r['sensibilidad'], 3)} & "
            f"{_num(r['f1'], 3)} & {_num(r['fpr'], 3)} \\\\"
        )
    lineas += [
        r"\hline",
        r"\end{tabular}",
        r"\end{table}",
        "",
        r"\begin{table}[!t]",
        r"\centering",
        r"\caption{Comportamiento por escenario (media de alertas y tiempo hasta el bloqueo).}",
        r"\label{tab:escenarios-resultados}",
        r"\begin{tabular}{llrrrr}",
        r"\hline",
        r"Escenario & Esquema & Episodios & Alertas & Resueltos & MTTC (s) \\",
        r"\hline",
    ]
    for escenario, datos in escenarios.items():
        for esquema in ESQUEMAS:
            if esquema not in datos:
                continue
            r = datos[esquema]
            lineas.append(
                f"{escenario.replace('_', ' ')} & {NOMBRES[esquema]} & {r['episodios']} & "
                f"{_num(r['alertas_medio'], 1)} & {r['resueltos']}/{r['episodios']} & "
                f"{_num(r['mttc_medio_s'], 2)} \\\\"
            )
        lineas.append(r"\hline")
    lineas += [r"\end{tabular}", r"\end{table}", ""]
    ruta.write_text("\n".join(lineas), encoding="utf-8")


def figuras(resumen: dict, ruta_dir: Path) -> list[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as exc:  # pragma: no cover
        print(f"[aviso] matplotlib no disponible: {exc}", file=sys.stderr)
        return []

    generadas = []
    metricas = ["precision", "sensibilidad", "f1", "fpr"]
    etiquetas = ["Precisión", "Sensibilidad", "F1", "FPR"]
    colores = ["#1f4e79", "#c00000"]
    ancho = 0.36
    x = range(len(metricas))
    fig, ax = plt.subplots(figsize=(6.0, 3.2))
    for i, esquema in enumerate(ESQUEMAS):
        valores = [resumen[esquema][m] for m in metricas]
        ax.bar([p + (i - 0.5) * ancho for p in x], valores, ancho, label=NOMBRES[esquema], color=colores[i])
    ax.set_xticks(list(x))
    ax.set_xticklabels(etiquetas)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Valor")
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    fig.tight_layout()
    ruta = ruta_dir / "fig3_metricas.png"
    fig.savefig(ruta, dpi=200)
    plt.close(fig)
    generadas.append(str(ruta))

    if resumen["baseline"]["mttc_medio_s"] and resumen["propuesto"]["mttc_medio_s"]:
        fig, ax = plt.subplots(figsize=(3.6, 3.0))
        valores = [resumen["baseline"]["mttc_medio_s"], resumen["propuesto"]["mttc_medio_s"]]
        ax.bar([NOMBRES[e] for e in ESQUEMAS], valores, color=colores, width=0.55)
        ax.set_ylabel("MTTC (s)")
        ax.grid(axis="y", alpha=0.3)
        fig.tight_layout()
        ruta = ruta_dir / "fig4_mttc.png"
        fig.savefig(ruta, dpi=200)
        plt.close(fig)
        generadas.append(str(ruta))
    return generadas


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Evalúa baseline y propuesto")
    ap.add_argument("--datos", default=str(RAIZ / "data"))
    ap.add_argument("--resultados", default=str(RESULTADOS))
    ap.add_argument("--config", default=None)
    ap.add_argument("--sin-figuras", action="store_true")
    args = ap.parse_args(argv)

    datos = Path(args.datos)
    resultados = Path(args.resultados)
    resultados.mkdir(parents=True, exist_ok=True)
    cfg = cargar_config(args.config)

    # Normaliza lo que aún esté en crudo.
    for crudo in sorted((datos / "raw").glob("*.jsonl")):
        destino = datos / "alerts" / f"{crudo.stem}.jsonl"
        if not destino.exists() or destino.stat().st_mtime < crudo.stat().st_mtime:
            procesar(crudo, destino)

    metas = cargar_metas(datos)
    if not metas:
        print("no hay episodios en", datos / "meta", file=sys.stderr)
        return 1

    filas: list[dict] = []
    for meta in metas:
        alertas = cargar_alertas(meta["id"], datos)
        filas.extend(evaluar_episodio(meta, alertas, cfg))

    resumen = agregar(filas)
    escenarios = agregar_por_escenario(filas)

    with open(resultados / "episodios.csv", "w", newline="", encoding="utf-8") as fh:
        campos = list(filas[0].keys())
        escritor = csv.DictWriter(fh, fieldnames=campos)
        escritor.writeheader()
        escritor.writerows(filas)

    with open(resultados / "resumen.json", "w", encoding="utf-8") as fh:
        json.dump(
            {
                "config": cfg,
                "episodios": len(metas),
                "resumen": resumen,
                "por_escenario": escenarios,
            },
            fh,
            indent=2,
            ensure_ascii=False,
        )

    tabla_latex(resumen, escenarios, resultados / "tabla_resultados.tex")
    if not args.sin_figuras:
        figuras(resumen, resultados)

    print(f"episodios evaluados: {len(metas)}")
    print(f"{'esquema':12s} {'TP':>3s} {'FP':>3s} {'FN':>3s} {'Prec':>6s} {'Sens':>6s} {'F1':>6s} {'FPR':>6s} {'Resuelto':>9s} {'MTTC':>7s}")
    for esquema in ESQUEMAS:
        r = resumen[esquema]
        print(
            f"{NOMBRES[esquema]:12s} {r['tp']:3d} {r['fp']:3d} {r['fn']:3d} "
            f"{r['precision']:6.3f} {r['sensibilidad']:6.3f} {r['f1']:6.3f} "
            f"{r['fpr']:6.3f} {r['tasa_resolucion']:9.3f} "
            f"{r['mttc_medio_s'] if r['mttc_medio_s'] is not None else float('nan'):7.2f}"
        )
    print(f"resultados en {resultados}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
