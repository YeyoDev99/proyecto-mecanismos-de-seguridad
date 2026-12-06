#!/usr/bin/env python3
"""Genera las figuras adicionales del artículo a partir de los resultados reales.

Uso (desde lab/): python3 scripts/figuras_extra.py
Salidas: fig5_reglas.png, fig6_mttc_dist.png y fig7_timeline.png en la raíz del
repositorio, junto a las figuras que ya produce src/evaluate.py.
"""
from __future__ import annotations

import csv
import json
import statistics
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

RAIZ = Path(__file__).resolve().parents[2]
LAB = RAIZ / "lab"
AZUL = "#2a5a7a"
ROJO = "#c00000"
GRIS = "#6b7280"

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 9,
        "axes.edgecolor": "#333333",
        "axes.linewidth": 0.8,
        "axes.grid": True,
        "grid.color": "#dddddd",
        "grid.linewidth": 0.6,
        "figure.dpi": 200,
    }
)


def reglas() -> None:
    conteo: Counter[tuple[int, str]] = Counter()
    for ruta in sorted((LAB / "data" / "alerts").glob("*.jsonl")):
        for linea in ruta.read_text(encoding="utf-8").splitlines():
            if linea.strip():
                a = json.loads(linea)
                conteo[(a["sid"], a["msg"])] += 1
    total = sum(conteo.values())
    etiquetas = [
        f"{sid}  {msg.replace('LAB ', '')}"
        for (sid, msg), _ in conteo.most_common()
    ]
    valores = [n for _, n in conteo.most_common()]
    porcentajes = [100 * n / total for n in valores]

    fig, ax = plt.subplots(figsize=(3.55, 2.35))
    y = range(len(valores))
    barras = ax.barh(list(y), valores, color=AZUL, height=0.55)
    ax.set_yticks(list(y), etiquetas, fontsize=7)
    ax.invert_yaxis()
    ax.set_xlabel("Alertas normalizadas", fontsize=7)
    ax.tick_params(axis="x", labelsize=7)
    ax.grid(axis="y", visible=False)
    for barra, n, p in zip(barras, valores, porcentajes):
        ax.text(
            barra.get_width() + total * 0.012,
            barra.get_y() + barra.get_height() / 2,
            f"{n} ({p:.1f} %)",
            va="center",
            fontsize=6.5,
            color="#222222",
        )
    ax.set_xlim(0, max(valores) * 1.28)
    fig.tight_layout(pad=0.3)
    fig.savefig(RAIZ / "fig_reglas.png", bbox_inches="tight")
    plt.close(fig)


def mttc_distribucion() -> None:
    datos: dict[str, list[float]] = defaultdict(list)
    with open(LAB / "results" / "episodios.csv", newline="", encoding="utf-8") as fh:
        for fila in csv.DictReader(fh):
            if fila["scheme"] == "propuesto" and fila["mttc_s"]:
                datos[fila["scenario"]].append(float(fila["mttc_s"]))
    orden = ["recon", "ssh_brute", "http_brute", "sqli"]
    nombres = {
        "recon": "Recon.",
        "ssh_brute": "SSH",
        "http_brute": "HTTP",
        "sqli": "SQLi",
    }
    series = [datos[o] for o in orden]

    fig, ax = plt.subplots(figsize=(3.55, 2.35))
    caja = ax.boxplot(
        series,
        widths=0.45,
        patch_artist=True,
        showfliers=False,
        medianprops={"color": "#111111", "linewidth": 1.0},
        boxprops={"facecolor": "#dbe6ee", "edgecolor": AZUL, "linewidth": 0.8},
        whiskerprops={"color": AZUL, "linewidth": 0.8},
        capprops={"color": AZUL, "linewidth": 0.8},
    )
    for i, valores in enumerate(series, start=1):
        xs = [i + (j % 5 - 2) * 0.045 for j in range(len(valores))]
        ax.scatter(xs, valores, s=9, color=ROJO, alpha=0.75, zorder=3, linewidths=0)
        ax.text(
            i,
            max(valores) + 0.22,
            f"{statistics.median(valores):.2f}",
            ha="center",
            fontsize=6.5,
            color="#222222",
        )
    ax.axhline(0.20, color=GRIS, linestyle="--", linewidth=0.8)
    ax.text(
        0.55,
        0.28,
        "Reactivo: 0,20 s",
        fontsize=6,
        color=GRIS,
        ha="left",
    )
    ax.set_xticks(range(1, len(orden) + 1), [nombres[o] for o in orden], fontsize=7)
    ax.set_ylabel("MTTC (s)", fontsize=7)
    ax.tick_params(axis="y", labelsize=7)
    ax.set_ylim(0, max(max(s) for s in series) + 0.8)
    fig.tight_layout(pad=0.3)
    fig.savefig(RAIZ / "fig_mttc_dist.png", bbox_inches="tight")
    plt.close(fig)


def timeline() -> None:
    eventos = json.loads((LAB / "results" / "live_demo.json").read_text(encoding="utf-8"))
    t0 = next(
        datetime.fromisoformat(e["ts"])
        for e in eventos
        if e["evento"] == "ataque_iniciado"
    )
    marcas = {e["evento"]: datetime.fromisoformat(e["ts"]) for e in eventos}
    polit = next(e for e in eventos if e["evento"] == "politica_aplicada")
    ttl = float(polit["ttl"])
    t_pol = (marcas["politica_aplicada"] - t0).total_seconds()
    t_fin = (marcas["verificacion_expiracion"] - t0).total_seconds()
    t_bloqueo = (marcas["verificacion_bloqueo"] - t0).total_seconds()
    t_alerta = (marcas["alertas_nuevas"] - t0).total_seconds()

    fig, ax = plt.subplots(figsize=(7.0, 2.15))
    ax.axhline(0, color="#555555", linewidth=1.0, zorder=1)
    ax.axvspan(t_pol, t_pol + ttl, color=ROJO, alpha=0.10, zorder=0)
    ax.plot([t_pol], [0], marker="o", color=ROJO, markersize=7, zorder=3)
    ax.plot([t_bloqueo, t_fin], [0, 0], marker="o", color=AZUL, markersize=6, zorder=3)

    nuevas = next(e for e in eventos if e["evento"] == "alertas_nuevas")
    n_alertas = nuevas["n"]
    aplicada = next(e for e in eventos if e["evento"] == "politica_aplicada")
    ver_bloqueo = next(e for e in eventos if e["evento"] == "verificacion_bloqueo")
    ver_fin = next(e for e in eventos if e["evento"] == "verificacion_expiracion")
    hitos = [
        (0, "ataque", 0.45, "center"),
        (t_alerta, f"{n_alertas} alertas", 0.88, "center"),
        (t_pol, f"política\n{aplicada['ip']}", -0.62, "center"),
        (t_bloqueo, f"HTTP {ver_bloqueo['http']}", 0.45, "center"),
        (t_pol + ttl, "vence TTL", -0.62, "center"),
        (t_fin, f"HTTP {ver_fin['http']}", 0.45, "center"),
    ]
    for x, texto, dy, ha in hitos:
        ax.plot([x], [0], marker="|", color="#222222", markersize=14, zorder=4)
        ax.text(x, dy, texto, ha=ha, va="center", fontsize=7)

    ax.annotate(
        "",
        xy=(t_pol + ttl, 0.18),
        xytext=(t_pol, 0.18),
        arrowprops={"arrowstyle": "<->", "color": ROJO, "linewidth": 0.8},
    )
    ax.text(
        (t_pol + t_pol + ttl) / 2,
        0.30,
        f"bloqueo activo: {ttl:.0f} s",
        ha="center",
        fontsize=6.5,
        color=ROJO,
    )
    ax.set_xlim(-3, t_fin + 3)
    ax.set_ylim(-1.0, 1.15)
    ax.set_yticks([])
    ax.set_xlabel("tiempo desde el inicio del ataque (s)", fontsize=7)
    ax.tick_params(axis="x", labelsize=7)
    ax.grid(axis="y", visible=False)
    ax.spines["left"].set_visible(False)
    fig.tight_layout(pad=0.3)
    fig.savefig(RAIZ / "fig_timeline.png", bbox_inches="tight")
    plt.close(fig)


def claves() -> None:
    """Distribución de alertas por clave (origen, destino, categoría) y episodio.

    Separa las claves del atacante de las legítimas usando el campo
    ``attacker_ip`` de los metadatos, de modo que la figura muestre el margen
    real entre ambas poblaciones y no una agrupación por escenario.
    """
    legitimo: list[int] = []
    atacante: list[int] = []
    for meta_path in sorted((LAB / "data" / "meta").glob("*.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        ruta = LAB / "data" / "alerts" / f"{meta['id']}.jsonl"
        conteo: Counter[tuple[str, str, str]] = Counter()
        for linea in ruta.read_text(encoding="utf-8").splitlines():
            if not linea.strip():
                continue
            a = json.loads(linea)
            conteo[(a["src_ip"], a["dst_ip"], a["categoria"])] += 1
        for (src, _, _), n in conteo.items():
            (atacante if src == meta.get("attacker_ip") else legitimo).append(n)

    fig, ax = plt.subplots(figsize=(3.55, 2.2))
    for fila, valores, color in ((1, legitimo, GRIS), (0, atacante, ROJO)):
        ys = [fila + (i % 7 - 3) * 0.035 for i in range(len(valores))]
        ax.scatter(valores, ys, s=11, color=color, alpha=0.7, linewidths=0, zorder=3)
    ax.text(0.98, 0.95, f"{len(legitimo)} claves legítimas ($\\leq$ 4 alertas)",
            transform=ax.transAxes, ha="right", fontsize=6.5, color=GRIS)
    ax.text(0.98, 0.86, f"{len(atacante)} claves del atacante ($\\geq$ 5)",
            transform=ax.transAxes, ha="right", fontsize=6.5, color=ROJO)
    ax.axvline(4.5, color="#222222", linestyle="--", linewidth=0.8)
    ax.text(4.7, 1.66, "N = 5", fontsize=6.5)
    ax.set_xscale("log")
    ax.set_xlim(1.6, 320)
    ax.set_ylim(-0.55, 1.95)
    ax.set_yticks([0, 1], ["atacante", "legítimas"], fontsize=7)
    ax.set_xlabel("alertas por clave en el episodio (escala logarítmica)", fontsize=7)
    ax.tick_params(axis="x", labelsize=7)
    ax.grid(axis="y", visible=False)
    fig.tight_layout(pad=0.3)
    fig.savefig(RAIZ / "fig_claves.png", bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    reglas()
    mttc_distribucion()
    timeline()
    claves()
    print("figuras generadas")
