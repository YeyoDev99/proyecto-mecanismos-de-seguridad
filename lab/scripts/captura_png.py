#!/usr/bin/env python3
"""Convierte una transcripción de consola en una imagen PNG para el artículo.

Uso:
    python scripts/captura_png.py entrada.txt salida.png --titulo "..."

La transcripción se conserva tal cual; solo se colorea el prompt y se dibuja
una barra de ventana para que la figura se lea como una captura de terminal.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONDOS = {
    "fondo": (16, 20, 24),
    "barra": (32, 38, 46),
    "texto": (216, 222, 233),
    "prompt": (126, 214, 160),
    "comentario": (120, 130, 145),
    "circulo": (255, 95, 86),
    "circulo2": (255, 189, 46),
    "circulo3": (39, 201, 63),
}


def fuente(ruta: str | None, tam: int) -> ImageFont.FreeTypeFont:
    candidatos = [
        ruta,
        "C:/Windows/Fonts/consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ]
    for c in candidatos:
        if c and Path(c).exists():
            return ImageFont.truetype(c, tam)
    return ImageFont.load_default()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("entrada", type=Path)
    ap.add_argument("salida", type=Path)
    ap.add_argument("--titulo", default="yader@lab: ~/lab")
    ap.add_argument("--ancho", type=int, default=1400)
    ap.add_argument("--fuente", default=None)
    ap.add_argument("--tam", type=int, default=22)
    args = ap.parse_args()

    lineas = [l for l in args.entrada.read_text(encoding="utf-8").expandtabs(4).rstrip("\n").splitlines() if l.strip()]
    fnt = fuente(args.fuente, args.tam)
    alto_linea = int(args.tam * 1.62)
    margen = 34
    barra = 52
    ancho_texto = max((fnt.getbbox(l)[2] for l in lineas), default=200)
    ancho = max(args.ancho, ancho_texto + 2 * margen)
    alto = barra + 2 * margen + alto_linea * len(lineas)

    img = Image.new("RGB", (ancho, alto), FONDOS["fondo"])
    dib = ImageDraw.Draw(img)
    dib.rectangle([0, 0, ancho, barra], fill=FONDOS["barra"])
    for i, color in enumerate(("circulo", "circulo2", "circulo3")):
        x = 20 + i * 26
        dib.ellipse([x, 17, x + 12, 29], fill=FONDOS[color])
    dib.text((110, 14), args.titulo, font=fnt, fill=FONDOS["texto"])

    y = barra + margen - int(args.tam * 0.2)
    for linea in lineas:
        if linea.startswith("$ "):
            color = FONDOS["prompt"]
        elif linea.lstrip().startswith("#"):
            color = FONDOS["comentario"]
        else:
            color = FONDOS["texto"]
        dib.text((margen, y), linea, font=fnt, fill=color)
        y += alto_linea

    args.salida.parent.mkdir(parents=True, exist_ok=True)
    img.save(args.salida, optimize=True)
    print(f"{args.salida} ({ancho}x{alto})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
