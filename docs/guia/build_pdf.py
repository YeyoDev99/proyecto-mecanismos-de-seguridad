#!/usr/bin/env python3
"""Ensambla las partes de la guía y genera el PDF con Chrome headless.

WeasyPrint requiere GTK, que no está disponible en este equipo. Chrome 158
soporta páginas con nombre y tamaño propio (@page ancha), de modo que el PDF
conserva la mezcla de A4 vertical y A4 horizontal.
"""
from __future__ import annotations

import html
import re
import shutil
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
GUIA = RAIZ / "docs" / "guia"
PARTES = [GUIA / f"parte_0{i}.html" for i in range(1, 6)]
SALIDA_HTML = GUIA / "guia.html"
SALIDA_PDF = RAIZ / "Guia_Consola_Atalaya.pdf"
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def leer_parte(ruta: Path) -> str:
    texto = ruta.read_text(encoding="utf-8")
    return texto.rstrip() + "\n"


def validar_imagenes(texto: str) -> list[str]:
    faltan: list[str] = []
    for src in re.findall(r'<img[^>]+src="([^"]+)"', texto):
        if src.startswith(("http://", "https://", "data:")):
            continue
        if not (GUIA / src).exists():
            faltan.append(src)
    return faltan


def main() -> int:
    piezas = [leer_parte(p) for p in PARTES]
    documento = "\n".join(piezas)

    faltan = validar_imagenes(documento)
    if faltan:
        print("Faltan imágenes:")
        for f in sorted(set(faltan)):
            print("  -", f)
        return 1

    SALIDA_HTML.write_text(documento, encoding="utf-8")
    print(f"HTML: {SALIDA_HTML} ({SALIDA_HTML.stat().st_size/1024:.1f} kB)")

    if not CHROME.exists():
        print("No se encontró Chrome en", CHROME)
        return 1

    if SALIDA_PDF.exists():
        SALIDA_PDF.unlink()

    perfil = Path.home() / "AppData" / "Local" / "Temp" / "chrome-guia-atalaya"
    if perfil.exists():
        shutil.rmtree(perfil, ignore_errors=True)

    cmd = [
        str(CHROME),
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-first-run",
        "--no-default-browser-check",
        f"--user-data-dir={perfil}",
        "--no-pdf-header-footer",
        "--run-all-compositor-stages-before-draw",
        "--virtual-time-budget=30000",
        f"--print-to-pdf={SALIDA_PDF}",
        SALIDA_HTML.as_uri(),
    ]
    print("Renderizando con Chrome…")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if proc.returncode != 0 or not SALIDA_PDF.exists():
        print("Chrome falló:", proc.returncode)
        print(proc.stdout[-2000:])
        print(proc.stderr[-4000:])
        return 1

    print(f"PDF: {SALIDA_PDF} ({SALIDA_PDF.stat().st_size/1024/1024:.2f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
