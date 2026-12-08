"""Captura automática de la consola Atalaya para la guía en PDF.

Usa Chrome headless + DevTools Protocol (websocket-client) para:
  - recorrer las nueve vistas,
  - recortar cada panel con coordenadas exactas,
  - abrir menú, detalle de episodio y lightbox,
  - capturar vistas responsive a 980 y 760 px.
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import subprocess
import time
import urllib.request

import websocket

RAIZ = pathlib.Path(__file__).resolve().parents[2]
SALIDA = RAIZ / "docs" / "guia" / "capturas" / "paneles"
SALIDA.mkdir(parents=True, exist_ok=True)
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PERFIL = pathlib.Path(os.environ.get("TEMP", "/tmp")) / "atalaya-guia-cdp"
PUERTO = 9333
BASE = "http://localhost:8080"


# --------------------------------------------------------------------------- #
# CDP mínimo
# --------------------------------------------------------------------------- #

class CDP:
    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=60)
        self.n = 0

    def send(self, method: str, params: dict | None = None) -> dict:
        self.n += 1
        ident = self.n
        self.ws.send(json.dumps({"id": ident, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == ident:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})

    def js(self, expression: str, await_promise: bool = False):
        res = self.send("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": await_promise,
        })
        return res.get("result", {}).get("value")

    def wait(self, expression: str, timeout: float = 20.0, interval: float = 0.25):
        fin = time.time() + timeout
        while time.time() < fin:
            try:
                if self.js(expression):
                    return True
            except Exception:
                pass
            time.sleep(interval)
        raise TimeoutError(expression)

    def capture(self, clip: dict, nombre: str):
        res = self.send("Page.captureScreenshot", {
            "format": "png",
            "fromSurface": True,
            "captureBeyondViewport": True,
            "clip": {**clip, "scale": 1},
        })
        data = base64.b64decode(res["data"])
        ruta = SALIDA / f"{nombre}.png"
        ruta.write_bytes(data)
        print(f"  {ruta.name}  {clip['width']}x{clip['height']}")
        return ruta


def lanzar_chrome():
    if PERFIL.exists():
        import shutil
        shutil.rmtree(PERFIL, ignore_errors=True)
    args = [
        CHROME,
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--no-first-run",
        "--no-default-browser-check",
        f"--remote-debugging-port={PUERTO}",
        "--remote-allow-origins=*",
        f"--user-data-dir={PERFIL}",
        "--window-size=1296,1000",
        "about:blank",
    ]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(80):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PUERTO}/json/list", timeout=1) as r:
                paginas = json.loads(r.read().decode())
            for p in paginas:
                if p.get("type") == "page":
                    return proc, p["webSocketDebuggerUrl"]
        except Exception:
            pass
        time.sleep(0.25)
    proc.kill()
    raise RuntimeError("Chrome no expuso el puerto de depuración")


# --------------------------------------------------------------------------- #
# Utilidades de página
# --------------------------------------------------------------------------- #

def rect_js(selector: str) -> str:
    return f"""(() => {{
      const el = document.querySelector({json.dumps(selector)});
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return {{x:r.left+window.scrollX, y:r.top+window.scrollY, w:r.width, h:r.height}};
    }})()"""


def rect_union_js(selectores: list[str]) -> str:
    return f"""(() => {{
      const nodos = {json.dumps(selectores)}.map(s => document.querySelector(s)).filter(Boolean);
      if (!nodos.length) return null;
      let x1 = 1e9, y1 = 1e9, x2 = -1e9, y2 = -1e9;
      for (const el of nodos) {{
        const r = el.getBoundingClientRect();
        x1 = Math.min(x1, r.left + window.scrollX);
        y1 = Math.min(y1, r.top + window.scrollY);
        x2 = Math.max(x2, r.right + window.scrollX);
        y2 = Math.max(y2, r.bottom + window.scrollY);
      }}
      return {{x:x1, y:y1, w:x2-x1, h:y2-y1}};
    }})()"""


def capturar_union(cdp: CDP, selectores: list[str], nombre: str, margen: int = 10):
    rect = cdp.js(rect_union_js(selectores))
    if not rect:
        print(f"  !! no encontrado union {selectores}")
        return None
    return cdp.capture({
        "x": max(0, round(rect["x"]) - margen),
        "y": max(0, round(rect["y"]) - margen),
        "width": round(rect["w"]) + margen * 2,
        "height": round(rect["h"]) + margen * 2,
    }, nombre)


def congelar_si_hay(cdp: CDP, selector: str, timeout: float = 25.0) -> bool:
    """Espera a que exista un bloqueo visible y pausa el replay para fotografiarlo."""
    try:
        cdp.wait(
            f"document.querySelectorAll({json.dumps(selector)}).length > 0",
            timeout=timeout,
            interval=0.1,
        )
    except TimeoutError:
        return False
    return bool(cdp.js("""(() => {
      const b = document.querySelector('#btnPlay');
      if (!b) return false;
      const t = (b.innerText || '').toLowerCase();
      if (t.includes('reanudar')) return false;
      b.click();
      return true;
    })()"""))


def reanudar(cdp: CDP, pausado: bool):
    if pausado:
        cdp.js("""fetch('/api/control', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({t: 'pausa', v: false})
        })""")
        time.sleep(0.4)


def asegurar_en_vivo(cdp: CDP):
    cdp.js("""fetch('/api/control', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({t: 'pausa', v: false})
    })""")
    try:
        cdp.wait(
            "document.querySelector('#statusChip')?.classList.contains('is-live')",
            timeout=15,
            interval=0.3,
        )
    except TimeoutError:
        pass
    time.sleep(0.6)


def esperar_activas(cdp: CDP, timeout: float = 90.0) -> bool:
    fin = time.time() + timeout
    while time.time() < fin:
        try:
            n = cdp.js(
                "fetch('/api/state').then(r => r.json()).then(s => (s.politicas_activas || []).length)",
                await_promise=True,
            )
            if n:
                return True
        except Exception:
            pass
        time.sleep(0.4)
    return False


def ir_vista(cdp: CDP, vista: str, espera: str | None = None):
    cdp.js(f"location.hash = {json.dumps('#' + vista)}")
    cdp.wait(f"document.querySelector('#view-{vista}')?.classList.contains('active')")
    if espera:
        try:
            cdp.wait(espera, timeout=15)
        except TimeoutError:
            pass
    time.sleep(1.0)


def ocultar_fijos(cdp: CDP, ocultar: bool = True):
    cdp.js(f"""(() => {{
      for (const s of ['.rail', '.topbar']) {{
        const el = document.querySelector(s);
        if (el) el.style.visibility = {json.dumps('hidden' if ocultar else 'visible')};
      }}
    }})()""")


def capturar_panel(cdp: CDP, selector: str, nombre: str, margen: int = 10,
                   max_alto: int | None = None, partes: int = 1):
    rect = cdp.js(rect_js(selector))
    if not rect:
        print(f"  !! no encontrado {selector}")
        return []
    x = max(0, round(rect["x"]) - margen)
    y0 = max(0, round(rect["y"]) - margen)
    w = round(rect["w"]) + margen * 2
    h = round(rect["h"]) + margen * 2
    if max_alto and h > max_alto:
        # divide en partes con solape
        alto_parte = max_alto
        solape = 40
        salidas = []
        pos = 0
        i = 1
        while pos < h:
            alto = min(alto_parte, h - pos)
            salidas.append(cdp.capture(
                {"x": x, "y": y0 + pos, "width": w, "height": alto},
                f"{nombre}_{i}",
            ))
            if pos + alto >= h:
                break
            pos += alto - solape
            i += 1
        return salidas
    return [cdp.capture({"x": x, "y": y0, "width": w, "height": h}, nombre)]


def capturar_viewport(cdp: CDP, nombre: str, ancho: int = 1296, alto: int = 1000):
    return cdp.capture({"x": 0, "y": 0, "width": ancho, "height": alto}, nombre)


# --------------------------------------------------------------------------- #
# Guion de captura
# --------------------------------------------------------------------------- #

def main():
    proc, ws = lanzar_chrome()
    cdp = CDP(ws)
    try:
        cdp.send("Page.enable")
        cdp.send("Runtime.enable")
        cdp.send("Emulation.setDeviceMetricsOverride", {
            "width": 1296, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })
        cdp.send("Page.navigate", {"url": BASE + "/#overview"})
        cdp.wait("document.readyState === 'complete'")
        cdp.wait("!!document.querySelector('#scenarioMatrix .scenario-card')", timeout=25)
        asegurar_en_vivo(cdp)

        # --- mapa de pantalla (rail y topbar visibles) ---------------------
        print("mapa de pantalla")
        cdp.capture({"x": 0, "y": 0, "width": 1296, "height": 1000}, "00_pantalla_completa")
        cdp.capture({"x": 0, "y": 0, "width": 232, "height": 894}, "01_barra_lateral")
        cdp.capture({"x": 232, "y": 0, "width": 1064, "height": 90}, "02_barra_superior")

        # menú de escenarios abierto
        cdp.js("document.querySelector('#scenarioMenu > summary')?.click()")
        time.sleep(0.6)
        capturar_union(
            cdp,
            ["#scenarioMenu > summary", "#scenarioMenu .menu-panel"],
            "03_menu_escenarios",
            margen=8,
        )
        cdp.js("document.querySelector('#scenarioMenu')?.removeAttribute('open')")

        # --- vistas ---------------------------------------------------------
        ocultar_fijos(cdp, True)

        ir_vista(cdp, "overview", "!!document.querySelector('#scenarioMatrix .scenario-card')")
        print("overview")
        pausado = congelar_si_hay(cdp, "#overviewBlocks .block-card")
        capturar_panel(cdp, ".hero", "10_overview_hero")
        capturar_panel(cdp, ".metric-strip", "11_overview_kpis")
        capturar_panel(cdp, ".overview-grid .panel-feed", "12_overview_feed")
        capturar_panel(cdp, ".overview-side .panel:nth-child(1)", "13_overview_bloqueos")
        capturar_panel(cdp, ".overview-side .panel:nth-child(2)", "14_overview_throughput")
        capturar_panel(cdp, "#scenarioMatrix", "15_overview_escenarios")
        capturar_panel(cdp, ".pipeline-panel", "16_overview_pipeline")
        reanudar(cdp, pausado)

        ir_vista(cdp, "live", "document.querySelectorAll('#eventLog .event').length > 5")
        print("live")
        pausado = congelar_si_hay(cdp, "#activeBlocks .block-card")
        capturar_panel(cdp, "#view-live .view-head", "20_live_cabecera")
        capturar_panel(cdp, "#view-live .panel-feed", "21_live_feed", max_alto=600)
        capturar_panel(cdp, "#currentEpisodeCard", "22_live_episodio")
        capturar_panel(cdp, "#activeBlocks", "23_live_bloqueos")
        capturar_panel(cdp, "#liveCounters", "24_live_contadores")
        reanudar(cdp, pausado)

        ir_vista(cdp, "topology")
        print("topology")
        capturar_panel(cdp, "#view-topology .view-head", "30_topology_cabecera")
        capturar_panel(cdp, ".topo-panel", "31_topology_mapa")
        capturar_panel(cdp, ".panel:has(#topoInventory)", "32_topology_inventario")
        capturar_panel(cdp, ".panel:has(.steps)", "33_topology_recorrido")

        ir_vista(cdp, "episodes", "document.querySelectorAll('#episodeTable tbody tr').length > 5")
        print("episodes")
        capturar_panel(cdp, "#view-episodes .view-head", "40_episodes_cabecera")
        capturar_panel(cdp, ".panel:has(#episodeTable)", "41_episodes_tabla", margen=14)
        # detalle de un episodio
        cdp.js("document.querySelector('#episodeTable tbody tr[data-ep]')?.click()")
        time.sleep(1.2)
        capturar_panel(cdp, "#episodeDetail", "42_episodes_detalle")

        ir_vista(cdp, "index", "document.querySelectorAll('#indexTable tbody tr').length > 3")
        print("index")
        capturar_panel(cdp, "#view-index .view-head", "50_index_cabecera")
        capturar_panel(cdp, "#indexForm", "51_index_busqueda", margen=14)
        capturar_panel(cdp, ".table-wrap:has(#indexTable)", "52_index_resultados", margen=14)
        capturar_panel(cdp, ".panel:has(#ruleChips)", "53_index_reglas")
        capturar_panel(cdp, ".panel:has(#indexCount)", "54_index_estado")

        ir_vista(cdp, "policies", "document.querySelectorAll('#policyTable tbody tr').length > 2")
        print("policies")
        esperar_activas(cdp)
        cdp.js("document.querySelector('#btnRefreshPolicies')?.click()")
        time.sleep(0.8)
        capturar_panel(cdp, "#view-policies .view-head", "60_policies_cabecera")
        capturar_panel(cdp, "#policySummary", "61_policies_resumen")
        capturar_panel(cdp, "#activePolicyCards", "62_policies_activas")
        capturar_panel(cdp, ".panel:has(#policyTable)", "63_policies_tabla", margen=14)
        cdp.js("document.querySelector('#policyFilter button[data-policy=\\\"aplicada\\\"]')?.click()")
        time.sleep(1.0)
        capturar_panel(cdp, ".panel:has(#policyTable)", "64_policies_auditoria", margen=14)
        cdp.js("document.querySelector('#policyFilter button[data-policy=\\\"all\\\"]')?.click()")

        ir_vista(cdp, "results", "!!document.querySelector('#comparisonTable tbody tr')")
        print("results")
        capturar_panel(cdp, "#view-results .view-head", "70_results_cabecera")
        capturar_panel(cdp, "#resultHighlights", "71_results_destacados")
        capturar_panel(cdp, ".panel:has(#comparisonTable)", "72_results_comparacion", margen=14)
        capturar_panel(cdp, ".panel:has(#scenarioBars)", "73_results_alertas")
        capturar_panel(cdp, ".panel:has(#mttcBars)", "74_results_mttc")
        capturar_panel(cdp, ".panel:has(#cmProp)", "75_results_matriz_propuesto")
        capturar_panel(cdp, ".panel:has(#cmBase)", "76_results_matriz_reactivo")
        capturar_panel(cdp, ".panel:has(#sensitivityTable)", "77_results_sensibilidad", margen=14)

        ir_vista(cdp, "evidence", "document.querySelectorAll('#gallery figure').length > 5")
        print("evidence")
        capturar_panel(cdp, "#view-evidence .view-head", "80_evidence_cabecera")
        capturar_panel(cdp, ".demo-panel", "81_evidence_demo", max_alto=520, partes=2)
        capturar_panel(cdp, ".panel:has(#gallery)", "82_evidence_galeria", max_alto=520, partes=3)
        capturar_panel(cdp, ".panel:has(#artifactsTable)", "83_evidence_artefactos", margen=14)
        capturar_panel(cdp, ".panel:has(#auditList)", "84_evidence_auditoria")
        # lightbox
        cdp.js("document.querySelector('#gallery figure')?.click()")
        time.sleep(0.8)
        cdp.capture({"x": 0, "y": 0, "width": 1296, "height": 1000}, "85_evidence_lightbox")
        cdp.js("document.querySelector('#lightboxClose')?.click()")

        ir_vista(cdp, "config", "!!document.querySelector('#paramGrid .param')")
        print("config")
        capturar_panel(cdp, "#view-config .view-head", "90_config_cabecera")
        capturar_panel(cdp, "#paramGrid", "91_config_parametros")
        capturar_panel(cdp, ".panel:has(#weightBars)", "92_config_riesgo")
        capturar_panel(cdp, ".panel:has(#criticalTable)", "93_config_activos")
        capturar_panel(cdp, ".panel:has(#categoryTable)", "94_config_categorias")
        capturar_panel(cdp, ".panel:has(#rulesTable)", "95_config_reglas", margen=14)
        capturar_panel(cdp, ".panel:has(.stack-grid)", "96_config_piezas")

        # --- responsive -----------------------------------------------------
        print("responsive")
        ocultar_fijos(cdp, False)
        for ancho in (980, 760):
            cdp.send("Emulation.setDeviceMetricsOverride", {
                "width": ancho, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
            })
            cdp.js("location.hash = '#overview'; window.scrollTo(0,0)")
            time.sleep(1.2)
            cdp.capture({"x": 0, "y": 0, "width": ancho, "height": 1000}, f"99_responsive_{ancho}")
    finally:
        try:
            cdp.ws.close()
        except Exception:
            pass
        proc.kill()


if __name__ == "__main__":
    main()
