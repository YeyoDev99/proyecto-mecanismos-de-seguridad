#!/usr/bin/env python3
"""API REST del dashboard: sirve métricas, episodios, alertas, políticas y el
feed de eventos en vivo generado por ``src.live_feed``.

Solo usa la librería estándar para no agregar dependencias al contenedor.

Uso:
    python3 -m src.api --puerto 8000 --lab /app/lab --feed /feed
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

RAIZ = Path(__file__).resolve().parents[1]
_ID_OK = re.compile(r"^[A-Za-z0-9_.-]+$")


def _json_bytes(payload) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _leer_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _tail_lines(path: Path, n: int) -> list[str]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    # Leer solo el final del archivo para no cargar todo en memoria.
    cola = data[-512 * 1024 :]
    lineas = cola.decode("utf-8", errors="replace").splitlines()
    return lineas[-n:] if len(lineas) >= n else lineas


class Api:
    def __init__(self, lab: Path, feed: Path):
        self.lab = Path(lab)
        self.feed = Path(feed)

    # ---------- fuentes de datos ----------

    def episodios(self) -> list[dict]:
        ruta = self.lab / "results" / "episodios.csv"
        if not ruta.exists():
            return []
        with open(ruta, encoding="utf-8", newline="") as fh:
            return list(csv.DictReader(fh))

    def metricas(self) -> dict:
        resumen = _leer_json(self.lab / "results" / "resumen.json", {})
        episodios = self.episodios()
        return {"resumen": resumen, "episodios": episodios}

    def alertas_episodio(self, episode_id: str) -> list[dict]:
        if not _ID_OK.match(episode_id):
            return []
        ruta = self.lab / "data" / "alerts" / f"{episode_id}.jsonl"
        out = []
        try:
            for linea in ruta.read_text(encoding="utf-8").splitlines():
                if linea.strip():
                    out.append(json.loads(linea))
        except OSError:
            pass
        return out

    def episodios_disponibles(self) -> list[dict]:
        out = []
        meta_dir = self.lab / "data" / "meta"
        for p in sorted(meta_dir.glob("*.json")):
            meta = _leer_json(p, {})
            out.append(
                {
                    "id": meta.get("id", p.stem),
                    "scenario": meta.get("scenario"),
                    "label": meta.get("label"),
                    "rep": meta.get("rep"),
                    "attacker_ip": meta.get("attacker_ip"),
                    "benign_ips": meta.get("benign_ips") or [],
                }
            )
        return out

    def config(self) -> dict:
        ruta = self.lab / "config" / "agents.yaml"
        try:
            import yaml

            with open(ruta, encoding="utf-8") as fh:
                return yaml.safe_load(fh) or {}
        except Exception:
            return _leer_json(ruta, {}) or {}

    def feed_eventos(self, limit: int) -> list[dict]:
        lineas = _tail_lines(self.feed / "events.jsonl", limit)
        eventos = []
        for linea in lineas:
            try:
                eventos.append(json.loads(linea))
            except json.JSONDecodeError:
                continue
        return eventos

    def state(self) -> dict:
        return _leer_json(self.feed / "state.json", {"corriendo": False})

    def politicas(self) -> dict:
        """Políticas aplicadas/expiradas vistas en el feed + registro histórico."""
        aplicadas, expiradas = [], []
        for ev in self.feed_eventos(2000):
            if ev.get("tipo") == "politica_aplicada":
                aplicadas.append(ev.get("datos", {}))
            elif ev.get("tipo") == "politica_expirada":
                expiradas.append(ev.get("datos", {}))
        historico = []
        ruta = self.lab / "results" / "live_policies.jsonl"
        try:
            for linea in ruta.read_text(encoding="utf-8").splitlines()[-500:]:
                if linea.strip():
                    historico.append(json.loads(linea))
        except OSError:
            pass
        return {"aplicadas": aplicadas, "expiradas": expiradas, "historico": historico}

    def indexer_estado(self) -> dict:
        url = os.environ.get("INDEXER_URL", "http://indexer:9200")
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=2) as resp:
                return {"ok": True, "indexer": json.loads(resp.read().decode())}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def indexer_reset(self) -> dict:
        url = os.environ.get("INDEXER_URL", "http://indexer:9200")
        try:
            req = urllib.request.Request(f"{url}/reset", data=b"{}",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                return json.loads(resp.read().decode())
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def indexer_buscar(self, q: dict) -> dict:
        url = os.environ.get("INDEXER_URL", "http://indexer:9200")
        ahora = __import__("time").time()
        params = f"from=0&to={ahora + 86400:.0f}&size=10000"
        try:
            with urllib.request.urlopen(
                f"{url}/wazuh-alerts/_search?{params}", timeout=5
            ) as resp:
                payload = json.loads(resp.read().decode())
        except Exception as exc:
            return {"ok": False, "error": str(exc), "hits": []}
        hits = [h.get("_source", {}) for h in payload.get("hits", {}).get("hits", [])]
        src = (q.get("src") or [""])[0].strip()
        sid = (q.get("sid") or [""])[0].strip()
        cat = (q.get("categoria") or [""])[0].strip()
        texto = (q.get("q") or [""])[0].strip().lower()
        limite = min(int((q.get("limit") or ["200"])[0]), 1000)
        out = []
        for a in hits:
            if src and src not in str(a.get("src_ip", "")):
                continue
            if sid and str(a.get("sid")) != sid:
                continue
            if cat and cat != str(a.get("categoria", "")):
                continue
            if texto and texto not in json.dumps(a, ensure_ascii=False).lower():
                continue
            out.append(a)
            if len(out) >= limite:
                break
        return {"ok": True, "total": payload.get("hits", {}).get("total", {}).get("value", len(hits)),
                "devueltas": len(out), "hits": out}

    def topologia(self) -> dict:
        return {
            "nodos": [
                {"id": "atacante", "nombre": "Atacante", "ip": "10.10.10.20",
                 "rol": "Red externa · Nmap, Hydra, curl", "segmento": "externa"},
                {"id": "cliente", "nombre": "Cliente legítimo", "ip": "10.10.10.30",
                 "rol": "Tráfico benigno de fondo", "segmento": "externa"},
                {"id": "gateway", "nombre": "Gateway", "ip": "10.10.10.1 / 10.10.20.1 / 10.10.30.1",
                 "rol": "Snort 3 (IDS) + nftables", "segmento": "gateway"},
                {"id": "servidores", "nombre": "Servidores internos", "ip": "10.10.20.10",
                 "rol": "HTTP y SSH objetivo", "segmento": "interna"},
                {"id": "gestion", "nombre": "Host de gestión", "ip": "10.10.30.10",
                 "rol": "Índice de alertas + agentes de IA", "segmento": "gestion"},
            ],
            "segmentos": [
                {"nombre": "Red externa", "cidr": "10.10.10.0/24"},
                {"nombre": "Red interna", "cidr": "10.10.20.0/24"},
                {"nombre": "Red de gestión", "cidr": "10.10.30.0/24"},
            ],
        }


class Handler(BaseHTTPRequestHandler):
    server_version = "DashboardLab/1.0"
    api: Api  # type: ignore[assignment]

    def _json(self, code: int, payload):
        data = _json_bytes(payload)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        path = parsed.path.rstrip("/") or "/"
        api = self.api

        rutas = {
            "/api/health": lambda: {"ok": True, "state": api.state()},
            "/api/state": api.state,
            "/api/metrics": api.metricas,
            "/api/episodes": lambda: {"episodes": api.episodios_disponibles()},
            "/api/results": api.metricas,
            "/api/policies": api.politicas,
            "/api/config": api.config,
            "/api/topology": api.topologia,
            "/api/indexer": api.indexer_estado,
        }
        if path == "/api/feed":
            limit = int(query.get("limit", ["200"])[0])
            return self._json(200, {"eventos": api.feed_eventos(min(limit, 2000))})
        if path.startswith("/api/alerts"):
            ep = query.get("episode", [""])[0]
            return self._json(200, {"episode": ep, "alerts": api.alertas_episodio(ep)})
        if path == "/api/indexer/search":
            return self._json(200, api.indexer_buscar(query))
        if path in rutas:
            try:
                return self._json(200, rutas[path]())
            except Exception as exc:  # noqa: BLE001
                return self._json(500, {"error": str(exc)})
        self._json(404, {"error": "ruta no encontrada"})

    _evaluando = threading.Lock()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "JSON inválido"})

        if path == "/api/control":
            return self._control(body)
        if path == "/api/evaluate":
            return self._evaluate()
        if path == "/api/indexer/reset":
            return self._json(200, self.api.indexer_reset())
        self._json(404, {"error": "ruta no encontrada"})

    def _control(self, body: dict):
        t = body.get("t")
        validos = {"velocidad", "pausa", "episodio", "escenario", "todos", "reiniciar"}
        if t not in validos:
            return self._json(400, {"error": f"comando inválido: {t}"})
        cmd_path = self.api.feed / "commands.jsonl"
        try:
            cmd_path.parent.mkdir(parents=True, exist_ok=True)
            with open(cmd_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(body, ensure_ascii=False) + "\n")
        except OSError as exc:
            return self._json(500, {"error": str(exc)})
        return self._json(200, {"ok": True, "cmd": t})

    def _evaluate(self):
        if not self._evaluando.acquire(blocking=False):
            return self._json(409, {"error": "ya hay una evaluación en curso"})

        def trabajo():
            try:
                lab = self.api.lab
                subprocess.run(
                    ["python", "-m", "src.evaluate", "--datos", str(lab / "data"),
                     "--resultados", str(lab / "results")],
                    cwd=str(lab), capture_output=True, text=True, timeout=600,
                )
            except Exception:
                pass
            finally:
                self._evaluando.release()

        threading.Thread(target=trabajo, daemon=True).start()
        return self._json(200, {"ok": True, "msg": "evaluación en curso"})

    def log_message(self, fmt, *args):
        return


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="API del dashboard del laboratorio")
    ap.add_argument("--puerto", type=int, default=8000)
    ap.add_argument("--lab", default=str(RAIZ))
    ap.add_argument("--feed", default="/feed")
    args = ap.parse_args(argv)

    handler = type("HandlerApi", (Handler,), {})
    handler.api = Api(args.lab, args.feed)  # type: ignore[attr-defined]
    httpd = ThreadingHTTPServer(("0.0.0.0", args.puerto), handler)
    print(f"api escuchando en 0.0.0.0:{args.puerto} lab={args.lab} feed={args.feed}", flush=True)
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
