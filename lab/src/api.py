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
import mimetypes
import os
import re
import subprocess
import threading
import urllib.request
from datetime import datetime, timezone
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
            episode_id = meta.get("id", p.stem)
            n_alertas = 0
            ruta_alertas = self.lab / "data" / "alerts" / f"{episode_id}.jsonl"
            try:
                with open(ruta_alertas, "rb") as fh:
                    n_alertas = sum(1 for _ in fh)
            except OSError:
                pass
            out.append(
                {
                    "id": episode_id,
                    "scenario": meta.get("scenario"),
                    "label": meta.get("label"),
                    "rep": meta.get("rep"),
                    "attacker_ip": meta.get("attacker_ip"),
                    "benign_ips": meta.get("benign_ips") or [],
                    "n_alertas": n_alertas,
                    "paquetes": meta.get("paquetes"),
                    "alertas_crudas": meta.get("alertas_crudas"),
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
        estado = _leer_json(self.feed / "state.json", None)
        if not isinstance(estado, dict):
            estado = {}
        estado.setdefault("corriendo", False)
        estado.setdefault("pausa", False)
        estado.setdefault("velocidad", 25)
        estado.setdefault("politicas_activas", [])
        estado.setdefault("alertas_vistas", 0)
        estado.setdefault("alertas_indexadas", 0)
        estado.setdefault("patrones", 0)
        estado.setdefault("politicas", 0)
        estado.setdefault("observaciones", 0)
        estado.setdefault("escenarios", {})
        return estado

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

    def reglas(self) -> list[dict]:
        """Catálogo de reglas locales de Snort (SID, firma y clasificación)."""
        ruta = self.lab / "config" / "rules" / "local.rules"
        try:
            texto = ruta.read_text(encoding="utf-8")
        except OSError:
            return []
        reglas = []
        patron = re.compile(
            r"alert\s+(\w+)\s+(.+?)\s*\(\s*(.*?)\s*\)", re.S | re.I
        )
        for proto, cabecera, cuerpo in patron.findall(texto):
            def campo(nombre: str, defecto: str = "") -> str:
                m = re.search(nombre + r":\s*\"?([^;\"\n]+)\"?", cuerpo, re.I)
                return m.group(1).strip() if m else defecto

            def numero(nombre: str) -> int | None:
                valor = campo(nombre)
                return int(valor) if valor.isdigit() else None

            reglas.append(
                {
                    "proto": proto.upper(),
                    "direccion": " ".join(cabecera.split()),
                    "msg": campo("msg"),
                    "classtype": campo("classtype"),
                    "priority": numero("priority"),
                    "sid": numero("sid"),
                    "rev": numero("rev"),
                    "flow": campo("flow"),
                    "flags": campo("flags"),
                    "content": campo("content"),
                }
            )
        return sorted(reglas, key=lambda r: (r.get("sid") or 0))

    def sensibilidad(self) -> dict:
        return _leer_json(self.lab / "results" / "sensibilidad.json", {})

    def live_demo(self) -> list[dict]:
        return _leer_json(self.lab / "results" / "live_demo.json", [])

    def artefactos(self) -> list[dict]:
        """Inventario de resultados descargables que produce el laboratorio."""
        base = self.lab / "results"
        out = []
        try:
            rutas = sorted(p for p in base.iterdir() if p.is_file())
        except OSError:
            return out
        for p in rutas:
            try:
                st = p.stat()
            except OSError:
                continue
            out.append(
                {
                    "nombre": p.name,
                    "bytes": st.st_size,
                    "modificado": datetime.fromtimestamp(
                        st.st_mtime, tz=timezone.utc
                    ).isoformat(),
                    "tipo": p.suffix.lstrip(".").lower(),
                }
            )
        return out

    def artefacto(self, nombre: str):
        nombre = Path(str(nombre)).name
        if not _ID_OK.match(nombre):
            return None
        base = (self.lab / "results").resolve()
        ruta = (base / nombre).resolve()
        if base not in ruta.parents:
            return None
        try:
            data = ruta.read_bytes()
        except OSError:
            return None
        ctype = mimetypes.guess_type(nombre)[0] or "application/octet-stream"
        if ctype.startswith("text/") or nombre.endswith(".jsonl"):
            ctype += "; charset=utf-8"
        return data, ctype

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

    def _headers(self, code: int, ctype: str, length: int, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        for clave, valor in (extra or {}).items():
            self.send_header(clave, valor)

    def _json(self, code: int, payload):
        data = _json_bytes(payload)
        self._headers(code, "application/json; charset=utf-8", len(data))
        self.end_headers()
        self.wfile.write(data)

    def _bytes(self, code: int, data: bytes, ctype: str, extra: dict | None = None):
        self._headers(code, ctype, len(data), extra)
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self._headers(204, "text/plain; charset=utf-8", 0, {
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
        })
        self.end_headers()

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
            "/api/rules": lambda: {"rules": api.reglas()},
            "/api/sensitivity": api.sensibilidad,
            "/api/live-demo": lambda: {"events": api.live_demo()},
            "/api/artifacts": lambda: {"artifacts": api.artefactos()},
        }
        if path == "/api/feed":
            limit = int(query.get("limit", ["200"])[0])
            return self._json(200, {"eventos": api.feed_eventos(min(limit, 2000))})
        if path.startswith("/api/alerts"):
            ep = query.get("episode", [""])[0]
            return self._json(200, {"episode": ep, "alerts": api.alertas_episodio(ep)})
        if path == "/api/indexer/search":
            return self._json(200, api.indexer_buscar(query))
        if path == "/api/artifact":
            nombre = query.get("name", [""])[0]
            recurso = api.artefacto(nombre)
            if recurso is None:
                return self._json(404, {"error": "artefacto no encontrado"})
            data, ctype = recurso
            return self._bytes(200, data, ctype, {
                "Content-Disposition": f'inline; filename="{Path(nombre).name}"'
            })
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
