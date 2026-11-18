#!/usr/bin/env python3
"""Servidor HTTP mínimo del nodo interno.

Atiende el tráfico benigno y el formulario que usa Hydra en el escenario de
fuerza bruta HTTP. Registra cada solicitud en /tmp/http_int.log.
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

USERS = {"admin": "secreto123"}


class Handler(BaseHTTPRequestHandler):
    server_version = "LabHTTP/1.0"

    def _log(self, extra=None):
        entry = {
            "ts": time.time(),
            "client": self.client_address[0],
            "method": self.command,
            "path": self.path,
        }
        if extra:
            entry.update(extra)
        with open("/tmp/http_requests.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/admin":
            self._log({"event": "admin_probe"})
            self._send(403, "Forbidden")
            return
        self._log()
        self._send(200, "OK\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode(errors="replace")
        form = parse_qs(raw)
        user = form.get("user", [""])[0]
        password = form.get("pass", [""])[0]
        ok = USERS.get(user) == password
        self._log({"event": "login", "user": user, "ok": ok})
        if ok:
            self._send(200, "Welcome\n")
        else:
            # Muchos formularios reales responden 200 con el mensaje de error;
            # así Hydra distingue por contenido y no aborta por el 401.
            self._send(200, "Invalid credentials\n")

    def log_message(self, fmt, *args):
        return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"HTTP escuchando en 0.0.0.0:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
