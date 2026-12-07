#!/usr/bin/env python3
"""Índice ligero compatible con la API de búsqueda de Wazuh Indexer.

No reemplaza a Wazuh: reproduce el contrato mínimo que usa el conector
(POST de alertas y GET /_search) para que el prototipo pueda ejecutarse en
un equipo con poca memoria. La migración a Wazuh real solo cambia la URL y
las credenciales del conector.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .models import parse_timestamp

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    timestamp TEXT NOT NULL,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    proto TEXT,
    gid INTEGER,
    sid INTEGER,
    rev INTEGER,
    msg TEXT,
    categoria TEXT,
    prioridad INTEGER,
    severidad REAL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        with sqlite3.connect(self.path) as con:
            con.executescript(SCHEMA)
            con.execute("PRAGMA journal_mode=WAL")

    def add(self, records: list[dict]) -> int:
        rows = []
        for r in records:
            ts = parse_timestamp(r.get("timestamp") or r.get("ts"))
            rows.append(
                (
                    str(r.get("id")),
                    ts.timestamp(),
                    ts.isoformat(),
                    r.get("src_ip"),
                    r.get("src_port"),
                    r.get("dst_ip"),
                    r.get("dst_port"),
                    r.get("proto"),
                    r.get("gid"),
                    r.get("sid"),
                    r.get("rev"),
                    r.get("msg"),
                    r.get("categoria"),
                    r.get("prioridad"),
                    r.get("severidad"),
                )
            )
        with sqlite3.connect(self.path) as con:
            before = con.total_changes
            con.executemany(
                """INSERT OR IGNORE INTO alerts
                (id, ts, timestamp, src_ip, src_port, dst_ip, dst_port, proto,
                 gid, sid, rev, msg, categoria, prioridad, severidad)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                rows,
            )
            return con.total_changes - before

    def search(self, start: float, end: float, size: int, offset: int = 0) -> list[dict]:
        with sqlite3.connect(self.path) as con:
            con.row_factory = sqlite3.Row
            cur = con.execute(
                """SELECT * FROM alerts WHERE ts >= ? AND ts <= ?
                   ORDER BY ts ASC, id ASC LIMIT ? OFFSET ?""",
                (start, end, size, offset),
            )
            return [dict(row) for row in cur.fetchall()]

    def count(self) -> int:
        with sqlite3.connect(self.path) as con:
            return int(con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])

    def reset(self):
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM alerts")
            con.commit()


class Handler(BaseHTTPRequestHandler):
    server_version = "WazuhIndexerLab/0.1"

    @property
    def store(self) -> Store:
        return self.server.store  # type: ignore[attr-defined]

    def _json(self, code: int, payload: dict):
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "JSON inválido"})
            return

        if path in ("/alerts", "/_bulk"):
            records = payload.get("alerts", payload) if isinstance(payload, dict) else payload
            if isinstance(records, dict):
                records = [records]
            n = self.store.add(records)
            self._json(200, {"indexed": n, "total": self.store.count()})
            return
        if path == "/reset":
            self.store.reset()
            self._json(200, {"reset": True})
            return
        self._json(404, {"error": "ruta no encontrada"})

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path in ("/health", "/_cluster/health"):
            self._json(200, {"status": "green", "alerts": self.store.count()})
            return
        if parsed.path in ("/wazuh-alerts/_search", "/wazuh-alerts-*/_search", "/_search"):
            now = datetime.now(tz=timezone.utc).timestamp()
            start = parse_timestamp(query.get("from", [now - 3600])[0]).timestamp()
            end = parse_timestamp(query.get("to", [now])[0]).timestamp()
            size = int(query.get("size", ["10000"])[0])
            offset = int(query.get("offset", ["0"])[0])
            rows = self.store.search(start, end, size, offset)
            hits = [{"_index": "wazuh-alerts", "_id": r["id"], "_source": r} for r in rows]
            self._json(
                200,
                {
                    "took": 1,
                    "timed_out": False,
                    "hits": {
                        "total": {"value": self.store.count(), "relation": "eq"},
                        "hits": hits,
                    },
                },
            )
            return
        self._json(404, {"error": "ruta no encontrada"})

    def log_message(self, fmt, *args):
        return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9200)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--db", default="data/alerts.db")
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.store = Store(args.db)  # type: ignore[attr-defined]
    print(f"índice escuchando en {args.host}:{args.port} db={args.db}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
