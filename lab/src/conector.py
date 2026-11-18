"""Conector con el índice de alertas."""
from __future__ import annotations

import json
import time
from datetime import datetime
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .models import Alerta


class ConectorIndice:
    def __init__(self, base_url: str = "http://127.0.0.1:9200", timeout: float = 5.0, reintentos: int = 3):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.reintentos = reintentos

    def _get(self, path: str) -> dict:
        last = None
        for intento in range(self.reintentos):
            try:
                with urlopen(f"{self.base_url}{path}", timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode())
            except (URLError, TimeoutError, json.JSONDecodeError) as exc:
                last = exc
                time.sleep(0.2 * (intento + 1))
        raise RuntimeError(f"no se pudo consultar el índice: {last}")

    def _post(self, path: str, payload: dict) -> dict:
        datos = json.dumps(payload).encode()
        peticion = Request(
            f"{self.base_url}{path}", data=datos,
            headers={"Content-Type": "application/json"},
        )
        with urlopen(peticion, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode())

    def reset(self) -> dict:
        return self._post("/reset", {})

    def consultar(self, desde: datetime, hasta: datetime, size: int = 10000) -> list[Alerta]:
        query = urlencode(
            {
                "from": f"{desde.timestamp():.6f}",
                "to": f"{hasta.timestamp():.6f}",
                "size": size,
            }
        )
        payload = self._get(f"/wazuh-alerts/_search?{query}")
        hits = payload.get("hits", {}).get("hits", [])
        alertas, vistos = [], set()
        for hit in hits:
            alerta = Alerta.from_record(hit.get("_source", hit))
            if alerta.id not in vistos:
                vistos.add(alerta.id)
                alertas.append(alerta)
        alertas.sort(key=lambda a: a.timestamp)
        return alertas

    def salud(self) -> dict:
        return self._get("/health")


class ConectorArchivo:
    """Alternativa sin servidor: lee un JSONL ya normalizado."""

    def __init__(self, path: str):
        self.path = path

    def consultar(self, desde: datetime, hasta: datetime, size: int = 10000) -> list[Alerta]:
        out = []
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                alerta = Alerta.from_record(json.loads(line))
                if desde <= alerta.timestamp <= hasta:
                    out.append(alerta)
        out.sort(key=lambda a: a.timestamp)
        return out[:size]
