"""Aplicación de políticas en nftables (respuesta activa)."""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .models import PoliticaBloqueo


class AplicadorNft:
    def __init__(
        self,
        netns: str = "gw",
        tabla: str = "inet filter",
        conjunto: str = "blocklist",
        protegidas: list[str] | None = None,
        log_path: str | Path = "results/policies.jsonl",
    ):
        self.netns = netns
        self.tabla = tabla
        self.conjunto = conjunto
        self.protegidas = set(protegidas or [])
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _nft(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        cmd = ["ip", "netns", "exec", self.netns, "nft", *args]
        return subprocess.run(cmd, capture_output=True, text=True, check=check)

    def configurar(self):
        self._nft("add", "table", "inet", "filter", check=False)
        self._nft(
            "add", "set", "inet", "filter", self.conjunto,
            "{", "type", "ipv4_addr", ";", "flags", "timeout", ";", "}",
            check=False,
        )
        self._nft(
            "add", "chain", "inet", "filter", "forward",
            "{", "type", "filter", "hook", "forward", "priority", "0", ";",
            "policy", "accept", ";", "}",
            check=False,
        )
        self._nft(
            "add", "rule", "inet", "filter", "forward",
            "ip", "saddr", f"@{self.conjunto}", "drop",
            check=False,
        )

    def _validar(self, ip: str) -> str:
        direccion = str(ipaddress.ip_address(ip))
        if direccion in self.protegidas:
            raise ValueError(f"dirección protegida: {direccion}")
        return direccion

    def aplicar(self, politica: PoliticaBloqueo) -> bool:
        ip = self._validar(politica.src_ip)
        base = f"inet filter {self.conjunto}"
        self._nft("delete", "element", *base.split(), "{", ip, "}", check=False)
        proc = self._nft(
            "add", "element", *base.split(), "{", ip, "timeout", f"{politica.ttl}s", "}",
            check=False,
        )
        ok = proc.returncode == 0
        registro = politica.to_dict()
        registro.update(
            {
                "aplicada": ok,
                "error": proc.stderr.strip(),
                "registrada_en": datetime.now(tz=timezone.utc).isoformat(),
            }
        )
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(registro, ensure_ascii=False) + "\n")
        return ok

    def limpiar(self):
        self._nft("flush", "set", "inet", "filter", self.conjunto, check=False)

    def listar(self) -> str:
        proc = self._nft("list", "set", "inet", "filter", self.conjunto, check=False)
        return proc.stdout.strip()

    def esta_bloqueada(self, ip: str) -> bool:
        salida = self.listar()
        return re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", salida) is not None


class AplicadorNulo:
    """Aplicador para la evaluación sin privilegios: solo registra."""

    def __init__(self, *_, **__):
        self.aplicadas: list[PoliticaBloqueo] = []

    def aplicar(self, politica: PoliticaBloqueo) -> bool:
        self.aplicadas.append(politica)
        return True

    def limpiar(self):
        self.aplicadas.clear()

    def listar(self) -> str:
        return "\n".join(p.src_ip for p in self.aplicadas)

    def esta_bloqueada(self, ip: str) -> bool:
        return any(p.src_ip == ip for p in self.aplicadas)
