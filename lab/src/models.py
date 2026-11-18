"""Entidades de dominio del sistema de agentes."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

# Snort entrega la clasificación como texto; el laboratorio usa estas clases.
MAPA_CLASES = {
    "attempted information leak": "attempted-recon",
    "attempted-recon": "attempted-recon",
    "web application attack": "web-application-attack",
    "web-application-attack": "web-application-attack",
    "attempted user privilege gain": "attempted-admin",
    "successful user privilege gain": "successful-admin",
    "attempted denial of service": "attempted-dos",
    "denial of service": "denial-of-service",
    "misc activity": "misc-activity",
    "protocol command decode": "protocol-command-decode",
}

_FORMATOS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%m/%d-%H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%y %H:%M:%S.%f",
    "%m/%d/%y %H:%M:%S",
    "%m/%d/%Y-%H:%M:%S.%f",
)


def _tz_local():
    return datetime.now().astimezone().tzinfo


def parse_timestamp(value) -> datetime:
    """Acepta epoch, ISO 8601 y los formatos que emite Snort (hora local)."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=_tz_local()).astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip()
    if not text:
        raise ValueError("timestamp vacío")
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    except ValueError:
        pass
    for formato in _FORMATOS:
        try:
            dt = datetime.strptime(text, formato)
        except ValueError:
            continue
        # Snort emite "MM/DD-HH:MM:SS.micro" en hora local y sin año.
        if "%Y" not in formato and "%y" not in formato:
            dt = dt.replace(year=datetime.now().year)
        return dt.replace(tzinfo=_tz_local()).astimezone(timezone.utc)
    limpio = text.replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", limpio):
        limpio = limpio[:-5] + limpio[-5:-2] + ":" + limpio[-2:]
    dt = datetime.fromisoformat(limpio)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_tz_local())
    return dt.astimezone(timezone.utc)


def slug(text: str) -> str:
    text = unicodedata.normalize("NFKD", str(text or "")).encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    return text or "sin-clasificar"


def normalizar_categoria(valor: str) -> str:
    clave = str(valor or "").strip().lower()
    if clave in MAPA_CLASES:
        return MAPA_CLASES[clave]
    return slug(valor)


def split_endpoint(value: str):
    """Separa '10.0.0.1:1234' o '[2001:db8::1]:1234'."""
    value = str(value or "")
    if value.startswith("["):
        host, _, port = value[1:].partition("]:")
        return host, int(port or 0)
    if value.count(":") == 1:
        host, _, port = value.rpartition(":")
        if port.isdigit():
            return host, int(port)
    return value, 0


@dataclass(frozen=True)
class Alerta:
    id: str
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    gid: int
    sid: int
    rev: int
    msg: str
    categoria: str
    prioridad: int

    @property
    def severidad(self) -> float:
        p = min(4, max(1, int(self.prioridad)))
        return round((5 - p) / 4.0, 4)

    @property
    def clave(self):
        return (self.src_ip, self.dst_ip, self.categoria)

    @classmethod
    def from_record(cls, record: dict) -> "Alerta":
        src_ip, src_port = split_endpoint(
            record.get("src_ap") or record.get("src_addr") or record.get("src_ip", "")
        )
        if record.get("src_port") not in (None, ""):
            src_port = int(record["src_port"])
        dst_ip, dst_port = split_endpoint(
            record.get("dst_ap") or record.get("dst_addr") or record.get("dst_ip", "")
        )
        if record.get("dst_port") not in (None, ""):
            dst_port = int(record["dst_port"])

        gid = int(record.get("gid", 1) or 1)
        sid = int(record.get("sid", 0) or 0)
        rev = int(record.get("rev", 0) or 0)
        if (sid == 0 or gid == 0) and record.get("rule"):
            partes = str(record["rule"]).split(":")
            if len(partes) == 3 and all(p.isdigit() for p in partes):
                gid, sid, rev = (int(p) for p in partes)

        msg = str(record.get("msg", "")).strip()
        prioridad = int(record.get("priority", record.get("prioridad", 3)) or 3)
        categoria = normalizar_categoria(
            record.get("categoria") or record.get("class") or record.get("classtype") or msg
        )
        ts = parse_timestamp(record.get("timestamp") or record.get("ts"))

        raw_id = record.get("_id") or record.get("id")
        if not raw_id:
            seed = f"{gid}:{sid}:{rev}:{record.get('pkt_num', '')}:{ts.isoformat()}:{src_ip}:{dst_ip}"
            raw_id = hashlib.sha1(seed.encode()).hexdigest()[:16]

        return cls(
            id=str(raw_id),
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=str(record.get("proto", "tcp")).lower(),
            gid=gid,
            sid=sid,
            rev=rev,
            msg=msg,
            categoria=categoria,
            prioridad=prioridad,
        )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "ts": self.timestamp.timestamp(),
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "proto": self.proto,
            "gid": self.gid,
            "sid": self.sid,
            "rev": self.rev,
            "msg": self.msg,
            "categoria": self.categoria,
            "prioridad": self.prioridad,
            "severidad": self.severidad,
        }


@dataclass
class PatronCorrelacionado:
    id: str
    src_ip: str
    dst_ip: str
    categoria: str
    alertas: list[Alerta]
    inicio: datetime
    fin: datetime
    confianza: float

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "categoria": self.categoria,
            "n": len(self.alertas),
            "inicio": self.inicio.isoformat(),
            "fin": self.fin.isoformat(),
            "confianza": round(self.confianza, 4),
            "alertas": [a.id for a in self.alertas],
        }


@dataclass
class PoliticaBloqueo:
    id: str
    patron_id: str
    src_ip: str
    dst_ip: str
    riesgo: float
    categoria: str
    alertas: list[str]
    timestamp: datetime
    ttl: int
    estado: str = "aplicada"

    def to_dict(self) -> dict:
        return {
            "policy_id": self.id,
            "patron_id": self.patron_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "riesgo": round(self.riesgo, 4),
            "categoria": self.categoria,
            "alertas": self.alertas,
            "timestamp": self.timestamp.isoformat(),
            "ttl": self.ttl,
            "estado": self.estado,
        }


@dataclass
class ResultadoDecision:
    accion: str
    riesgo: float
    ttl: int
    politica: Optional[PoliticaBloqueo] = None
