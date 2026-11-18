"""Carga de configuración y utilidades comunes."""
from __future__ import annotations

from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1]


def cargar_config(path: str | Path | None = None) -> dict:
    ruta = Path(path) if path else RAIZ / "config" / "agents.yaml"
    with open(ruta, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    cfg.setdefault("ventana_s", 60)
    cfg.setdefault("umbral_alertas", 5)
    cfg.setdefault("alertas_referencia", 10)
    cfg.setdefault("pesos", {"severidad": 0.3, "confianza": 0.4, "activo": 0.3})
    cfg.setdefault("umbral_decision", 0.6)
    cfg.setdefault("umbral_observacion", 0.4)
    cfg.setdefault("ttl_base_s", 600)
    cfg.setdefault("ttl_max_s", 3600)
    cfg.setdefault("intervalo_consulta_s", 5)
    cfg.setdefault("umbral_por_categoria", {})
    cfg.setdefault("criticidad_activos", {})
    cfg.setdefault("criticidad_por_defecto", 0.6)
    cfg.setdefault("protegidas", [])
    return cfg
