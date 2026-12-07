#!/usr/bin/env python3
"""Demostración en vivo para Docker: replay acelerado de los 60 episodios.

Recorre los episodios etiquetados de ``data/alerts`` y los pasa por el
mismo pipeline de los agentes reales (correlación -> decisión) con un
reloj simulado, emitiendo eventos JSONL a un directorio compartido que
consume la API y el frontend.

Uso:
    python3 -m src.live_feed --feed /feed --velocidad 25
"""
from __future__ import annotations

import argparse
import json
import math
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import cargar_config
from .correlacion import AgenteCorrelacion
from .decision import AgenteDecision
from .models import Alerta

RAIZ = Path(__file__).resolve().parents[1]
MAX_EVENTOS = 4000


class Feed:
    """Escribe eventos JSONL y mantiene un state.json para la API."""

    def __init__(self, directorio: Path):
        self.dir = Path(directorio)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.eventos_path = self.dir / "events.jsonl"
        self.state_path = self.dir / "state.json"
        self.seq = 0
        self.state = {
            "corriendo": True,
            "inicio": datetime.now(tz=timezone.utc).isoformat(),
            "episodio_actual": None,
            "episodios_completados": 0,
            "total_episodios": 0,
            "ciclo": 0,
            "alertas_vistas": 0,
            "patrones": 0,
            "politicas": 0,
            "observaciones": 0,
            "politicas_activas": [],
            "escenarios": {},
            "velocidad": 1.0,
        }
        self._guardar_state()

    def evento(self, tipo: str, datos: dict, sim_time: datetime | None = None):
        self.seq += 1
        ev = {
            "seq": self.seq,
            "wall": datetime.now(tz=timezone.utc).isoformat(),
            "sim": sim_time.isoformat() if sim_time else None,
            "tipo": tipo,
            "datos": datos,
        }
        with open(self.eventos_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
        # Rotación simple: conservar solo la última mitad si crece mucho.
        try:
            if self.eventos_path.stat().st_size > 8 * 1024 * 1024:
                lineas = self.eventos_path.read_text(encoding="utf-8").splitlines()
                self.eventos_path.write_text(
                    "\n".join(lineas[len(lineas) // 2 :]) + "\n", encoding="utf-8"
                )
        except OSError:
            pass
        return ev

    def actualizar(self, **kw):
        self.state.update(kw)
        self._guardar_state()

    def _guardar_state(self):
        self.state["actualizado"] = datetime.now(tz=timezone.utc).isoformat()
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.state_path)


def cargar_episodios(datos: Path) -> list[dict]:
    episodios = []
    for meta_path in sorted((datos / "meta").glob("*.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        alertas_path = datos / "alerts" / f"{meta['id']}.jsonl"
        if not alertas_path.exists():
            continue
        alertas = []
        for linea in alertas_path.read_text(encoding="utf-8").splitlines():
            if linea.strip():
                alertas.append(Alerta.from_record(json.loads(linea)))
        if not alertas:
            continue
        alertas.sort(key=lambda a: a.timestamp)
        episodios.append({"meta": meta, "alertas": alertas})
    return episodios


def correr_episodio(ep: dict, cfg: dict, feed: Feed, velocidad: float):
    meta, alertas = ep["meta"], ep["alertas"]
    feed.evento(
        "episodio_inicio",
        {
            "id": meta["id"],
            "scenario": meta.get("scenario"),
            "label": meta.get("label"),
            "rep": meta.get("rep"),
            "attacker_ip": meta.get("attacker_ip"),
            "benign_ips": meta.get("benign_ips") or [],
            "n_alertas": len(alertas),
        },
        alertas[0].timestamp,
    )

    corr = AgenteCorrelacion(
        ventana_s=cfg["ventana_s"],
        umbral_alertas=cfg["umbral_alertas"],
        alertas_referencia=cfg["alertas_referencia"],
        umbral_por_categoria=cfg.get("umbral_por_categoria", {}),
    )
    dec = AgenteDecision(
        pesos=cfg["pesos"],
        umbral_decision=cfg["umbral_decision"],
        umbral_observacion=cfg["umbral_observacion"],
        ttl_base_s=cfg["ttl_base_s"],
        ttl_max_s=cfg["ttl_max_s"],
        criticidad_activos=cfg.get("criticidad_activos", {}),
        criticidad_por_defecto=cfg.get("criticidad_por_defecto", 0.6),
        protegidas=cfg.get("protegidas", []),
    )

    intervalo = float(cfg["intervalo_consulta_s"])
    t0 = alertas[0].timestamp
    t_fin = alertas[-1].timestamp + timedelta(
        seconds=cfg["ventana_s"] + 2 * intervalo
    )
    siguiente = math.floor(t0.timestamp() / intervalo) * intervalo + intervalo
    idx = 0
    politicas: list[dict] = []
    activas: list[dict] = []
    ciclo = 0

    while siguiente <= t_fin.timestamp() + intervalo:
        ahora = datetime.fromtimestamp(siguiente, tz=timezone.utc)
        nuevas = []
        while idx < len(alertas) and alertas[idx].timestamp <= ahora:
            corr.registrar(alertas[idx])
            nuevas.append(alertas[idx])
            idx += 1

        if nuevas:
            feed.state["alertas_vistas"] += len(nuevas)
            feed.evento(
                "alertas",
                {
                    "episode": meta["id"],
                    "nuevas": len(nuevas),
                    "total": idx,
                    "muestra": [a.to_dict() for a in nuevas[:5]],
                },
                ahora,
            )

        patrones = corr.detectar(ahora)
        for patron in patrones:
            feed.state["patrones"] += 1
            feed.evento("patron", patron.to_dict() | {"episode": meta["id"]}, ahora)
            resultado = dec.evaluar(patron, ahora, "pol")
            if resultado.accion == "bloquear" and resultado.politica is not None:
                p = resultado.politica
                feed.state["politicas"] += 1
                pol = p.to_dict()
                pol["episode"] = meta["id"]
                pol["expira_sim"] = (
                    ahora + timedelta(seconds=p.ttl)
                ).isoformat()
                feed.evento("politica_aplicada", pol, ahora)
                politicas.append(pol)
                activas.append(pol)
                corr.marcar_bloqueado(
                    (p.src_ip, p.dst_ip, p.categoria),
                    ahora + timedelta(seconds=p.ttl),
                )
            elif resultado.accion == "observar":
                feed.state["observaciones"] += 1
                feed.evento(
                    "observacion",
                    {
                        "episode": meta["id"],
                        "src_ip": patron.src_ip,
                        "dst_ip": patron.dst_ip,
                        "categoria": patron.categoria,
                        "riesgo": resultado.riesgo,
                    },
                    ahora,
                )

        ciclo += 1
        feed.actualizar(
            episodio_actual=meta["id"],
            ciclo=ciclo,
            politicas_activas=activas,
        )
        siguiente += intervalo
        time.sleep(min(intervalo / velocidad, 0.5))

    for pol in activas:
        feed.evento(
            "politica_expirada",
            {"policy_id": pol["policy_id"], "src_ip": pol["src_ip"], "episode": meta["id"]},
            alertas[-1].timestamp,
        )

    feed.evento(
        "episodio_fin",
        {
            "id": meta["id"],
            "scenario": meta.get("scenario"),
            "label": meta.get("label"),
            "rep": meta.get("rep"),
            "politicas": len(politicas),
            "bloqueadas": sorted({p["src_ip"] for p in politicas}),
            "patrones": feed.state["patrones"],
        },
        alertas[-1].timestamp,
    )
    feed.actualizar(
        episodio_actual=None,
        ciclo=0,
        politicas_activas=[],
        episodios_completados=feed.state["episodios_completados"] + 1,
    )
    esc = meta.get("scenario", "?")
    feed.state["escenarios"].setdefault(esc, {"total": 0, "con_bloqueo": 0})
    feed.state["escenarios"][esc]["total"] += 1
    if politicas:
        feed.state["escenarios"][esc]["con_bloqueo"] += 1
    return politicas


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Replay en vivo de episodios para el dashboard")
    ap.add_argument("--datos", default=str(RAIZ / "data"))
    ap.add_argument("--feed", default="/feed")
    ap.add_argument("--velocidad", type=float, default=25.0,
                    help="segundos simulados por segundo real")
    ap.add_argument("--config", default=None)
    ap.add_argument("--una-vuelta", action="store_true",
                    help="recorre los episodios una sola vez y termina")
    args = ap.parse_args(argv)

    cfg = cargar_config(args.config)
    datos = Path(args.datos)
    feed = Feed(Path(args.feed))
    feed.actualizar(velocidad=args.velocidad)
    episodios = cargar_episodios(datos)
    feed.actualizar(total_episodios=len(episodios))
    feed.evento("feed_inicio", {"episodios": len(episodios), "velocidad": args.velocidad})

    try:
        while True:
            for ep in episodios:
                correr_episodio(ep, cfg, feed, args.velocidad)
                time.sleep(0.4)
            feed.evento("feed_vuelta", {"episodios": len(episodios)})
            if args.una_vuelta:
                break
    except KeyboardInterrupt:
        pass
    finally:
        feed.actualizar(corriendo=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
