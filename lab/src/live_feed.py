#!/usr/bin/env python3
"""Demostración en vivo para Docker: replay acelerado de los 60 episodios.

Recorre los episodios etiquetados de ``data/alerts`` y los pasa por el
mismo pipeline de los agentes reales (correlación -> decisión) con un
reloj simulado, emitiendo eventos JSONL a un directorio compartido que
consume la API y el frontend.

Canal de control: la API agrega líneas JSON a ``commands.jsonl`` dentro
del directorio del feed; este proceso las consume entre ciclos.

Comandos soportados:
    {"t":"velocidad","v":50}        velocidad del replay (sim-s / wall-s)
    {"t":"pausa","v":true}          pausa el replay
    {"t":"episodio","id":"ssh_brute-r3"}   ejecuta un episodio ya
    {"t":"escenario","s":"sqli"}    ejecuta todos los del escenario
    {"t":"todos"}                   reencola los 60 episodios
    {"t":"reiniciar"}               limpia el feed y los contadores

Uso:
    python3 -m src.live_feed --feed /feed --velocidad 25
"""
from __future__ import annotations

import argparse
import json
import math
import time
import urllib.request
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import cargar_config
from .correlacion import AgenteCorrelacion
from .decision import AgenteDecision
from .models import Alerta

RAIZ = Path(__file__).resolve().parents[1]


class Feed:
    """Escribe eventos JSONL y mantiene un state.json para la API."""

    def __init__(self, directorio: Path):
        self.dir = Path(directorio)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.eventos_path = self.dir / "events.jsonl"
        self.state_path = self.dir / "state.json"
        self.cmd_path = self.dir / "commands.jsonl"
        # Cada arranque es una corrida nueva: no se reutilizan eventos ni
        # comandos de ejecuciones anteriores del contenedor.
        self.eventos_path.write_text("", encoding="utf-8")
        self.cmd_path.write_text("", encoding="utf-8")
        self.cmd_offset = 0
        self.seq = 0
        self.state = {
            "corriendo": True,
            "inicio": datetime.now(tz=timezone.utc).isoformat(),
            "episodio_actual": None,
            "episodios_completados": 0,
            "total_episodios": 0,
            "ciclo": 0,
            "alertas_vistas": 0,
            "alertas_indexadas": 0,
            "patrones": 0,
            "politicas": 0,
            "observaciones": 0,
            "politicas_activas": [],
            "escenarios": {},
            "velocidad": 1.0,
            "pausa": False,
            "ultima_colada": 0,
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
        try:
            if self.eventos_path.stat().st_size > 8 * 1024 * 1024:
                lineas = self.eventos_path.read_text(encoding="utf-8").splitlines()
                self.eventos_path.write_text(
                    "\n".join(lineas[len(lineas) // 2 :]) + "\n", encoding="utf-8"
                )
        except OSError:
            pass
        return ev

    def reiniciar(self):
        self.eventos_path.write_text("", encoding="utf-8")
        self.state.update(
            episodio_actual=None, ciclo=0, alertas_vistas=0,
            alertas_indexadas=0, patrones=0, politicas=0,
            observaciones=0, politicas_activas=[], escenarios={},
            pausa=False, ultima_colada=0, episodios_completados=0,
        )
        self.seq = 0
        self._guardar_state()

    def actualizar(self, **kw):
        self.state.update(kw)
        self._guardar_state()

    def _guardar_state(self):
        self.state["actualizado"] = datetime.now(tz=timezone.utc).isoformat()
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.state_path)


def cargar_episodios(datos: Path) -> list[dict]:
    orden_escenario = {
        "recon": 0,
        "ssh_brute": 1,
        "http_brute": 2,
        "sqli": 3,
        "benign": 4,
        "noise": 5,
    }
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

    def clave_orden(ep: dict) -> tuple[int, int, str]:
        meta = ep["meta"]
        escenario = str(meta.get("scenario") or "")
        rep = meta.get("rep")
        try:
            rep_num = int(rep)
        except (TypeError, ValueError):
            rep_num = 10_000
        return (orden_escenario.get(escenario, 99), rep_num, str(meta.get("id") or ""))

    episodios.sort(key=clave_orden)
    return episodios


class Indexador:
    """Publica lotes de alertas en el índice compatible con Wazuh."""

    def __init__(self, url: str | None):
        self.url = (url or "").rstrip("/") or None

    def reiniciar(self, intentos: int = 20) -> bool:
        """Vacía el índice para que la corrida vuelva a llenarlo desde cero."""
        if not self.url:
            return False
        for _ in range(intentos):
            try:
                req = urllib.request.Request(
                    f"{self.url}/reset",
                    data=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=2) as resp:
                    return bool(json.loads(resp.read().decode()).get("ok", True))
            except Exception:
                time.sleep(0.5)
        return False

    def enviar(self, alertas: list[Alerta]) -> int:
        if not self.url or not alertas:
            return 0
        payload = {"alerts": [a.to_dict() for a in alertas]}
        req = urllib.request.Request(
            f"{self.url}/_bulk",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                return int(json.loads(resp.read().decode()).get("indexed", 0))
        except Exception:
            return 0


def correr_episodio(ep: dict, cfg: dict, feed: Feed, ctl: dict,
                    indexador: Indexador, on_cycle):
    meta, alertas = ep["meta"], ep["alertas"]
    benignas = set(meta.get("benign_ips") or [])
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
            "manual": bool(ep.get("manual")),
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
        on_cycle()
        if ctl["pausa"]:
            time.sleep(0.4)
            continue
        ahora = datetime.fromtimestamp(siguiente, tz=timezone.utc)
        nuevas = []
        while idx < len(alertas) and alertas[idx].timestamp <= ahora:
            corr.registrar(alertas[idx])
            nuevas.append(alertas[idx])
            idx += 1

        if nuevas:
            feed.state["alertas_vistas"] += len(nuevas)
            n_idx = indexador.enviar(nuevas)
            feed.state["alertas_indexadas"] += n_idx
            por_origen: dict[str, int] = {}
            for a in nuevas:
                por_origen[a.src_ip] = por_origen.get(a.src_ip, 0) + 1
            feed.evento(
                "alertas",
                {
                    "episode": meta["id"],
                    "nuevas": len(nuevas),
                    "total": idx,
                    "indexadas": n_idx,
                    "legitimo": bool(nuevas) and all(a.src_ip in benignas for a in nuevas),
                    "por_origen": por_origen,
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
            velocidad=ctl["velocidad"],
            pausa=ctl["pausa"],
        )
        siguiente += intervalo
        espera = intervalo / ctl["velocidad"]
        limite = time.monotonic() + espera
        while time.monotonic() < limite:
            if ctl["pausa"]:
                break
            time.sleep(min(0.25, max(0.0, limite - time.monotonic())))

    for pol in activas:
        feed.evento(
            "politica_expirada",
            {"policy_id": pol["policy_id"], "src_ip": pol["src_ip"], "episode": meta["id"]},
            alertas[-1].timestamp,
        )

    legitimo_alertas = sum(1 for a in alertas if a.src_ip in benignas)
    legitimo_bloqueado = any(b in benignas for b in {p["src_ip"] for p in politicas})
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
            "legitimo_alertas": legitimo_alertas,
            "legitimo_bloqueado": legitimo_bloqueado,
        },
        alertas[-1].timestamp,
    )
    feed.actualizar(
        episodio_actual=None,
        ciclo=0,
        politicas_activas=[],
        velocidad=ctl["velocidad"],
        pausa=ctl["pausa"],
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
    ap.add_argument("--indexer", default=None,
                    help="URL base del índice compatible con Wazuh (opcional)")
    ap.add_argument("--reset-index", action="store_true",
                    help="vacía el índice al arrancar para que la corrida lo llene de nuevo")
    ap.add_argument("--config", default=None)
    args = ap.parse_args(argv)

    cfg = cargar_config(args.config)
    datos = Path(args.datos)
    feed = Feed(Path(args.feed))
    indexador = Indexador(args.indexer)
    if args.reset_index:
        indexador.reiniciar()
    ctl = {"velocidad": args.velocidad, "pausa": False}
    feed.actualizar(velocidad=args.velocidad)

    episodios = cargar_episodios(datos)
    por_id = {e["meta"]["id"]: e for e in episodios}
    feed.actualizar(total_episodios=len(episodios))
    feed.evento("feed_inicio", {"episodios": len(episodios), "velocidad": args.velocidad})

    cola = deque(episodios)
    prioridad: deque[dict] = deque()

    def procesar_comandos():
        """Consume líneas nuevas de commands.jsonl."""
        path = feed.cmd_path
        try:
            size = path.stat().st_size
        except OSError:
            return
        if size < feed.cmd_offset:
            feed.cmd_offset = 0
        with open(path, "rb") as fh:
            fh.seek(feed.cmd_offset)
            crudo = fh.read().decode("utf-8", errors="replace")
            feed.cmd_offset = fh.tell()
        for linea in crudo.splitlines():
            linea = linea.strip()
            if not linea:
                continue
            try:
                cmd = json.loads(linea)
            except json.JSONDecodeError:
                continue
            t = cmd.get("t")
            if t == "velocidad" and float(cmd.get("v", 25)) > 0:
                ctl["velocidad"] = float(cmd["v"])
                feed.actualizar(velocidad=ctl["velocidad"])
                feed.evento("comando", {"cmd": "velocidad", "v": ctl["velocidad"]})
            elif t == "pausa":
                ctl["pausa"] = bool(cmd.get("v"))
                feed.actualizar(pausa=ctl["pausa"])
                feed.evento("comando", {"cmd": "pausa", "v": ctl["pausa"]})
            elif t == "episodio" and cmd.get("id") in por_id:
                ep = dict(por_id[cmd["id"]])
                ep["manual"] = True
                prioridad.append(ep)
                feed.evento("comando", {"cmd": "episodio", "id": cmd["id"]})
            elif t == "escenario" and cmd.get("s"):
                n = 0
                for e in episodios:
                    if e["meta"].get("scenario") == cmd["s"]:
                        ep = dict(e)
                        ep["manual"] = True
                        prioridad.append(ep)
                        n += 1
                feed.evento("comando", {"cmd": "escenario", "s": cmd["s"], "n": n})
            elif t == "todos":
                for e in episodios:
                    ep = dict(e)
                    ep["manual"] = True
                    prioridad.append(ep)
                feed.evento("comando", {"cmd": "todos", "n": len(episodios)})
            elif t == "reiniciar":
                feed.reiniciar()
                feed.evento("feed_inicio", {"episodios": len(episodios),
                                            "velocidad": ctl["velocidad"],
                                            "reinicio": True})

    try:
        while True:
            procesar_comandos()
            if ctl["pausa"]:
                time.sleep(0.4)
                continue
            if prioridad:
                ep = prioridad.popleft()
                correr_episodio(ep, cfg, feed, ctl, indexador, procesar_comandos)
                continue
            if not cola:
                feed.evento("feed_vuelta", {"episodios": len(episodios)})
                cola = deque(episodios)
                time.sleep(0.5)
                continue
            ep = cola.popleft()
            correr_episodio(ep, cfg, feed, ctl, indexador, procesar_comandos)
            time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        feed.actualizar(corriendo=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
