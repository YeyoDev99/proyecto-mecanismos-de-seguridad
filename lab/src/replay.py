"""Reproducción de episodios y comparación de esquemas."""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

from .correlacion import AgenteCorrelacion
from .decision import AgenteDecision
from .models import Alerta, PoliticaBloqueo


def _politica_base(alerta: Alerta, ahora: datetime, seq: int, ttl: int = 600) -> PoliticaBloqueo:
    return PoliticaBloqueo(
        id=f"base-{seq:04d}",
        patron_id="reactivo",
        src_ip=alerta.src_ip,
        dst_ip=alerta.dst_ip,
        riesgo=alerta.severidad,
        categoria=alerta.categoria,
        alertas=[alerta.id],
        timestamp=ahora,
        ttl=ttl,
    )


def simular_baseline(
    alertas: list[Alerta],
    protegidas: list[str] | None = None,
    prioridad_max: int = 3,
    latencia_ms: int = 200,
) -> list[PoliticaBloqueo]:
    """Bloqueo reactivo: la primera alerta con prioridad suficiente bloquea."""
    protegidas = set(protegidas or [])
    politicas: list[PoliticaBloqueo] = []
    bloqueados: set[str] = set()
    for alerta in sorted(alertas, key=lambda a: a.timestamp):
        if alerta.prioridad > prioridad_max:
            continue
        if alerta.src_ip in protegidas or alerta.src_ip in bloqueados:
            continue
        ahora = alerta.timestamp + timedelta(milliseconds=latencia_ms)
        politicas.append(_politica_base(alerta, ahora, len(politicas) + 1))
        bloqueados.add(alerta.src_ip)
    return politicas


def simular_propuesto(
    alertas: list[Alerta],
    cfg: dict,
    prefijo: str = "pol",
    latencia_ms: int = 100,
) -> tuple[list[PoliticaBloqueo], list[dict]]:
    """Replica el ciclo de consulta, correlación, decisión y aplicación."""
    if not alertas:
        return [], []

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

    alertas = sorted(alertas, key=lambda a: a.timestamp)
    intervalo = float(cfg["intervalo_consulta_s"])
    t0 = alertas[0].timestamp
    t_fin = alertas[-1].timestamp + timedelta(seconds=cfg["ventana_s"] + 2 * intervalo)
    siguiente = math.floor(t0.timestamp() / intervalo) * intervalo + intervalo
    idx = 0
    politicas: list[PoliticaBloqueo] = []
    observaciones: list[dict] = []

    while siguiente <= t_fin.timestamp() + intervalo:
        ahora = datetime.fromtimestamp(siguiente, tz=timezone.utc)
        while idx < len(alertas) and alertas[idx].timestamp <= ahora:
            corr.registrar(alertas[idx])
            idx += 1
        for patron in corr.detectar(ahora):
            resultado = dec.evaluar(patron, ahora, prefijo)
            if resultado.accion == "bloquear" and resultado.politica is not None:
                politica = resultado.politica
                politica.timestamp = ahora + timedelta(milliseconds=latencia_ms)
                politicas.append(politica)
                corr.marcar_bloqueado(
                    (politica.src_ip, politica.dst_ip, politica.categoria),
                    ahora + timedelta(seconds=politica.ttl),
                )
            elif resultado.accion == "observar":
                observaciones.append(
                    {
                        "timestamp": ahora.isoformat(),
                        "src_ip": patron.src_ip,
                        "dst_ip": patron.dst_ip,
                        "categoria": patron.categoria,
                        "riesgo": resultado.riesgo,
                    }
                )
        siguiente += intervalo
    return politicas, observaciones


def evaluar_episodio(meta: dict, alertas: list[Alerta], cfg: dict) -> list[dict]:
    """Devuelve una fila por esquema para un episodio.

    Etiquetas:
      * ``attack``: hay un atacante conocido y al menos un cliente benigno.
      * ``benign`` / ``noise``: solo tráfico legítimo.
    """
    etiqueta = meta.get("label", "attack")
    atacante = meta.get("attacker_ip")
    benignas = list(meta.get("benign_ips") or [])
    if meta.get("benign_ip"):
        benignas.append(meta["benign_ip"])
    benignas = [ip for ip in dict.fromkeys(benignas) if ip]
    es_ataque = etiqueta == "attack" and bool(atacante)

    primeras = [a.timestamp for a in alertas if atacante and a.src_ip == atacante]
    t_primera = min(primeras) if primeras else None

    resultados = []
    esquemas = {
        "baseline": simular_baseline(alertas, cfg.get("protegidas", [])),
        "propuesto": simular_propuesto(alertas, cfg)[0],
    }
    for esquema, politicas in esquemas.items():
        bloqueadas = {p.src_ip for p in politicas}
        if es_ataque:
            tp = int(atacante in bloqueadas)
            fn = int(not tp)
            fp = int(any(ip in bloqueadas for ip in benignas))
            tn = int(not fp)
            resuelto = int(tp and not fp)
            mttc = None
            if tp:
                primera_pol = min(p.timestamp for p in politicas if p.src_ip == atacante)
                if t_primera is not None:
                    mttc = (primera_pol - t_primera).total_seconds()
            if mttc is not None:
                mttc = max(0.0, mttc)
        else:
            tp = fn = 0
            fp = int(any(ip in bloqueadas for ip in benignas))
            tn = int(not fp)
            resuelto = tn
            mttc = None
        resultados.append(
            {
                "episode": meta["id"],
                "scenario": meta.get("scenario", ""),
                "label": etiqueta,
                "rep": int(meta.get("rep", 0)),
                "scheme": esquema,
                "alerts": len(alertas),
                "policies": len(politicas),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                "resolved": resuelto,
                "mttc_s": round(mttc, 3) if mttc is not None else "",
                "blocked_ips": ";".join(sorted(bloqueadas)),
                "attacker_alerts": len(primeras),
            }
        )
    return resultados
