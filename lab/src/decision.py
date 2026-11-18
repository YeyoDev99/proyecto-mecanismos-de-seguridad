"""Agente de decisión y generación de políticas."""
from __future__ import annotations

from datetime import datetime

from .models import PatronCorrelacionado, PoliticaBloqueo, ResultadoDecision


class AgenteDecision:
    def __init__(
        self,
        pesos: dict,
        umbral_decision: float = 0.6,
        umbral_observacion: float = 0.4,
        ttl_base_s: int = 600,
        ttl_max_s: int = 3600,
        criticidad_activos: dict | None = None,
        criticidad_por_defecto: float = 0.6,
        protegidas: list[str] | None = None,
    ):
        self.ws = float(pesos["severidad"])
        self.wc = float(pesos["confianza"])
        self.wa = float(pesos["activo"])
        total = self.ws + self.wc + self.wa
        if total <= 0:
            raise ValueError("los pesos deben sumar más de cero")
        self.ws, self.wc, self.wa = self.ws / total, self.wc / total, self.wa / total
        self.tau = float(umbral_decision)
        self.tau_obs = float(umbral_observacion)
        self.ttl_base = int(ttl_base_s)
        self.ttl_max = int(ttl_max_s)
        self.criticidad = dict(criticidad_activos or {})
        self.criticidad_defecto = float(criticidad_por_defecto)
        self.protegidas = set(protegidas or [])
        self._seq = 0
        self.reincidencias: dict[str, int] = {}

    def _activo(self, ip: str) -> float:
        return float(self.criticidad.get(ip, self.criticidad_defecto))

    def calcular_riesgo(self, patron: PatronCorrelacionado) -> float:
        severidad = max((a.severidad for a in patron.alertas), default=0.5)
        activo = self._activo(patron.dst_ip)
        riesgo = self.ws * severidad + self.wc * patron.confianza + self.wa * activo
        return round(min(1.0, max(0.0, riesgo)), 4)

    def _ttl(self, riesgo: float, src_ip: str) -> int:
        if riesgo >= 1.0:
            fraccion = 1.0
        else:
            fraccion = (riesgo - self.tau) / max(1e-9, 1.0 - self.tau)
        fraccion = min(1.0, max(0.0, fraccion))
        ttl = self.ttl_base + (self.ttl_max - self.ttl_base) * fraccion
        ttl *= 2 ** self.reincidencias.get(src_ip, 0)
        return int(min(self.ttl_max, max(self.ttl_base, ttl)))

    def evaluar(self, patron: PatronCorrelacionado, ahora: datetime, prefijo: str = "pol") -> ResultadoDecision:
        riesgo = self.calcular_riesgo(patron)
        if riesgo < self.tau_obs:
            return ResultadoDecision("ignorar", riesgo, 0)
        if riesgo < self.tau:
            return ResultadoDecision("observar", riesgo, 0)
        if patron.src_ip in self.protegidas or patron.dst_ip in self.protegidas:
            return ResultadoDecision("ignorar", riesgo, 0)

        ttl = self._ttl(riesgo, patron.src_ip)
        self._seq += 1
        politica = PoliticaBloqueo(
            id=f"{prefijo}-{self._seq:04d}",
            patron_id=patron.id,
            src_ip=patron.src_ip,
            dst_ip=patron.dst_ip,
            riesgo=riesgo,
            categoria=patron.categoria,
            alertas=[a.id for a in patron.alertas],
            timestamp=ahora,
            ttl=ttl,
        )
        self.reincidencias[patron.src_ip] = self.reincidencias.get(patron.src_ip, 0) + 1
        return ResultadoDecision("bloquear", riesgo, ttl, politica)
