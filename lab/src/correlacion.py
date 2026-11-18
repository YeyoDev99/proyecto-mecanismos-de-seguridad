"""Agente de correlación temporal de alertas."""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from statistics import pstdev

from .models import Alerta, PatronCorrelacionado


class AgenteCorrelacion:
    def __init__(
        self,
        ventana_s: int = 60,
        umbral_alertas: int = 5,
        alertas_referencia: int = 10,
        umbral_por_categoria: dict | None = None,
    ):
        self.ventana = timedelta(seconds=ventana_s)
        self.umbral = umbral_alertas
        self.referencia = max(1, alertas_referencia)
        self.umbral_por_categoria = dict(umbral_por_categoria or {})
        self.ventanas: dict[tuple, deque[Alerta]] = defaultdict(deque)
        self.ultimo_emitido: dict[tuple, datetime] = {}
        self.bloqueados: dict[tuple, datetime] = {}
        self._seq = 0

    def registrar(self, alerta: Alerta):
        self.ventanas[alerta.clave].append(alerta)

    def _podar(self, clave: tuple, ahora: datetime):
        cola = self.ventanas[clave]
        limite = ahora - self.ventana
        while cola and cola[0].timestamp < limite:
            cola.popleft()
        if not cola:
            self.ventanas.pop(clave, None)

    def marcar_bloqueado(self, clave: tuple, hasta: datetime):
        self.bloqueados[clave] = hasta

    def _sigue_bloqueado(self, clave: tuple, ahora: datetime) -> bool:
        hasta = self.bloqueados.get(clave)
        if hasta is None:
            return False
        if hasta <= ahora:
            self.bloqueados.pop(clave, None)
            return False
        return True

    def detectar(self, ahora: datetime) -> list[PatronCorrelacionado]:
        patrones: list[PatronCorrelacionado] = []
        for clave in list(self.ventanas):
            self._podar(clave, ahora)
            if clave not in self.ventanas:
                continue
            if self._sigue_bloqueado(clave, ahora):
                continue
            cola = self.ventanas[clave]
            n = len(cola)
            umbral = int(self.umbral_por_categoria.get(clave[2], self.umbral))
            if n < umbral:
                continue
            anterior = self.ultimo_emitido.get(clave)
            if anterior is not None and (ahora - anterior) < self.ventana:
                continue

            marcas = [a.timestamp.timestamp() for a in cola]
            sigma = pstdev(marcas) if len(marcas) > 1 else 0.0
            dispersion = max(0.0, 1.0 - sigma / max(1.0, self.ventana.total_seconds()))
            confianza = min(1.0, n / self.referencia) * dispersion

            self._seq += 1
            patron = PatronCorrelacionado(
                id=f"pat-{self._seq:04d}",
                src_ip=clave[0],
                dst_ip=clave[1],
                categoria=clave[2],
                alertas=list(cola),
                inicio=cola[0].timestamp,
                fin=cola[-1].timestamp,
                confianza=round(confianza, 4),
            )
            self.ultimo_emitido[clave] = ahora
            patrones.append(patron)
        return patrones
