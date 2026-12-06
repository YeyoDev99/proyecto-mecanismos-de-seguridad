# Scripts de montaje del laboratorio

Esta carpeta contiene los scripts que levantan **todo el entorno del proyecto**
de punta a punta, por si el profesor pide una demostración en vivo.

## Qué hace cada script

| Script | Plataforma | Qué hace |
|---|---|---|
| `montar_todo.sh` | WSL / Ubuntu (bash) | Pipeline completo: dependencias → topología → campaña de 60 episodios → normalización → evaluación → demo en vivo opcional. |
| `montar_todo.bat` | Windows | Wrapper que invoca el `.sh` dentro de WSL. Doble clic y listo. |

## Uso rápido

**Opción A — desde Windows (doble clic):**
`montar_todo.bat` — ejecuta todo y termina con la demostración en vivo
(`--demo` por defecto).

**Opción B — desde WSL/Ubuntu:**

```bash
# pipeline completo + demo en vivo
sudo bash scripts/montar_todo.sh --demo

# solo reproducir la evaluación con los datos ya generados
cd lab && python3 -m src.evaluate

# retomar desde un paso concreto (deps|topologia|dataset|ingest|evaluar|demo)
sudo bash scripts/montar_todo.sh --desde evaluar
```

## Qué se monta

1. **Dependencias** — paquetes del sistema vía `lab/scripts/setup.sh`
   (Snort 3, nftables, tcpdump, nmap, hydra, Python + PyYAML/matplotlib).
   Si falta Snort 3, la instalación desde fuente está en `lab/docs/INSTALACION.md`.
2. **Topología** — 3 namespaces de red (externa 10.10.10.0/24, interna
   10.10.20.0/24, gestión 10.10.30.0/24) unidos por el gateway con Snort 3
   (IDS) y nftables.
3. **Campaña** — 6 escenarios × 10 repeticiones = 60 episodios
   (reconocimiento Nmap, fuerza bruta SSH/HTTP con Hydra, inyección SQL con
   curl, tráfico benigno y ruido distribuido).
4. **Ingesta** — `python3 -m src.ingest` normaliza las alertas crudas de
   Snort a `lab/data/alerts/*.jsonl`.
5. **Evaluación** — `python3 -m src.evaluate` reproduce el esquema reactivo y
   el propuesto (correlación + decisión + bloqueo nftables con TTL) y genera
   `lab/results/`: `episodios.csv`, `resumen.json`, figuras y la tabla LaTeX.
6. **Demo en vivo** — `python3 -m src.live_demo --escenario ssh_brute --ttl 25`
   muestra el bloqueo real: HTTP 200 → 000 (bloqueado) → 200 (expira el TTL).

## Resultados que debe mostrar

- Precisión/F1/FPR del propuesto: **1,000 / 1,000 / 0,000**
  (reactivo: 0,400 / 0,571 / 1,000 — bloquea al cliente legítimo siempre).
- MTTC: **3,35 s** propuesto vs **0,20 s** reactivo.
- Auditoría de políticas en `lab/results/live_policies.jsonl`.

## Requisitos

- Windows 10/11 con **WSL2 + Ubuntu** (o Ubuntu nativo).
- ~4 GB de RAM libres para WSL.
- Si el profesor pregunta "¿cómo lo monto?": ejecutar `montar_todo.bat`
  como administrador, o en WSL `sudo bash scripts/montar_todo.sh --demo`.
