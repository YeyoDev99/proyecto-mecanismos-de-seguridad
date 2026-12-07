# Despliegue con Docker — Dashboard del laboratorio

Este directorio levanta el laboratorio completo como un dashboard web,
sin necesidad de namespaces, Snort ni nftables en la máquina que lo
visualiza. Los 60 episodios del experimento se **replayan en vivo** a
través del pipeline real de los agentes (correlación → decisión →
política), a velocidad acelerada.

## Servicios

| Servicio | Imagen | Función |
|---|---|---|
| `indexer` | `lab-indexer` | Índice SQLite compatible con la API de Wazuh Indexer (`:9200`). |
| `agentes` | `lab-agentes` | `src.live_feed`: replay acelerado de episodios por los agentes reales. Escribe el feed de eventos en el volumen compartido `/feed`. |
| `api` | `lab-api` | `src.api`: API REST (métricas, episodios, alertas, políticas, feed, topología). |
| `frontend` | `lab-frontend` | Nginx + dashboard estático; expone el puerto **8080**. |

## Uso

```bash
docker compose up --build -d
# abrir http://localhost:8080
```

Para ajustar la velocidad del replay (por defecto 25x):

```bash
# en docker-compose.yml, servicio agentes:
command: ["python", "-m", "src.live_feed", "--datos", "/app/data",
          "--feed", "/feed", "--velocidad", "50"]
```

## Controles desde el dashboard

El frontend es una consola interactiva: el profesor puede, en tiempo real,
- **pausar / reanudar** el replay,
- cambiar la **velocidad** (5x a 200x),
- **ejecutar un escenario completo** (recon, fuerza bruta SSH/HTTP, SQLi,
  benigno, ruido) o **todos** los episodios,
- **ejecutar un episodio puntual** desde la tabla de episodios,
- **reiniciar el feed**, **limpiar el índice** y **re-ejecutar la evaluación**,
- buscar alertas en el índice por IP, SID, categoría o texto libre.

Los comandos viajan por `commands.jsonl` en el volumen compartido `/feed`:
`POST /api/control {"t":"escenario","s":"sqli"}` desde cualquier cliente.

## Qué muestra el dashboard

- **KPIs**: precisión, FPR, MTTC y contadores de la corrida en vivo.
- **Topología**: los tres segmentos del laboratorio (externa, interna, gestión).
- **Monitor en vivo**: feed de eventos (patrones correlacionados, observaciones,
  bloqueos aplicados y expirados) y panel de bloqueos vigentes con TTL.
- **Comparación de esquemas**: métricas del propuesto vs. el reactivo de referencia.
- **Episodios**: tabla por episodio y esquema; clic para ver las alertas crudas.

## Diferencia con el laboratorio real

El laboratorio completo (`lab/`, WSL2 + namespaces + Snort + nftables)
produce las capturas y las alertas; Docker **reproduce el análisis** sobre
los datos ya generados. El bloqueo se simula (se registra la política con
su TTL, no se toca un firewall real). Para la demostración con bloqueo
real usar `scripts/montar_todo.bat --demo` o `lab/README.md`.
