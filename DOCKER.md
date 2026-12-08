# Despliegue con Docker — Consola Atalaya

Este directorio levanta el laboratorio completo como una consola web, sin
necesidad de namespaces, Snort ni nftables en la máquina que la visualiza.
Los 60 episodios del experimento se **replayan en vivo** por el pipeline real
de los agentes (correlación → decisión → política) a velocidad acelerada.
La consola se llama **Atalaya** y está pensada para que el profesor vea todo
el laboratorio en tiempo real y pueda intervenir sin tocar la terminal.

## Servicios

| Servicio | Imagen | Función |
|---|---|---|
| `indexer` | `lab-indexer` | Índice SQLite compatible con la API de Wazuh Indexer (`:9200`). |
| `agentes` | `lab-agentes` | `src.live_feed`: replay acelerado de episodios por los agentes reales. Escribe el feed de eventos en el volumen compartido `/feed`. |
| `api` | `lab-api` | `src.api`: API REST (métricas, episodios, alertas, políticas, feed, topología, sensibilidad, artefactos). |
| `frontend` | `lab-frontend` | Nginx + consola estática; expone el puerto **8080**. |

## Puesta en marcha para la presentación

```bash
docker compose up --build -d
# abrir http://localhost:8080
```

Cada arranque es una **corrida limpia**: `live_feed` trunca
`events.jsonl` y `commands.jsonl`, y el flag `--reset-index` vacía el índice
antes de replayar. Así el profesor ve el índice llenarse desde cero y no
quedan políticas ni documentos de ejecuciones anteriores.

Para verificar que todo quedó arriba:

```bash
docker compose ps
curl -s http://localhost:8080/api/state
```

Para detener sin perder las imágenes:

```bash
docker compose down
```

Para borrar también los volúmenes (feed e índice):

```bash
docker compose down -v
```

## Recorrido de la consola

La barra lateral numerada ordena la demostración de extremo a extremo:

| Vista | Qué muestra |
|---|---|
| **01 Perspectiva general** | Tesis del trabajo, KPIs de la campaña (precisión, FPR, MTTC), episodio en curso, últimos eventos y escenarios con su costo en alertas. |
| **02 Monitor en vivo** | Feed cronológico del pipeline: inicio de episodio, alertas, patrones correlacionados, bloqueos aplicados, expiraciones y comandos. Con filtros por tipo y autoscroll. |
| **03 Topología** | Los tres segmentos del banco de pruebas (externa, interna, gestión), el gateway como único punto de decisión y el recorrido de una alerta. |
| **04 Episodios** | Los 60 episodios por esquema (propuesto/reactivo), con etiqueta, alertas, políticas, MTTC y resultado; se puede filtrar, buscar y ejecutar uno puntual. |
| **05 Índice de alertas** | Consulta directa al índice por origen, SID, categoría o texto libre; reglas locales y estado del índice (documentos, salud, última consulta). |
| **06 Políticas** | Bloqueos vigentes con TTL, tabla de trazabilidad (aplicadas, expiradas, auditoría) y registros de auditoría con su hora. |
| **07 Resultados** | Evaluación pareada propuesto vs. reactivo, matrices de confusión, MTTC por escenario y análisis de sensibilidad. |
| **08 Evidencias** | Secuencia real 200 → 000 → 200 del bloqueo, línea de tiempo y galería de figuras y capturas ampliables. |
| **09 Configuración** | Parámetros congelados del prototipo, función de riesgo, criticidad de activos y umbrales por categoría. |

## Controles en tiempo real

Desde la barra superior o las propias vistas, sin reiniciar nada:

- **Pausar / reanudar** el replay.
- Cambiar la **velocidad** (5×, 10×, 25×, 50×, 100×, 200×).
- **Ejecutar un escenario completo** (reconocimiento, fuerza bruta SSH/HTTP,
  inyección SQL, tráfico benigno, ruido) o **todos** los episodios.
- **Ejecutar un episodio puntual** desde la tabla de episodios.
- **Reiniciar el feed**, **vaciar el índice** y **re-evaluar** la campaña.
- Buscar alertas en el índice por IP, SID, categoría o texto libre.
- Filtrar el feed y la tabla de políticas, y abrir cualquier figura en grande.

Los comandos viajan por `commands.jsonl` en el volumen compartido `/feed`; la
consola los envía con `POST /api/control`. Ejemplos:

```bash
curl -s -X POST http://localhost:8080/api/control \
  -H "Content-Type: application/json" -d '{"t":"pausa","v":true}'

curl -s -X POST http://localhost:8080/api/control \
  -H "Content-Type: application/json" -d '{"t":"escenario","s":"sqli"}'

curl -s -X POST http://localhost:8080/api/control \
  -H "Content-Type: application/json" -d '{"t":"velocidad","v":50}'
```

## API principal

| Ruta | Contenido |
|---|---|
| `GET /api/state` | Estado del replay, contadores, políticas activas y escenarios. |
| `GET /api/feed?desde=N` | Eventos nuevos del pipeline. |
| `GET /api/metrics` | Resumen de la campaña y métricas por episodio. |
| `GET /api/policies` | Políticas aplicadas, expiradas e histórico de auditoría. |
| `GET /api/indexer` | Salud y número de documentos del índice. |
| `GET /api/indexer/search?q=...` | Búsqueda directa en el índice. |
| `GET /api/rules` | Reglas locales de Snort. |
| `GET /api/config` | Parámetros congelados del prototipo. |
| `GET /api/sensitivity` | Variantes del análisis de sensibilidad. |
| `GET /api/live-demo` | Eventos de la secuencia 200 → 000 → 200. |
| `GET /api/artifacts` | Figuras, capturas y CSV disponibles. |
| `GET /api/artifact?name=...` | Descarga de un artefacto. |
| `POST /api/control` | Pausa, velocidad, escenario, episodio, todos, reiniciar. |

## Cambiar la velocidad por defecto

La velocidad se puede ajustar en vivo desde la consola. Para fijar otra al
arrancar, editar el comando del servicio `agentes` en `docker-compose.yml`:

```yaml
command: ["python", "-m", "src.live_feed", "--datos", "/app/data",
          "--feed", "/feed", "--velocidad", "50",
          "--indexer", "http://indexer:9200", "--reset-index"]
```

Quitar `--reset-index` conserva el índice entre reinicios; útil solo si se
quiere acumular evidencia de varias corridas.

## Diferencia con el laboratorio real

El laboratorio completo (`lab/`, WSL2 + namespaces + Snort + nftables)
produce las capturas y las alertas; Docker **reproduce el análisis** sobre
los datos ya generados. El bloqueo se simula: se registra la política con su
TTL y se revierte al expirar, sin tocar un firewall real. Para la
demostración con bloqueo real usar `scripts/montar_todo.bat --demo` o
`lab/README.md`.

## Problemas frecuentes

- **El puerto 8080 está ocupado**: cambiar el mapeo `8080:80` del servicio
  `frontend` en `docker-compose.yml` y volver a levantar.
- **La consola abre pero sin datos**: revisar `docker compose ps` y
  `docker compose logs -f api`; el servicio `api` depende de `agentes`.
- **El índice aparece vacío al inicio**: es lo esperado; se llena a medida
  que el replay avanza. La vista 05 muestra el conteo en vivo.
- **Se quiere una corrida limpia sin reconstruir**: reiniciar el feed desde
  la consola o ejecutar `docker compose restart agentes`.
