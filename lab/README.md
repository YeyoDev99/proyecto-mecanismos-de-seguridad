# Laboratorio del artículo: correlación de alertas IDS/IPS con agentes

Este directorio contiene el prototipo que acompaña al artículo
*Correlación de Alertas IDS/IPS Mediante Agentes de Inteligencia Artificial
para la Generación Adaptativa de Políticas de Bloqueo en Infraestructuras de Red*.

## Qué implementa

- Topología de tres segmentos (externa, interna y de gestión) con namespaces
  de red de Linux, equivalente funcional del laboratorio GNS3 descrito en el
  artículo.
- Snort 3 en modo IDS sobre el gateway, con reglas locales y salida
  `alert_json`.
- Un indexador ligero compatible con la API de búsqueda de Wazuh Indexer
  (`/_search`), usado porque el stack completo de Wazuh no cabe en la memoria
  del equipo de laboratorio.
- Agente de correlación con ventana deslizante, agente de decisión con función
  de riesgo y aplicación de políticas en nftables con expiración.
- Esquema reactivo de referencia y reproducción de episodios para calcular
  FPR, precisión, sensibilidad, F1, MTTC y tasa de resolución correcta.
- Generación automática de las tablas y figuras que alimentan la sección de
  resultados del artículo.

## Estructura

```
lab/
  config/            reglas de Snort, parámetros de los agentes, contraseñas de prueba
  scripts/           topología, generación de tráfico, experimentos y demostración
  services/          servidor HTTP y configuración de sshd del nodo interno
  src/               agentes, índice compatible, conector, evaluación y métricas
  data/              capturas (no versionadas) y alertas normalizadas (versionadas)
  results/           CSV, JSON y figuras producidas por la evaluación
```

## Puesta en marcha

Requisitos: Ubuntu/WSL con Snort 3, nftables, tcpdump, nmap, hydra, sshpass,
Python 3 con PyYAML y matplotlib. La instalación de Snort 3 se documenta en
`docs/INSTALACION.md`; `scripts/setup.sh` verifica e instala el resto.

```bash
# 1. levantar la topología y los servicios
sudo bash scripts/topology.sh up

# 2. generar el conjunto de episodios (10 repeticiones por escenario)
sudo bash scripts/generate_dataset.sh

# 3. normalizar las alertas crudas y evaluar los dos esquemas
python3 -m src.ingest
python3 -m src.evaluate

# 4. demostración en vivo con aplicación real en nftables
sudo python3 -m src.live_demo --escenario ssh_brute --ttl 25
```

Los resultados quedan en `results/`. El detalle de cada tabla y figura se
explica en `docs/RESULTADOS.md`. El TTL de 25 s de la demostración es una
abreviatura deliberada para que la expiración se observe en pocos segundos; en
operación se aplica el TTL calculado por riesgo, entre 600 y 3600 s.

La demostración en vivo depende del instante en que se consulta el índice,
así que el número de alertas agrupadas y la confianza pueden variar entre
ejecuciones. Los valores citados en el artículo corresponden a la ejecución
archivada en `results/live_demo.json`; lo que se reproduce es la secuencia
200 → 000 → 200 y la reversión automática al vencer el TTL.

## Nota sobre el alcance

El prototipo se ejecuta en un entorno aislado y no debe usarse fuera de él.
Las políticas de bloqueo se aplican únicamente al namespace del gateway y
expiran automáticamente. No se utilizan credenciales ni datos de terceros.
