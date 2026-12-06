# Guía para exponer el proyecto

Documento de apoyo para la presentación del trabajo *"Correlación de Alertas IDS/IPS Mediante Agentes de Inteligencia Artificial para la Generación Adaptativa de Políticas de Bloqueo en Infraestructuras de Red"*. Está organizado para que puedas definir cada concepto, cada tecnología y cada flujo en el orden en que se presentan, y para que sepas exactamente qué archivos y resultados puedes mostrar como evidencia.

---

## 1. La idea en una frase

Snort genera muchas alertas sueltas y la mayoría son ruido o falsos positivos. Este proyecto mete **dos agentes de IA** entre la detección y la respuesta: uno **correlaciona** las alertas en el tiempo (separa ruido de ataques sostenidos) y el otro **decide y bloquea** automáticamente al atacante con una política de firewall que expira sola.

**El problema concreto:** bloquear alerta por alerta (esquema reactivo) produce falsos positivos: en la evaluación, el esquema reactivo bloqueó al cliente legítimo en **los 60 episodios** (FPR = 1.000, precisión = 0.400). La propuesta reduce la FPR a **0.000** y la precisión a **1.000**, a costa de tardar ~3,35 s en contener en vez de 0,20 s.

---

## 2. Conceptos que debes definir

### 2.1 IDS / IPS

- **IDS (Sistema de Detección de Intrusos):** monitorea el tráfico y genera alertas, pero **no bloquea** nada. Así trabaja Snort en este proyecto.
- **IPS (Sistema de Prevención de Intrusos):** además de detectar, puede bloquear. En este proyecto la prevención la hace el sistema propuesto, no Snort.
- **Por qué importa la separación:** Snort solo detecta (modo IDS), así ambos esquemas comparados ven exactamente las mismas alertas; la única diferencia es la lógica de decisión.

### 2.2 Alertas y firmas (reglas Snort)

- Snort compara el tráfico contra **firmas** (reglas). Cada coincidencia genera una **alerta** con: origen, destino, puertos, categoría, prioridad, GID:SID:REV y timestamp.
- En el proyecto se usan **5 reglas locales** (SID 1000001–1000005): barrido TCP, conexión SSH, conexión HTTP, inyección SQL y sonda a `/admin`.
- Problema: cada alerta es **independiente** — Snort no recuerda el contexto ni el tiempo.

### 2.3 Correlación de alertas

- **Definición:** agrupar alertas por una **clave compuesta** (origen + destino + categoría) dentro de una **ventana deslizante de tiempo** (60 s), y decidir si hay un **patrón sostenido**.
- Analogía para la exposición: "una alerta sola es un ruido; diez alertas de la misma firma, mismo origen y destino, en un minuto, son un ataque".
- El agente de correlación calcula una **confianza** que premia ráfagas concentradas y penaliza alertas dispersas en la ventana.

### 2.4 Función de riesgo y política de bloqueo

- El **agente de decisión** calcula un riesgo `R = ws·S + wc·C + wa·A` combinando:
  - **S** = severidad de la alerta (prioridad Snort normalizada)
  - **C** = confianza de la correlación
  - **A** = criticidad del activo de destino (tabla de configuración)
- Si `R ≥ τ (0,6)` → se genera una **política de bloqueo**.
- La **duración del bloqueo no es fija**: se interpola entre 600 s y 3600 s según cuánto supere el riesgo al umbral. Reincidencia → se duplica hasta el máximo.
- **Principio de mínima intervención:** no se bloquea más de lo necesario ni por más tiempo del necesario.

### 2.5 ACL / nftables

- **ACL (Access Control List):** lista de reglas que permite o deniega tráfico. Aquí se implementa con **nftables**, el firewall del kernel de Linux.
- El bloqueo es un **conjunto de nftables con expiración (TTL)**: la dirección del atacante se agrega a un set y la regla `forward` descarta su tráfico hasta que vence. **Se revierte solo**, sin intervención humana.

### 2.6 MTTC y métricas de evaluación

- **MTTC (Mean Time To Contain):** tiempo entre la primera alerta del patrón y la aplicación efectiva de la política. Resultado: **3,35 s** propuesto vs **0,20 s** reactivo.
- **FPR (tasa de falsos positivos), Precisión, Sensibilidad, F1:** calculadas **por episodio**, no por alerta (clave metodológica: la mayoría del flujo es ruido, medir por alerta premiaría ignorar todo).
- **Episodio:** una ejecución completa de un escenario (10 repeticiones × 6 escenarios = 60 episodios).

### 2.7 Metodología CRISP-DM

- Metodología estándar de minería de datos en 6 fases: **Comprensión del negocio → Comprensión de datos → Preparación → Modelado → Evaluación → Despliegue**.
- Se usó porque obliga a justificar los datos, congelar parámetros antes de evaluar y tratar el despliegue como entregable con reproducibilidad.

---

## 3. Tecnologías y para qué sirve cada una

| Tecnología | Rol en el proyecto |
|---|---|
| **Snort 3.13** | Motor IDS. Inspecciona el tráfico del gateway y emite alertas en JSON (`alert_json`). Modo IDS: detecta, no bloquea. |
| **nftables** | Firewall del kernel Linux. Aplica las políticas de bloqueo con expiración automática (TTL). |
| **Network namespaces (Linux)** | Permiten crear las 3 redes del laboratorio (externa, interna, gestión) con aislamiento, sin emuladores pesados como GNS3. |
| **WSL2 / Ubuntu 26.04** | Entorno de ejecución del laboratorio (8 GB RAM del equipo). |
| **Índice compatible con Wazuh Indexer** | Base SQLite con API HTTP que reproduce el contrato de Wazuh (`/_search`, ingesta, búsqueda por rango temporal). Se usó porque el stack completo de Wazuh no cabe en la memoria. Migrar a Wazuh real = cambiar URL y credenciales. |
| **Python 3** | Implementación de los agentes (deterministas, con reglas y funciones de puntuación — no LLM, por reproducibilidad y explicabilidad). |
| **tcpdump / Snort offline** | Captura única por episodio y reprocesamiento con el mismo binario → comparación **pareada y determinista** entre ambos esquemas. |
| **Herramientas de ataque** | Nmap (reconocimiento), Hydra (fuerza bruta SSH/HTTP), curl (inyección SQL y tráfico benigno). |
| **LaTeX / IEEEtran** | El artículo mismo (formato conferencia IEEE). |

---

## 4. Flujos del sistema

### 4.1 Flujo de datos en vivo (los 6 pasos)

```
1. Snort 3 (IDS) inspecciona tráfico en el gateway → escribe alertas JSON
2. Recolector (tailer) lee el JSONL → normaliza y envía al índice
3. Conector consulta el índice (cada 5 s) → agente de correlación agrupa
   en ventana de 60 s → si hay patrón → agente de decisión calcula riesgo
4. Si R ≥ 0,6 → se genera PoliticaBloqueo (se registra en JSONL)
5. Aplicador valida la IP → la agrega al conjunto nftables del gateway
6. La regla forward descarta el tráfico de ese origen hasta que vence el TTL
```

### 4.2 Topología (3 segmentos)

- **Red externa (10.10.10.0/24):** atacante + cliente legítimo.
- **Red interna (10.10.20.0/24):** servidores HTTP y SSH objetivo.
- **Red de gestión (10.10.30.0/24):** host con índice + agentes.
- **Gateway:** namespace `gw` con un pie en cada red; concentra detección (Snort) y aplicación de políticas (nftables). Todo el tráfico externo→interno lo atraviesa.

### 4.3 Flujo de evaluación (offline, determinista)

```
topology.sh up → generate_dataset.sh (6 escenarios × 10 repeticiones)
→ run_episode.sh por episodio (captura tcpdump + ataque + Snort offline)
→ python3 -m src.ingest  (normaliza alertas crudas)
→ python3 -m src.evaluate (replay de ambos esquemas → métricas y figuras)
```

Ambos esquemas consumen **las mismas alertas**: la comparación es pareada por construcción, así la diferencia se atribuye solo a la lógica de decisión.

---

## 5. Archivos que genera el proyecto

### 5.1 Resultados de la evaluación (`lab/results/`)

| Archivo | Contenido |
|---|---|
| `episodios.csv` | Métricas por episodio y esquema (base de las tablas). |
| `resumen.json` | Métricas agregadas: P, R, F1, FPR, MTTC. |
| `sensibilidad.csv` / `sensibilidad.json` | Análisis de robustez al variar umbrales (sin recalibrar). |
| `tabla_resultados.tex` | Tabla de resultados lista para insertar en el artículo. |
| `live_demo.json` | Registro de la demostración en vivo (secuencia 200 → 000 → 200 al expirar el TTL). |
| `live_policies.jsonl` | Auditoría de políticas aplicadas: policy_id, riesgo, alertas origen, TTL, estado. |
| `fig3_metricas.png` / `fig4_mttc.png` | Figuras de métricas y MTTC que alimentan el artículo. |

### 5.2 Datos (`lab/data/`)

- `alerts/*.jsonl` — 60 archivos de alertas normalizadas (uno por episodio, versionados).
- `pcap/` — capturas de tráfico (no versionadas por tamaño, regenerables).
- `raw/` — alertas crudas de Snort.
- `live.db` — base SQLite del índice compatible.

### 5.3 Código fuente (`lab/src/`)

| Módulo | Función |
|---|---|
| `correlacion.py` | Agente de correlación: ventanas deslizantes, umbral por categoría, confianza. |
| `decision.py` | Agente de decisión: función de riesgo, umbral τ, generación de política y TTL. |
| `aplicador.py` | Aplica/revierte políticas en nftables, registro auditable en JSONL. |
| `indexer.py` | Índice SQLite con API compatible con Wazuh Indexer. |
| `conector.py` | Consulta periódica del índice y normalización a objetos Alerta. |
| `evaluate.py` / `replay.py` | Replay de ambos esquemas y cálculo de métricas. |
| `ingest.py` | Normalización de alertas crudas → JSONL. |
| `live_demo.py` | Demostración en vivo con bloqueo real y expiración observable. |
| `models.py`, `config.py`, `tailer.py` | Modelos de dominio, configuración y recolector del JSONL de Snort. |

### 5.4 Scripts (`lab/scripts/`)

- `topology.sh` — levanta/derriba namespaces, puentes y nftables (idempotente).
- `generate_dataset.sh`, `run_episode.sh`, `lib.sh` — campaña de 60 episodios.
- `attack_*.sh`, `benign_traffic.sh` — generadores de tráfico (Nmap, Hydra, curl).
- `setup.sh` — verifica e instala dependencias.
- `sensibilidad.py`, `figuras_extra.py`, `captura_png.py` — análisis y figuras auxiliares.

### 5.5 Configuración y documentación

- `lab/config/agents.yaml` — parámetros congelados (ventana 60 s, umbral 5, τ=0,6, TTL 600–3600 s).
- `lab/config/rules/local.rules`, `snort_lab.lua` — reglas y configuración de Snort.
- `lab/docs/INSTALACION.md`, `RESULTADOS.md` — instalación y explicación de tablas/figuras.
- `lab/README.md` — guía de puesta en marcha (comandos `topology.sh up`, `generate_dataset.sh`, `ingest`, `evaluate`, `live_demo`).

### 5.6 Artículo y figuras (`Articulo_IEEE_LaTeX/`)

- `main.tex` — fuente LaTeX del artículo (compila con pdfLaTeX + IEEEtran).
- Los 2 PDF de conclusiones y discusión.
- Figuras: `fig1_clases.png`, `fig_reglas.png`, `fig_claves.png`, `fig3_metricas.png`, `fig4_mttc.png`, `fig_mttc_dist.png`, capturas `cap_*.png`.

---

## 6. Resultados clave para citar en la exposición

- **Corpus:** 60 episodios, 3.562 alertas normalizadas; reconocimiento = 206 alertas/episodio (77,1 % del corpus es la regla de barrido TCP).
- **Clasificación:** propuesto → P=1,000, R=1,000, F1=1,000, FPR=0,000 (TP=40, TN=60). Reactivo → P=0,400, FPR=1,000 (bloquea al legítimo siempre).
- **Contención:** MTTC propuesto 3,35 s (media), 3,70 s (mediana), 5,34 s (máx) vs reactivo 0,20 s. La diferencia es el precio de exigir evidencia temporal.
- **Demostración en vivo:** `live_demo` muestra la secuencia HTTP 200 → 000 (bloqueo) → 200 (expiración del TTL) — buena prueba visual.
- **Reproducibilidad:** evaluación completa en 4,63 s / ~77 MB; `nft add element` ~7,2 ms; replay determinista.

---

## 7. Guion sugerido de la presentación (estructura)

1. **Motivación (1 min):** Snort genera ruido; la fatiga de alertas y los falsos positivos del bloqueo reactivo.
2. **Problema y aporte (1 min):** falta correlación temporal entre alerta y bloqueo → sistema de dos agentes.
3. **Arquitectura (2 min):** los 6 pasos del flujo + topología de 3 segmentos (mostrar Fig. 2 del artículo).
4. **Conceptos clave (2 min):** correlación por clave+ventana, función de riesgo, política con TTL en nftables.
5. **Metodología y evaluación (1 min):** CRISP-DM, 60 episodios pareados, métricas por episodio.
6. **Resultados (2 min):** Tabla VI (P=1,000 vs 0,400; FPR 0,000 vs 1,000) y el trade-off del MTTC (3,35 s vs 0,20 s). Mostrar Fig. 5 y 6.
7. **Demo / evidencia (1 min):** `live_demo.json` con la secuencia 200→000→200; auditar `live_policies.jsonl`.
8. **Limitaciones y trabajo futuro (1 min):** solo laboratorio, tráfico sintético, 5 reglas locales, agentes deterministas (LLM como trabajo futuro), IPv6/TLS no cubiertos.

### Frases útiles

- "No mejoramos el detector; mejoramos lo que se hace con sus alertas."
- "El esquema reactivo no es tonto: es estructuralmente incapaz de distinguir al atacante del legítimo cuando ambos generan la misma firma."
- "El costo de 3 segundos extra es el precio de exigir evidencia antes de bloquear — una decisión de diseño, no un defecto."
- "Todo bloqueo es temporal, reversible y auditable: cada política queda ligada a las alertas que la motivaron."

---

## 8. Posibles preguntas del tribunal y respuestas cortas

- **¿Por qué no un LLM como en otros trabajos?** → Los agentes son deterministas: la decisión debe ser reproducible, explicable y de latencia acotada; un modelo generativo introduciría variabilidad difícil de auditar en una acción que afecta disponibilidad. LLM queda como trabajo futuro (capa de explicación/ajuste de umbrales).
- **¿Por qué índice propio y no Wazuh real?** → El stack completo no cabe en los 3,8 GB de WSL2 junto con Snort. El índice reproduce el contrato de la API de Wazuh (`/_search`), así migrar solo exige cambiar URL y credenciales.
- **¿Qué pasa si el sistema falla?** → Degradación ordenada: sin recolector Snort sigue alertando; sin índice no se bloquea (modo observación); cada política se registra con resultado y error.
- **¿Por qué umbral 5 y ventana 60 s?** → Parámetros congelados antes de la campaña (Tabla IV), derivados del análisis exploratorio, no ajustados con datos de evaluación. El análisis de sensibilidad examina variantes sin recalibrar.
- **¿Es seguro el aplicador?** → Triple defensa: validación con `ipaddress`, doble chequeo de lista protegida, invocación nftables sin shell; política malformada nunca llega al comando.
