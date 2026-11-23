# Resultados: definiciones y artefactos

## Episodios

Cada episodio dura alrededor de 21 s, salvo el escenario de ruido
distribuido, que dura unos 7 s porque encadena seis solicitudes separadas por
un segundo. En todos los escenarios de ataque se
ejecuta, en paralelo, tráfico legítimo del cliente `10.10.10.30` con dos
solicitudes HTTP separadas. Los escenarios son:

| Escenario | Etiqueta | Tráfico ofensivo | Tráfico legítimo |
|---|---|---|---|
| `recon` | attack | `nmap -sS -p 1-200` | 2 solicitudes |
| `ssh_brute` | attack | Hydra SSH, 20 contraseñas | 2 solicitudes |
| `http_brute` | attack | Hydra HTTP POST, 20 contraseñas | 2 solicitudes |
| `sqli` | attack | 5 solicitudes con `UNION SELECT` | 2 solicitudes |
| `benign` | benign | ninguna | 2 solicitudes |
| `noise` | noise | ninguna | 6 orígenes, 1 solicitud cada uno |

## Métricas

- **TP**: episodio de ataque en el que el atacante quedó bloqueado.
- **FP**: episodio en el que se bloqueó al menos una dirección legítima.
- **FN**: episodio de ataque en el que el atacante no quedó bloqueado.
- **TN**: episodio sin ataque en el que no se bloqueó ninguna dirección legítima.
- **Precisión** = TP / (TP + FP).
- **Sensibilidad** = TP / (TP + FN).
- **F1** = 2TP / (2TP + FP + FN).
- **FPR** = FP / (FP + TN).
- **Tasa de resolución correcta**: proporción de episodios resueltos sin efectos
  colaterales; en un ataque exige bloquear al atacante y no al cliente.
- **MTTC**: tiempo entre la primera alerta del atacante y la aplicación de la
  política que lo bloquea.

El esquema reactivo bloquea con la primera alerta de prioridad menor o igual a
3 y mantiene el bloqueo 600 s. El esquema propuesto correlaciona en ventanas de
60 s, calcula el riesgo con los pesos de la Tabla IV y aplica un TTL entre 600 y
3600 s.

## Artefactos

| Archivo | Contenido |
|---|---|
| `results/episodios.csv` | una fila por episodio y esquema |
| `results/resumen.json` | agregados globales y por escenario |
| `results/tabla_resultados.tex` | tablas listas para el artículo |
| `results/fig3_metricas.png` | comparación de precisión, sensibilidad, F1 y FPR |
| `results/fig4_mttc.png` | comparación de MTTC |
| `results/live_demo.json` | línea de tiempo de la demostración en vivo |
| `results/live_policies.jsonl` | políticas aplicadas en nftables |

## Reproducibilidad

```bash
sudo bash scripts/topology.sh up
sudo bash scripts/generate_dataset.sh 10
python3 -m src.ingest
python3 -m src.evaluate
sudo python3 -m src.live_demo --escenario ssh_brute --ttl 25
```

Para que la expiración sea observable, la demostración usa un TTL abreviado de
25 s; en la evaluación el valor calculado por riesgo se mantiene entre 600 y
3600 s. Las capturas y alertas crudas quedan en `data/` y no se versionan.

El conteo de alertas y la confianza de la demostración dependen del ciclo de
consulta y pueden variar ligeramente entre ejecuciones; los valores del artículo
son los de `results/live_demo.json`. La comprobación reproducible es la secuencia
HTTP 200 → 000 → 200 y la reversión al vencer el TTL.
