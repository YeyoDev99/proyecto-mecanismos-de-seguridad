# Imagen única para los servicios Python del laboratorio (indexer, agentes, api).
# Contexto de build: raíz del repositorio.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN pip install --no-cache-dir pyyaml==6.0.2

COPY lab/src /app/src
COPY lab/config /app/config
COPY lab/data/alerts /app/data/alerts
COPY lab/data/meta /app/data/meta
COPY lab/results /app/results

# El directorio lab/ se monta como /app/lab en algunos servicios;
# los datos también quedan accesibles en /app/data y /app/results.
EXPOSE 8000 9200

CMD ["python", "-m", "src.api", "--puerto", "8000", "--lab", "/app", "--feed", "/feed"]
