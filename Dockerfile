FROM python:3.8-slim-bookworm AS production

# several pinned deps have no cp38 wheel and compile from source
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

# glibc gives each thread its own arena sized by host cpus, and arenas never return rss
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MALLOC_ARENA_MAX=2

WORKDIR /app

COPY stac_fastapi /app/stac_fastapi
COPY stac-fastapi-sqlalchemy /app/stac-fastapi-sqlalchemy

# one pip invocation so the resolver cannot swap pypi stac-fastapi.* dists in over these
RUN pip install --no-cache-dir \
    gunicorn==23.0.0 \
    -e ./stac_fastapi/types \
    -e ./stac_fastapi/api[oidc] \
    -e ./stac_fastapi/extensions \
    -e ./stac-fastapi-sqlalchemy[server]

COPY gunicorn.conf.py /app/gunicorn.conf.py

EXPOSE 8081

# gunicorn recycles workers; the pinned uvicorn 0.19 never restarts one that exits
CMD ["gunicorn", "stac_fastapi.sqlalchemy.app:app", "--config", "/app/gunicorn.conf.py"]
