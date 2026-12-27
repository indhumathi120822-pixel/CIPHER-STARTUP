# Stage 1: Build the React / Vite SPA
FROM node:20-slim AS builder
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Hardened non-root Python runtime
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MOX_HOST=0.0.0.0 \
    MOX_PORT=8000 \
    MOX_DATA=/app/runtime-data \
    MOX_DB=/app/runtime-data/mox.db

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt \
    && groupadd --system mox \
    && useradd --system --gid mox --home-dir /app --shell /usr/sbin/nologin mox \
    && mkdir -p /app/runtime-data \
    && chown -R mox:mox /app/runtime-data

COPY --chown=mox:mox mox/ ./mox/
COPY --chown=mox:mox data/rules.json data/nist_status.json ./data/
COPY --chown=mox:mox --from=builder /app/web/dist ./web/dist

USER mox

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; p = os.environ.get('MOX_PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{p}/api/health', timeout=3)"

CMD ["sh", "-c", "exec uvicorn mox.api:create_app --factory --host \"${MOX_HOST:-0.0.0.0}\" --port \"${MOX_PORT:-8000}\" --no-server-header"]