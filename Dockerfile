# syntax=docker/dockerfile:1
# CYBERDEFENSE SECURITY - SOC Simulation Platform: single-container image.
# Stage 1 builds the React frontend; stage 2 runs FastAPI, which also serves the built frontend
# from the same origin (so the session cookie stays SameSite=Strict and no CORS is needed).

FROM node:22-alpine AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
# Optional build secret "extra_ca": a CA bundle for builds behind a TLS-intercepting proxy. Unused otherwise.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production \
    SESSION_COOKIE_SECURE=true \
    DATABASE_URL=sqlite:////data/soc_platform.db \
    STATIC_DIR=/app/static \
    PORT=8000
WORKDIR /app
COPY backend/requirements.txt ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export PIP_CERT=/run/secrets/extra_ca; fi; \
    pip install -r requirements.txt
COPY backend/app ./app
COPY backend/alembic ./alembic
COPY backend/alembic.ini ./
COPY --from=frontend /build/dist ./static
COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
# Unprivileged runtime user; only the database directory is writable.
RUN useradd --system --uid 10001 --home-dir /app soc \
    && mkdir -p /data && chown soc:soc /data \
    && chmod 0755 /usr/local/bin/entrypoint.sh
USER soc
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os,urllib.request;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/api/health',timeout=4)"
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
