#!/bin/sh
# Start-up: migrate the schema, run the idempotent production bootstrap, then serve.
set -eu
cd /app
alembic upgrade head
python -m app.manage bootstrap
# TLS is terminated by the platform's reverse proxy. Uvicorn's --proxy-headers is deliberately off:
# with an untrusted chain it would take the client-forgeable left end of X-Forwarded-For. The app
# reads the client IP itself from the right end (TRUSTED_PROXY_HOPS). One worker: the rate limiter
# lives in process memory.
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --no-server-header --workers 1
