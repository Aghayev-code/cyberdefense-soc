import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import (
    alerts,
    auth,
    cases,
    dashboard,
    events,
    ingestion,
    investigations,
    onboarding,
    profile,
    reports,
    rules,
    shifts,
    system,
    training,
)
from app.core.config import get_settings
from app.core.logging import configure_logging

logger = logging.getLogger("soc.api")

CLIENT_HEADER = "x-soc-client"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        logger.info("Starting %s (env=%s)", settings.app_name, settings.app_env)
        yield

    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/api/docs",
        openapi_url=None if settings.is_production else "/api/openapi.json",
        redoc_url=None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-SOC-Client"],
    )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        request_id = uuid.uuid4().hex[:12]
        start = time.perf_counter()
        # CSRF defence: state-changing API calls must carry a custom header. Browsers
        # cannot add it cross-origin without a CORS preflight, which only allows our
        # configured origins. Combined with SameSite=Strict session cookies.
        if (
            request.method in UNSAFE_METHODS
            and request.url.path.startswith("/api/")
            and request.headers.get(CLIENT_HEADER) != "web"
        ):
            response = JSONResponse(
                status_code=403,
                content={"detail": {"code": "csrf_check_failed", "message": "Missing client header."}},
            )
        else:
            response = await call_next(request)
        elapsed = (time.perf_counter() - start) * 1000
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        logger.info(
            "%s %s -> %s (%.1f ms) rid=%s", request.method, request.url.path, response.status_code, elapsed, request_id
        )
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500, content={"detail": {"code": "internal_error", "message": "Internal server error."}}
        )

    for router in (system.router, auth.router, profile.router, onboarding.router, ingestion.router, events.router, dashboard.router,
                   rules.router, alerts.router, investigations.router, cases.router, reports.router, shifts.router,
                   training.router):
        app.include_router(router, prefix="/api")
    return app


app = create_app()
