import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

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
    tracks,
    users,
)
from app.core.config import get_settings
from app.core.logging import configure_logging

logger = logging.getLogger("soc.api")

CLIENT_HEADER = "x-soc-client"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# JSON API bodies are small; the log upload route sets its own, larger limit.
DEFAULT_MAX_BODY_BYTES = 1024 * 1024
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
# Same policy as the <meta> tag in the production build, plus frame-ancestors (header-only).
PAGE_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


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
        max_body_size=DEFAULT_MAX_BODY_BYTES,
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
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if settings.session_cookie_secure:
            # Only meaningful (and only safe to send) when the site is served over HTTPS.
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/docs"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Content-Security-Policy"] = API_CSP
        elif not request.url.path.startswith("/api/"):
            response.headers["Content-Security-Policy"] = PAGE_CSP
        logger.info(
            "%s %s -> %s (%.1f ms) rid=%s", request.method, request.url.path, response.status_code, elapsed, request_id
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Report where and why validation failed, but never echo the submitted value back
        # (it may be a password or other sensitive input).
        errors = [{"loc": list(e.get("loc", ())), "type": e.get("type"), "msg": e.get("msg")} for e in exc.errors()[:20]]
        return JSONResponse(status_code=422, content={"detail": errors})

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500, content={"detail": {"code": "internal_error", "message": "Internal server error."}}
        )

    for router in (system.router, auth.router, profile.router, onboarding.router, ingestion.router, events.router, dashboard.router,
                   rules.router, alerts.router, investigations.router, cases.router, reports.router, shifts.router,
                   training.router, tracks.router, users.router):
        app.include_router(router, prefix="/api")
    if settings.static_dir:
        _serve_frontend(app, Path(settings.static_dir))
    return app


def _serve_frontend(app: FastAPI, root: Path) -> None:
    """Serve the built single-page app from the API's origin (one container, no CORS)."""
    root = root.resolve()
    index = root / "index.html"
    if not index.is_file():
        raise RuntimeError(f"STATIC_DIR={root} does not contain index.html; build the frontend first.")

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/") or path == "api":
            return JSONResponse(status_code=404, content={"detail": {"code": "not_found", "message": "Not found."}})
        candidate = (root / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(root):
            # Hashed build assets never change; everything else is revalidated.
            cache = "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"
            return FileResponse(candidate, headers={"Cache-Control": cache})
        return FileResponse(index, headers={"Cache-Control": "no-cache"})


app = create_app()
