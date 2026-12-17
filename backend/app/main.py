"""FastAPI application factory for VAULTGUARD."""

from contextlib import asynccontextmanager
import time

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.routers import (
    admin_vault,
    assistant,
    auth,
    detections,
    forensics,
    graph,
    health,
    logs,
    ml,
    reconstruction,
    reports,
)
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.middleware import RequestContextMiddleware
from app.core.rate_limit import RateLimitMiddleware
from app.db.session import get_session_factory
from app.services.auth_service import bootstrap_initial_admin


def _init_error_monitoring(dsn: str, env: str, traces_rate: float, logger) -> None:
    """Initialize optional Sentry error monitoring if configured and installed."""
    if not dsn.strip():
        return
    try:
        import sentry_sdk  # type: ignore[import-untyped]

        sentry_sdk.init(
            dsn=dsn.strip(),
            environment=env,
            traces_sample_rate=traces_rate,
            send_default_pii=False,
        )
        logger.info("sentry_initialized", env=env)
    except Exception:
        logger.warning("sentry_unavailable", detail="Install sentry-sdk to enable Sentry reporting.")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    logger = get_logger("vaultguard.app")
    _init_error_monitoring(
        settings.sentry_dsn, settings.app_env, settings.sentry_traces_sample_rate, logger
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        boot_start = time.perf_counter()
        if settings.bootstrap_admin_email and settings.bootstrap_admin_password:
            try:
                with get_session_factory()() as db:
                    bootstrap_initial_admin(db, settings)
            except Exception as exc:
                logger.warning("bootstrap_admin_skipped", reason=type(exc).__name__)
        boot_ms = round((time.perf_counter() - boot_start) * 1000.0, 2)
        logger.info("vaultguard_starting", env=settings.app_env, startup_ms=boot_ms)
        yield
        logger.info("vaultguard_stopped")

    docs_url = "/docs" if settings.enable_api_docs else None
    redoc_url = "/redoc" if settings.enable_api_docs else None
    openapi_url = "/openapi.json" if settings.enable_api_docs else None

    app = FastAPI(
        title="VAULTGUARD API",
        description=(
            "Intelligent Digital Forensics & Cyber Threat Reconstruction Platform. "
            "All detection and dashboard outputs are derived strictly from ingested "
            "log evidence persisted in PostgreSQL."
        ),
        version="0.1.0",
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )

    app.add_middleware(RateLimitMiddleware, settings=settings)
    app.add_middleware(RequestContextMiddleware, settings=settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    register_exception_handlers(app)

    prefix = settings.api_prefix.rstrip("/")
    app.include_router(health.router, prefix=prefix)
    app.include_router(auth.router, prefix=prefix)
    app.include_router(logs.router, prefix=prefix)
    app.include_router(detections.router, prefix=prefix)
    app.include_router(reconstruction.router, prefix=prefix)
    app.include_router(graph.router, prefix=prefix)
    app.include_router(assistant.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)
    app.include_router(forensics.router, prefix=prefix)
    app.include_router(admin_vault.router, prefix=prefix)
    app.include_router(ml.router, prefix=prefix)

    return app


app = create_app()
