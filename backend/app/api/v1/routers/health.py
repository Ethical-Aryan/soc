"""Health endpoint performing real database, ML model, storage, and optional AI checks."""

import os
import shutil
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import check_database_connection, get_db
from app.engine.ml.baseline_trainer import MODEL_VERSION
from app.schemas.api_schemas import HealthResponse
from app.services.ai_assistant.provider import is_ai_provider_configured

router = APIRouter(tags=["Health"])


def _check_storage_dir(path_str: str) -> tuple[bool, int | None]:
    try:
        path = Path(path_str)
        path.mkdir(parents=True, exist_ok=True)
        writable = os.access(path, os.W_OK)
        free_bytes = shutil.disk_usage(path).free
        return writable, free_bytes
    except OSError:
        return False, None


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service, database, ML model, storage & optional AI health check",
    responses={503: {"model": HealthResponse, "description": "Core dependency unavailable"}},
)
def health_check(
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    """Execute SELECT 1 against DB and verify writable vault storage; optional AI never degrades core health."""
    db_ok = check_database_connection(db)
    ev_ok, ev_free = _check_storage_dir(settings.evidence_storage_dir)
    rep_ok, rep_free = _check_storage_dir(settings.reports_storage_dir)
    model_path = Path(settings.ml_model_dir) / f"{MODEL_VERSION}.joblib"
    ml_ready = model_path.is_file()
    ai_configured = is_ai_provider_configured(settings)

    core_healthy = db_ok and ev_ok and rep_ok
    if not core_healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return HealthResponse(
        status="ok" if core_healthy else "degraded",
        service=settings.app_name,
        version="0.1.0",
        database="connected" if db_ok else "unavailable",
        timestamp=datetime.now(UTC),
        components={
            "database": "connected" if db_ok else "unavailable",
            "ml_model": {"version": MODEL_VERSION, "status": "ready" if ml_ready else "on_demand"},
            "evidence_storage": {"writable": ev_ok, "free_bytes": ev_free},
            "reports_storage": {"writable": rep_ok, "free_bytes": rep_free},
            "ai_provider": {
                "provider": settings.ai_provider,
                "status": "configured" if ai_configured else "offline_fallback",
            },
        },
    )
