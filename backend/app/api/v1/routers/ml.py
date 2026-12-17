"""FastAPI routes for Isolation Forest behavioural ML anomaly detection."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.db.session import get_db
from app.models.entities import User
from app.models.enums import UserRole
from app.schemas.detection_schemas import (
    DetectionSummaryRead,
    MlModelInfoResponse,
    RunMlAnomalyRequest,
    RunMlAnomalyResponse,
)
from app.services.detection_service import get_ml_model_info, run_ml_anomaly_analysis

router = APIRouter(prefix="/ml", tags=["ML Anomaly Detection"])


@router.get(
    "/model-info",
    response_model=MlModelInfoResponse,
    summary="Return active Isolation Forest model metadata and behavioural features",
)
def ml_model_info(_current_user: User = Depends(get_current_user)) -> MlModelInfoResponse:
    return MlModelInfoResponse(**get_ml_model_info())


@router.post(
    "/anomalies/run",
    response_model=RunMlAnomalyResponse,
    summary="Run Isolation Forest behavioural anomaly detection over workspace events",
)
def run_ml_anomalies(
    payload: RunMlAnomalyRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> RunMlAnomalyResponse:
    scanned, windows, created_cnt, skipped, model_ver, anomalies = run_ml_anomaly_analysis(
        db,
        actor=current_user,
        request_id=getattr(request.state, "request_id", "unknown"),
        log_file_id=payload.log_file_id,
        window_seconds=payload.window_seconds,
        anomaly_threshold=payload.anomaly_threshold,
        ip_address=request.client.host if request.client else None,
    )
    return RunMlAnomalyResponse(
        events_scanned=scanned,
        windows_evaluated=windows,
        new_anomalies=created_cnt,
        skipped_duplicates=skipped,
        model_version=model_ver,
        anomalies=[DetectionSummaryRead.model_validate(a) for a in anomalies],
    )
