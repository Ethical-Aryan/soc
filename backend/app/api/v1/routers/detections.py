"""FastAPI routes for the VAULTGUARD Threat Detection Engine."""

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.db.session import get_db
from app.models.entities import User
from app.models.enums import DetectionStatus, Severity, UserRole
from app.schemas.api_schemas import PaginatedResponse
from app.schemas.detection_schemas import (
    DetectionDetailRead,
    DetectionRuleInfo,
    DetectionSummaryRead,
    RunDetectionRequest,
    RunDetectionResponse,
    UpdateDetectionStatusRequest,
)
from app.services.detection_service import (
    get_detection_detail,
    list_detection_rule_infos,
    list_detections,
    run_detection_analysis,
    update_detection_status,
)
from app.services.forensic_service import paginate_meta

router = APIRouter(prefix="/detections", tags=["Threat Detection"])


@router.get(
    "/rules",
    response_model=list[DetectionRuleInfo],
    summary="List all active modular detection rule definitions",
)
def get_rules(_current_user: User = Depends(get_current_user)) -> list[DetectionRuleInfo]:
    return list_detection_rule_infos()


@router.post(
    "/run",
    response_model=RunDetectionResponse,
    summary="Execute explainable detection rules over stored normalized events",
)
def trigger_detection_run(
    payload: RunDetectionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> RunDetectionResponse:
    scanned, created_cnt, skipped, created = run_detection_analysis(
        db,
        payload=payload,
        actor=current_user,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
    return RunDetectionResponse(
        events_scanned=scanned,
        new_detections=created_cnt,
        skipped_duplicates=skipped,
        detections=[DetectionSummaryRead.model_validate(d) for d in created],
    )


@router.get(
    "",
    response_model=PaginatedResponse[DetectionSummaryRead],
    summary="List persisted detection alerts with severity/confidence/status filters",
)
def get_detections(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: Severity | None = Query(default=None),
    detection_status: DetectionStatus | None = Query(default=None, alias="status"),
    rule_code: str | None = Query(default=None, max_length=48),
    detection_source: str | None = Query(default=None, max_length=32),
    min_confidence: float | None = Query(default=None, ge=0.0, le=1.0),
    min_risk_score: float | None = Query(default=None, ge=0.0, le=100.0),
    search: str | None = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse[DetectionSummaryRead]:
    items, total = list_detections(
        db,
        workspace_id=current_user.workspace_id,
        page=page,
        page_size=page_size,
        severity=severity.value if severity else None,
        status=detection_status.value if detection_status else None,
        rule_code=rule_code,
        detection_source=detection_source,
        min_confidence=min_confidence,
        min_risk_score=min_risk_score,
        search=search,
    )
    return PaginatedResponse(
        items=[DetectionSummaryRead.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )


@router.get(
    "/{detection_id}",
    response_model=DetectionDetailRead,
    summary="Get full alert explanation, evidence events, and analyst decision history",
)
def get_detection(
    detection_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DetectionDetailRead:
    return get_detection_detail(db, detection_id, workspace_id=current_user.workspace_id)


@router.patch(
    "/{detection_id}/status",
    response_model=DetectionDetailRead,
    summary="Update alert triage status (benign, false_positive, under_investigation, confirmed)",
)
def triage_detection(
    detection_id: str,
    payload: UpdateDetectionStatusRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> DetectionDetailRead:
    return update_detection_status(
        db,
        identifier=detection_id,
        payload=payload,
        actor=current_user,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
