"""FastAPI routes for deterministic Attack Reconstruction & Timeline queries."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.db.session import get_db
from app.models.entities import User
from app.models.enums import Severity, UserRole
from app.schemas.reconstruction_schemas import (
    CorrelationEdgeRead,
    IncidentTimelineResponse,
    RunReconstructionRequest,
    RunReconstructionResponse,
)
from app.services.reconstruction_service import (
    get_incident_correlations,
    get_incident_timeline,
    run_attack_reconstruction,
)

router = APIRouter(tags=["Attack Reconstruction"])


@router.post(
    "/reconstruction/run",
    response_model=RunReconstructionResponse,
    summary="Correlate stored events & active detections into reconstructed attack sequences",
)
def trigger_reconstruction(
    payload: RunReconstructionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> RunReconstructionResponse:
    scanned, dets_used, created, skipped, incidents = run_attack_reconstruction(
        db,
        payload=payload,
        actor=current_user,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
    return RunReconstructionResponse(
        events_evaluated=scanned,
        active_detections_used=dets_used,
        new_incidents=created,
        skipped_duplicates=skipped,
        incidents=incidents,
    )


@router.get(
    "/incidents/{incident_id}/timeline",
    response_model=IncidentTimelineResponse,
    summary="Get chronological evidence-backed timeline with filters and correlations",
)
def incident_timeline(
    incident_id: UUID,
    event_type: str | None = Query(default=None, max_length=48),
    severity: Severity | None = Query(default=None),
    classification: str | None = Query(
        default=None,
        description="confirmed_observation | suspicious_indicator | analyst_hypothesis",
    ),
    stage: str | None = Query(default=None, max_length=48),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentTimelineResponse:
    return get_incident_timeline(
        db,
        incident_id,
        workspace_id=current_user.workspace_id,
        event_type=event_type,
        severity=severity.value if severity else None,
        classification=classification,
        stage=stage,
    )


@router.get(
    "/incidents/{incident_id}/correlations",
    response_model=list[CorrelationEdgeRead],
    summary="List persisted deterministic correlation edges for an incident",
)
def incident_correlations(
    incident_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[CorrelationEdgeRead]:
    return get_incident_correlations(db, incident_id, workspace_id=current_user.workspace_id)
