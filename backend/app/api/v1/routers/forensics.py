"""Dashboard, security events, incidents, and investigation report endpoints."""

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.db.session import get_db
from app.models.entities import User
from app.models.enums import (
    EventOutcome,
    IncidentStatus,
    Severity,
    SourceType,
    UserRole,
)
from app.schemas.api_schemas import (
    CreateIncidentNoteRequest,
    DashboardStatsResponse,
    IncidentDetailRead,
    IncidentNoteRead,
    IncidentSummaryRead,
    PaginatedResponse,
    SecurityEventRead,
    UpdateIncidentStatusRequest,
)
from app.services.forensic_service import (
    add_incident_note,
    get_dashboard_stats,
    get_incident_detail,
    list_incidents,
    list_security_events,
    paginate_meta,
    update_incident_status,
)

router = APIRouter()


@router.get(
    "/dashboard/stats",
    response_model=DashboardStatsResponse,
    tags=["Dashboard"],
    summary="Live SOC dashboard statistics from database aggregations",
)
def dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DashboardStatsResponse:
    return get_dashboard_stats(db, workspace_id=current_user.workspace_id)


@router.get(
    "/events",
    response_model=PaginatedResponse[SecurityEventRead],
    tags=["Events"],
    summary="Query normalized security events with filters and pagination",
)
def get_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    log_file_id: UUID | None = Query(default=None),
    source_type: SourceType | None = Query(default=None),
    event_type: str | None = Query(default=None, max_length=48),
    severity: Severity | None = Query(default=None),
    src_ip: str | None = Query(default=None, max_length=45),
    dst_ip: str | None = Query(default=None, max_length=45),
    username: str | None = Query(default=None, max_length=128),
    host: str | None = Query(default=None, max_length=255),
    event_status: str | None = Query(default=None, alias="status", max_length=16),
    outcome: EventOutcome | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse[SecurityEventRead]:
    items, total = list_security_events(
        db,
        workspace_id=current_user.workspace_id,
        page=page,
        page_size=page_size,
        log_file_id=log_file_id,
        source_type=source_type.value if source_type else None,
        event_type=event_type,
        severity=severity.value if severity else None,
        src_ip=src_ip,
        dst_ip=dst_ip,
        username=username,
        host=host,
        status=event_status,
        outcome=outcome.value if outcome else None,
        date_from=date_from,
        date_to=date_to,
        search=search,
    )
    return PaginatedResponse(
        items=[SecurityEventRead.from_orm_event(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )


@router.get(
    "/incidents",
    response_model=PaginatedResponse[IncidentSummaryRead],
    tags=["Incidents"],
    summary="List correlated security incidents",
)
def get_incidents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: Severity | None = Query(default=None),
    incident_status: IncidentStatus | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None, max_length=128),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse[IncidentSummaryRead]:
    items, total = list_incidents(
        db,
        workspace_id=current_user.workspace_id,
        page=page,
        page_size=page_size,
        severity=severity.value if severity else None,
        status=incident_status.value if incident_status else None,
        search=search,
        date_from=date_from,
        date_to=date_to,
    )
    return PaginatedResponse(
        items=[IncidentSummaryRead.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentDetailRead,
    tags=["Incidents"],
    summary="Get full incident detail with linked events and evidence records",
)
def get_incident_by_id(
    incident_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentDetailRead:
    return get_incident_detail(db, incident_id, workspace_id=current_user.workspace_id)


@router.patch(
    "/incidents/{incident_id}/status",
    response_model=IncidentDetailRead,
    tags=["Incidents"],
    summary="Update incident status",
)
def patch_incident_status(
    incident_id: UUID,
    payload: UpdateIncidentStatusRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> IncidentDetailRead:
    return update_incident_status(
        db,
        incident_id=incident_id,
        status=payload.status,
        actor=current_user,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/incidents/{incident_id}/notes",
    response_model=IncidentNoteRead,
    status_code=status.HTTP_201_CREATED,
    tags=["Incidents"],
    summary="Append analyst investigation note to incident",
)
def create_incident_note(
    incident_id: UUID,
    payload: CreateIncidentNoteRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> IncidentNoteRead:
    return add_incident_note(
        db,
        incident_id=incident_id,
        payload=payload,
        actor=current_user,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
