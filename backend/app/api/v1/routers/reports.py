"""Forensic investigation report generation, PDF download, and finalization routes."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.entities import User
from app.models.enums import EvidenceAction, ReportFormat, ReportStatus, UserRole
from app.schemas.api_schemas import CreateReportRequest, PaginatedResponse, ReportRead
from app.services.audit_service import write_audit_log, write_evidence_record
from app.services.forensic_service import list_reports, paginate_meta
from app.services.report_service import (
    finalize_forensic_report,
    generate_forensic_report,
    get_report_or_404,
    read_report_pdf_bytes,
)

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get(
    "",
    response_model=PaginatedResponse[ReportRead],
    summary="List forensic investigation reports",
)
def get_reports(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    incident_id: UUID | None = Query(default=None),
    report_status: ReportStatus | None = Query(default=None, alias="status"),
    report_format: ReportFormat | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse[ReportRead]:
    items, total = list_reports(
        db,
        workspace_id=current_user.workspace_id,
        page=page,
        page_size=page_size,
        incident_id=incident_id,
        status=report_status.value if report_status else None,
        report_format=report_format.value if report_format else None,
    )
    return PaginatedResponse(
        items=[ReportRead.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )


@router.post(
    "",
    response_model=ReportRead,
    status_code=status.HTTP_201_CREATED,
    summary="Generate an evidence-backed forensic report & downloadable PDF artifact",
)
@router.post(
    "/generate",
    response_model=ReportRead,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a 12-section downloadable PDF forensic investigation report",
)
def create_report(
    payload: CreateReportRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> ReportRead:
    report = generate_forensic_report(
        db,
        payload=payload,
        actor=current_user,
        settings=settings,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
    return ReportRead.model_validate(report)


@router.get(
    "/{report_id}",
    response_model=ReportRead,
    summary="Retrieve report metadata and snapshot (logs evidence access)",
)
def get_report_detail(
    report_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportRead:
    report = get_report_or_404(db, report_id, workspace_id=current_user.workspace_id)
    write_evidence_record(
        db,
        action=EvidenceAction.VIEWED,
        integrity_hash=report.sha256_hash,
        workspace_id=current_user.workspace_id,
        incident_id=report.incident_id,
        actor_id=current_user.id,
        ip_address=request.client.host if request.client else None,
        details={"report_code": report.report_code},
    )
    write_audit_log(
        db,
        action="REPORT_VIEWED",
        resource_type="investigation_report",
        resource_id=report.report_code,
        actor_id=current_user.id,
        workspace_id=current_user.workspace_id,
        request_id=getattr(request.state, "request_id", "unknown"),
        method="GET",
        path=f"/api/reports/{report_id}",
        status_code=200,
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return ReportRead.model_validate(report)


@router.get(
    "/{report_id}/download",
    summary="Download the generated forensic investigation PDF report",
    responses={200: {"content": {"application/pdf": {}}}},
)
def download_report_pdf(
    report_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(get_current_user),
) -> Response:
    report, pdf_bytes = read_report_pdf_bytes(
        db,
        report_id=report_id,
        actor=current_user,
        settings=settings,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{report.report_code}.pdf"',
            "X-Report-SHA256": report.sha256_hash,
        },
    )


@router.post(
    "/{report_id}/finalize",
    response_model=ReportRead,
    summary="Lock and finalize a draft forensic report (Lead Investigator / Admin only)",
)
def finalize_report(
    report_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR)),
) -> ReportRead:
    report = finalize_forensic_report(
        db,
        report_id=report_id,
        actor=current_user,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
    return ReportRead.model_validate(report)
