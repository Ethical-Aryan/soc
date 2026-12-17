"""Structured CSV/JSON log ingestion, registry, and parsing error routes."""

from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.entities import User
from app.models.enums import LogCategory, LogFileStatus, SourceType, UserRole
from app.schemas.api_schemas import (
    IngestionErrorRead,
    LogFileRead,
    LogUploadResponse,
    PaginatedResponse,
)
from app.services.forensic_service import (
    get_log_file_by_id,
    list_ingestion_errors,
    list_log_files,
    paginate_meta,
)
from app.services.log_service import ingest_log_file

router = APIRouter(prefix="/logs", tags=["Logs"])


@router.post(
    "/upload",
    response_model=LogUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Stream, validate, hash, parse, normalize & store a CSV/JSON security log",
)
async def upload_log(
    request: Request,
    file: UploadFile = File(
        ...,
        description="CSV, JSON, JSONL, or NDJSON security log file.",
    ),
    log_category: LogCategory = Form(
        default=LogCategory.AUTO,
        description="Log category hint or 'auto' for signature detection.",
    ),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(
        require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR, UserRole.ANALYST)
    ),
) -> LogUploadResponse:
    log_file, error_samples = await ingest_log_file(
        db,
        upload=file,
        log_category=log_category.value,
        actor=current_user,
        settings=settings,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
    return LogUploadResponse(
        log_file=LogFileRead.model_validate(log_file),
        total_records=log_file.total_records,
        valid_records=log_file.valid_records,
        invalid_records=log_file.invalid_records,
        duplicate_records=log_file.duplicate_records,
        csv_injection_warnings=log_file.csv_injection_warnings,
        parsing_errors=[IngestionErrorRead.model_validate(e) for e in error_samples],
    )


@router.get(
    "",
    response_model=PaginatedResponse[LogFileRead],
    summary="List uploaded log evidence files (paginated & filterable)",
)
def get_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    source_type: SourceType | None = Query(default=None),
    log_status: LogFileStatus | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse[LogFileRead]:
    items, total = list_log_files(
        db,
        workspace_id=current_user.workspace_id,
        page=page,
        page_size=page_size,
        source_type=source_type.value if source_type else None,
        status=log_status.value if log_status else None,
        search=search,
    )
    return PaginatedResponse(
        items=[LogFileRead.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )


@router.get(
    "/{log_file_id}",
    response_model=LogFileRead,
    summary="Get ingestion metadata & record counts for a specific log file",
)
def get_log_detail(
    log_file_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> LogFileRead:
    return LogFileRead.model_validate(
        get_log_file_by_id(db, log_file_id, workspace_id=current_user.workspace_id)
    )


@router.get(
    "/{log_file_id}/errors",
    response_model=PaginatedResponse[IngestionErrorRead],
    summary="List preserved invalid/malformed records from a log file",
)
def get_log_errors(
    log_file_id: UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse[IngestionErrorRead]:
    items, total = list_ingestion_errors(
        db,
        log_file_id=log_file_id,
        workspace_id=current_user.workspace_id,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=[IngestionErrorRead.model_validate(e) for e in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )
