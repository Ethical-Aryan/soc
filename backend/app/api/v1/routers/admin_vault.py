"""Admin user management, workspace-scoped audit trail, and evidence vault routes."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_roles
from app.core.config import Settings, get_settings
from app.core.exceptions import BadRequestError, ConflictError, NotFoundError
from app.core.security import hash_password
from app.db.session import get_db
from app.models.entities import User
from app.models.enums import UserRole
from app.schemas.api_schemas import (
    AdminCreateUserRequest,
    AdminUpdateUserRequest,
    AuditLogRead,
    EvidenceRecordRead,
    PaginatedResponse,
    UserRead,
    VaultOverviewResponse,
)
from app.services.audit_service import write_audit_log
from app.services.forensic_service import (
    get_vault_overview,
    list_audit_logs,
    list_evidence_records,
    paginate_meta,
)

router = APIRouter(tags=["Admin & Vault"])


@router.get(
    "/vault/overview",
    response_model=VaultOverviewResponse,
    summary="Real infrastructure zones & evidence file SHA-256 verification status",
)
def vault_overview(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(get_current_user),
) -> VaultOverviewResponse:
    return get_vault_overview(
        db,
        workspace_id=current_user.workspace_id,
        evidence_dir=settings.evidence_storage_dir,
    )


@router.get(
    "/vault/custody",
    response_model=PaginatedResponse[EvidenceRecordRead],
    summary="List workspace-scoped chain-of-custody evidence records",
)
def vault_custody(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedResponse[EvidenceRecordRead]:
    items, total = list_evidence_records(
        db, workspace_id=current_user.workspace_id, page=page, page_size=page_size
    )
    return PaginatedResponse(
        items=[EvidenceRecordRead.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )


@router.get(
    "/audit",
    response_model=PaginatedResponse[AuditLogRead],
    summary="List workspace security audit trail (Admin / Lead Investigator)",
)
def audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    outcome: str | None = Query(default=None, max_length=16),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.LEAD_INVESTIGATOR)),
) -> PaginatedResponse[AuditLogRead]:
    items, total = list_audit_logs(
        db,
        workspace_id=current_user.workspace_id,
        outcome=outcome,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=[AuditLogRead.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=paginate_meta(total, page, page_size),
    )


@router.get(
    "/admin/users",
    response_model=list[UserRead],
    summary="List operator accounts in the admin's workspace",
)
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN)),
) -> list[UserRead]:
    users = list(
        db.scalars(
            select(User)
            .where(User.workspace_id == current_user.workspace_id)
            .order_by(User.created_at.asc())
        ).all()
    )
    return [UserRead.model_validate(u) for u in users]


@router.post(
    "/admin/users",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Provision a new operator account (Admin only)",
)
def create_user_admin(
    payload: AdminCreateUserRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserRead:
    email_norm = payload.email.lower().strip()
    username_norm = payload.username.strip()
    existing = db.scalar(
        select(User).where(
            or_(func.lower(User.email) == email_norm, func.lower(User.username) == username_norm.lower())
        )
    )
    if existing is not None:
        raise ConflictError("An account with that email or username already exists.")
    ws_id = (payload.workspace_id or current_user.workspace_id).strip()
    user = User(
        email=email_norm,
        username=username_norm,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role.value,
        workspace_id=ws_id,
        is_active=True,
    )
    db.add(user)
    db.flush()
    write_audit_log(
        db,
        action="ADMIN_USER_CREATED",
        resource_type="user",
        resource_id=str(user.id),
        actor_id=current_user.id,
        workspace_id=current_user.workspace_id,
        request_id=getattr(request.state, "request_id", "unknown"),
        method="POST",
        path="/api/admin/users",
        status_code=201,
        ip_address=request.client.host if request.client else None,
        details={"role": payload.role.value, "target_workspace": ws_id},
    )
    db.commit()
    db.refresh(user)
    return UserRead.model_validate(user)


@router.patch(
    "/admin/users/{user_id}",
    response_model=UserRead,
    summary="Update operator role or active state (Admin only)",
)
def update_user_admin(
    user_id: UUID,
    payload: AdminUpdateUserRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserRead:
    target = db.scalar(
        select(User).where(User.id == user_id, User.workspace_id == current_user.workspace_id)
    )
    if target is None:
        raise NotFoundError(f"User '{user_id}' not found.")
    if target.id == current_user.id and payload.is_active is False:
        raise BadRequestError("Administrators cannot deactivate their own active account.")
    if payload.role is not None:
        target.role = payload.role.value
    if payload.is_active is not None:
        target.is_active = payload.is_active
    write_audit_log(
        db,
        action="ADMIN_USER_UPDATED",
        resource_type="user",
        resource_id=str(target.id),
        actor_id=current_user.id,
        workspace_id=current_user.workspace_id,
        request_id=getattr(request.state, "request_id", "unknown"),
        method="PATCH",
        path=f"/api/admin/users/{user_id}",
        status_code=200,
        ip_address=request.client.host if request.client else None,
        details={"role": target.role, "is_active": target.is_active},
    )
    db.commit()
    db.refresh(target)
    return UserRead.model_validate(target)
