"""Shared FastAPI dependencies for JWT authentication and RBAC enforcement."""

from collections.abc import Callable
from uuid import UUID

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import decode_access_token
from app.db.session import get_db
from app.models.entities import RevokedToken, User
from app.models.enums import AuditOutcome, UserRole
from app.services.audit_service import write_audit_log

bearer_scheme = HTTPBearer(auto_error=False, description="JWT access token from POST /api/auth/login")


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    """Validate Authorization Bearer JWT, check revocation list, and resolve active User row."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication credentials were not provided.")

    payload = decode_access_token(credentials.credentials, settings)
    jti = str(payload.get("jti", ""))
    if jti and db.scalar(select(RevokedToken.id).where(RevokedToken.jti == jti)) is not None:
        raise AuthenticationError("Access token has been revoked.")

    request.state.token_jti = jti
    request.state.token_exp = payload.get("exp")
    try:
        user_id = UUID(str(payload["sub"]))
    except (ValueError, KeyError) as exc:
        raise AuthenticationError("Token subject claim is invalid.") from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive or no longer exists.")
    return user


def require_roles(*allowed_roles: UserRole) -> Callable[..., User]:
    """Build RBAC dependency enforcing least-privilege role access."""
    allowed_values = {r.value for r in allowed_roles}

    def _checker(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if current_user.role not in allowed_values:
            write_audit_log(
                db,
                action="RBAC_ACCESS_DENIED",
                resource_type="endpoint",
                resource_id=request.url.path,
                actor_id=current_user.id,
                workspace_id=current_user.workspace_id,
                outcome=AuditOutcome.DENIED,
                request_id=getattr(request.state, "request_id", "unknown"),
                method=request.method,
                path=request.url.path,
                status_code=403,
                ip_address=request.client.host if request.client else None,
                details={"role": current_user.role, "required": sorted(allowed_values)},
            )
            db.commit()
            raise AuthorizationError("Insufficient role permissions for this operation.")
        return current_user

    return _checker
