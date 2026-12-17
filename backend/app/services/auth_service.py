"""Authentication, registration, brute-force lockout, and JWT issuing."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, AuthorizationError, ConflictError
from app.core.security import create_access_token, hash_password, verify_password
from app.models.entities import User
from app.models.enums import AuditOutcome, UserRole
from app.schemas.api_schemas import LoginRequest, RegisterRequest
from app.services.audit_service import write_audit_log


def register_user(
    db: Session,
    payload: RegisterRequest,
    *,
    settings: Settings,
    request_id: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> User:
    """Register a new standard analyst user (never allows self-assigned admin)."""
    if not settings.allow_self_registration:
        write_audit_log(
            db,
            action="AUTH_REGISTER_BLOCKED",
            resource_type="user",
            request_id=request_id,
            outcome=AuditOutcome.DENIED,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "self_registration_disabled"},
        )
        db.commit()
        raise AuthorizationError("Public self-registration is disabled.")

    email_norm = payload.email.lower().strip()
    username_norm = payload.username.strip()

    existing = db.scalar(
        select(User).where(
            or_(func.lower(User.email) == email_norm, func.lower(User.username) == username_norm.lower())
        )
    )
    if existing is not None:
        raise ConflictError("An account with that email or username already exists.")

    user = User(
        email=email_norm,
        username=username_norm,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=UserRole.ANALYST.value,
        is_active=True,
    )
    db.add(user)
    db.flush()

    write_audit_log(
        db,
        action="AUTH_REGISTER",
        resource_type="user",
        resource_id=str(user.id),
        actor_id=user.id,
        request_id=request_id,
        method="POST",
        path="/api/auth/register",
        status_code=201,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(
    db: Session,
    payload: LoginRequest,
    *,
    settings: Settings,
    request_id: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[User, str, int]:
    """Authenticate email/password with lockout tracking and issue JWT access token."""
    email_norm = payload.email.lower().strip()
    user = db.scalar(select(User).where(func.lower(User.email) == email_norm))
    now = datetime.now(UTC)

    if user is None:
        write_audit_log(
            db,
            action="AUTH_LOGIN_FAILED",
            resource_type="user",
            request_id=request_id,
            outcome=AuditOutcome.DENIED,
            method="POST",
            path="/api/auth/login",
            status_code=401,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "unknown_email"},
        )
        db.commit()
        raise AuthenticationError("Invalid email or password.")

    if not user.is_active:
        write_audit_log(
            db,
            action="AUTH_LOGIN_FAILED",
            resource_type="user",
            resource_id=str(user.id),
            actor_id=user.id,
            request_id=request_id,
            outcome=AuditOutcome.DENIED,
            method="POST",
            path="/api/auth/login",
            status_code=401,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "inactive_user"},
        )
        db.commit()
        raise AuthenticationError("Account is disabled.")

    locked_until = user.locked_until
    if locked_until is not None:
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=UTC)
        if locked_until > now:
            raise AuthenticationError("Account is temporarily locked due to failed logins.")

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
        write_audit_log(
            db,
            action="AUTH_LOGIN_FAILED",
            resource_type="user",
            resource_id=str(user.id),
            actor_id=user.id,
            request_id=request_id,
            outcome=AuditOutcome.DENIED,
            method="POST",
            path="/api/auth/login",
            status_code=401,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"attempts": user.failed_login_attempts},
        )
        db.commit()
        raise AuthenticationError("Invalid email or password.")

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    token, expires_in = create_access_token(
        subject=str(user.id), role=user.role, settings=settings
    )
    write_audit_log(
        db,
        action="AUTH_LOGIN_SUCCESS",
        resource_type="user",
        resource_id=str(user.id),
        actor_id=user.id,
        request_id=request_id,
        method="POST",
        path="/api/auth/login",
        status_code=200,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    db.commit()
    db.refresh(user)
    return user, token, expires_in
