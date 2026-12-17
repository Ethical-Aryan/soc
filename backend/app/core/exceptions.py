"""Centralized domain exceptions and sanitized FastAPI error handlers."""

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

from app.core.logging import get_logger

logger = get_logger("vaultguard.exceptions")


class VaultGuardError(Exception):
    """Base domain exception with safe HTTP error metadata."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    error_code: str = "INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        status_code: int | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code


class AuthenticationError(VaultGuardError):
    status_code = status.HTTP_401_UNAUTHORIZED
    error_code = "AUTHENTICATION_FAILED"


class AuthorizationError(VaultGuardError):
    status_code = status.HTTP_403_FORBIDDEN
    error_code = "FORBIDDEN"


class NotFoundError(VaultGuardError):
    status_code = status.HTTP_404_NOT_FOUND
    error_code = "NOT_FOUND"


class ConflictError(VaultGuardError):
    status_code = status.HTTP_409_CONFLICT
    error_code = "CONFLICT"


class BadRequestError(VaultGuardError):
    status_code = status.HTTP_400_BAD_REQUEST
    error_code = "BAD_REQUEST"


class PayloadTooLargeError(VaultGuardError):
    status_code = status.HTTP_413_CONTENT_TOO_LARGE
    error_code = "PAYLOAD_TOO_LARGE"


class DatabaseUnavailableError(VaultGuardError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    error_code = "DATABASE_UNAVAILABLE"


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def _error_response(
    *,
    request: Request,
    status_code: int,
    code: str,
    message: str,
    details: Any = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        headers=headers,
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": _request_id(request),
                "details": details if details is not None else {},
            }
        },
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach global exception handlers preventing secret/traceback leakage."""

    @app.exception_handler(VaultGuardError)
    async def handle_domain_error(request: Request, exc: VaultGuardError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None
        logger.warning(
            "domain_error",
            code=exc.error_code,
            status_code=exc.status_code,
            path=request.url.path,
            request_id=_request_id(request),
            message=exc.message,
        )
        return _error_response(
            request=request,
            status_code=exc.status_code,
            code=exc.error_code,
            message=exc.message,
            details=exc.details,
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "field": ".".join(str(p) for p in err.get("loc", [])),
                "message": err.get("msg", "Invalid value"),
                "type": err.get("type", "validation_error"),
            }
            for err in exc.errors()
        ]
        return _error_response(
            request=request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="VALIDATION_ERROR",
            message="Request payload or query parameters failed validation.",
            details={"errors": sanitized_errors},
        )

    @app.exception_handler(IntegrityError)
    async def handle_integrity_error(request: Request, exc: IntegrityError) -> JSONResponse:
        logger.warning(
            "db_integrity_error",
            path=request.url.path,
            request_id=_request_id(request),
            error=str(exc.orig),
        )
        return _error_response(
            request=request,
            status_code=status.HTTP_409_CONFLICT,
            code="RESOURCE_CONFLICT",
            message="A record with conflicting unique attributes already exists.",
        )

    @app.exception_handler(OperationalError)
    async def handle_db_operational_error(
        request: Request, exc: OperationalError
    ) -> JSONResponse:
        logger.error(
            "db_operational_error",
            path=request.url.path,
            request_id=_request_id(request),
            error=str(exc),
        )
        return _error_response(
            request=request,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="DATABASE_UNAVAILABLE",
            message="Database connection is currently unavailable.",
        )

    @app.exception_handler(SQLAlchemyError)
    async def handle_sqlalchemy_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.error(
            "db_error",
            path=request.url.path,
            request_id=_request_id(request),
            error=str(exc),
        )
        return _error_response(
            request=request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="DATABASE_ERROR",
            message="An internal database error occurred.",
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "unhandled_exception",
            path=request.url.path,
            request_id=_request_id(request),
            exc_type=type(exc).__name__,
        )
        return _error_response(
            request=request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            message="An unexpected error occurred while processing the request.",
        )
