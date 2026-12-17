"""Structured JSON logging with automatic secret redaction."""

import logging
import sys
from typing import Any

import structlog

_REDACTED_KEYS = {
    "password",
    "password_hash",
    "plain_password",
    "authorization",
    "token",
    "access_token",
    "refresh_token",
    "jwt_secret_key",
    "secret",
    "cookie",
    "set-cookie",
    "api_key",
}


def _redact_obj(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if isinstance(k, str) and k.lower() in _REDACTED_KEYS else _redact_obj(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_obj(item) for item in value]
    return value


def _redact_sensitive_fields(
    _logger: Any, _method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    for key in list(event_dict.keys()):
        if key.lower() in _REDACTED_KEYS:
            event_dict[key] = "[REDACTED]"
        else:
            event_dict[key] = _redact_obj(event_dict[key])
    return event_dict


def configure_logging(log_level: str = "INFO") -> None:
    """Configure stdlib and structlog JSON output."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=level)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _redact_sensitive_fields,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
