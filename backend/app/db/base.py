"""SQLAlchemy 2.0 declarative base and dialect-portable column types."""

from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, String
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(UTC)


# Native JSONB and INET on PostgreSQL, portable JSON/VARCHAR(45) for isolated SQLite test harnesses.
JSONB_COMPAT = JSON().with_variant(JSONB(), "postgresql")
INET_COMPAT = String(45).with_variant(INET(), "postgresql")


class Base(DeclarativeBase):
    """Root declarative base for all VAULTGUARD ORM models."""


class TimestampMixin:
    """Standard UTC creation and update timestamps."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
