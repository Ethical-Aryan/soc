"""Database engine, session factory, and FastAPI dependency."""

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


@lru_cache
def get_engine() -> Engine:
    """Create and cache SQLAlchemy engine from centralized Settings."""
    settings = get_settings()
    kwargs: dict = {
        "echo": settings.db_echo,
        "pool_pre_ping": True,
        "future": True,
    }
    if not settings.database_url.startswith("sqlite"):
        kwargs["pool_size"] = settings.db_pool_size
        kwargs["max_overflow"] = settings.db_max_overflow
    return create_engine(settings.database_url, **kwargs)


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    """Create and cache synchronous SQLAlchemy session factory."""
    return sessionmaker(bind=get_engine(), autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a scoped DB session per HTTP request."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def check_database_connection(db: Session) -> bool:
    """Execute a live SELECT 1 check against the configured database."""
    try:
        db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
