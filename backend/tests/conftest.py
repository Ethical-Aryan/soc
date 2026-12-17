"""Shared pytest fixtures.

Uses TEST_DATABASE_URL (PostgreSQL recommended) when set; otherwise creates an
isolated temporary SQLite database strictly for offline automated test runs.
"""

import os
import secrets
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Set deterministic test env vars before importing app modules.
_TEST_JWT_SECRET = secrets.token_hex(32)


@pytest.fixture(scope="session")
def test_storage_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("vaultguard_evidence")


@pytest.fixture()
def db_and_client(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[Session, TestClient], None, None]:
    db_url = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test_vaultguard.db'}"
    is_sqlite = db_url.startswith("sqlite")

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ALLOW_NON_POSTGRES_DB", "true" if is_sqlite else "false")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("JWT_SECRET_KEY", _TEST_JWT_SECRET)
    monkeypatch.setenv("EVIDENCE_STORAGE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("REPORTS_STORAGE_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALLOW_SELF_REGISTRATION", "true")
    monkeypatch.setenv("ENABLE_API_DOCS", "true")
    monkeypatch.setenv("AI_PROVIDER", "none")
    monkeypatch.setenv("AI_API_KEY", "")

    from app.core.config import get_settings
    from app.core.rate_limit import rate_limiter
    from app.db.base import Base
    from app.db.session import get_db, get_engine, get_session_factory
    from app.main import create_app

    rate_limiter.reset()
    get_settings.cache_clear()
    get_engine.cache_clear()
    get_session_factory.cache_clear()

    connect_args = {"check_same_thread": False} if is_sqlite else {}
    engine = create_engine(db_url, connect_args=connect_args, future=True)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    testing_session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db() -> Generator[Session, None, None]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    app = create_app()
    app.dependency_overrides[get_db] = override_get_db

    session = testing_session_local()
    with TestClient(app) as client:
        yield session, client

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    get_settings.cache_clear()
    get_engine.cache_clear()
    get_session_factory.cache_clear()
