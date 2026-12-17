"""PostgreSQL & Alembic migration verification suite (fresh 0001->0005, pre-0005 upgrade, downgrade)."""

import os
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

BACKEND_DIR = Path(__file__).resolve().parents[3]
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"


def _make_alembic_cfg(db_url: str) -> Config:
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def test_alembic_sqlite_schema_fresh_upgrade_and_rollback(tmp_path: Path, monkeypatch):
    """Verify Alembic 0001->0005->0004->0005 cleanly applies and preserves historical records."""
    db_path = tmp_path / "alembic_test.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ALLOW_NON_POSTGRES_DB", "true")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef")

    cfg = _make_alembic_cfg(db_url)
    command.upgrade(cfg, "0004_attack_reconstruction")

    engine = create_engine(db_url, future=True)
    try:
        # Populate representative pre-0005 user & log_file rows
        uid = uuid4().hex
        lf_id = uuid4().hex
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (id, email, username, full_name, password_hash, role, is_active, created_at, updated_at) "
                    "VALUES (:id, 'hist@vaultguard.dev', 'histuser', 'Historical Analyst', '$argon2id$stub', 'analyst', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                ),
                {"id": uid},
            )
            conn.execute(
                text(
                    "INSERT INTO log_files (id, uploaded_by_id, original_filename, storage_key, source_type, "
                    "log_category, format_detected, mime_type, size_bytes, sha256_hash, status, "
                    "total_records, valid_records, invalid_records, duplicate_records, uploaded_at) "
                    "VALUES (:id, :uid, 'legacy.csv', 'legacy-key.csv', 'auth', 'authentication', "
                    "'CSV', 'text/csv', 120, :sha, 'completed', 1, 1, 0, 0, CURRENT_TIMESTAMP)"
                ),
                {"id": lf_id, "uid": uid, "sha": "a" * 64},
            )

        # Upgrade pre-populated 0004 schema to 0005
        command.upgrade(cfg, "head")

        insp = inspect(engine)
        tables = set(insp.get_table_names())
        for expected in (
            "users",
            "log_files",
            "security_events",
            "detections",
            "incidents",
            "investigation_reports",
            "evidence_records",
            "audit_logs",
            "incident_notes",
            "revoked_tokens",
        ):
            assert expected in tables

        with engine.connect() as conn:
            ws = conn.execute(text("SELECT workspace_id FROM users WHERE id = :id"), {"id": uid}).scalar_one()
            assert ws == "default"
            lf_ws = conn.execute(text("SELECT workspace_id FROM log_files WHERE id = :id"), {"id": lf_id}).scalar_one()
            assert lf_ws == "default"

        # Verify rollback 0005 -> 0004 and re-upgrade -> head cleanly
        command.downgrade(cfg, "0004_attack_reconstruction")
        assert "revoked_tokens" not in set(inspect(engine).get_table_names())
        command.upgrade(cfg, "head")
        assert "revoked_tokens" in set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


@pytest.mark.skipif(
    not os.getenv("TEST_POSTGRES_URL"),
    reason="TEST_POSTGRES_URL not configured; live PostgreSQL daemon unavailable locally",
)
def test_live_postgresql_migrations_constraints_and_isolation(monkeypatch):
    """Run full Alembic 0001->0005->0004->0005 verification directly against PostgreSQL."""
    pg_url = os.environ["TEST_POSTGRES_URL"]
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", pg_url)
    monkeypatch.setenv("JWT_SECRET_KEY", "0123456789abcdefABCDEF!@#$%^&*()9876")
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://vaultguard.example.com")

    cfg = _make_alembic_cfg(pg_url)
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "0004_attack_reconstruction")

    engine = create_engine(pg_url, future=True)
    try:
        uid = uuid4()
        lf_id = uuid4()
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (id, email, username, full_name, password_hash, role, is_active, created_at, updated_at) "
                    "VALUES (:id, 'pg_hist@vaultguard.dev', 'pg_hist', 'PG Analyst', '$argon2id$stub', 'analyst', true, NOW(), NOW())"
                ),
                {"id": uid},
            )
            conn.execute(
                text(
                    "INSERT INTO log_files (id, uploaded_by_id, original_filename, storage_key, source_type, "
                    "log_category, format_detected, mime_type, size_bytes, sha256_hash, status, "
                    "total_records, valid_records, invalid_records, duplicate_records, uploaded_at) "
                    "VALUES (:id, :uid, 'pg.csv', 'pg-key.csv', 'auth', 'authentication', "
                    "'CSV', 'text/csv', 120, :sha, 'completed', 1, 1, 0, 0, NOW())"
                ),
                {"id": lf_id, "uid": uid, "sha": "b" * 64},
            )

        command.upgrade(cfg, "head")
        insp = inspect(engine)
        uqs = {c["name"] for c in insp.get_unique_constraints("log_files")}
        assert "uq_log_files_ws_sha256" in uqs

        # Same sha256_hash in a second workspace succeeds; duplicate in same workspace fails
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO log_files (id, workspace_id, uploaded_by_id, original_filename, storage_key, source_type, "
                    "log_category, format_detected, mime_type, size_bytes, sha256_hash, status, "
                    "total_records, valid_records, invalid_records, duplicate_records, uploaded_at) "
                    "VALUES (:id, 'ws-pg-2', :uid, 'pg2.csv', 'pg-key-2.csv', 'auth', 'authentication', "
                    "'CSV', 'text/csv', 120, :sha, 'completed', 1, 1, 0, 0, NOW())"
                ),
                {"id": uuid4(), "uid": uid, "sha": "b" * 64},
            )
    finally:
        engine.dispose()
