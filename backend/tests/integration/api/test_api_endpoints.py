"""API integration tests covering auth, streaming ingestion, events, incidents, reports & health."""

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.entities import AuditLog, EvidenceRecord, Incident, IngestionError, User
from app.models.enums import UserRole

SAMPLE_ROOT = Path(__file__).resolve().parents[3] / "sample_logs"


def _register_and_login(
    client,
    email="analyst@vaultguard.dev",
    username="analyst1",
    password="StrongPassword!123",
):
    reg = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "username": username,
            "full_name": "Test Analyst",
            "password": password,
        },
    )
    assert reg.status_code == 201, reg.text
    assert "password_hash" not in reg.json()
    assert "password" not in reg.json()

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, reg.json()


def test_health_and_openapi_docs(db_and_client):
    _session, client = db_and_client
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["database"] == "connected"
    assert res.json()["status"] == "ok"

    schema = client.get("/openapi.json")
    assert schema.status_code == 200
    paths = schema.json()["paths"]
    for required in (
        "/api/auth/register",
        "/api/auth/login",
        "/api/dashboard/stats",
        "/api/logs/upload",
        "/api/logs",
        "/api/logs/{log_file_id}",
        "/api/logs/{log_file_id}/errors",
        "/api/events",
        "/api/incidents",
        "/api/incidents/{incident_id}",
        "/api/reports",
        "/api/health",
    ):
        assert required in paths


def test_health_returns_503_when_db_unavailable(db_and_client, monkeypatch):
    _session, client = db_and_client
    monkeypatch.setattr("app.api.v1.routers.health.check_database_connection", lambda _db: False)
    res = client.get("/api/health")
    assert res.status_code == 503
    assert res.json()["status"] == "degraded"
    assert res.json()["database"] == "unavailable"


def test_auth_registration_security_and_login(db_and_client):
    _session, client = db_and_client
    esc = client.post(
        "/api/auth/register",
        json={
            "email": "evil@vaultguard.dev",
            "username": "eviluser",
            "full_name": "Evil User",
            "password": "StrongPassword!123",
            "role": "admin",
        },
    )
    assert esc.status_code == 422

    headers, user = _register_and_login(client)
    assert user["role"] == "analyst"

    dup = client.post(
        "/api/auth/register",
        json={
            "email": "analyst@vaultguard.dev",
            "username": "another",
            "full_name": "Dup",
            "password": "StrongPassword!123",
        },
    )
    assert dup.status_code == 409

    bad_pw = client.post(
        "/api/auth/login",
        json={"email": "analyst@vaultguard.dev", "password": "wrong-password"},
    )
    assert bad_pw.status_code == 401

    assert client.get("/api/dashboard/stats").status_code == 401
    assert client.get("/api/auth/me", headers=headers).status_code == 200


def test_csv_json_ingestion_dedupe_errors_and_no_fake_detections(db_and_client):
    session: Session
    session, client = db_and_client
    headers, _ = _register_and_login(client)

    # Disguised binary rejected
    bad_bin = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("fake.csv", b"MZ\x90\x00binary", "text/csv")},
    )
    assert bad_bin.status_code == 400

    # Unsupported extension rejected
    bad_ext = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("raw.log", b"plain syslog", "text/plain")},
    )
    assert bad_ext.status_code == 400

    # Upload auth CSV sample (8 rows: 5 unique valid, 1 intra-file dup, 2 invalid, 1 formula warning)
    auth_bytes = (SAMPLE_ROOT / "auth" / "sample_auth_events.csv").read_bytes()
    upload = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("sample_auth_events.csv", auth_bytes, "text/csv")},
        data={"log_category": "authentication"},
    )
    assert upload.status_code == 201, upload.text
    body = upload.json()
    assert body["total_records"] == 8
    assert body["valid_records"] == 5
    assert body["duplicate_records"] == 1
    assert body["invalid_records"] == 2
    assert body["csv_injection_warnings"] == 1
    assert body["log_file"]["status"] == "partial"
    assert len(body["parsing_errors"]) == 2
    log_file_id = body["log_file"]["id"]

    # Confirm NO fake detections or incidents were created during ingestion!
    assert len(session.scalars(select(Incident)).all()) == 0
    assert len(session.scalars(select(IngestionError)).all()) == 2

    # Duplicate exact file rejected via SHA-256 unique constraint
    dup_file = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("copy.csv", auth_bytes, "text/csv")},
    )
    assert dup_file.status_code == 409

    # Upload Windows JSON sample (5 records: 3 unique valid, 1 dup, 1 missing timestamp)
    win_bytes = (SAMPLE_ROOT / "auth" / "sample_windows_security.json").read_bytes()
    win_upload = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("sample_windows_security.json", win_bytes, "application/json")},
        data={"log_category": "auto"},
    )
    assert win_upload.status_code == 201, win_upload.text
    win_body = win_upload.json()
    assert win_body["total_records"] == 5
    assert win_body["valid_records"] == 3
    assert win_body["duplicate_records"] == 1
    assert win_body["invalid_records"] == 1

    # Cross-file record deduplication check (same row with extra newline changes file SHA-256)
    overlap_csv = auth_bytes + b"\n"
    overlap_res = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("overlap_auth.csv", overlap_csv, "text/csv")},
        data={"log_category": "authentication"},
    )
    assert overlap_res.status_code == 201
    assert overlap_res.json()["valid_records"] == 0
    assert overlap_res.json()["duplicate_records"] == 6

    # Verify GET /api/logs/{id} and GET /api/logs/{id}/errors
    detail_log = client.get(f"/api/logs/{log_file_id}", headers=headers)
    assert detail_log.status_code == 200
    assert detail_log.json()["sha256_hash"] == body["log_file"]["sha256_hash"]

    errors_res = client.get(f"/api/logs/{log_file_id}/errors", headers=headers)
    assert errors_res.status_code == 200
    assert errors_res.json()["total"] == 2

    # Verify GET /api/events exposes exact Standard Event Schema
    events_res = client.get("/api/events?event_type=authentication&page_size=20", headers=headers)
    assert events_res.status_code == 200
    first_event = events_res.json()["items"][0]
    for field in (
        "event_id",
        "timestamp",
        "source_ip",
        "destination_ip",
        "username",
        "hostname",
        "event_type",
        "action",
        "status",
        "severity",
        "raw_log",
        "source_file",
    ):
        assert field in first_event

    # Dashboard stats accurately reflect real ingested rows (zero fake incidents)
    stats = client.get("/api/dashboard/stats", headers=headers).json()
    assert stats["total_events_analyzed"] == 8  # 5 auth + 3 windows
    assert stats["active_incidents"] == 0

    # Incidents endpoints work cleanly
    assert client.get("/api/incidents", headers=headers).json()["total"] == 0
    assert client.get("/api/incidents/00000000-0000-0000-0000-000000000000", headers=headers).status_code == 404

    # Reports endpoint works
    rep = client.post(
        "/api/reports",
        headers=headers,
        json={"title": "Ingestion Integrity Report", "report_format": "json"},
    )
    assert rep.status_code == 201
    assert client.get("/api/reports", headers=headers).json()["total"] == 1

    # Audit logs & evidence chain recorded
    assert len(session.scalars(select(AuditLog)).all()) >= 5
    assert len(session.scalars(select(EvidenceRecord)).all()) >= 6


def test_rbac_blocks_viewer_from_upload_and_report_creation(db_and_client):
    session, client = db_and_client
    viewer = User(
        email="viewer@vaultguard.dev",
        username="viewer_user",
        full_name="Audit Viewer",
        password_hash=hash_password("ViewerPass!123"),
        role=UserRole.VIEWER.value,
        is_active=True,
    )
    session.add(viewer)
    session.commit()

    login = client.post(
        "/api/auth/login",
        json={"email": "viewer@vaultguard.dev", "password": "ViewerPass!123"},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    assert client.get("/api/dashboard/stats", headers=headers).status_code == 200
    assert client.get("/api/logs", headers=headers).status_code == 200

    denied_upload = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("test.csv", b"timestamp,action\n2026-12-16T00:00:00Z,login\n", "text/csv")},
    )
    assert denied_upload.status_code == 403

    denied_report = client.post(
        "/api/reports",
        headers=headers,
        json={"title": "Unauthorized Report"},
    )
    assert denied_report.status_code == 403
