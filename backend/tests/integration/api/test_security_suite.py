"""Comprehensive security, OWASP, rate-limiting, validation & database QA test suite."""

from datetime import UTC, datetime, timedelta

import jwt
from sqlalchemy import select

from app.core.config import get_settings
from app.core.rate_limit import rate_limiter
from app.core.security import hash_password
from app.models.entities import IngestionError, LogFile, SecurityEvent, User
from app.models.enums import UserRole


def _register_analyst(client, email="sec@vaultguard.dev", username="sec_user", password="StrongPassword!123"):
    reg = client.post(
        "/api/auth/register",
        json={"email": email, "username": username, "full_name": "Sec Tester", "password": password},
    )
    assert reg.status_code == 201
    tok = client.post("/api/auth/login", json={"email": email, "password": password}).json()[
        "access_token"
    ]
    return {"Authorization": f"Bearer {tok}"}


def test_sql_injection_and_xss_defenses(db_and_client):
    session, client = db_and_client
    headers = _register_analyst(client)

    sqli_payloads = ["' OR '1'='1", "'; DROP TABLE users; --", "UNION SELECT password_hash FROM users"]
    for p in sqli_payloads:
        assert client.get("/api/events", params={"search": p}, headers=headers).status_code == 200
        assert client.get("/api/logs", params={"search": p}, headers=headers).status_code == 200
        assert client.get("/api/incidents", params={"search": p}, headers=headers).status_code == 200
        assert client.get("/api/detections", params={"search": p}, headers=headers).status_code == 200

    # Users table completely intact
    assert len(session.scalars(select(User)).all()) == 1

    # XSS payload uploaded in CSV stays safely escaped as JSON with nosniff/DENY headers
    xss_csv = (
        'timestamp,source_ip,username,hostname,event_type,action,status\n'
        '2026-12-16T01:00:00Z,198.51.100.1,"<script>alert(1)</script>",host-1,authentication,login,success\n'
    ).encode("utf-8")
    up = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("xss.csv", xss_csv, "text/csv")},
    )
    assert up.status_code == 201
    ev_resp = client.get("/api/events", headers=headers)
    assert ev_resp.status_code == 200
    assert ev_resp.headers["content-type"].startswith("application/json")
    assert ev_resp.headers["x-content-type-options"] == "nosniff"
    assert ev_resp.headers["x-frame-options"] == "DENY"


def test_jwt_validation_edge_cases(db_and_client):
    _session, client = db_and_client
    settings = get_settings()

    # Missing, malformed, wrong secret, expired, wrong token type
    assert client.get("/api/events").status_code == 401
    assert client.get("/api/events", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401

    wrong_sig = jwt.encode(
        {
            "sub": "00000000-0000-0000-0000-000000000001",
            "role": "admin",
            "jti": "j1",
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
            "type": "access",
        },
        "wrong-secret-key-that-is-at-least-32-bytes-long",
        algorithm="HS256",
    )
    assert client.get("/api/events", headers={"Authorization": f"Bearer {wrong_sig}"}).status_code == 401

    wrong_type = jwt.encode(
        {
            "sub": "00000000-0000-0000-0000-000000000001",
            "role": "admin",
            "jti": "j2",
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
            "type": "refresh",
        },
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
    assert client.get("/api/events", headers={"Authorization": f"Bearer {wrong_type}"}).status_code == 401


def test_file_upload_vulnerabilities_and_path_traversal(db_and_client, monkeypatch):
    _session, client = db_and_client
    headers = _register_analyst(client)

    assert (
        client.post(
            "/api/logs/upload", headers=headers, files={"file": ("shell.exe", b"data", "application/octet-stream")}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/logs/upload", headers=headers, files={"file": ("elf.csv", b"\x7fELFbinary", "text/csv")}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/logs/upload", headers=headers, files={"file": ("null.csv", b"a,b\x00c", "text/csv")}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/logs/upload", headers=headers, files={"file": ("empty.csv", b"", "text/csv")}
        ).status_code
        == 400
    )

    # Path traversal filename must be sanitized and never written outside vault
    valid_csv = b"timestamp,action\n2026-12-16T01:00:00Z,login\n"
    trav = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("../../etc/evil.csv", valid_csv, "text/csv")},
    )
    assert trav.status_code == 201
    assert trav.json()["log_file"]["original_filename"] == "evil.csv"
    assert ".." not in trav.json()["log_file"]["storage_key"]

    # Oversized upload rejected with 413
    monkeypatch.setattr(get_settings(), "max_upload_size_bytes", 1024)
    big = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("huge.csv", b"x" * 4096, "text/csv")},
    )
    assert big.status_code == 413


def test_unauthorized_file_access_and_input_validation(db_and_client):
    session, client = db_and_client
    assert client.get("/api/reports/00000000-0000-0000-0000-000000000000/download").status_code == 401

    headers = _register_analyst(client)
    assert client.get("/api/reports/00000000-0000-0000-0000-000000000000/download", headers=headers).status_code == 404
    assert client.get("/api/reports/not-a-uuid/download", headers=headers).status_code == 422
    assert client.get("/api/events?page=0", headers=headers).status_code == 422
    assert client.get("/api/events?page_size=9999", headers=headers).status_code == 422

    # Weak password rejected
    assert (
        client.post(
            "/api/auth/register",
            json={"email": "w@vaultguard.dev", "username": "weak", "full_name": "Weak", "password": "123"},
        ).status_code
        == 422
    )

    # Viewer role broken-access-control matrix
    viewer = User(
        email="bac_viewer@vaultguard.dev",
        username="bac_viewer",
        full_name="Viewer",
        password_hash=hash_password("ViewerPass!123"),
        role=UserRole.VIEWER.value,
        is_active=True,
    )
    session.add(viewer)
    session.commit()
    vtok = client.post(
        "/api/auth/login", json={"email": "bac_viewer@vaultguard.dev", "password": "ViewerPass!123"}
    ).json()["access_token"]
    vhdr = {"Authorization": f"Bearer {vtok}"}
    assert client.post("/api/reconstruction/run", headers=vhdr, json={}).status_code == 403
    assert client.post("/api/reports/generate", headers=vhdr, json={"title": "Nope"}).status_code == 403


def test_rate_limiting_enforces_429_on_login_burst(db_and_client):
    _session, client = db_and_client
    rate_limiter.reset()
    statuses = [
        client.post("/api/auth/login", json={"email": "no@vaultguard.dev", "password": "bad"}).status_code
        for _ in range(12)
    ]
    assert 429 in statuses


def test_database_cascade_delete_integrity(db_and_client):
    session, client = db_and_client
    headers = _register_analyst(client)
    csv_bytes = b"timestamp,action\n2026-12-16T01:00:00Z,ok\nbad-ts,fail\n"
    up = client.post(
        "/api/logs/upload", headers=headers, files={"file": ("casc.csv", csv_bytes, "text/csv")}
    )
    assert up.status_code == 201
    assert len(session.scalars(select(SecurityEvent)).all()) == 1
    assert len(session.scalars(select(IngestionError)).all()) == 1

    lf = session.scalar(select(LogFile))
    assert lf is not None
    session.delete(lf)
    session.commit()
    assert len(session.scalars(select(SecurityEvent)).all()) == 0
    assert len(session.scalars(select(IngestionError)).all()) == 0
