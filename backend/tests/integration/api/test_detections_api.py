"""API integration tests for the Threat Detection Engine & false-positive workflow."""

import json

from app.core.security import hash_password
from app.models.entities import User
from app.models.enums import UserRole


def _auth_header(client, email="soclead@vaultguard.dev", username="soclead", password="StrongPassword!123"):
    client.post(
        "/api/auth/register",
        json={
            "email": email,
            "username": username,
            "full_name": "SOC Lead",
            "password": password,
        },
    )
    tok = client.post("/api/auth/login", json={"email": email, "password": password}).json()[
        "access_token"
    ]
    return {"Authorization": f"Bearer {tok}"}


def test_detection_run_idempotency_evidence_and_false_positive_triage(db_and_client):
    _session, client = db_and_client
    headers = _auth_header(client)

    # Confirm 6 modular detection rules are exposed
    rules = client.get("/api/detections/rules", headers=headers)
    assert rules.status_code == 200
    assert len(rules.json()) == 6

    # Upload synthetic multi-signal dataset via real ingestion API
    synthetic_events = [
        {
            "timestamp": f"2026-12-16T01:00:{i*5:02d}Z",
            "source_ip": "198.51.100.42",
            "destination_ip": "10.14.1.10",
            "username": "svc_deploy",
            "hostname": "dmz-bastion-01",
            "event_type": "authentication",
            "action": "ssh_login",
            "status": "failure",
        }
        for i in range(5)
    ] + [
        {
            "timestamp": "2026-12-16T01:01:00Z",
            "source_ip": "198.51.100.42",
            "destination_ip": "10.14.1.10",
            "username": "svc_deploy",
            "hostname": "dmz-bastion-01",
            "event_type": "authentication",
            "action": "ssh_login",
            "status": "success",
        },
        {
            "timestamp": "2026-12-16T01:02:00Z",
            "source_ip": "10.14.8.10",
            "destination_ip": "192.0.2.88",
            "destination_port": 4444,
            "hostname": "prod-db-02",
            "event_type": "network_firewall",
            "action": "allow",
            "status": "success",
            "bytes_out": 400_000_000,
        },
    ]

    upload = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("attack_scenario.json", json.dumps(synthetic_events).encode(), "application/json")},
        data={"log_category": "auto"},
    )
    assert upload.status_code == 201, upload.text
    assert upload.json()["valid_records"] == 7

    # Before running detection engine, zero alerts exist
    assert client.get("/api/detections", headers=headers).json()["total"] == 0

    # Trigger real detection engine
    run1 = client.post("/api/detections/run", headers=headers, json={})
    assert run1.status_code == 200, run1.text
    r1 = run1.json()
    assert r1["events_scanned"] == 7
    assert r1["new_detections"] >= 2
    assert r1["skipped_duplicates"] == 0

    # Re-running same engine over same events is idempotent (no duplicate alerts!)
    run2 = client.post("/api/detections/run", headers=headers, json={})
    assert run2.status_code == 200
    assert run2.json()["new_detections"] == 0
    assert run2.json()["skipped_duplicates"] == r1["new_detections"]

    # Fetch detail using human-readable VG-DET-* ID
    det_code = r1["detections"][0]["detection_id"]
    detail = client.get(f"/api/detections/{det_code}", headers=headers)
    assert detail.status_code == 200
    d_body = detail.json()
    assert d_body["severity"] in {"low", "medium", "high", "critical"}
    assert 0.0 <= float(d_body["confidence"]) <= 1.0
    assert "formula" in d_body["risk_breakdown"]
    assert len(d_body["recommended_steps"]) >= 1
    assert len(d_body["evidence_events"]) >= 1

    # Dashboard critical_alerts reflects real persisted critical detections
    crit_before = client.get("/api/dashboard/stats", headers=headers).json()["critical_alerts"]
    assert crit_before >= 1

    # False-positive / triage workflow: under_investigation -> benign
    t1 = client.patch(
        f"/api/detections/{det_code}/status",
        headers=headers,
        json={"status": "under_investigation", "rationale": "Checking change ticket with infra team."},
    )
    assert t1.status_code == 200
    assert t1.json()["status"] == "under_investigation"

    t2 = client.patch(
        f"/api/detections/{det_code}/status",
        headers=headers,
        json={"status": "benign", "rationale": "Authorized red-team validation exercise CHG-441."},
    )
    assert t2.status_code == 200
    assert t2.json()["status"] == "benign"
    assert len(t2.json()["decisions"]) == 2

    # Marking a critical detection benign reduces dashboard critical_alerts count
    crit_after = client.get("/api/dashboard/stats", headers=headers).json()["critical_alerts"]
    if d_body["severity"] == "critical":
        assert crit_after == crit_before - 1


def test_viewer_cannot_run_detections_or_triage(db_and_client):
    session, client = db_and_client
    viewer = User(
        email="ro@vaultguard.dev",
        username="ro_viewer",
        full_name="Read Only",
        password_hash=hash_password("ViewerPass!123"),
        role=UserRole.VIEWER.value,
        is_active=True,
    )
    session.add(viewer)
    session.commit()
    tok = client.post(
        "/api/auth/login", json={"email": "ro@vaultguard.dev", "password": "ViewerPass!123"}
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    assert client.get("/api/detections", headers=headers).status_code == 200
    assert client.post("/api/detections/run", headers=headers, json={}).status_code == 403
    assert (
        client.patch(
            "/api/detections/VG-DET-000000000000/status",
            headers=headers,
            json={"status": "benign", "rationale": "Attempted unauthorized change"},
        ).status_code
        == 403
    )
