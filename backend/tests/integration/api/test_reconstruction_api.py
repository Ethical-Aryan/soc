"""API integration tests for deterministic Attack Reconstruction & Timeline endpoints."""

import json


def _auth_header(client, email="dfir@vaultguard.dev", username="dfirlead", password="StrongPassword!123"):
    client.post(
        "/api/auth/register",
        json={
            "email": email,
            "username": username,
            "full_name": "DFIR Investigator",
            "password": password,
        },
    )
    tok = client.post("/api/auth/login", json={"email": email, "password": password}).json()[
        "access_token"
    ]
    return {"Authorization": f"Bearer {tok}"}


def test_end_to_end_ingest_detect_reconstruct_and_timeline(db_and_client):
    _session, client = db_and_client
    headers = _auth_header(client)

    # Full synthetic attack scenario with explicit gap before exfiltration
    scenario = [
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
            "timestamp": "2026-12-16T01:00:50Z",
            "source_ip": "198.51.100.42",
            "destination_ip": "10.14.1.10",
            "username": "svc_deploy",
            "hostname": "dmz-bastion-01",
            "event_type": "authentication",
            "action": "ssh_login",
            "status": "success",
        },
        {
            "timestamp": "2026-12-16T01:05:00Z",
            "source_ip": "10.14.1.10",
            "destination_ip": "192.0.2.88",
            "destination_port": 443,
            "hostname": "dmz-bastion-01",
            "username": "svc_deploy",
            "event_type": "network_firewall",
            "action": "allow",
            "status": "success",
            "bytes_out": 400_000_000,
        },
    ]

    up = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("kestrel.json", json.dumps(scenario).encode(), "application/json")},
        data={"log_category": "auto"},
    )
    assert up.status_code == 201, up.text

    # Run detection engine
    det_res = client.post("/api/detections/run", headers=headers, json={})
    assert det_res.status_code == 200
    assert det_res.json()["new_detections"] >= 2

    # Run deterministic reconstruction
    rec1 = client.post("/api/reconstruction/run", headers=headers, json={"correlation_window_seconds": 3600})
    assert rec1.status_code == 200, rec1.text
    r1 = rec1.json()
    assert r1["new_incidents"] == 1
    assert r1["skipped_duplicates"] == 0
    inc_id = r1["incidents"][0]["id"]

    # Idempotency check
    rec2 = client.post("/api/reconstruction/run", headers=headers, json={"correlation_window_seconds": 3600})
    assert rec2.status_code == 200
    assert rec2.json()["new_incidents"] == 0
    assert rec2.json()["skipped_duplicates"] == 1

    # Fetch chronological timeline
    tl = client.get(f"/api/incidents/{inc_id}/timeline", headers=headers)
    assert tl.status_code == 200
    body = tl.json()
    assert "Credential Compromise" in body["observed_stages"]
    assert "Exfiltration Indicators" in body["observed_stages"]
    assert "Lateral Movement" not in body["observed_stages"]
    assert len(body["missing_evidence"]) >= 1
    assert len(body["items"]) == 7
    assert len(body["correlations"]) >= 1

    first_item = body["items"][0]
    for key in (
        "timestamp",
        "event_type",
        "source_ip",
        "destination_ip",
        "username",
        "detection_rule",
        "severity",
        "evidence_reference",
        "classification",
        "related_event_ids",
    ):
        assert key in first_item

    # Filter timeline by severity
    crit_tl = client.get(f"/api/incidents/{inc_id}/timeline?event_type=network_firewall", headers=headers)
    assert crit_tl.status_code == 200
    assert len(crit_tl.json()["items"]) == 1

    # Fetch persisted correlation edges
    edges = client.get(f"/api/incidents/{inc_id}/correlations", headers=headers)
    assert edges.status_code == 200
    assert len(edges.json()) >= 1
