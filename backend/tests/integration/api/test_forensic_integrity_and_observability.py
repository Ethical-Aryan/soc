"""Integration tests for Phase 4 Forensic Integrity and Phase 9 Health/Observability."""

import hashlib
from pathlib import Path

from app.core.config import get_settings
from app.core.rate_limit import rate_limiter

SAMPLE_DEMO = Path(__file__).resolve().parents[3] / "sample_logs" / "attack_graph_demo.json"


def _login(client, *, email: str, username: str, workspace_id: str) -> dict[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "username": username,
            "full_name": f"Forensic Op {username}",
            "password": "StrongPassword!123",
            "workspace_id": workspace_id,
        },
    )
    assert reg.status_code == 201, reg.text
    tok = client.post(
        "/api/auth/login",
        json={"email": email, "password": "StrongPassword!123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_complete_evidence_lifecycle_tamper_detection_and_report_reproducibility(db_and_client):
    _session, client = db_and_client
    hdrs = _login(client, email="for_a@vaultguard.dev", username="for_a", workspace_id="ws-forensic")
    other_hdrs = _login(
        client, email="for_b@vaultguard.dev", username="for_b", workspace_id="ws-other"
    )

    raw_bytes = SAMPLE_DEMO.read_bytes()
    expected_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    up = client.post(
        "/api/logs/upload",
        headers=hdrs,
        files={"file": ("attack_graph_demo.json", raw_bytes, "application/json")},
    )
    assert up.status_code == 201, up.text
    lf = up.json()["log_file"]
    assert lf["sha256_hash"] == expected_sha256

    # Stored raw file on disk must match original upload byte-for-byte
    settings = get_settings()
    stored_path = Path(settings.evidence_storage_dir) / lf["storage_key"]
    assert stored_path.is_file()
    assert hashlib.sha256(stored_path.read_bytes()).hexdigest() == expected_sha256

    # Normalized events carry provenance, UTC timestamps, and workspace isolation
    ev_res = client.get("/api/events?page=1&page_size=20", headers=hdrs).json()
    assert ev_res["total"] >= 1
    first_ev = ev_res["items"][0]
    assert first_ev["source_file"] == "attack_graph_demo.json"
    assert first_ev["line_number"] >= 1
    assert first_ev["timestamp"].endswith("Z") or "+00:00" in first_ev["timestamp"]

    # Vault overview verifies stored artifact digest against baseline
    vault_ok = client.get("/api/vault/overview", headers=hdrs).json()
    assert vault_ok["verified_files"] == 1
    assert vault_ok["hash_mismatches"] == 0

    # Unauthorized cross-workspace access blocked (cannot read or mutate across workspace)
    assert client.get(f"/api/logs/{lf['id']}", headers=other_hdrs).status_code == 404
    assert client.get("/api/vault/custody", headers=other_hdrs).json()["total"] == 0

    # Run deterministic rules + ML + reconstruction + generate two reports to check reproducibility
    client.post("/api/detections/run", headers=hdrs, json={})
    client.post("/api/ml/anomalies/run", headers=hdrs, json={})
    client.post("/api/reconstruction/run", headers=hdrs, json={})
    inc_id = client.get("/api/incidents", headers=hdrs).json()["items"][0]["id"]

    r1 = client.post(
        "/api/reports",
        headers=hdrs,
        json={"incident_id": inc_id, "title": "Lifecycle Report A", "report_format": "json"},
    ).json()
    r2 = client.post(
        "/api/reports",
        headers=hdrs,
        json={"incident_id": inc_id, "title": "Lifecycle Report B", "report_format": "json"},
    ).json()
    assert r1["report_code"] != r2["report_code"]
    # Evidence references and source file digests reproduced deterministically from DB state
    snap1 = r1["content_snapshot"]
    snap2 = r2["content_snapshot"]
    assert [f["sha256_hash"] for f in snap1["evidence_files"]] == [expected_sha256]
    assert snap1["timeline"] == snap2["timeline"]

    # Simulate unauthorized disk modification -> Vault detects actual vs expected digest mismatch
    orig_content = stored_path.read_bytes()
    try:
        stored_path.write_bytes(orig_content + b"\nTAMPERED")
        vault_tampered = client.get("/api/vault/overview", headers=hdrs).json()
        assert vault_tampered["hash_mismatches"] == 1
        artifact = next(a for a in vault_tampered["assets"] if a["zone"] == "evidence_vault")
        assert artifact["integrity_verified"] is False
        assert artifact["integrity_hash"] != artifact["expected_hash"]
        assert artifact["expected_hash"] == expected_sha256
    finally:
        stored_path.write_bytes(orig_content)


def test_observability_health_components_and_untrusted_proxy_rate_limit(db_and_client, tmp_path, monkeypatch):
    _session, client = db_and_client
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["components"]["database"] == "connected"
    assert body["components"]["evidence_storage"]["writable"] is True
    assert isinstance(body["components"]["evidence_storage"]["free_bytes"], int)
    assert body["components"]["ai_provider"]["status"] == "offline_fallback"

    # Unwritable evidence storage (regular file blocking directory) degrades health to 503
    blocking_file = tmp_path / "not_a_dir"
    blocking_file.write_text("x", encoding="utf-8")
    monkeypatch.setattr(get_settings(), "evidence_storage_dir", str(blocking_file))
    degraded = client.get("/api/health")
    assert degraded.status_code == 503
    assert degraded.json()["status"] == "degraded"
    assert degraded.json()["components"]["evidence_storage"]["writable"] is False

    # Spoofed X-Forwarded-For from untrusted test peer cannot bypass login rate limit
    rate_limiter.reset()
    statuses = [
        client.post(
            "/api/auth/login",
            headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
            json={"email": "nobody@vaultguard.dev", "password": "BadPassword!1"},
        ).status_code
        for i in range(12)
    ]
    assert 429 in statuses
