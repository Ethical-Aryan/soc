"""Integration tests for multi-tenant workspace isolation, token revocation, ML API, admin/vault, and edge cases."""

import csv
import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.core.security import hash_password
from app.models.entities import User
from app.models.enums import UserRole

SAMPLE_DEMO = Path(__file__).resolve().parents[3] / "sample_logs" / "attack_graph_demo.json"


def _register_and_login(
    client,
    *,
    email: str,
    username: str,
    workspace_id: str,
    password: str = "StrongPassword!123",
) -> tuple[dict[str, str], dict]:
    reg = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "username": username,
            "full_name": f"Operator {username}",
            "password": password,
            "workspace_id": workspace_id,
        },
    )
    assert reg.status_code == 201, reg.text
    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}, login.json()["user"]


def test_cross_workspace_isolation_and_same_file_reupload(db_and_client):
    _session, client = db_and_client

    alpha_hdrs, _alpha_user = _register_and_login(
        client,
        email="alpha@vaultguard.dev",
        username="alpha_op",
        workspace_id="ws-alpha",
    )
    beta_hdrs, _beta_user = _register_and_login(
        client,
        email="beta@vaultguard.dev",
        username="beta_op",
        workspace_id="ws-beta",
    )

    # Alpha uploads attack_graph_demo.json, runs deterministic rules, ML, reconstruction & report
    up_alpha = client.post(
        "/api/logs/upload",
        headers=alpha_hdrs,
        files={"file": ("attack_graph_demo.json", SAMPLE_DEMO.read_bytes(), "application/json")},
    )
    assert up_alpha.status_code == 201, up_alpha.text
    log_id = up_alpha.json()["log_file"]["id"]

    det_res = client.post("/api/detections/run", headers=alpha_hdrs, json={})
    assert det_res.status_code == 200, det_res.text
    assert det_res.json()["new_detections"] >= 1
    det_id = det_res.json()["detections"][0]["id"]

    ml_info = client.get("/api/ml/model-info", headers=alpha_hdrs)
    assert ml_info.status_code == 200, ml_info.text
    assert ml_info.json()["training_policy"] == "benign_baseline_only"

    ml_run = client.post("/api/ml/anomalies/run", headers=alpha_hdrs, json={})
    assert ml_run.status_code == 200, ml_run.text
    assert ml_run.json()["events_scanned"] >= 1

    recon = client.post("/api/reconstruction/run", headers=alpha_hdrs, json={})
    assert recon.status_code == 200, recon.text
    assert recon.json()["new_incidents"] >= 1

    inc_id = client.get("/api/incidents", headers=alpha_hdrs).json()["items"][0]["id"]

    rep_res = client.post(
        "/api/reports",
        headers=alpha_hdrs,
        json={
            "incident_id": inc_id,
            "title": "Alpha Workspace Forensic Report",
            "report_format": "markdown",
            "executive_summary": "Alpha breach narrative.",
        },
    )
    assert rep_res.status_code == 201, rep_res.text
    rep_id = rep_res.json()["id"]

    # Beta workspace MUST see 0 records across all lists
    assert client.get("/api/logs", headers=beta_hdrs).json()["total"] == 0
    assert client.get("/api/events", headers=beta_hdrs).json()["total"] == 0
    assert client.get("/api/detections", headers=beta_hdrs).json()["total"] == 0
    assert client.get("/api/incidents", headers=beta_hdrs).json()["total"] == 0
    assert client.get("/api/reports", headers=beta_hdrs).json()["total"] == 0
    assert client.get("/api/vault/overview", headers=beta_hdrs).json()["total_evidence_files"] == 0

    # Beta MUST receive 404 for every direct Alpha resource UUID (IDOR protection)
    for forbidden_path in (
        f"/api/logs/{log_id}",
        f"/api/detections/{det_id}",
        f"/api/incidents/{inc_id}",
        f"/api/incidents/{inc_id}/timeline",
        f"/api/incidents/{inc_id}/attack-graph",
        f"/api/reports/{rep_id}",
        f"/api/reports/{rep_id}/download",
    ):
        resp = client.get(forbidden_path, headers=beta_hdrs)
        assert resp.status_code == 404, f"Expected 404 on {forbidden_path}, got {resp.status_code}"

    # Beta assistant scoped to Alpha incident_id MUST return 404
    ask_cross = client.post(
        "/api/assistant/ask",
        headers=beta_hdrs,
        json={"question": "Summarize incident", "incident_id": inc_id},
    )
    assert ask_cross.status_code == 404

    # Beta uploading the exact same SHA-256 log file MUST succeed within its own workspace
    up_beta = client.post(
        "/api/logs/upload",
        headers=beta_hdrs,
        files={"file": ("attack_graph_demo.json", SAMPLE_DEMO.read_bytes(), "application/json")},
    )
    assert up_beta.status_code == 201, up_beta.text


def test_token_revocation_logout_and_incident_notes_workflow(db_and_client):
    session, client = db_and_client

    hdrs, _u = _register_and_login(
        client,
        email="ops@vaultguard.dev",
        username="ops1",
        workspace_id="ws-ops",
    )
    viewer = User(
        email="view@vaultguard.dev",
        username="viewer1",
        full_name="Read Only Viewer",
        password_hash=hash_password("ViewerPass!123"),
        role=UserRole.VIEWER.value,
        workspace_id="ws-ops",
        is_active=True,
    )
    session.add(viewer)
    session.commit()
    viewer_tok = client.post(
        "/api/auth/login", json={"email": "view@vaultguard.dev", "password": "ViewerPass!123"}
    ).json()["access_token"]
    viewer_hdrs = {"Authorization": f"Bearer {viewer_tok}"}

    client.post(
        "/api/logs/upload",
        headers=hdrs,
        files={"file": ("attack_graph_demo.json", SAMPLE_DEMO.read_bytes(), "application/json")},
    )
    client.post("/api/detections/run", headers=hdrs, json={})
    client.post("/api/reconstruction/run", headers=hdrs, json={})
    inc_id = client.get("/api/incidents", headers=hdrs).json()["items"][0]["id"]

    # Viewer cannot mutate incident status or add notes
    assert (
        client.patch(
            f"/api/incidents/{inc_id}/status",
            headers=viewer_hdrs,
            json={"status": "contained"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/incidents/{inc_id}/notes",
            headers=viewer_hdrs,
            json={"content": "Unauthorized viewer note"},
        ).status_code
        == 403
    )

    # Analyst can transition status and append persisted notes
    st = client.patch(
        f"/api/incidents/{inc_id}/status",
        headers=hdrs,
        json={"status": "investigating"},
    )
    assert st.status_code == 200
    assert st.json()["status"] == "investigating"

    note = client.post(
        f"/api/incidents/{inc_id}/notes",
        headers=hdrs,
        json={"content": "Confirmed bastion SSH brute-force pivot to db-core."},
    )
    assert note.status_code == 201
    detail = client.get(f"/api/incidents/{inc_id}", headers=hdrs).json()
    assert len(detail["notes"]) == 1

    # Vault overview reflects real DB assets and file custody hashes
    vault = client.get("/api/vault/overview", headers=hdrs).json()
    assert vault["total_evidence_files"] == 1
    assert vault["verified_files"] == 1
    assert vault["hash_mismatches"] == 0
    assert len(vault["assets"]) >= 1

    # Logout MUST revoke token immediately
    logout_res = client.post("/api/auth/logout", headers=hdrs)
    assert logout_res.status_code == 200
    assert client.get("/api/auth/me", headers=hdrs).status_code == 401


def test_admin_users_audit_wrapped_json_and_concurrent_reports(db_and_client):
    session, client = db_and_client
    admin = User(
        email="rootadmin@vaultguard.dev",
        username="rootadmin",
        full_name="Workspace Admin",
        password_hash=hash_password("AdminStrong!123"),
        role=UserRole.ADMIN.value,
        workspace_id="ws-admin",
        is_active=True,
    )
    analyst = User(
        email="regular@vaultguard.dev",
        username="regular",
        full_name="Regular Analyst",
        password_hash=hash_password("AnalystStrong!123"),
        role=UserRole.ANALYST.value,
        workspace_id="ws-admin",
        is_active=True,
    )
    session.add_all([admin, analyst])
    session.commit()

    admin_tok = client.post(
        "/api/auth/login", json={"email": "rootadmin@vaultguard.dev", "password": "AdminStrong!123"}
    ).json()["access_token"]
    admin_hdrs = {"Authorization": f"Bearer {admin_tok}"}
    analyst_tok = client.post(
        "/api/auth/login", json={"email": "regular@vaultguard.dev", "password": "AnalystStrong!123"}
    ).json()["access_token"]
    analyst_hdrs = {"Authorization": f"Bearer {analyst_tok}"}

    # Analyst cannot access admin user endpoints or audit logs
    assert client.get("/api/admin/users", headers=analyst_hdrs).status_code == 403
    assert client.get("/api/audit", headers=analyst_hdrs).status_code == 403

    # Admin creates and updates user inside ws-admin
    created = client.post(
        "/api/admin/users",
        headers=admin_hdrs,
        json={
            "email": "lead2@vaultguard.dev",
            "username": "lead2",
            "full_name": "Second Lead",
            "password": "LeadStrong!123",
            "role": "lead_investigator",
        },
    )
    assert created.status_code == 201, created.text
    lead_id = created.json()["id"]
    patched = client.patch(
        f"/api/admin/users/{lead_id}",
        headers=admin_hdrs,
        json={"is_active": False},
    )
    assert patched.status_code == 200
    assert patched.json()["is_active"] is False

    assert client.get("/api/audit", headers=admin_hdrs).json()["total"] >= 1

    # Wrapped JSON {"events": [...]} streaming upload works
    wrapped_payload = json.dumps(
        {
            "events": [
                {
                    "timestamp": "2026-12-16T02:00:00Z",
                    "source_ip": "198.51.100.77",
                    "hostname": "api-gw-01",
                    "event_type": "authentication",
                    "action": "ssh_login",
                    "status": "failure",
                    "severity": "high",
                    "raw_log": "Failed ssh password from 198.51.100.77",
                }
            ]
        }
    ).encode("utf-8")
    up_wrapped = client.post(
        "/api/logs/upload",
        headers=admin_hdrs,
        files={"file": ("wrapped.json", wrapped_payload, "application/json")},
    )
    assert up_wrapped.status_code == 201
    assert up_wrapped.json()["log_file"]["valid_records"] == 1

    # Malformed oversized CSV record triggers error row gracefully rather than crashing
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp", "raw_log"])
    writer.writerow(["2026-12-16T02:05:00Z", "X" * 300000])
    up_csv = client.post(
        "/api/logs/upload",
        headers=admin_hdrs,
        files={"file": ("oversized.csv", buf.getvalue().encode("utf-8"), "text/csv")},
    )
    assert up_csv.status_code == 201
    assert up_csv.json()["log_file"]["invalid_records"] >= 1

    # Concurrent report generation yields distinct unique report codes without IntegrityError
    def _create_report(idx: int):
        return client.post(
            "/api/reports",
            headers=admin_hdrs,
            json={"title": f"Concurrent Report {idx}", "report_format": "json"},
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_create_report, range(4)))
    codes = {r.json()["report_code"] for r in results}
    assert all(r.status_code == 201 for r in results)
    assert len(codes) == 4
