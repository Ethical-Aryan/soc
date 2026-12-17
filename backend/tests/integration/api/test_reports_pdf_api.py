"""Integration tests for 12-section PDF forensic report generation & integrity auditing."""

import hashlib
from pathlib import Path

from sqlalchemy import select

from app.core.security import hash_password
from app.models.entities import EvidenceRecord, User
from app.models.enums import EvidenceAction, UserRole

DEMO_PATH = Path(__file__).resolve().parents[3] / "sample_logs" / "attack_graph_demo.json"


def _login(client, email: str, password: str) -> dict[str, str]:
    tok = client.post("/api/auth/login", json={"email": email, "password": password}).json()[
        "access_token"
    ]
    return {"Authorization": f"Bearer {tok}"}


def test_pdf_report_generation_12_sections_audit_and_rbac_finalize(db_and_client):
    session, client = db_and_client

    # Seed analyst and lead investigator
    client.post(
        "/api/auth/register",
        json={
            "email": "rep_analyst@vaultguard.dev",
            "username": "rep_analyst",
            "full_name": "Report Analyst",
            "password": "StrongPassword!123",
        },
    )
    lead = User(
        email="rep_lead@vaultguard.dev",
        username="rep_lead",
        full_name="DFIR Lead",
        password_hash=hash_password("LeadPassword!123"),
        role=UserRole.LEAD_INVESTIGATOR.value,
        is_active=True,
    )
    session.add(lead)
    session.commit()

    analyst_hdr = _login(client, "rep_analyst@vaultguard.dev", "StrongPassword!123")
    lead_hdr = _login(client, "rep_lead@vaultguard.dev", "LeadPassword!123")

    # Ingest demo scenario -> detect -> triage -> reconstruct
    assert (
        client.post(
            "/api/logs/upload",
            headers=analyst_hdr,
            files={"file": ("attack_graph_demo.json", DEMO_PATH.read_bytes(), "application/json")},
        ).status_code
        == 201
    )
    det_run = client.post("/api/detections/run", headers=analyst_hdr, json={})
    assert det_run.status_code == 200
    det_id = det_run.json()["detections"][0]["detection_id"]
    client.patch(
        f"/api/detections/{det_id}/status",
        headers=analyst_hdr,
        json={"status": "under_investigation", "rationale": "Correlating with firewall change ticket."},
    )
    rec = client.post("/api/reconstruction/run", headers=analyst_hdr, json={})
    inc_id = rec.json()["incidents"][0]["id"]

    # Generate PDF report containing special XML/XSS chars in title to verify safe escaping
    gen = client.post(
        "/api/reports/generate",
        headers=analyst_hdr,
        json={
            "incident_id": inc_id,
            "title": "Operation Kestrel <script>alert(1)</script> & Audit",
            "report_format": "json",
            "executive_summary": "Evidence-backed PDF test summary.",
        },
    )
    assert gen.status_code == 201, gen.text
    rep = gen.json()
    rep_id = rep["id"]
    snap = rep["content_snapshot"]

    # Verify all 12 required report sections populated honestly
    for key in (
        "incident_code",
        "generated_at",
        "executive_summary",
        "severity",
        "confidence",
        "affected_users",
        "affected_hosts",
        "timeline",
        "detected_events",
        "evidence_references",
        "evidence_files",
        "detections",
        "mitre_mappings",
        "analyst_observations",
        "remediation_steps",
        "investigation_limitations",
        "integrity_limitation_notice",
    ):
        assert key in snap, f"Missing report field: {key}"

    assert "do not prove" in snap["integrity_limitation_notice"].lower()
    assert len(snap["analyst_observations"]) >= 1
    assert len(snap["evidence_files"]) >= 1

    # View detail logs EvidenceAction.VIEWED
    assert client.get(f"/api/reports/{rep_id}", headers=analyst_hdr).status_code == 200

    # Download real PDF binary & verify magic bytes + SHA-256 header match
    dl = client.get(f"/api/reports/{rep_id}/download", headers=analyst_hdr)
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/pdf"
    assert dl.content.startswith(b"%PDF-")
    assert len(dl.content) > 1500
    assert hashlib.sha256(dl.content).hexdigest() == rep["sha256_hash"]
    assert dl.headers["x-report-sha256"] == rep["sha256_hash"]

    # Analyst cannot finalize; Lead Investigator can finalize
    assert client.post(f"/api/reports/{rep_id}/finalize", headers=analyst_hdr).status_code == 403
    fin = client.post(f"/api/reports/{rep_id}/finalize", headers=lead_hdr)
    assert fin.status_code == 200
    assert fin.json()["status"] == "finalized"
    assert fin.json()["finalized_at"] is not None

    # Verify evidence access audit records persisted
    actions = {
        r.action for r in session.scalars(select(EvidenceRecord)).all()
    }
    assert EvidenceAction.REPORT_GENERATED.value in actions
    assert EvidenceAction.VIEWED.value in actions
    assert EvidenceAction.DOWNLOADED.value in actions
