"""Offline fallback end-to-end demonstration runner for VAULTGUARD.

Runs the full 11-step hackathon sequence locally against a fresh isolated database
(using sample_logs/attack_graph_demo.json — zero internet and zero hardcoded alerts).
"""

import os
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
DEMO_FILE = BACKEND_DIR / "sample_logs" / "attack_graph_demo.json"
OUT_PDF = BACKEND_DIR / "storage" / "reports" / "offline_demo_report.pdf"

sys.path.insert(0, str(BACKEND_DIR))


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="vg_offline_demo_") as tmp:
        tmp_path = Path(tmp)
        db_url = os.environ.get("DATABASE_URL") or f"sqlite:///{(tmp_path / 'demo.db').as_posix()}"
        is_sqlite = db_url.startswith("sqlite")

        os.environ["APP_ENV"] = "test"
        os.environ["ALLOW_NON_POSTGRES_DB"] = "true" if is_sqlite else "false"
        os.environ["DATABASE_URL"] = db_url
        os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)
        os.environ["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "evidence")
        os.environ["REPORTS_STORAGE_DIR"] = str(tmp_path / "reports")
        os.environ["ALLOW_SELF_REGISTRATION"] = "true"
        os.environ["AI_PROVIDER"] = "none"
        os.environ["RATE_LIMIT_ENABLED"] = "false"

        from fastapi.testclient import TestClient

        from app.core.config import get_settings
        from app.db.base import Base
        from app.db.session import get_engine, get_session_factory
        from app.main import create_app

        get_settings.cache_clear()
        get_engine.cache_clear()
        get_session_factory.cache_clear()
        engine = get_engine()
        Base.metadata.create_all(bind=engine)

        app = create_app()
        try:
            with TestClient(app) as client:
                print("=== VAULTGUARD OFFLINE FALLBACK DEMO (FRESH DATASET) ===")
                print(
                    f"DB Mode: {'Isolated SQLite (offline fallback)' if is_sqlite else 'PostgreSQL'}"
                )

                health = client.get("/api/health").json()
                print(f"[1] Health Check: status={health['status']} database={health['database']}")

                pw = secrets.token_urlsafe(16)
                reg = client.post(
                    "/api/auth/register",
                    json={
                        "email": "presenter@vaultguard.dev",
                        "username": "presenter",
                        "full_name": "Live Presenter",
                        "password": pw,
                    },
                )
                assert reg.status_code == 201
                tok = client.post(
                    "/api/auth/login",
                    json={"email": "presenter@vaultguard.dev", "password": pw},
                ).json()["access_token"]
                hdr = {"Authorization": f"Bearer {tok}"}

                up = client.post(
                    "/api/logs/upload",
                    headers=hdr,
                    files={
                        "file": (
                            "attack_graph_demo.json",
                            DEMO_FILE.read_bytes(),
                            "application/json",
                        )
                    },
                    data={"log_category": "auto"},
                ).json()
                print(
                    f"[2] Ingestion: file={up['log_file']['original_filename']} "
                    f"total={up['total_records']} valid={up['valid_records']} "
                    f"invalid={up['invalid_records']} dupes={up['duplicate_records']} "
                    f"sha256={up['log_file']['sha256_hash'][:16]}..."
                )

                det = client.post("/api/detections/run", headers=hdr, json={}).json()
                print(
                    f"[3] Threat Detection: scanned={det['events_scanned']} "
                    f"alerts={det['new_detections']}"
                )
                for d in det["detections"]:
                    print(
                        f"    - {d['detection_id']} | {d['rule_code']} | sev={d['severity']} "
                        f"conf={d['confidence']} risk={d['risk_score']} | {d['title']}"
                    )

                rec = client.post("/api/reconstruction/run", headers=hdr, json={}).json()
                inc = rec["incidents"][0]
                print(
                    f"[4] Reconstruction: incident={inc['incident_code']} "
                    f"stages={inc['observed_stages']} correlations={inc['correlation_count']}"
                )

                graph = client.get(f"/api/incidents/{inc['id']}/graph", headers=hdr).json()
                print(
                    f"[5] Attack Graph: nodes={graph['metrics']['node_count']} "
                    f"edges={graph['metrics']['edge_count']} "
                    f"choke_points={[c['label'] for c in graph['metrics']['top_choke_points'][:3]]}"
                )

                ai = client.post(
                    "/api/assistant/ask",
                    headers=hdr,
                    json={
                        "question": "What happened during this incident and is there exfiltration evidence?",
                        "incident_id": inc["id"],
                    },
                ).json()
                print(
                    f"[6] AI Assistant ({ai['metadata']['provider_used']}): "
                    f"confidence={ai['confidence_assessment']} verified_citations={len(ai['citations'])}"
                )
                print(f"    Summary: {ai['answer_summary']}")

                rep = client.post(
                    "/api/reports/generate",
                    headers=hdr,
                    json={
                        "incident_id": inc["id"],
                        "title": f"VAULTGUARD Offline Demo Report ({inc['incident_code']})",
                        "report_format": "json",
                    },
                ).json()
                pdf = client.get(f"/api/reports/{rep['id']}/download", headers=hdr)
                OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
                OUT_PDF.write_bytes(pdf.content)
                print(
                    f"[7] Forensic PDF Report: {rep['report_code']} -> {OUT_PDF} "
                    f"({len(pdf.content)} bytes, sha256={rep['sha256_hash'][:16]}...)"
                )
                print("=== OFFLINE DEMO SUCCEEDED WITH ZERO HARDCODED ALERTS ===")
        finally:
            engine.dispose()


if __name__ == "__main__":
    main()
