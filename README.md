# VAULTGUARD

**Intelligent Digital Forensics & Cyber Threat Reconstruction Platform**

VAULTGUARD ingests server, authentication, Windows, web, and firewall logs, normalizes them into a canonical UTC schema, evaluates explainable MITRE ATT&CK detection rules, deterministically reconstructs attack timelines and entity graphs, answers grounded analyst questions via a prompt-injection-resistant RAG assistant, and exports 12-section evidence-backed PDF forensic reports.

---

## Architecture Overview

```mermaid
flowchart LR
    UI["React + TS + Vite\n(Vercel)"] -->|"HTTPS / JWT"| API["FastAPI Modular API\n(Render / Docker)"]
    API --> PG[("PostgreSQL 16\n(15 Tables, Alembic)")]
    API --> ENG["Pure Forensic Engine\n(Stream Parser · 6 Rules · Correlator · NetworkX · ReportLab PDF)"]
    API --> AI["Optional Read-Only RAG Layer\n(Prompt-Injection Guard + Citation Validator)"]
    API --> FS[("Evidence & PDF Vault\n(UUID Keys + SHA-256)")]
```

## Core Capabilities
- **Streaming Log Ingestion & Normalization:** Bounded-memory CSV / JSON / JSONL parser across 5 categories (`authentication`, `linux_system`, `windows_security`, `web_server`, `network_firewall`), UTC timestamp normalization, IP/port validation, intra-/cross-file SHA-256 deduplication, preserved `ingestion_errors`, CSV formula-injection flags, and **zero fake detections during ingestion**.
- **Explainable Threat Detection Engine:** 6 independent pure-Python rules (`DET-AUTH-BRUTE-001`, `DET-AUTH-SUSP-002`, `DET-PRIV-ESC-003`, `DET-COMP-IND-004`, `DET-DATA-ANOM-005`, `DET-NET-ANOM-006`) with separated `severity` and `confidence`, transparent 0–100 risk scoring, and append-only analyst false-positive triage history (`detection_decisions`).
- **Deterministic Attack Reconstruction:** Union-Find correlation over `session_id`, `detection_id`, `source_ip`, `username`, `hostname`, and `ip_pivot`. Only reports **evidence-backed stages**, explicitly documents `missing_evidence` & `is_uncertain` links, and separates **Confirmed Observations**, **Suspicious Indicators**, and **Analyst Hypotheses**.
- **Interactive Attack Graph (`@xyflow/react` + NetworkX):** All 6 node types & 6 edge types, 4 risk classes (`critical` red, `high` amber, `normal` neutral, `unknown` grey), weighted edge collapsing for hundreds of events, centrality metrics, incident isolation, and SHA-256 JSON export.
- **Prompt-Injection-Resistant RAG AI Assistant:** Read-only evidence explainer with `<untrusted_log_evidence>` framing, injection detection flags, server-side citation verification stripping hallucinated event IDs, and deterministic offline fallback when no LLM API key is configured.
- **12-Section PDF Forensic Reports:** Pure-Python ReportLab PDF generation with XML-safe escaping, SHA-256 integrity manifest, access audit logging (`REPORT_GENERATED`, `VIEWED`, `DOWNLOADED`), and an explicit integrity disclaimer noting that hashes alone do **not** prove original source authenticity.
- **Security Hardening:** Argon2id password hashing, HS256 JWT auth, least-privilege RBAC (`admin`, `lead_investigator`, `analyst`, `viewer`), strict `extra="forbid"` schemas, parameterized SQLAlchemy queries, sliding-window rate limiting, security headers + HTTPS HSTS, structured JSON logging with secret redaction, and optional Sentry monitoring.

## API Surface (`/api`)
| Tag | Endpoints |
|---|---|
| Health | `GET /api/health` (`200` connected, `503` DB unavailable) |
| Auth | `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me` |
| Dashboard | `GET /api/dashboard/stats` |
| Logs | `POST /api/logs/upload`, `GET /api/logs`, `GET /api/logs/{id}`, `GET /api/logs/{id}/errors` |
| Events | `GET /api/events` |
| Detections | `GET /api/detections/rules`, `POST /api/detections/run`, `GET /api/detections`, `GET /api/detections/{id}`, `PATCH /api/detections/{id}/status` |
| Reconstruction | `POST /api/reconstruction/run`, `GET /api/incidents`, `GET /api/incidents/{id}`, `GET /api/incidents/{id}/timeline`, `GET /api/incidents/{id}/correlations` |
| Graph | `GET /api/graph`, `GET /api/incidents/{id}/graph`, `GET /api/graph/export` |
| AI Assistant | `GET /api/assistant/status`, `POST /api/assistant/ask` |
| Reports | `GET /api/reports`, `POST /api/reports/generate`, `GET /api/reports/{id}`, `GET /api/reports/{id}/download`, `POST /api/reports/{id}/finalize` |

## Database Schema (15 Tables, Alembic `0001 → 0004`)
`users`, `log_files`, `security_events`, `ingestion_errors`, `detection_rules`, `detections`, `detection_events`, `detection_decisions`, `incidents`, `incident_events`, `event_correlations`, `investigation_reports`, `evidence_records`, `audit_logs` *(+ `alembic_version`)*.

## Quick Start (Local Development)
```powershell
Copy-Item .env.example .env
# Generate JWT_SECRET_KEY:
backend\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"

# Backend (PostgreSQL required; set DATABASE_URL in .env)
cd backend
.venv\Scripts\alembic.exe upgrade head
.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev
```

## Sample Datasets
- `backend/sample_logs/attack_graph_demo.json` — multi-stage demo (`k.verma_svc` → `app-srv-01` → `prod-db-02` → `payroll_archive` & `/etc/cron.d/sync` → `203.0.113.210`, plus benign & unknown nodes)
- `backend/sample_logs/auth/sample_auth_events.csv` (includes dup, bad IP, bad timestamp, CSV formula warning)
- `backend/sample_logs/auth/sample_windows_security.json` (`4625`, `4672`, `4698`, missing timestamp)
- `backend/sample_logs/network/sample_firewall_logs.csv` (includes invalid port `99999`)
- `backend/sample_logs/server/sample_web_access.json` & `sample_linux_system.csv`

## Testing & Verification
```powershell
cd backend
.venv\Scripts\pytest.exe -v --cov=app
# To verify against live PostgreSQL:
$env:TEST_DATABASE_URL = "postgresql+psycopg://<USER>:<PASS>@localhost:5432/vaultguard_test"
.venv\Scripts\pytest.exe -v
```
- Latest local run: **42 passed, 0 failed**, **88% statement coverage** (SQLite offline harness; PostgreSQL DDL verified for all 4 migrations).

## Offline Fallback Demo (No Internet Required)
```powershell
# Headless end-to-end pipeline + real PDF generation:
backend\.venv\Scripts\python.exe scripts\run_offline_demo.py

# Or launch interactive FastAPI + React UI locally:
.\scripts\start_local_demo.ps1
```

## Documentation
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Vercel + Render + Managed PostgreSQL, CORS, HTTPS, backups, monitoring & clean-browser checklist
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) — Timed 5-minute live hackathon demo walkthrough
- [docs/PRESENTATION.md](docs/PRESENTATION.md) — 10-slide pitch deck outline
- Backup scripts: `scripts/backup_postgres.ps1` / `scripts/backup_postgres.sh`
