# VAULTGUARD — 5-Minute Live Hackathon Demo Script

**Golden Rule:** Use a fresh dataset (`backend/sample_logs/attack_graph_demo.json`) — zero hardcoded alert outputs! Have `scripts/start_local_demo.ps1` and `backend/storage/reports/offline_demo_report.pdf` ready as instant backup if venue Wi-Fi drops.

---

### [0:00 – 0:30] 1. The Cybersecurity Problem
> *"SOC teams drown in fragmented authentication, server, and firewall logs. When a breach spans hours and hosts, analysts waste critical time manually stitching spreadsheets—and worse, naive AI wrappers hallucinate timelines and fabricate evidence. We built **VAULTGUARD**: an evidence-first Digital Forensics & Threat Reconstruction platform."*

### [0:30 – 0:50] 2. Open the VAULTGUARD Dashboard (`/`)
- Sign in on `/login` with **Lead Investigator** role.
- Highlight the matte SOC aesthetic (zero fluff, emerald/amber/red semantic hierarchy, tabular telemetry).
- Point out the KPI tiles, Recharts activity timeline, interactive severity donut, top attack source IPs, and honest simulation badge on preview views.

### [0:50 – 1:35] 3–4. Upload Fresh Attack Dataset & Normalization (`/ingestion`)
- Show **PostgreSQL Connected** health badge (`GET /api/health`) and live JWT sign-in.
- Drag & drop `backend/sample_logs/attack_graph_demo.json` (select `Auto-Detect Category`).
- Click **Upload & Normalize**:
  - Watch the real byte-level XHR progress bar hit 100%.
  - Point out: **`12` total / `12` valid**, SHA-256 digest recorded, streaming parser, **zero fake detections triggered during ingestion**.
- *(Optional 10s flex)* Briefly mention `sample_auth_events.csv` catches malformed IPs, bad timestamps, duplicates, and CSV formula injection inside `ingestion_errors`.

### [1:35 – 2:15] 5–6. Run Threat Detection Engine & Show Alerts (`/detections` or API call)
- Trigger `POST /api/detections/run` (keep Swagger/terminal tab ready OR run via PowerShell macro).
- Show generated alerts with **separated `severity` and `confidence`**, transparent 0–100 `risk_score` breakdown, MITRE ATT&CK codes (`T1110.001`, `T1548`, `T1041`), and exact supporting `VG-EVT-*` references.
- Mention idempotency (*re-running returns `0` duplicates*) and false-positive analyst decision audit trail (`detection_decisions`).

### [2:15 – 2:55] 7–8. Incident Investigation & Reconstructed Timeline (`/timeline` → Live Backend)
- Switch to **Live Backend**, click **Run Reconstruction**.
- Show the **Observed Incident Progression** strip: *"Notice we do NOT force a 7-stage kill chain—only stages backed by observed logs appear, and missing telemetry is reported explicitly."*
- Filter by event type/severity, click **Related** on one event to highlight correlated peers via persisted `event_correlations` edges, and show **Confirmed Observation** vs **Suspicious Indicator** vs **Analyst Hypothesis** badges.

### [2:55 – 3:40] 9. Interactive Attack Relationship Graph (`/graph` → Live Backend)
- Load live graph (`attack_graph_demo.json`).
- Point out all **6 node types** (`user_account`, `ip_address`, `server`, `endpoint`, `database`, `protected_resource`) and **4 risk classes** (red critical, amber high, neutral normal, grey unknown).
- Show `k.verma_svc` → `app-srv-01` → `prod-db-02` → `/api/v1/export/payroll_archive` & `/etc/cron.d/sync` → `203.0.113.210 (640 MB)`!
- Click a node → **Supporting Evidence Inspector** displays exact raw log excerpts & NetworkX centrality score. Note isolated `unverified-relay` has **zero decorative edges**.

### [3:40 – 4:20] 10. Grounded RAG AI Investigation Assistant (`/assistant`)
- Ask: *"What happened during this incident and is there evidence of possible data exfiltration?"*
- Highlight the **AI Safety Guardrails** card: read-only, `<untrusted_log_evidence>` prompt-injection isolation, citation verifier stripping hallucinated event IDs, and honest fallback indicator if no external LLM key is active.
- Click a verified `VG-EVT-*` citation chip to show the exact sanitized raw log excerpt.

### [4:20 – 4:55] 11. Generate & Download Forensic PDF Report (`/reports` → Live PDF API)
- Enter title *"Operation Demo Forensic Report"* → click **Generate PDF** → click **PDF** download.
- Open the generated `%PDF-` file in browser: scroll quickly through the **12 structured sections** (executive summary, severity/confidence, affected systems, timeline, evidence SHA-256 manifest, MITRE mappings, analyst observations, remediation, and the explicit **SHA-256 authenticity limitation notice**).

### [4:55 – 5:00] Close
> *"Every single alert, timeline step, graph edge, AI citation, and PDF section is grounded in real verifiable log evidence—ready for production DFIR teams."*

---

## Venue Internet Failure Fallback
1. Run `.\scripts\start_local_demo.ps1` (launches local FastAPI + Vite without Wi-Fi).
2. Or run `backend\.venv\Scripts\python.exe scripts\run_offline_demo.py` to execute steps 1–11 cleanly in the terminal and regenerate `backend/storage/reports/offline_demo_report.pdf`.
