# VAULTGUARD — Final Production Readiness, ML Validation & Benchmark Report

## 1. Final Architecture Overview

```mermaid
flowchart LR
    UI["React 19 + TS + Vite\n(In-Memory JWT Auth)"] -->|"HTTPS / REST + Proxy Headers"| API["FastAPI Modular API\n(Uvicorn + Trusted-Proxy Rate Limiter)"]
    API --> PG["PostgreSQL 16 / SQLite Demo\n(17 Tables · Alembic 0001→0005 · Workspace Isolation)"]
    API --> ING["Streaming Parser & Validator\n(CSV/JSON/JSONL + SHA-256 Vault + UTC Normalization)"]
    API --> DET["Deterministic Rules\n(6 MITRE ATT&CK Rules)"]
    API --> ML["Isolation Forest ML\n(iforest_v1 · 12 Features · Benign-Only Baseline)"]
    API --> REC["Union-Find Reconstructor + NetworkX\n(O(N) Sliding Window · Graph Metrics)"]
    API --> AI["Read-Only RAG Assistant\n(Sanitizer · Workspace Retrieval · IP/Citation Validator)"]
    API --> PDF["ReportLab 12-Section PDF Vault\n(SHA-256 Snapshot & Custody Trail)"]
```

---

## 2. API Surface Summary (`/api`)

| Domain | Endpoints | Auth / RBAC |
|---|---|---|
| **Observability** | `GET /api/health` | Public (`503` if DB or vault storage fails; optional `ai_provider` never degrades core health) |
| **Auth** | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` | Public register/login (policy-controlled); `logout` revokes JWT `jti` immediately |
| **Ingestion** | `POST /api/logs/upload`, `GET /api/logs`, `GET /api/logs/{id}`, `GET /api/logs/{id}/errors`, `GET /api/events` | `viewer` read; `analyst+` upload (streaming SHA-256, per-workspace dedup) |
| **Deterministic Detection** | `GET /api/detections/rules`, `POST /api/detections/run`, `GET /api/detections`, `GET /api/detections/{id}`, `PATCH /api/detections/{id}/status` | `analyst+` run/triage; `lead_investigator+` confirm |
| **ML Anomaly Detection** | `GET /api/ml/model-info`, `POST /api/ml/anomalies/run` | `analyst+` run; persisted under `detection_source="ml_isolation_forest"` |
| **Reconstruction & Graph** | `POST /api/reconstruction/run`, `GET /api/incidents`, `GET /api/incidents/{id}`, `PATCH /api/incidents/{id}/status`, `POST /api/incidents/{id}/notes`, `GET /api/incidents/{id}/timeline`, `GET /api/incidents/{id}/attack-graph`, `GET /api/graph` | Workspace-scoped; `analyst+` mutate/note |
| **Forensic Vault & Custody** | `GET /api/vault/overview`, `GET /api/vault/custody` | Workspace-scoped SHA-256 file verification against disk |
| **AI Investigation** | `GET /api/assistant/status`, `POST /api/assistant/ask` | Workspace-scoped RAG; strictly read-only |
| **Reports** | `POST /api/reports/generate`, `POST /api/reports`, `GET /api/reports`, `GET /api/reports/{id}`, `GET /api/reports/{id}/download`, `POST /api/reports/{id}/finalize` | `analyst+` generate; `lead_investigator+` finalize |
| **Admin & Audit** | `GET /api/audit`, `GET /api/admin/users`, `POST /api/admin/users`, `PATCH /api/admin/users/{id}` | `lead_investigator+` audit; `admin` user management |

---

## 3. Dataset & ML Evaluation Summary

### Training vs. Evaluation Separation
- **Training Baseline (`iforest_v1`):** `StandardScaler` + `IsolationForest(n_estimators=150, contamination=0.05, random_state=42)` trained strictly on **800 reproducible benign-only entity-window vectors** (`training_policy = "benign_baseline_only"`), incorporating normal after-hours admin maintenance and small non-zero variance on sensitive-file/sudo checks so sklearn tree splitters index all 12 behavioral features without leaking attack payloads.
- **Evaluations:** Separate held-out scenarios (10-scenario suite, 500-row mixed scenario, and CICIDS2017/UNSW-NB15 schema-mapped behavioral surrogate flows). *Note:* Schema-mapped network flow tuples act as surrogate behavioral vectors only and do not substitute for full enterprise host/identity telemetry.

### Measured 10-Scenario Held-Out Ablation (`test_ml_validation_comprehensive.py`)
- **Scenarios:** (1) Benign admin, (2) Repeated failed auth, (3) Unusual outbound transfer, (4) Unusual destination hosts, (5) Privilege escalation, (6) Low-and-slow probes, (7) Port diversity, (8) Normal after-hours maintenance, (9) Duplicate/noisy benign logs, (10) Missing/malformed attributes.
- **Model Load Time:** `~93–260 ms` | **Inference Latency:** `~360–1269 ms` | **Peak Traced Memory:** `~3.53 MiB` | **ML PR-AUC:** `0.792`

| Layer | Precision | Recall | F1-Score | FPR | TP / FP / FN | Notes |
|---|---|---|---|---|---|---|
| **Deterministic Rules (`DET-*`)** | `1.000` | `0.733` | `0.846` | `0.000` | `11 / 0 / 4` | High precision; misses low-and-slow / unthresholded fan-out |
| **Isolation Forest ML (`iforest_v1`)** | `1.000` | `0.667` | `0.800` | `0.000` | `10 / 0 / 5` | Catches low-and-slow & after-hours FP=0; misses pure-priv-esc / moderate internal fan-out |
| **Hybrid (`Rules ∪ ML`)** | `1.000` | `1.000` | `1.000` | `0.000` | `15 / 0 / 0` | Advisory ML findings never overwrite confirmed deterministic verdicts |

### Official 500-Row Mixed Scenario (`test_ml_anomaly_engine.py`)
- **Composition:** 440 benign operational rows + 60 malicious attack rows (3 APT actors).
- **Results:** `68` deterministic rule alerts, `3` ML anomalies (`3/3` APT actors, `0` benign FPs), detection latency `485.47 ms`, peak traced memory `3.529 MiB`.

---

## 4. Reconstruction Scaling Benchmark (`test_reconstruction_benchmark.py`)

Measured under Python `tracemalloc` instrumentation using sliding-window hash buckets (`_max_bucket_links=16`) + Union-Find + NetworkX:

| Events (`N`) | Runtime (ms) | Peak Traced Mem (MiB) | Incidents | Graph Nodes | Graph Edges |
|---|---|---|---|---|---|
| `500` | `852.22` | `2.25` | `20` | `60` | `40` |
| `1,000` | `1729.21` | `4.39` | `40` | `100` | `80` |
| `5,000` | `11962.03` | `21.98` | `200` | `120` | `100` |
| `10,000` | `22007.09` | `44.05` | `400` | `120` | `100` |

---

## 5. Security, Proxy Topology, Backup & Setup

- **Secret Hygiene:** `.env` excluded in `.gitignore`; Git history verified clean; `JWT_SECRET_KEY` requires >=32 chars and character diversity outside `app_env=test`; non-empty `BOOTSTRAP_ADMIN_PASSWORD` enforces >=12-char mixed complexity outside `test`; Gemini keys transmitted strictly via `x-goog-api-key` header.
- **Reverse-Proxy Trust (`render.yaml`):** Render terminates TLS outside containers over private proxy IPs (`10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`). `resolve_client_ip()` parses `X-Forwarded-For` right-to-left stripping only `TRUSTED_PROXY_CIDRS` hops, preventing spoofed headers from untrusted peers bypassing `RateLimitMiddleware`. Persistent `/data` disk in `render.yaml` is paired with `plan: starter`.
- **Database Backup / Restore:** Automated PostgreSQL dump + SHA-256 verification via `scripts/backup_postgres.ps1` / `scripts/backup_postgres.sh`; restore with `pg_restore --clean --if-exists --dbname=$DATABASE_URL <dump>`.
- **Local Demo Launch:** Run `.\scripts\start_local_demo.ps1` (Windows PowerShell 5.1) or `python scripts/run_offline_demo.py`. Use non-`.local` email domains (e.g., `@vaultguard.dev`) for bootstrap/login due to `EmailStr` RFC validation.

---

## 6. Known Limitations

1. Live PostgreSQL server (`postgres:16`) and Docker Engine are absent on the local Windows build host; live Postgres `alembic upgrade head` (`0001→0005`) and container builds must run in GitHub Actions CI (`postgres-migrations` job) or a Docker/Postgres-equipped host before production release.
2. Semantic RAG reranking (`all-MiniLM-L6-v2` via `sentence-transformers`) gracefully degrades to lexical retrieval + deterministic fallback when optional embedding weights are not installed.
3. Unsupervised Isolation Forest exhibits lower standalone sensitivity on single-axis privilege-escalation events or low-volume network flows (`norm ~ 0.48`), requiring the hybrid pairing with VAULTGUARD's 6 deterministic MITRE rules.
