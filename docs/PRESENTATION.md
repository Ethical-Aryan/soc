# VAULTGUARD — Hackathon Pitch Deck (10 Slides)

## Slide 1 — Title
**VAULTGUARD**  
*Intelligent Digital Forensics & Cyber Threat Reconstruction Platform*  
Evidence-first SOC platform turning raw logs into defensible investigations.

## Slide 2 — The Problem
- Multi-stage breaches leave clues split across SSH, Windows, web, and firewall logs.
- Analysts spend hours manually correlating timestamps, IPs, and accounts.
- Many "AI security" tools wrap an LLM directly around raw logs—risking hallucinations, fake timelines, and prompt injection.

## Slide 3 — Our Solution
- **Ingest & Normalize** CSV/JSON securely with streaming SHA-256 custody.
- **Detect** with 6 explainable pure-Python rules (zero LLM dependency).
- **Reconstruct** honest timelines & entity graphs with explicit missing-evidence flags.
- **Explain** via a read-only, citation-verified RAG assistant.
- **Report** downloadable 12-section forensic PDFs.

## Slide 4 — Architecture
- **Frontend:** React + TypeScript + Vite + Tailwind CSS + Recharts + React Flow (`@xyflow/react`)
- **Backend:** FastAPI Modular Monolith, SQLAlchemy 2.0, Alembic (`0001 → 0004`), NetworkX, ReportLab
- **Database:** PostgreSQL 16 (`UUID`, `INET`, `JSONB`, `TIMESTAMPTZ` — 15 tables)
- **Strict Layering:** Pure `app/engine/` decoupled from HTTP and ORM layers

## Slide 5 — Secure Ingestion & Evidence Integrity
- Streaming 64 KB disk pipeline (O(1) RAM) rejecting binaries, null bytes, oversized files, and duplicate hashes.
- Preserves raw evidence untouched; captures malformed rows in `ingestion_errors` (never silently dropped).
- Flags CSV formula injection (`= + - @`) and honestly states hashes alone do not prove original source authenticity.

## Slide 6 — Explainable Detection & Risk Scoring
- 6 independent rule modules: Brute Force, Suspicious Login, Privilege Escalation, Multi-Signal Account Compromise, Data Access Anomaly, Network Anomaly.
- **Severity ≠ Confidence** — transparent 0–100 score factoring volume, impact, confidence, and host criticality.
- Full analyst false-positive triage audit trail (`detection_decisions`).

## Slide 7 — Honest Reconstruction & Interactive Attack Graph
- Union-Find deterministic correlation (`session_id`, `detection_id`, `ip_pivot`, `source_ip`, `username`, `hostname`).
- Never forces predefined kill chains or invents missing stages.
- Aggregated weighted React Flow edges + NetworkX choke-point centrality keep hundreds of events smooth.

## Slide 8 — Prompt-Injection-Resistant RAG AI Assistant
- Treats all uploaded logs as **untrusted data** inside `<untrusted_log_evidence>` blocks.
- Detects & neutralizes injection text (`ignore previous instructions`, delimiter escapes, verdict tampering).
- Post-generation validator strips hallucinated `event_id` citations; gracefully degrades offline without LLM key.

## Slide 9 — Security & QA Verification
- **42 / 42 automated tests passed (`88%` coverage)** covering OWASP SQLi, XSS, RBAC, JWT tampering, upload exploits, path traversal, rate limiting (`429`), DB cascades, AI grounding, and real `%PDF-` generation.
- Full Alembic `0001 → 0004` upgrade/downgrade roundtrip verified.

## Slide 10 — Deployment & Roadmap
- Production blueprints: **Vercel** (frontend) + **Render / Docker** (non-root FastAPI) + **Managed PostgreSQL** + backup scripts + offline fallback.
- Next milestones: Redis distributed rate limiter, S3 Object Lock evidence vault, Sigma/YAML custom rule builder, live Playwright CI visual regression.
