# VAULTGUARD Production Deployment Guide

> **Current Host Status:** No cloud CLI (`vercel`, `render`, `railway`, `flyctl`, `gh`, `docker`) or Git remote is configured on this workstation, so live cloud deployment must be executed after pushing this repository to GitHub and connecting your hosting accounts.

---

## 1. Initialize & Push GitHub Repository

```powershell
cd c:\Codings\hack
git init
git add .
git status   # Confirm .env, node_modules, .venv, and storage uploads are NOT staged!
git commit -m "feat: VAULTGUARD forensic platform release candidate"
git branch -M main
git remote add origin https://github.com/<ORG>/vaultguard.git
git push -u origin main
```

---

## 2. Deploy Backend + Managed PostgreSQL (Render Blueprint)

Repository root includes [`render.yaml`](../render.yaml) and hardened non-root [`infra/docker/backend.Dockerfile`](../infra/docker/backend.Dockerfile).

1. Sign in to **Render** → **New** → **Blueprint** → select your GitHub `vaultguard` repo.
2. Render provisions:
   - **`vaultguard-db`** — Managed PostgreSQL 16 (`connectionString` injected as `DATABASE_URL`; `Settings.validate_database_url` automatically normalizes `postgres://` → `postgresql+psycopg://`).
   - **`vaultguard-api`** — FastAPI Docker web service running `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'`.
3. Set required secret/config env vars in Render dashboard (never commit them):
   - `CORS_ALLOWED_ORIGINS`: exact HTTPS Vercel origin, e.g. `https://vaultguard.vercel.app` *(app refuses to boot in `production` with `*` or non-HTTPS origins)*.
   - `JWT_SECRET_KEY`: auto-generated ≥ 32-char secret by Render (`generateValue: true`).
   - `ALLOW_SELF_REGISTRATION`: `"false"` for locked-down production (`"true"` temporarily only during open hackathon judging).
   - `ENABLE_API_DOCS`: `"false"` in production (no exposed `/docs`, `/redoc`, or debug endpoints).
   - `SENTRY_DSN` *(optional)*: enables Sentry error monitoring (`pip install sentry-sdk` in Dockerfile if used).
   - `AI_PROVIDER` / `AI_API_KEY` *(optional)*: `none` runs deterministic RAG fallback cleanly with zero external dependency.
4. **HTTPS:** Terminated automatically by Render. `RequestContextMiddleware` emits `Strict-Transport-Security` when `X-Forwarded-Proto: https`.
5. **Health Check:** Render polls `GET /api/health` (`200` when PostgreSQL responds to `SELECT 1`, `503` otherwise).

> **Persistent File Storage Note:** Free Render tiers use ephemeral disks. For durable production raw evidence & PDF storage, attach a Render Persistent Disk at `/data` or switch storage helpers to S3-compatible object storage (e.g., R2 / S3) with bucket versioning/Object Lock.

---

## 3. Deploy Frontend (Vercel)

Repository includes [`frontend/vercel.json`](../frontend/vercel.json) with SPA fallback rewrites and strict security headers (`nosniff`, `DENY`, `no-referrer`, `Permissions-Policy`, `HSTS`).

1. Sign in to **Vercel** → **Add New Project** → import GitHub `vaultguard`.
2. Configure:
   - **Root Directory:** `frontend`
   - **Framework Preset:** `Vite`
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
3. Environment Variable:
   - `VITE_API_BASE_URL` = `https://<your-render-service>.onrender.com/api` *(no secrets in `VITE_*`!)*.
4. Deploy and copy the resulting `https://*.vercel.app` URL back into Render's `CORS_ALLOWED_ORIGINS`.

---

## 4. Backup & Recovery

- **Managed Backups:** Enable automatic daily snapshots in Render / Supabase / RDS.
- **Scripted Backups:** Run `scripts/backup_postgres.ps1` (Windows) or `scripts/backup_postgres.sh` (Linux/Cron) with `DATABASE_URL` in env. Produces custom-format `.dump` + `.sha256` verification file with 14-day retention pruning.
- **Recovery Drill:**
  ```bash
  sha256sum -c vaultguard_YYYYMMDDTHHMMSSZ.dump.sha256
  pg_restore --clean --if-exists --dbname="$TARGET_DATABASE_URL" vaultguard_YYYYMMDDTHHMMSSZ.dump
  ```

---

## 5. Pre-Demo Clean Browser Verification Checklist

Run in a fresh **Incognito / Private** window:
- [ ] `GET https://<api>/api/health` returns `200` with `{"status":"ok","database":"connected"}`.
- [ ] `GET https://<api>/docs` returns `404` in production (`ENABLE_API_DOCS=false`).
- [ ] Open `https://<vercel-domain>` → lands cleanly on `/login` with zero console/CORS errors.
- [ ] Navigate to `/ingestion` → sign in with real JWT → upload `attack_graph_demo.json` (`12` valid records, `0` errors).
- [ ] Trigger `/api/detections/run` → verify alerts generated from real ingested records.
- [ ] Navigate to `/timeline` (Live Backend) → click `Run Reconstruction` → verify stages & missing-evidence notes.
- [ ] Navigate to `/graph` (Live Backend) → verify 6 node types, 4 risk colors, zoom/pan, evidence inspector, JSON export.
- [ ] Navigate to `/assistant` → ask *"What happened during this incident?"* → click verified citation chip.
- [ ] Navigate to `/reports` (Live PDF API) → generate PDF → download `%PDF-` file and open cleanly.
- [ ] Confirm `viewer` account receives `403` on upload, detection run, reconstruction, and report generate.
- [ ] Confirm login burst triggers `429 Too Many Requests`.
