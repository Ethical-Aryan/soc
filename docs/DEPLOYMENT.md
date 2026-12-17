# VAULTGUARD Production Hosting Guide

This repository (`https://github.com/Ethical-Aryan/soc`, branch `main`) is configured for split cloud hosting:
- **Backend + Managed PostgreSQL:** Render Blueprint ([`render.yaml`](../render.yaml)) using non-root [`infra/docker/backend.Dockerfile`](../infra/docker/backend.Dockerfile) and [`.dockerignore`](../.dockerignore).
- **Frontend (SPA):** Vercel ([`frontend/vercel.json`](../frontend/vercel.json)).

*(Alternatively, run both backend and PostgreSQL anywhere Docker is available with [`infra/docker/docker-compose.yml`](../infra/docker/docker-compose.yml).)*

---

## 1. Deploy Backend + PostgreSQL on Render

1. Sign in to **Render** → **New** → **Blueprint** → connect `Ethical-Aryan/soc` (`main`).
2. Render creates:
   - **`vaultguard-db`** — Managed PostgreSQL 16 (`DATABASE_URL` injected automatically).
   - **`vaultguard-api`** — Docker web service running `alembic upgrade head` then `uvicorn app.main:app` with trusted Render proxy CIDRs (`FORWARDED_ALLOW_IPS`, `TRUSTED_PROXY_CIDRS`).
3. Fill in the prompted `sync: false` environment variables in Render:
   - `CORS_ALLOWED_ORIGINS`: exact Vercel HTTPS URL (e.g. `https://vaultguard-soc.vercel.app`) — production refuses `*` or non-HTTPS origins.
   - `BOOTSTRAP_ADMIN_EMAIL`: initial administrator email (e.g. `admin@your-domain.com`).
   - `BOOTSTRAP_ADMIN_PASSWORD`: initial administrator password (`>= 12` chars with uppercase, lowercase, digit, and symbol).
   - `ALLOW_SELF_REGISTRATION`: keep `"false"` for private access, or set `"true"` for open hackathon/demo signups.
   - **Optional AI Assistant (Groq or Gemini):**
     - `AI_PROVIDER`: `"gemini"` (also auto-routes `gsk_...` Groq keys) or `"openai_compatible"`
     - `AI_API_KEY`: your secret API key *(never commit `.env`)*
     - `AI_MODEL`: `openai/gpt-oss-120b` (Groq) or `gemini-2.0-flash` (Gemini)
4. Verify `GET https://<your-render-service>.onrender.com/api/health` returns `200` (`{"status":"ok","database":"connected"}`).

> **Persistent Storage Note:** `render.yaml` mounts a 1 GB Persistent Disk at `/data` (`plan: starter`). If deploying on Render Free tier without a disk, remove the `plan: starter` and `disk:` blocks in `render.yaml` and set `EVIDENCE_STORAGE_DIR=/tmp/vaultguard/evidence` and `REPORTS_STORAGE_DIR=/tmp/vaultguard/reports` (uploads/PDFs will be ephemeral across restarts).

---

## 2. Deploy Frontend on Vercel

1. Sign in to **Vercel** → **Add New Project** → import `Ethical-Aryan/soc`.
2. Configure:
   - **Root Directory:** `frontend`
   - **Framework Preset:** `Vite`
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
3. Add Environment Variable:
   - `VITE_API_BASE_URL` = `https://<your-render-service>.onrender.com/api`
4. Deploy, then paste your exact `https://<your-app>.vercel.app` origin into Render's `CORS_ALLOWED_ORIGINS` and redeploy/save Render env vars.

---

## 3. Self-Hosted Docker Compose Option

From a server with Docker installed:

```bash
cp .env.example .env
# Edit .env with strong POSTGRES_USER, POSTGRES_PASSWORD, JWT_SECRET_KEY,
# BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_PASSWORD, and CORS_ALLOWED_ORIGINS
docker compose -f infra/docker/docker-compose.yml up -d --build
```

---

## 4. Backup & Recovery

- **PostgreSQL Backups:** Run `scripts/backup_postgres.ps1` (Windows) or `scripts/backup_postgres.sh` (Linux) with `DATABASE_URL` set. Outputs `.dump` + `.sha256` checksums with 14-day retention pruning.
- **Restore Check:**
  ```bash
  sha256sum -c vaultguard_YYYYMMDDTHHMMSSZ.dump.sha256
  pg_restore --clean --if-exists --dbname="$TARGET_DATABASE_URL" vaultguard_YYYYMMDDTHHMMSSZ.dump
  ```

---

## 5. Post-Deploy Verification Checklist

- [ ] `GET https://<api>/api/health` returns `200` (`database: connected`).
- [ ] `GET https://<api>/docs` returns `404` when `ENABLE_API_DOCS=false`.
- [ ] Sign in at `https://<frontend>/login` with zero browser console or CORS errors.
- [ ] Upload a sample log on `/ingestion` → run `Run Rules & ML Scan` on `/detections` → reconstruct on `/incidents` → inspect `/timeline`, `/graph`, `/vault` → ask a question on `/assistant` → generate & download PDF on `/reports`.
