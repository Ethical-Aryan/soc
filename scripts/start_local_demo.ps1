# VAULTGUARD Local Offline Fallback Launcher (Windows PowerShell)
# Starts FastAPI (:8000) + Vite Frontend (:5173) if venue internet fails.
# Uses PostgreSQL when DATABASE_URL is set, otherwise creates a clearly isolated local demo SQLite DB.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $root "backend"
$frontend = Join-Path $root "frontend"

$pyExe = Join-Path $backend ".venv\Scripts\python.exe"
$jwtSecret = & $pyExe -c "import secrets; print(secrets.token_hex(32))"

if (-not $env:DATABASE_URL) {
    $demoDb = Join-Path $backend "storage\offline_demo.db"
    New-Item -ItemType Directory -Force -Path (Split-Path $demoDb) | Out-Null
    $env:APP_ENV = "test"
    $env:ALLOW_NON_POSTGRES_DB = "true"
    $env:DATABASE_URL = "sqlite:///$($demoDb -replace '\\','/')"
    Write-Warning "DATABASE_URL not set — running OFFLINE FALLBACK SQLite demo DB at $demoDb (not for production!)."
}

$env:JWT_SECRET_KEY = if ($env:JWT_SECRET_KEY) { $env:JWT_SECRET_KEY } else { $jwtSecret }
$env:ALLOW_SELF_REGISTRATION = "true"
$env:ENABLE_API_DOCS = "true"
$env:CORS_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"

# Ensure tables exist in offline SQLite mode
if ($env:DATABASE_URL.StartsWith("sqlite")) {
    Set-Location $backend
    & ".venv\Scripts\python.exe" -c "import app.models; from app.db.base import Base; from app.db.session import get_engine; Base.metadata.create_all(bind=get_engine())"
}

Write-Output "Starting VAULTGUARD Backend on http://127.0.0.1:8000 (Swagger: /docs)..."
Start-Process -FilePath (Join-Path $backend ".venv\Scripts\uvicorn.exe") `
    -ArgumentList "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory $backend

Write-Output "Starting VAULTGUARD Frontend on http://127.0.0.1:5173..."
Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev", "--", "--host", "127.0.0.1" `
    -WorkingDirectory $frontend

Write-Output "Local fallback demo launched. Close the spawned console windows to stop."
