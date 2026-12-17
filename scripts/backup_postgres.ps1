# VAULTGUARD PostgreSQL Backup Script (Windows PowerShell)
# Requires `pg_dump` on PATH and DATABASE_URL set in environment.
param(
    [string]$OutputDir = "backups",
    [int]$RetentionDays = 14
)

$ErrorActionPreference = "Stop"

if (-not $env:DATABASE_URL) {
    throw "DATABASE_URL environment variable is required (never hardcode credentials)."
}
if (-not (Get-Command pg_dump -ErrorAction SilentlyContinue)) {
    throw "pg_dump not found on PATH. Install PostgreSQL client tools first."
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$dumpFile = Join-Path $OutputDir "vaultguard_$timestamp.dump"

# Strip SQLAlchemy driver suffix if present for pg_dump compatibility
$pgUrl = $env:DATABASE_URL -replace '^postgresql\+psycopg://', 'postgresql://'
pg_dump --format=custom --no-owner --no-privileges --file="$dumpFile" "$pgUrl"
if ($LASTEXITCODE -ne 0) {
    throw "pg_dump failed with exit code $LASTEXITCODE"
}

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dumpFile).Hash.ToLowerInvariant()
Set-Content -LiteralPath "$dumpFile.sha256" -Value "$hash  $(Split-Path -Leaf $dumpFile)" -Encoding UTF8

# Retention pruning
$cutoff = (Get-Date).AddDays(-$RetentionDays)
Get-ChildItem -LiteralPath $OutputDir -Filter "vaultguard_*.dump*" |
    Where-Object { $_.LastWriteTime -lt $cutoff } |
    Remove-Item -Force

Write-Output "Backup complete: $dumpFile"
Write-Output "SHA-256: $hash"
Write-Output "Restore example: pg_restore --clean --if-exists --dbname=`$DATABASE_URL '$dumpFile'"
