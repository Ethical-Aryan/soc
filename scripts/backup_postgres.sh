#!/usr/bin/env sh
# VAULTGUARD PostgreSQL Backup Script (Linux / macOS / Cron)
set -eu

OUTPUT_DIR="${1:-backups}"
RETENTION_DAYS="${2:-14}"

: "${DATABASE_URL:?DATABASE_URL environment variable must be set}"

mkdir -p "$OUTPUT_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DUMP_FILE="$OUTPUT_DIR/vaultguard_${STAMP}.dump"
PG_URL="$(echo "$DATABASE_URL" | sed 's|^postgresql+psycopg://|postgresql://|')"

pg_dump --format=custom --no-owner --no-privileges --file="$DUMP_FILE" "$PG_URL"
sha256sum "$DUMP_FILE" > "${DUMP_FILE}.sha256"
find "$OUTPUT_DIR" -name "vaultguard_*.dump*" -mtime +"$RETENTION_DAYS" -delete

echo "Backup complete: $DUMP_FILE"
cat "${DUMP_FILE}.sha256"
echo "Restore: pg_restore --clean --if-exists --dbname=\"\$PG_URL\" \"$DUMP_FILE\""
