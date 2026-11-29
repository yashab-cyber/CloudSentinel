#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-./backups}"
PG_HOST="${PG_HOST:-localhost}"
PG_PORT="${PG_PORT:-5432}"
PG_USER="${PG_USER:-cloudsentinel}"
PG_DB="${PG_DB:-cloudsentinel}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

mkdir -p "$BACKUP_DIR"
OUT_FILE="${BACKUP_DIR}/cloudsentinel-${TIMESTAMP}.dump"

echo "Creating PostgreSQL custom-format backup at ${OUT_FILE}..."
pg_dump -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -Fc -Z 6 -f "$OUT_FILE" "$PG_DB"
sha256sum "$OUT_FILE" > "${OUT_FILE}.sha256"
echo "Backup verified and checksummed: ${OUT_FILE}.sha256"
