#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <backup_file.dump>"
  exit 1
fi

DUMP_FILE="$1"
if [ -f "${DUMP_FILE}.sha256" ]; then
  sha256sum -c "${DUMP_FILE}.sha256"
fi
pg_restore --list "$DUMP_FILE" > /dev/null
echo "Backup archive ${DUMP_FILE} passed integrity check."
