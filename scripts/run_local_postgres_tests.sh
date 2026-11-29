#!/usr/bin/env bash
set -euo pipefail

# Spin up an ephemeral PostgreSQL 18 cluster in /tmp (not inside workspace) for real DB testing
PG_BIN="/usr/lib/postgresql/18/bin"
PG_DATA="/tmp/cs_pg18_data_$$"
PG_LOG="/tmp/cs_pg18_$$.log"
PG_PORT="${PG_PORT:-55432}"
PG_USER="cloudsentinel"
PG_DB="cloudsentinel_test"

cleanup() {
  if [ -d "$PG_DATA" ]; then
    su - postgres -c "$PG_BIN/pg_ctl -D '$PG_DATA' -m immediate stop" >/dev/null 2>&1 || \
      "$PG_BIN/pg_ctl" -D "$PG_DATA" -m immediate stop >/dev/null 2>&1 || true
    rm -rf "$PG_DATA" "$PG_LOG"
  fi
}
trap cleanup EXIT

mkdir -p "$PG_DATA"
chown -R postgres:postgres "$PG_DATA"

su - postgres -c "$PG_BIN/initdb -D '$PG_DATA' --auth=trust --username=postgres" >/dev/null
su - postgres -c "$PG_BIN/pg_ctl -D '$PG_DATA' -l '$PG_LOG' -o '-p $PG_PORT -k /tmp' start" >/dev/null

psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -c "CREATE USER $PG_USER WITH PASSWORD 'cloudsentinel_test';" >/dev/null
psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -c "CREATE DATABASE $PG_DB OWNER $PG_USER;" >/dev/null

export APP_ENV="test"
export DATABASE_URL="postgresql+asyncpg://$PG_USER:cloudsentinel_test@127.0.0.1:$PG_PORT/$PG_DB"
export DATABASE_SYNC_URL="postgresql+psycopg2://$PG_USER:cloudsentinel_test@127.0.0.1:$PG_PORT/$PG_DB"
export TEST_DATABASE_URL="$DATABASE_URL"
export CELERY_TASK_ALWAYS_EAGER="true"

cd "$(dirname "$0")/../backend"
alembic upgrade head
PYTHONPATH=. pytest -v "$@"
