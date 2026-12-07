#!/usr/bin/env bash
# =============================================================================
# 03_pgvector.sh - install the pgvector extension on a fresh volume.
#
# CREATE EXTENSION for an untrusted extension is a superuser operation. The
# container bootstrap user performs it once; the extension stays superuser-owned
# because PostgreSQL has no ALTER EXTENSION ... OWNER. Alembic 0003 verifies the
# extension and creates the policy_chunks table as compliance_owner.
#
# Existing volumes: run the same SQL once via `docker compose exec` (documented
# in README) before applying migration 0003.
# =============================================================================
set -Eeuo pipefail

psql \
  --set=ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=schema="$DB_SCHEMA" \
  --set=owner_user="$DB_OWNER_USER" \
  --set=app_user="$DB_APP_USER" \
  --set=reader_user="$DB_READER_USER" \
  <<'SQL'
\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA :"schema";

-- The extension's type and operators live in the compliance schema; both app
-- roles already have USAGE on that schema. Keep type usage explicit.
GRANT USAGE ON TYPE :"schema".vector
  TO :"owner_user", :"app_user", :"reader_user";
SQL

echo "pgvector extension installed in schema ${DB_SCHEMA}."
