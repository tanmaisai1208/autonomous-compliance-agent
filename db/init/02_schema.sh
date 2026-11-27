#!/usr/bin/env bash
# =============================================================================
# 02_schema.sh - runs the baseline schema as the DDL owner.
#
# Docker executes init scripts alphabetically, so this runs after 01_roles.sh.
# The SQL lives in ./sql/ so the postgres entrypoint does not execute it
# directly without the psql variables below.
# =============================================================================
set -Eeuo pipefail

psql \
  --set=ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=owner_user="$DB_OWNER_USER" \
  --set=schema="$DB_SCHEMA" \
  --set=app_user="$DB_APP_USER" \
  --set=reader_user="$DB_READER_USER" \
  --file=/docker-entrypoint-initdb.d/sql/02_schema.sql

echo "Baseline compliance schema created successfully."
