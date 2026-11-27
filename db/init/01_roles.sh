#!/usr/bin/env bash
# =============================================================================
# 01_roles.sh - idempotent bootstrap of least-privilege database roles.
#
# Executed by the official postgres image exactly once, on first initialization
# of an empty data volume, as the bootstrap superuser.
#
# Role model:
#   owner  -> owns schema/objects, used only by migrations (DDL)
#   app    -> DML only: SELECT/INSERT everywhere, column-level UPDATE on the
#             run ledger. No DDL, no DELETE, no TRUNCATE.
#   reader -> SELECT only, with default_transaction_read_only=on enforced.
# =============================================================================
set -Eeuo pipefail

required_vars=(
  DB_NAME
  DB_SCHEMA
  DB_OWNER_USER
  DB_OWNER_PASSWORD
  DB_APP_USER
  DB_APP_PASSWORD
  DB_READER_USER
  DB_READER_PASSWORD
)

for var in "${required_vars[@]}"; do
  if [[ -z "${!var:-}" ]]; then
    echo "FATAL: required environment variable ${var} is not set" >&2
    exit 1
  fi
done

psql \
  --set=ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=db_name="$DB_NAME" \
  --set=schema="$DB_SCHEMA" \
  --set=owner_user="$DB_OWNER_USER" \
  --set=owner_password="$DB_OWNER_PASSWORD" \
  --set=app_user="$DB_APP_USER" \
  --set=app_password="$DB_APP_PASSWORD" \
  --set=reader_user="$DB_READER_USER" \
  --set=reader_password="$DB_READER_PASSWORD" \
  <<'SQL'
\set ON_ERROR_STOP on

-- ---------------------------------------------------------------------------
-- 1. Roles (created only when absent; passwords are always re-applied).
-- ---------------------------------------------------------------------------
SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
  :'owner_user'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'owner_user')
\gexec

SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
  :'app_user'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')
\gexec

SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
  :'reader_user'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'reader_user')
\gexec

ALTER ROLE :"owner_user"  WITH LOGIN PASSWORD :'owner_password';
ALTER ROLE :"app_user"    WITH LOGIN PASSWORD :'app_password';
ALTER ROLE :"reader_user" WITH LOGIN PASSWORD :'reader_password';

-- ---------------------------------------------------------------------------
-- 2. Per-role session guardrails (defense in depth, not just grants).
-- ---------------------------------------------------------------------------
ALTER ROLE :"owner_user"  SET statement_timeout = '5min';
ALTER ROLE :"owner_user"  SET idle_in_transaction_session_timeout = '2min';

ALTER ROLE :"app_user"    SET statement_timeout = '30s';
ALTER ROLE :"app_user"    SET lock_timeout = '10s';
ALTER ROLE :"app_user"    SET idle_in_transaction_session_timeout = '60s';

ALTER ROLE :"reader_user" SET default_transaction_read_only = on;
ALTER ROLE :"reader_user" SET statement_timeout = '30s';
ALTER ROLE :"reader_user" SET idle_in_transaction_session_timeout = '60s';

-- ---------------------------------------------------------------------------
-- 3. Database-level privileges.
-- ---------------------------------------------------------------------------
REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name"
  TO :"owner_user", :"app_user", :"reader_user";

ALTER DATABASE :"db_name" OWNER TO :"owner_user";
ALTER DATABASE :"db_name" SET timezone TO 'UTC';

-- ---------------------------------------------------------------------------
-- 4. Schema-level privileges.
-- ---------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS :"schema" AUTHORIZATION :"owner_user";
REVOKE ALL ON SCHEMA :"schema" FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA :"schema" TO :"owner_user";
GRANT USAGE ON SCHEMA :"schema" TO :"app_user", :"reader_user";

-- `public` is owned by `pg_database_owner` (i.e. the database owner); the app
-- roles get USAGE only, never CREATE. USAGE is kept for type/function lookup.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public
  TO :"owner_user", :"app_user", :"reader_user";

-- Resolve unqualified application objects inside the compliance schema.
ALTER ROLE :"owner_user"  SET search_path = :"schema", public;
ALTER ROLE :"app_user"    SET search_path = :"schema", public;
ALTER ROLE :"reader_user" SET search_path = :"schema", public;

-- ---------------------------------------------------------------------------
-- 5. Default privileges for objects created later by Alembic migrations.
--    Deliberately no UPDATE/DELETE by default; mutable tables must opt in
--    with an explicit, reviewable GRANT in their migration.
-- ---------------------------------------------------------------------------
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_user" IN SCHEMA :"schema"
  GRANT SELECT, INSERT ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_user" IN SCHEMA :"schema"
  GRANT SELECT ON TABLES TO :"reader_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_user" IN SCHEMA :"schema"
  GRANT USAGE, SELECT ON SEQUENCES TO :"app_user", :"reader_user";
SQL

echo "Bootstrap roles and grants applied successfully."
