-- =============================================================================
-- Baseline schema for the Autonomous Compliance Agent.
--
-- Invoked by db/init/02_schema.sh as the database superuser, which then
-- SET ROLEs to the object owner. Runs once on a fresh volume only; all later
-- changes must be Alembic migrations in db/migrations/.
--
-- PII invariant: only redacted text and PII *metadata* (entity type, offsets,
-- placeholder, confidence) may be persisted. Raw entity values must never
-- appear in this schema, in logs, or in LLM prompts.
-- =============================================================================

\set ON_ERROR_STOP on

SET ROLE :"owner_user";
SET search_path = :"schema", public;
SET TIME ZONE 'UTC';

-- ---------------------------------------------------------------------------
-- Shared trigger: keep updated_at honest without trusting application code.
-- ---------------------------------------------------------------------------
CREATE FUNCTION set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------------------
-- Run ledger: one row per audit attempt. Mutable only in its lifecycle fields.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_runs (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    idempotency_key   TEXT NOT NULL UNIQUE
                          CHECK (length(idempotency_key) BETWEEN 8 AND 128),
    source_path       TEXT NOT NULL CHECK (length(source_path) > 0),
    source_sha256     CHAR(64) NOT NULL CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
    status            TEXT NOT NULL DEFAULT 'PENDING'
                          CHECK (status IN (
                              'PENDING', 'INGESTED', 'REDACTED',
                              'ANALYZED', 'PERSISTED', 'FAILED'
                          )),
    risk_level        TEXT
                          CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    risk_score        NUMERIC(5, 2)
                          CHECK (risk_score BETWEEN 0 AND 100),
    redaction_count   INTEGER NOT NULL DEFAULT 0
                          CHECK (redaction_count >= 0),
    llm_model         TEXT,
    error_message     TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at      TIMESTAMPTZ,
    CONSTRAINT audit_runs_completed_after_created
        CHECK (completed_at IS NULL OR completed_at >= created_at)
);

CREATE TRIGGER trg_audit_runs_updated_at
    BEFORE UPDATE ON audit_runs
    FOR EACH ROW
    EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_audit_runs_status_created
    ON audit_runs (status, created_at DESC);
CREATE INDEX idx_audit_runs_source_sha256
    ON audit_runs (source_sha256);

COMMENT ON TABLE audit_runs IS
    'One row per audit attempt; lifecycle fields are the only columns the app role may UPDATE.';
COMMENT ON COLUMN audit_runs.source_sha256 IS
    'SHA-256 of the raw input, used for deduplication and chain-of-custody.';

-- ---------------------------------------------------------------------------
-- Redacted transcript: exactly one per run, immutable to the app role.
-- ---------------------------------------------------------------------------
CREATE TABLE transcripts (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id            UUID NOT NULL UNIQUE
                          REFERENCES audit_runs (id),
    redacted_text     TEXT NOT NULL CHECK (length(redacted_text) > 0),
    redacted_sha256   CHAR(64) NOT NULL
                          CHECK (redacted_sha256 ~ '^[0-9a-f]{64}$'),
    char_count        INTEGER NOT NULL CHECK (char_count >= 0),
    language          TEXT NOT NULL DEFAULT 'en',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT transcripts_char_count_matches
        CHECK (char_count = length(redacted_text))
);

COMMENT ON TABLE transcripts IS
    'Redacted transcripts only. Raw transcripts and raw PII must never be persisted.';
COMMENT ON COLUMN transcripts.redacted_sha256 IS
    'SHA-256 of redacted_text for integrity verification after storage.';

-- ---------------------------------------------------------------------------
-- PII findings: locations and placeholders only, never the matched values.
-- ---------------------------------------------------------------------------
CREATE TABLE pii_findings (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id            UUID NOT NULL REFERENCES audit_runs (id),
    entity_type       TEXT NOT NULL CHECK (length(entity_type) > 0),
    placeholder       TEXT NOT NULL CHECK (length(placeholder) > 0),
    start_offset      INTEGER NOT NULL CHECK (start_offset >= 0),
    end_offset        INTEGER NOT NULL,
    score             NUMERIC(4, 3) NOT NULL CHECK (score BETWEEN 0 AND 1),
    recognizer_name   TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pii_findings_non_empty_span
        CHECK (end_offset > start_offset)
);

CREATE INDEX idx_pii_findings_run_id ON pii_findings (run_id);

COMMENT ON TABLE pii_findings IS
    'PII metadata only (type, offsets, placeholder, confidence). Raw values are never stored.';
COMMENT ON COLUMN pii_findings.start_offset IS
    'Character offset in the original input; the original text itself is never stored here.';

-- ---------------------------------------------------------------------------
-- LLM risk analysis over the redacted transcript (not the raw input).
-- ---------------------------------------------------------------------------
CREATE TABLE risk_findings (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id            UUID NOT NULL REFERENCES audit_runs (id),
    category          TEXT NOT NULL CHECK (length(category) > 0),
    severity          TEXT NOT NULL
                          CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    summary           TEXT NOT NULL CHECK (length(summary) > 0),
    regulation_refs   JSONB NOT NULL DEFAULT '[]'::jsonb
                          CHECK (jsonb_typeof(regulation_refs) = 'array'),
    confidence        NUMERIC(4, 3) CHECK (confidence BETWEEN 0 AND 1),
    evidence_excerpt  TEXT
                          CHECK (evidence_excerpt IS NULL OR length(evidence_excerpt) <= 1000),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_risk_findings_run_id ON risk_findings (run_id);
CREATE INDEX idx_risk_findings_severity ON risk_findings (severity, created_at DESC);

COMMENT ON TABLE risk_findings IS
    'LLM findings derived exclusively from redacted text. evidence_excerpt must be redacted too.';

-- ---------------------------------------------------------------------------
-- Append-only operational audit trail. No UPDATE/DELETE grant for app role.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_events (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id            UUID NOT NULL REFERENCES audit_runs (id),
    event_type        TEXT NOT NULL CHECK (length(event_type) > 0),
    actor             TEXT NOT NULL DEFAULT 'system',
    payload           JSONB NOT NULL DEFAULT '{}'::jsonb
                          CHECK (jsonb_typeof(payload) = 'object'),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_events_run_created
    ON audit_events (run_id, created_at DESC);

COMMENT ON TABLE audit_events IS
    'Append-only event log. The app role has SELECT/INSERT only; no UPDATE/DELETE.';

-- ---------------------------------------------------------------------------
-- Explicit grants for the baseline objects. (Default privileges in
-- 01_roles.sh cover objects introduced by future migrations.)
-- ---------------------------------------------------------------------------
RESET ROLE;

-- Run ledger: INSERT + read, plus column-scoped UPDATE for lifecycle only.
-- source_path/source_sha256/idempotency_key are intentionally not updatable.
GRANT SELECT, INSERT ON :"schema".audit_runs TO :"app_user";
GRANT UPDATE (
    status,
    risk_level,
    risk_score,
    redaction_count,
    llm_model,
    error_message,
    completed_at,
    updated_at
) ON :"schema".audit_runs TO :"app_user";

-- Compliance evidence is append-only for the application role.
GRANT SELECT, INSERT ON
    :"schema".transcripts,
    :"schema".pii_findings,
    :"schema".risk_findings,
    :"schema".audit_events
TO :"app_user";

-- Read-only auditing/dashboard access.
GRANT SELECT ON ALL TABLES IN SCHEMA :"schema" TO :"reader_user";

-- UUID PKs need no sequences today; granted for forward compatibility.
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA :"schema"
    TO :"app_user", :"reader_user";
