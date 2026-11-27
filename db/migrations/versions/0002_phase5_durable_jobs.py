"""Phase 5: durable LangGraph checkpoints and the PostgreSQL job queue.

Revision ID: 0002_phase5_durable_jobs
Revises: 0001_phase1_baseline
Create Date: 2026-11-23

The checkpoint DDL mirrors the tables installed by the pinned
``langgraph-checkpoint-postgres==3.2.1`` library. Creating them here (and
recording the library's migration version) means Alembic owns the objects,
privileges are explicit, and ``AsyncPostgresSaver.setup()`` becomes a no-op.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alembic import op
from core.config import get_settings
from sqlalchemy import text

revision: str = "0002_phase5_durable_jobs"
down_revision: str | None = "0001_phase1_baseline"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Number of migrations shipped by langgraph-checkpoint-postgres 3.2.1.
_LIBRARY_CHECKPOINT_VERSION = 9


def _ident(name: str) -> str:
    """Quote a role/schema identifier; refuse anything but a simple identifier."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise ValueError(f"unsafe SQL identifier: {name!r}")
    return f'"{name}"'


def upgrade() -> None:
    settings = get_settings()
    schema = _ident(settings.db_schema)
    app = _ident(settings.db_app_user)
    reader = _ident(settings.db_reader_user)
    q = f"{schema}."

    statements = (
        f"""
        CREATE TABLE IF NOT EXISTS {q}checkpoint_migrations (
            v INTEGER PRIMARY KEY
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {q}checkpoints (
            thread_id TEXT NOT NULL,
            checkpoint_ns TEXT NOT NULL DEFAULT '',
            checkpoint_id TEXT NOT NULL,
            parent_checkpoint_id TEXT,
            type TEXT,
            checkpoint JSONB NOT NULL,
            metadata JSONB NOT NULL DEFAULT '{{}}',
            PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {q}checkpoint_blobs (
            thread_id TEXT NOT NULL,
            checkpoint_ns TEXT NOT NULL DEFAULT '',
            channel TEXT NOT NULL,
            version TEXT NOT NULL,
            type TEXT NOT NULL,
            blob BYTEA,
            PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {q}checkpoint_writes (
            thread_id TEXT NOT NULL,
            checkpoint_ns TEXT NOT NULL DEFAULT '',
            checkpoint_id TEXT NOT NULL,
            task_id TEXT NOT NULL,
            idx INTEGER NOT NULL,
            channel TEXT NOT NULL,
            type TEXT,
            blob BYTEA NOT NULL,
            task_path TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
        )
        """,
        f"CREATE INDEX IF NOT EXISTS checkpoints_thread_id_idx ON {q}checkpoints (thread_id)",
        "CREATE INDEX IF NOT EXISTS checkpoint_blobs_thread_id_idx "
        f"ON {q}checkpoint_blobs (thread_id)",
        "CREATE INDEX IF NOT EXISTS checkpoint_writes_thread_id_idx "
        f"ON {q}checkpoint_writes (thread_id)",
        f"""
        CREATE TABLE IF NOT EXISTS {q}audit_jobs (
            job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            thread_id TEXT NOT NULL UNIQUE
                CHECK (length(thread_id) BETWEEN 8 AND 128),
            file_path TEXT NOT NULL CHECK (length(file_path) BETWEEN 1 AND 4096),
            status TEXT NOT NULL CHECK (status IN (
                'QUEUED', 'RUNNING', 'AWAITING_REVIEW',
                'COMPLETED', 'REJECTED', 'FAILED'
            )),
            auto_approve BOOLEAN NOT NULL DEFAULT false,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 3,
            locked_at TIMESTAMPTZ,
            error_message TEXT,
            reviewer_note TEXT,
            run_id UUID REFERENCES {q}audit_runs (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            CONSTRAINT audit_jobs_attempts_bounded
                CHECK (attempts >= 0 AND attempts <= max_attempts),
            CONSTRAINT audit_jobs_lock_matches_status
                CHECK ((status = 'RUNNING') = (locked_at IS NOT NULL))
        )
        """,
        f"COMMENT ON TABLE {q}audit_jobs IS "
        "'Durable job queue; lifecycle columns are updated by the app role.'",
        "CREATE INDEX IF NOT EXISTS audit_jobs_status_created_idx "
        f"ON {q}audit_jobs (status, created_at)",
        f"CREATE INDEX IF NOT EXISTS audit_jobs_locked_at_idx ON {q}audit_jobs (locked_at)",
        f"""
        CREATE TRIGGER trg_audit_jobs_updated_at
            BEFORE UPDATE ON {q}audit_jobs
            FOR EACH ROW EXECUTE FUNCTION set_updated_at()
        """,
        # The checkpointer does upserts and deletes; the queue needs lifecycle
        # UPDATE but no DELETE. Readers get SELECT only.
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON {q}checkpoints, "
        f"{q}checkpoint_blobs, {q}checkpoint_writes TO {app}",
        f"GRANT SELECT ON {q}checkpoints, {q}checkpoint_blobs, {q}checkpoint_writes TO {reader}",
        f"GRANT SELECT, INSERT, UPDATE ON {q}audit_jobs TO {app}",
        f"GRANT SELECT ON {q}audit_jobs TO {reader}",
        f"GRANT SELECT, INSERT ON {q}checkpoint_migrations TO {app}",
        f"GRANT SELECT ON {q}checkpoint_migrations TO {reader}",
    )
    for statement in statements:
        op.execute(text(statement))

    for version in range(_LIBRARY_CHECKPOINT_VERSION + 1):
        op.get_bind().execute(
            text(
                f"INSERT INTO {q}checkpoint_migrations (v) VALUES (:v) ON CONFLICT (v) DO NOTHING"
            ),
            {"v": version},
        )


def downgrade() -> None:
    """Phase 5 evidence is append-only; drop the volume to reverse it."""
