"""Phase 6: pgvector policy corpus and HNSW retrieval index.

Revision ID: 0003_phase6_pgvector_policies
Revises: 0002_phase5_durable_jobs
Create Date: 2026-11-24

The vector extension is installed by ``db/init/03_pgvector.sh`` on a fresh
volume because PostgreSQL requires superuser for this untrusted extension. This
migration verifies (and, when already installed, no-ops) the extension, then
creates the table and grants as ``compliance_owner``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alembic import op
from core.config import get_settings
from core.embeddings import EMBEDDING_DIM
from sqlalchemy import text

revision: str = "0003_phase6_pgvector_policies"
down_revision: str | None = "0002_phase5_durable_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ident(name: str) -> str:
    """Quote a schema/role identifier; refuse anything but a simple identifier."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise ValueError(f"unsafe SQL identifier: {name!r}")
    return f'"{name}"'


def upgrade() -> None:
    settings = get_settings()
    schema = _ident(settings.db_schema)
    app = _ident(settings.db_app_user)
    reader = _ident(settings.db_reader_user)
    q = f"{schema}."

    bind = op.get_bind()
    extension = bind.scalar(text("SELECT 1 FROM pg_extension WHERE extname = 'vector'"))
    if extension is None:
        # On a fresh volume db/init/03_pgvector.sh has already installed this.
        # Keep the statement for environments where the extension is trusted or
        # the migration role has been explicitly granted installation rights.
        op.execute(text(f"CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA {schema}"))

    statements = (
        f"""
        CREATE TABLE IF NOT EXISTS {q}policy_chunks (
            chunk_id UUID PRIMARY KEY,
            framework TEXT NOT NULL,
            clause_code TEXT NOT NULL,
            chunk_index INTEGER NOT NULL DEFAULT 0,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            embedding vector({EMBEDDING_DIM}) NOT NULL,
            embedding_model TEXT NOT NULL,
            content_sha256 CHAR(64) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            CONSTRAINT policy_chunks_framework_check
                CHECK (length(framework) BETWEEN 2 AND 32),
            CONSTRAINT policy_chunks_clause_code_check
                CHECK (clause_code ~ '^[A-Z0-9][A-Z0-9-]{{2,63}}$'),
            CONSTRAINT policy_chunks_chunk_index_check CHECK (chunk_index >= 0),
            CONSTRAINT policy_chunks_title_check CHECK (length(title) > 0),
            CONSTRAINT policy_chunks_content_check CHECK (length(content) > 0),
            CONSTRAINT policy_chunks_content_sha256_check
                CHECK (content_sha256 ~ '^[0-9a-f]{{64}}$'),
            CONSTRAINT policy_chunks_clause_chunk_key UNIQUE (clause_code, chunk_index)
        )
        """,
        f"COMMENT ON TABLE {q}policy_chunks IS "
        "'Public regulatory policy clauses and local embeddings. "
        "Raw transcript text and PII are never stored here.'",
        f"CREATE INDEX IF NOT EXISTS idx_policy_chunks_framework ON {q}policy_chunks (framework)",
        "CREATE INDEX IF NOT EXISTS idx_policy_chunks_clause_code "
        f"ON {q}policy_chunks (clause_code)",
        "CREATE INDEX IF NOT EXISTS idx_policy_chunks_embedding_hnsw "
        f"ON {q}policy_chunks USING hnsw (embedding vector_cosine_ops) "
        "WITH (m = 16, ef_construction = 64)",
        # Policy text is public and read-only to both runtime roles. Revoke the
        # default INSERT grant so a compromised app process cannot poison RAG.
        f"REVOKE ALL ON {q}policy_chunks FROM {app}, {reader}",
        f"GRANT SELECT ON {q}policy_chunks TO {app}, {reader}",
    )
    for statement in statements:
        op.execute(text(statement))


def downgrade() -> None:
    """The policy corpus is reproducible; dropping it is safe during rollback."""
    settings = get_settings()
    schema = _ident(settings.db_schema)
    op.execute(text(f"DROP TABLE IF EXISTS {schema}.policy_chunks"))
