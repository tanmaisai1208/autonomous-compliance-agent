"""Phase 1 baseline: schema created by db/init/sql/02_schema.sql.

Revision ID: 0001_phase1_baseline
Revises:
Create Date: 2026-11-17

The Docker init scripts own first-boot schema creation. This revision exists so
Alembic has a baseline: stamp an existing database with this revision, then add
future changes as normal migrations. It is intentionally a no-op.
"""

from __future__ import annotations

from collections.abc import Sequence

revision: str = "0001_phase1_baseline"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Baseline already applied by db/init/sql/02_schema.sql."""


def downgrade() -> None:
    """The baseline is never downgraded; drop the volume instead."""
