"""SQLAlchemy model for the append-only run ledger."""

from __future__ import annotations

import datetime as dt
import decimal
import uuid

from sqlalchemy import (
    CHAR,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    Numeric,
    Text,
    Uuid,
    desc,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from db.base import Base


class AuditRun(Base):
    """One audit attempt. Only lifecycle columns are mutable by the app role."""

    __tablename__ = "audit_runs"
    __table_args__ = (
        CheckConstraint(
            "length(idempotency_key) BETWEEN 8 AND 128",
            name="audit_runs_idempotency_key_check",
        ),
        CheckConstraint("length(source_path) > 0", name="audit_runs_source_path_check"),
        CheckConstraint(
            "source_sha256 ~ '^[0-9a-f]{64}$'",
            name="audit_runs_source_sha256_check",
        ),
        CheckConstraint(
            "status IN ('PENDING', 'INGESTED', 'REDACTED', 'ANALYZED', 'PERSISTED', 'FAILED')",
            name="audit_runs_status_check",
        ),
        CheckConstraint(
            "risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="audit_runs_risk_level_check",
        ),
        CheckConstraint(
            "risk_score BETWEEN 0 AND 100",
            name="audit_runs_risk_score_check",
        ),
        CheckConstraint("redaction_count >= 0", name="audit_runs_redaction_count_check"),
        CheckConstraint(
            "completed_at IS NULL OR completed_at >= created_at",
            name="audit_runs_completed_after_created",
        ),
        {
            "comment": (
                "One row per audit attempt; lifecycle fields are the only "
                "columns the app role may UPDATE."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    source_path: Mapped[str] = mapped_column(Text, nullable=False)
    source_sha256: Mapped[str] = mapped_column(
        CHAR(64),
        nullable=False,
        comment=("SHA-256 of the raw input, used for deduplication and chain-of-custody."),
    )
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        server_default=text("'PENDING'"),
    )
    risk_level: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[decimal.Decimal | None] = mapped_column(Numeric(5, 2), nullable=True)
    redaction_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    llm_model: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


Index(
    "idx_audit_runs_status_created",
    AuditRun.status,
    desc(AuditRun.created_at),  # type: ignore[arg-type]
)
Index("idx_audit_runs_source_sha256", AuditRun.source_sha256)
