"""SQLAlchemy model for LLM-derived risk findings."""

from __future__ import annotations

import datetime as dt
import decimal
import uuid
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Numeric,
    Text,
    Uuid,
    desc,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from db.base import Base


class RiskFinding(Base):
    """A risk finding whose summary must already be redacted."""

    __tablename__ = "risk_findings"
    __table_args__ = (
        CheckConstraint("length(category) > 0", name="risk_findings_category_check"),
        CheckConstraint(
            "severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="risk_findings_severity_check",
        ),
        CheckConstraint("length(summary) > 0", name="risk_findings_summary_check"),
        CheckConstraint(
            "jsonb_typeof(regulation_refs) = 'array'",
            name="risk_findings_regulation_refs_check",
        ),
        CheckConstraint(
            "confidence BETWEEN 0 AND 1",
            name="risk_findings_confidence_check",
        ),
        CheckConstraint(
            "evidence_excerpt IS NULL OR length(evidence_excerpt) <= 1000",
            name="risk_findings_evidence_excerpt_check",
        ),
        {
            "comment": (
                "LLM findings derived exclusively from redacted text. "
                "evidence_excerpt must be redacted too."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("audit_runs.id"), nullable=False
    )
    category: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    regulation_refs: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    confidence: Mapped[decimal.Decimal | None] = mapped_column(Numeric(4, 3), nullable=True)
    evidence_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


Index("idx_risk_findings_run_id", RiskFinding.run_id)
Index(
    "idx_risk_findings_severity",
    RiskFinding.severity,
    desc(RiskFinding.created_at),  # type: ignore[arg-type]
)
