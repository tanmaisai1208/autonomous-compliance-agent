"""SQLAlchemy model for non-reversible PII finding metadata."""

from __future__ import annotations

import datetime as dt
import decimal
import uuid

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    Text,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from db.base import Base


class PiiFinding(Base):
    """Locations and placeholders only; raw matched values are never stored."""

    __tablename__ = "pii_findings"
    __table_args__ = (
        CheckConstraint("length(entity_type) > 0", name="pii_findings_entity_type_check"),
        CheckConstraint("length(placeholder) > 0", name="pii_findings_placeholder_check"),
        CheckConstraint("start_offset >= 0", name="pii_findings_start_offset_check"),
        CheckConstraint("score BETWEEN 0 AND 1", name="pii_findings_score_check"),
        CheckConstraint("end_offset > start_offset", name="pii_findings_non_empty_span"),
        {
            "comment": (
                "PII metadata only (type, offsets, placeholder, confidence). "
                "Raw values are never stored."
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
    entity_type: Mapped[str] = mapped_column(Text, nullable=False)
    placeholder: Mapped[str] = mapped_column(Text, nullable=False)
    start_offset: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        comment=(
            "Character offset in the original input; the original text itself is never stored here."
        ),
    )
    end_offset: Mapped[int] = mapped_column(Integer, nullable=False)
    score: Mapped[decimal.Decimal] = mapped_column(Numeric(4, 3), nullable=False)
    recognizer_name: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


Index("idx_pii_findings_run_id", PiiFinding.run_id)
