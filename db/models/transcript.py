"""SQLAlchemy model for redacted, immutable transcripts."""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Text,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from db.base import Base


class Transcript(Base):
    """The single redacted transcript belonging to an audit run."""

    __tablename__ = "transcripts"
    __table_args__ = (
        CheckConstraint("length(redacted_text) > 0", name="transcripts_redacted_text_check"),
        CheckConstraint(
            "redacted_sha256 ~ '^[0-9a-f]{64}$'",
            name="transcripts_redacted_sha256_check",
        ),
        CheckConstraint("char_count >= 0", name="transcripts_char_count_check"),
        CheckConstraint(
            "char_count = length(redacted_text)",
            name="transcripts_char_count_matches",
        ),
        {
            "comment": (
                "Redacted transcripts only. Raw transcripts and raw PII must never be persisted."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("audit_runs.id"),
        nullable=False,
        unique=True,
    )
    redacted_text: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_sha256: Mapped[str] = mapped_column(
        CHAR(64),
        nullable=False,
        comment=("SHA-256 of redacted_text for integrity verification after storage."),
    )
    char_count: Mapped[int] = mapped_column(Integer, nullable=False)
    language: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'en'"))
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
