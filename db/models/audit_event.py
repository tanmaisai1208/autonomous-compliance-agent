"""SQLAlchemy model for the append-only operational audit trail."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Text,
    Uuid,
    desc,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from db.base import Base


class AuditEvent(Base):
    """Append-only event. The app role has SELECT/INSERT only."""

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint("length(event_type) > 0", name="audit_events_event_type_check"),
        CheckConstraint("jsonb_typeof(payload) = 'object'", name="audit_events_payload_check"),
        {
            "comment": (
                "Append-only event log. The app role has SELECT/INSERT only; no UPDATE/DELETE."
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
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'system'"))
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


Index(
    "idx_audit_events_run_created",
    AuditEvent.run_id,
    desc(AuditEvent.created_at),  # type: ignore[arg-type]
)
