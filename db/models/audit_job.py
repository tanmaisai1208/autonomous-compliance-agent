"""SQLAlchemy model for the durable Phase 5 audit job queue."""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from db.base import Base


class AuditJob(Base):
    """One queued or in-flight transcript audit, keyed by its LangGraph thread."""

    __tablename__ = "audit_jobs"
    __table_args__ = (
        CheckConstraint("length(thread_id) BETWEEN 8 AND 128", name="audit_jobs_thread_id_check"),
        CheckConstraint("length(file_path) BETWEEN 1 AND 4096", name="audit_jobs_file_path_check"),
        CheckConstraint(
            "status IN ('QUEUED', 'RUNNING', 'AWAITING_REVIEW', 'COMPLETED', 'REJECTED', 'FAILED')",
            name="audit_jobs_status_check",
        ),
        CheckConstraint(
            "attempts >= 0 AND attempts <= max_attempts",
            name="audit_jobs_attempts_bounded",
        ),
        CheckConstraint(
            "(status = 'RUNNING') = (locked_at IS NOT NULL)",
            name="audit_jobs_lock_matches_status",
        ),
        {"comment": "Durable job queue; lifecycle columns are updated by the app role."},
    )

    job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    thread_id: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'QUEUED'"))
    auto_approve: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("3"))
    locked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewer_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("audit_runs.id"), nullable=True
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


Index("audit_jobs_status_created_idx", AuditJob.status, AuditJob.created_at)
Index("audit_jobs_locked_at_idx", AuditJob.locked_at)
