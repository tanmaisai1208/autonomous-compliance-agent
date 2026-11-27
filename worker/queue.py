"""Durable PostgreSQL job queue with SKIP LOCKED claiming.

All operations run as ``compliance_user`` through the existing app engine.
No job payload or result contains raw PII: only file paths inside ``data/raw``,
safe status fields, and opaque exception type names.
"""

from __future__ import annotations

import threading
import uuid
from typing import Any

from core.config import Settings
from db.session import Database, create_app_database
from sqlalchemy import text

_DB: Database | None = None
_DB_LOCK = threading.Lock()

_JOB_COLUMNS = (
    "job_id",
    "thread_id",
    "file_path",
    "status",
    "auto_approve",
    "attempts",
    "max_attempts",
    "locked_at",
    "error_message",
    "reviewer_note",
    "run_id",
    "created_at",
    "updated_at",
)


def _database(settings: Settings) -> Database:
    global _DB
    if _DB is None:
        with _DB_LOCK:
            if _DB is None:
                _DB = create_app_database(settings)
    return _DB


def _row(row: Any) -> dict[str, Any]:
    item = dict(row)
    return {
        key: str(item[key])
        if item.get(key) is not None and key in {"job_id", "run_id"}
        else item.get(key)
        for key in _JOB_COLUMNS
    }


def _valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return False
    return True


def enqueue(
    settings: Settings,
    paths: list[str],
    *,
    auto_approve: bool = False,
    max_attempts: int = 3,
) -> list[dict[str, Any]]:
    """Insert one job per transcript path and return the created rows."""
    created: list[dict[str, Any]] = []
    db = _database(settings)
    with db.session_factory() as session, session.begin():
        for raw_path in paths:
            path = str(raw_path).strip()
            if not path or "\x00" in path or len(path) > 4096:
                raise ValueError("invalid file_path")
            thread_id = uuid.uuid4().hex
            row = (
                session.execute(
                    text(
                        """
                    INSERT INTO compliance.audit_jobs
                        (thread_id, file_path, status, auto_approve, max_attempts)
                    VALUES (:thread_id, :file_path, 'QUEUED', :auto_approve, :max_attempts)
                    RETURNING job_id, thread_id, file_path, status, auto_approve,
                              attempts, max_attempts, locked_at, error_message,
                              reviewer_note, run_id, created_at, updated_at
                    """
                    ),
                    {
                        "thread_id": thread_id,
                        "file_path": path,
                        "auto_approve": bool(auto_approve),
                        "max_attempts": max_attempts,
                    },
                )
                .mappings()
                .one()
            )
            created.append(_row(row))
    return created


def get_job(settings: Settings, job_id: str) -> dict[str, Any] | None:
    if not _valid_uuid(job_id):
        return None
    db = _database(settings)
    with db.engine.connect() as connection:
        row = (
            connection.execute(
                text(
                    f"SELECT {', '.join(_JOB_COLUMNS)} FROM compliance.audit_jobs "
                    "WHERE job_id = :job_id"
                ),
                {"job_id": job_id},
            )
            .mappings()
            .first()
        )
    return _row(row) if row is not None else None


def list_pending_reviews(settings: Settings) -> list[dict[str, Any]]:
    db = _database(settings)
    with db.engine.connect() as connection:
        rows = (
            connection.execute(
                text(
                    f"SELECT {', '.join(_JOB_COLUMNS)} FROM compliance.audit_jobs "
                    "WHERE status = 'AWAITING_REVIEW' ORDER BY created_at"
                )
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


def claim_next(settings: Settings) -> dict[str, Any] | None:
    """Atomically claim one QUEUED job; SKIP LOCKED prevents double execution."""
    db = _database(settings)
    with db.session_factory() as session, session.begin():
        row = (
            session.execute(
                text(
                    """
                WITH candidate AS (
                    SELECT job_id FROM compliance.audit_jobs
                    WHERE status = 'QUEUED'
                    ORDER BY created_at, job_id
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                UPDATE compliance.audit_jobs AS j
                SET status = 'RUNNING', locked_at = now(), attempts = j.attempts + 1
                FROM candidate
                WHERE j.job_id = candidate.job_id
                RETURNING j.job_id, j.thread_id, j.file_path, j.status, j.auto_approve,
                          j.attempts, j.max_attempts, j.locked_at, j.error_message,
                          j.reviewer_note, j.run_id, j.created_at, j.updated_at
                """
                )
            )
            .mappings()
            .first()
        )
    return _row(row) if row is not None else None


def claim_review(settings: Settings, job_id: str) -> dict[str, Any] | None:
    """Move an AWAITING_REVIEW job into RUNNING before resuming its checkpoint."""
    if not _valid_uuid(job_id):
        return None
    db = _database(settings)
    with db.session_factory() as session, session.begin():
        row = (
            session.execute(
                text(
                    """
                UPDATE compliance.audit_jobs
                SET status = 'RUNNING', locked_at = now(), error_message = NULL
                WHERE job_id = :job_id AND status = 'AWAITING_REVIEW'
                RETURNING job_id, thread_id, file_path, status, auto_approve,
                          attempts, max_attempts, locked_at, error_message,
                          reviewer_note, run_id, created_at, updated_at
                """
                ),
                {"job_id": job_id},
            )
            .mappings()
            .first()
        )
    return _row(row) if row is not None else None


def mark_awaiting_review(settings: Settings, job_id: str) -> None:
    db = _database(settings)
    with db.session_factory() as session, session.begin():
        session.execute(
            text(
                """
                UPDATE compliance.audit_jobs
                SET status = 'AWAITING_REVIEW', locked_at = NULL, error_message = NULL
                WHERE job_id = :job_id AND status = 'RUNNING'
                """
            ),
            {"job_id": job_id},
        )


def complete_job(settings: Settings, job_id: str, run_id: str | None) -> None:
    db = _database(settings)
    with db.session_factory() as session, session.begin():
        session.execute(
            text(
                """
                UPDATE compliance.audit_jobs
                SET status = 'COMPLETED', run_id = :run_id,
                    locked_at = NULL, error_message = NULL
                WHERE job_id = :job_id
                """
            ),
            {"job_id": job_id, "run_id": run_id or None},
        )


def reject_job(settings: Settings, job_id: str, reviewer_note: str | None) -> None:
    db = _database(settings)
    with db.session_factory() as session, session.begin():
        session.execute(
            text(
                """
                UPDATE compliance.audit_jobs
                SET status = 'REJECTED', locked_at = NULL,
                    reviewer_note = :reviewer_note, error_message = NULL
                WHERE job_id = :job_id
                """
            ),
            {"job_id": job_id, "reviewer_note": (reviewer_note or "")[:2000] or None},
        )


def fail_job(
    settings: Settings,
    job_id: str,
    error_type: str,
    *,
    requeue: bool,
    back_to_review: bool = False,
) -> None:
    db = _database(settings)
    target = "QUEUED" if requeue else ("AWAITING_REVIEW" if back_to_review else "FAILED")
    with db.session_factory() as session, session.begin():
        session.execute(
            text(
                """
                UPDATE compliance.audit_jobs
                SET status = :status, locked_at = NULL, error_message = :error_type
                WHERE job_id = :job_id
                """
            ),
            {"job_id": job_id, "status": target, "error_type": error_type[:256]},
        )


def stale_running(settings: Settings, lease_seconds: int) -> list[dict[str, Any]]:
    db = _database(settings)
    with db.engine.connect() as connection:
        rows = (
            connection.execute(
                text(
                    f"""
                SELECT {", ".join(_JOB_COLUMNS)} FROM compliance.audit_jobs
                WHERE status = 'RUNNING'
                  AND locked_at < now() - make_interval(secs => :lease)
                ORDER BY locked_at
                """
                ),
                {"lease": lease_seconds},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


def reset_to_queued(settings: Settings, job_id: str) -> None:
    db = _database(settings)
    with db.session_factory() as session, session.begin():
        session.execute(
            text(
                """
                UPDATE compliance.audit_jobs
                SET status = 'QUEUED', locked_at = NULL, error_message = NULL
                WHERE job_id = :job_id AND status = 'RUNNING'
                """
            ),
            {"job_id": job_id},
        )


def dispose() -> None:
    global _DB
    with _DB_LOCK:
        if _DB is not None:
            _DB.dispose()
            _DB = None
