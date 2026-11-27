"""Transactional, idempotent persistence for audit results.

The writer connects as ``compliance_user`` and performs a single transaction:
one run row, one redacted transcript, N PII metadata rows, one risk finding and
one append-only audit event. Retries are only attempted for transient
connection failures; constraint violations are never retried blindly.
"""

from __future__ import annotations

import decimal
import hashlib
import re
from typing import NoReturn
from uuid import UUID

from contracts.audit import WriteAuditResultsRequest, WriteAuditResultsResponse
from contracts.enums import AuditStatus, RiskLevel
from core.config import Settings
from core.logging import get_logger
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError, InterfaceError, OperationalError
from sqlalchemy.orm import Session
from tenacity import Retrying, retry_if_exception, stop_after_attempt, wait_exponential

from db.errors import AuditConflictError, DatabaseUnavailableError
from db.models import AuditEvent, AuditRun, PiiFinding, RiskFinding, Transcript
from db.session import Database

LOGGER = get_logger(__name__)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_IDEMPOTENCY_UNIQUE_CONSTRAINT = "audit_runs_idempotency_key_key"
_SCORE_QUANTUM = decimal.Decimal("0.001")
_RISK_SCORE_QUANTUM = decimal.Decimal("0.01")


def _is_transient_db_error(exc: BaseException) -> bool:
    if isinstance(exc, (OperationalError, InterfaceError)):
        return True
    return isinstance(exc, DBAPIError) and bool(exc.connection_invalidated)


def _is_idempotency_conflict(exc: IntegrityError) -> bool:
    """Detect the one unique violation that represents a concurrent retry."""
    orig = exc.orig
    pgcode = getattr(orig, "pgcode", None)
    diag = getattr(orig, "diag", None)
    constraint = getattr(diag, "constraint_name", None) if diag is not None else None
    return pgcode == "23505" and constraint == _IDEMPOTENCY_UNIQUE_CONSTRAINT


def _redacted_sha256(redacted_text: str) -> str:
    return hashlib.sha256(redacted_text.encode("utf-8")).hexdigest()


def _source_sha256(request: WriteAuditResultsRequest) -> str:
    """Resolve a schema-valid source hash without ever seeing the raw file.

    Fallbacks are deterministic and documented on the tool:
    * a 64-hex ``transcript_id`` (the ingestion SHA-256) is used directly;
    * otherwise SHA-256 of ``transcript-id:<id>`` is recorded.
    """
    if request.source_sha256:
        return request.source_sha256.lower()
    candidate = request.transcript_id.lower()
    if _SHA256_RE.fullmatch(candidate):
        return candidate
    return hashlib.sha256(f"transcript-id:{request.transcript_id}".encode()).hexdigest()


def _source_path(request: WriteAuditResultsRequest) -> str:
    if request.source_path:
        return request.source_path
    return f"derived://transcript/{request.transcript_id}"


class AuditRepository:
    """Persistence gateway used by the DB Writer MCP server."""

    def __init__(self, database: Database, settings: Settings) -> None:
        self._database = database
        self._settings = settings

    def write_audit_results(self, request: WriteAuditResultsRequest) -> WriteAuditResultsResponse:
        retrying = Retrying(
            retry=retry_if_exception(_is_transient_db_error),
            stop=stop_after_attempt(self._settings.db_max_retries),
            wait=wait_exponential(
                multiplier=self._settings.db_retry_backoff_seconds,
                min=self._settings.db_retry_backoff_seconds,
                max=10.0,
            ),
            before_sleep=self._log_retry,
            reraise=True,
        )
        try:
            for attempt in retrying:
                with attempt:
                    return self._write_once(request)
        except DBAPIError as exc:
            if _is_transient_db_error(exc):
                LOGGER.error(
                    "audit_write_unavailable",
                    transcript_id=request.transcript_id,
                    error_type=type(exc).__name__,
                    attempts=self._settings.db_max_retries,
                )
                raise DatabaseUnavailableError() from exc
            raise
        self._raise_unreachable()

    def _log_retry(self, retry_state: object) -> None:
        outcome = getattr(retry_state, "outcome", None)
        exc = outcome.exception() if outcome is not None else None
        LOGGER.warning(
            "audit_write_retry",
            attempt=getattr(retry_state, "attempt_number", None),
            error_type=type(exc).__name__ if exc is not None else None,
        )

    @staticmethod
    def _raise_unreachable() -> NoReturn:  # pragma: no cover - typing guard
        raise DatabaseUnavailableError()

    def _write_once(self, request: WriteAuditResultsRequest) -> WriteAuditResultsResponse:
        with self._database.session_factory() as session:
            try:
                with session.begin():
                    existing = self._find_existing(session, request.transcript_id)
                    if existing is not None:
                        return self._duplicate_response(session, existing, request)
                    return self._insert_new(session, request)
            except IntegrityError as exc:
                if not _is_idempotency_conflict(exc):
                    raise
                LOGGER.info(
                    "audit_write_idempotency_race",
                    transcript_id=request.transcript_id,
                )

            # A concurrent writer won the unique-key race. Re-read in a fresh
            # transaction and return the canonical stored result.
            with session.begin():
                existing = self._find_existing(session, request.transcript_id)
                if existing is None:  # pragma: no cover - highly unlikely
                    raise DatabaseUnavailableError()
                return self._duplicate_response(session, existing, request)

    @staticmethod
    def _find_existing(session: Session, idempotency_key: str) -> AuditRun | None:
        return session.scalar(select(AuditRun).where(AuditRun.idempotency_key == idempotency_key))

    def _insert_new(
        self, session: Session, request: WriteAuditResultsRequest
    ) -> WriteAuditResultsResponse:
        risk_level = request.risk_level or RiskLevel.MEDIUM
        risk_level_defaulted = request.risk_level is None
        source_sha256 = _source_sha256(request)
        redacted_hash = _redacted_sha256(request.redacted_text)
        redaction_count = request.pii_metadata.total_entities
        risk_score = (
            decimal.Decimal(str(request.risk_score)).quantize(_RISK_SCORE_QUANTUM)
            if request.risk_score is not None
            else None
        )

        run = AuditRun(
            idempotency_key=request.transcript_id,
            source_path=_source_path(request),
            source_sha256=source_sha256,
            status=AuditStatus.PERSISTED.value,
            risk_level=risk_level.value,
            risk_score=risk_score,
            redaction_count=redaction_count,
            llm_model=None,
            error_message=None,
            completed_at=func.now(),
        )
        session.add(run)
        session.flush()
        session.refresh(run)

        transcript = Transcript(
            run_id=run.id,
            redacted_text=request.redacted_text,
            redacted_sha256=redacted_hash,
            char_count=len(request.redacted_text),
            language=request.language,
        )
        session.add(transcript)
        session.flush()

        for finding in request.pii_metadata.findings:
            session.add(
                PiiFinding(
                    run_id=run.id,
                    entity_type=finding.entity_type,
                    placeholder=finding.placeholder,
                    start_offset=finding.start_offset,
                    end_offset=finding.end_offset,
                    score=decimal.Decimal(str(finding.score)).quantize(_SCORE_QUANTUM),
                    recognizer_name=finding.recognizer_name,
                )
            )

        session.add(
            RiskFinding(
                run_id=run.id,
                category=request.risk_category,
                severity=risk_level.value,
                summary=request.risk_summary,
                regulation_refs=list(request.regulation_refs or []),
                confidence=None,
                evidence_excerpt=None,
            )
        )
        session.add(
            AuditEvent(
                run_id=run.id,
                event_type="AUDIT_RESULTS_PERSISTED",
                actor="mcp:db-writer",
                payload={
                    "tool": "write_audit_results",
                    "redaction_count": redaction_count,
                    "pii_entity_counts": request.pii_metadata.entities_found,
                    "risk_category": request.risk_category,
                    "risk_level": risk_level.value,
                    "risk_level_defaulted": risk_level_defaulted,
                },
            )
        )
        session.flush()

        LOGGER.info(
            "audit_write_completed",
            transcript_id=request.transcript_id,
            audit_run_id=str(run.id),
            transcript_row_id=str(transcript.id),
            redaction_count=redaction_count,
            pii_findings_stored=len(request.pii_metadata.findings),
            risk_level=risk_level.value,
            duplicate=False,
        )
        return WriteAuditResultsResponse(
            audit_run_id=run.id,
            transcript_row_id=transcript.id,
            idempotency_key=run.idempotency_key,
            status=AuditStatus(run.status),
            risk_level=risk_level,
            risk_level_defaulted=risk_level_defaulted,
            redaction_count=redaction_count,
            pii_findings_stored=len(request.pii_metadata.findings),
            risk_findings_stored=1,
            duplicate=False,
            stored_at=run.completed_at or run.created_at,
        )

    def _duplicate_response(
        self,
        session: Session,
        run: AuditRun,
        request: WriteAuditResultsRequest,
    ) -> WriteAuditResultsResponse:
        expected_source_hash = _source_sha256(request)
        stored_source_hash = run.source_sha256.strip().lower()
        if stored_source_hash != expected_source_hash:
            raise AuditConflictError()

        transcript = session.scalar(select(Transcript).where(Transcript.run_id == run.id))
        if transcript is None:
            raise AuditConflictError()

        expected_redacted_hash = _redacted_sha256(request.redacted_text)
        if transcript.redacted_sha256.strip().lower() != expected_redacted_hash:
            raise AuditConflictError()

        pii_count = int(
            session.scalar(
                select(func.count()).select_from(PiiFinding).where(PiiFinding.run_id == run.id)
            )
            or 0
        )
        risk_count = int(
            session.scalar(
                select(func.count()).select_from(RiskFinding).where(RiskFinding.run_id == run.id)
            )
            or 0
        )
        risk_level = RiskLevel(run.risk_level) if run.risk_level is not None else RiskLevel.MEDIUM
        stored_at = run.completed_at or run.created_at
        LOGGER.info(
            "audit_write_duplicate",
            transcript_id=request.transcript_id,
            audit_run_id=str(run.id),
            transcript_row_id=str(transcript.id),
            redaction_count=run.redaction_count,
            duplicate=True,
        )
        return WriteAuditResultsResponse(
            audit_run_id=run.id,
            transcript_row_id=transcript.id,
            idempotency_key=run.idempotency_key,
            status=AuditStatus(run.status),
            risk_level=risk_level,
            risk_level_defaulted=run.risk_level is None,
            redaction_count=run.redaction_count,
            pii_findings_stored=pii_count,
            risk_findings_stored=risk_count,
            duplicate=True,
            stored_at=stored_at,
        )

    def count_runs(self) -> int:
        """Operator/readiness helper; returns the visible run count."""
        with self._database.engine.connect() as connection:
            value = connection.scalar(text("SELECT count(*) FROM audit_runs"))
        return int(value or 0)


def parse_uuid(value: str) -> UUID:
    """Strict UUID parser used by verification/operator tooling."""
    return UUID(value)
