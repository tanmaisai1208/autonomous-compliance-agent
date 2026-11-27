"""Service wrapper around the transactional audit repository."""

from __future__ import annotations

from typing import Any

from contracts.audit import WriteAuditResultsRequest, WriteAuditResultsResponse
from contracts.pii import PiiMetadata
from core.config import Settings
from db.repositories.audit_repository import AuditRepository
from db.session import Database, create_app_database, probe_database
from pydantic import ValidationError

from mcp_servers.common.errors import InvalidToolInputError, describe_validation_error


class DbWriterService:
    """Validates the public tool payload and delegates to the repository."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._database: Database = create_app_database(settings)
        self._repository = AuditRepository(self._database, settings)

    def write_audit_results(
        self,
        *,
        transcript_id: str,
        redacted_text: str,
        risk_summary: str,
        pii_metadata: dict[str, Any],
        source_path: str | None = None,
        source_sha256: str | None = None,
        risk_level: str | None = None,
        risk_score: float | None = None,
        regulation_refs: list[str] | None = None,
        risk_category: str = "GENERAL_COMPLIANCE",
        language: str = "en",
    ) -> WriteAuditResultsResponse:
        try:
            metadata = PiiMetadata.model_validate(pii_metadata)
            request = WriteAuditResultsRequest(
                transcript_id=transcript_id,
                redacted_text=redacted_text,
                risk_summary=risk_summary,
                pii_metadata=metadata,
                source_path=source_path,
                source_sha256=source_sha256.lower() if source_sha256 else None,
                risk_level=risk_level.upper() if risk_level else None,
                risk_score=risk_score,
                regulation_refs=regulation_refs,
                risk_category=risk_category,
                language=language,
            )
        except ValidationError as exc:
            raise InvalidToolInputError(
                f"Invalid audit payload: {describe_validation_error(exc)}"
            ) from exc
        return self._repository.write_audit_results(request)

    def readiness(self) -> tuple[bool, dict[str, Any]]:
        try:
            role, schema = probe_database(self._database.engine)
        except Exception as exc:
            return False, {
                "database": self._settings.db_name,
                "error": type(exc).__name__,
            }
        return True, {
            "database": self._settings.db_name,
            "role": role,
            "schema": schema,
        }

    def close(self) -> None:
        self._database.dispose()
