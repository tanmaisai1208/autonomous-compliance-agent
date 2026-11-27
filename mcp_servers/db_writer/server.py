"""FastMCP entrypoint for transactional audit persistence."""

from __future__ import annotations

import atexit
import time
from typing import Any

import anyio
from core.config import Settings, get_settings
from core.logging import get_logger
from db.errors import PersistenceError
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from mcp_servers.common.errors import ToolServiceError
from mcp_servers.common.runtime import create_mcp_server, run_service
from mcp_servers.db_writer.service import DbWriterService

LOGGER = get_logger(__name__)
SERVICE_NAME = "db-writer-mcp"
INSTRUCTIONS = (
    "Persists redacted audit evidence as compliance_user. Requires redacted text "
    "only. transcript_id is the idempotency key; repeated calls return the "
    "canonical stored row instead of duplicating evidence."
)


def build_server(settings: Settings) -> FastMCP[Any]:
    service = DbWriterService(settings)
    atexit.register(service.close)

    async def readiness() -> tuple[bool, dict[str, Any]]:
        return await anyio.to_thread.run_sync(service.readiness)

    mcp = create_mcp_server(
        name=SERVICE_NAME,
        instructions=INSTRUCTIONS,
        settings=settings,
        port=settings.db_writer_mcp_port,
        readiness_check=readiness,
    )

    @mcp.tool(
        name="write_audit_results",
        description=(
            "Transactionally persist one audit run: redacted transcript, PII "
            "metadata, one risk finding derived from the redacted text, and an "
            "append-only event. transcript_id is the idempotency key. Optional "
            "source_path/source_sha256/risk_level/risk_score improve provenance; "
            "risk_level defaults conservatively to MEDIUM. Never pass raw PII."
        ),
        structured_output=True,
    )
    def write_audit_results(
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
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            response = service.write_audit_results(
                transcript_id=transcript_id,
                redacted_text=redacted_text,
                risk_summary=risk_summary,
                pii_metadata=pii_metadata,
                source_path=source_path,
                source_sha256=source_sha256,
                risk_level=risk_level,
                risk_score=risk_score,
                regulation_refs=regulation_refs,
                risk_category=risk_category,
                language=language,
            )
        except (ToolServiceError, PersistenceError) as exc:
            LOGGER.warning(
                "audit_write_rejected",
                error_code=getattr(exc, "code", "persistence_error"),
                error_type=type(exc).__name__,
                transcript_id=transcript_id,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError(exc.public_message) from exc
        except Exception as exc:
            LOGGER.error(
                "audit_write_failed",
                error_type=type(exc).__name__,
                transcript_id=transcript_id,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError("The audit result could not be persisted.") from exc

        LOGGER.info(
            "audit_write_completed",
            transcript_id=response.idempotency_key,
            audit_run_id=str(response.audit_run_id),
            transcript_row_id=str(response.transcript_row_id),
            risk_level=response.risk_level.value,
            redaction_count=response.redaction_count,
            pii_findings_stored=response.pii_findings_stored,
            risk_findings_stored=response.risk_findings_stored,
            duplicate=response.duplicate,
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
            actor="mcp:db-writer",
        )
        return response.model_dump(mode="json")

    return mcp


def main() -> None:
    settings = get_settings()
    run_service(
        service_name=SERVICE_NAME,
        port=settings.db_writer_mcp_port,
        server_factory=build_server,
    )


if __name__ == "__main__":
    main()
