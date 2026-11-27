"""FastMCP entrypoint for deterministic PII detection and masking."""

from __future__ import annotations

import time
from typing import Any

from core.config import Settings, get_settings
from core.logging import get_logger
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from mcp_servers.common.errors import ToolServiceError
from mcp_servers.common.runtime import create_mcp_server, run_service
from mcp_servers.pii_redactor.service import PiiRedactorService

LOGGER = get_logger(__name__)
SERVICE_NAME = "pii-redactor-mcp"
INSTRUCTIONS = (
    "Deterministically detects and masks PII with Microsoft Presidio. Returns "
    "redacted_text plus non-reversible metadata; never forward raw input to an "
    "LLM."
)


def build_server(settings: Settings) -> FastMCP[Any]:
    service = PiiRedactorService(settings)
    service.start_warm_up()

    async def readiness() -> tuple[bool, dict[str, Any]]:
        ready = service.is_ready
        return ready, {
            "presidio_ready": ready,
            "warm_up_state": service.warm_up_state,
            "warm_up_error": service.warm_up_error,
            "spacy_model": settings.spacy_model,
            "entity_types": settings.pii_entity_list,
            "redaction_style": settings.pii_redaction_style,
            "score_threshold": settings.pii_score_threshold,
        }

    mcp = create_mcp_server(
        name=SERVICE_NAME,
        instructions=INSTRUCTIONS,
        settings=settings,
        port=settings.pii_redactor_mcp_port,
        readiness_check=readiness,
    )

    @mcp.tool(
        name="detect_and_mask_pii",
        description=(
            "Detect PERSON, PHONE_NUMBER, EMAIL_ADDRESS, CREDIT_CARD, US_SSN "
            "(and configured extras) and replace each span. Returns redacted_text, "
            "entities_found counts, and pii_metadata with entity types, offsets, "
            "scores, and opaque placeholders. Never returns raw matched values."
        ),
        structured_output=True,
    )
    def detect_and_mask_pii(text: str) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            response = service.detect_and_mask(text)
        except ToolServiceError as exc:
            LOGGER.warning(
                "pii_redaction_rejected",
                error_code=exc.code,
                error_type=type(exc).__name__,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError(exc.public_message) from exc
        except Exception as exc:
            LOGGER.error(
                "pii_redaction_failed",
                error_type=type(exc).__name__,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError("PII redaction failed safely; no output was returned.") from exc

        LOGGER.info(
            "pii_redaction_completed",
            entities_found=response.entities_found,
            total_entities=sum(response.entities_found.values()),
            redaction_style=response.redaction_style.value,
            input_chars=len(text),
            output_chars=len(response.redacted_text),
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
        )
        return response.model_dump(mode="json")

    return mcp


def main() -> None:
    settings = get_settings()
    run_service(
        service_name=SERVICE_NAME,
        port=settings.pii_redactor_mcp_port,
        server_factory=build_server,
    )


if __name__ == "__main__":
    main()
