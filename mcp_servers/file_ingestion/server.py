"""FastMCP entrypoint for the File Ingestion tool."""

from __future__ import annotations

import os
import time
from typing import Any

from core.config import Settings, get_settings
from core.logging import get_logger
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from mcp_servers.common.errors import ToolServiceError
from mcp_servers.common.runtime import create_mcp_server, run_service
from mcp_servers.file_ingestion.service import FileIngestionService

LOGGER = get_logger(__name__)
SERVICE_NAME = "file-ingestion-mcp"
INSTRUCTIONS = (
    "Reads untrusted .txt/.json transcripts strictly from data/raw. Returns the "
    "raw text to the caller; callers must redact it before any LLM use."
)


def build_server(settings: Settings) -> FastMCP[Any]:
    service = FileIngestionService(settings)

    async def readiness() -> tuple[bool, dict[str, Any]]:
        root = settings.data_raw_dir
        exists = root.is_dir()
        readable = exists and os.access(root, os.R_OK)
        return exists and readable, {
            "data_raw_dir_present": exists,
            "data_raw_dir_readable": readable,
            "allowed_extensions": sorted(settings.allowed_extensions),
            "max_transcript_bytes": settings.max_transcript_bytes,
        }

    mcp = create_mcp_server(
        name=SERVICE_NAME,
        instructions=INSTRUCTIONS,
        settings=settings,
        port=settings.file_ingestion_mcp_port,
        readiness_check=readiness,
    )

    @mcp.tool(
        name="read_unprocessed_transcript",
        description=(
            "Read a .txt or .json transcript from data/raw. Relative paths are "
            "resolved under data/raw; absolute paths must also stay inside it. "
            "Returns transcript_id (SHA-256 of raw bytes), source_path, format, "
            "byte_size, char_count, sha256, and content. Do not log content."
        ),
        structured_output=True,
    )
    def read_unprocessed_transcript(file_path: str) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            response = service.read_transcript(file_path)
        except ToolServiceError as exc:
            LOGGER.warning(
                "transcript_read_rejected",
                error_code=exc.code,
                error_type=type(exc).__name__,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError(exc.public_message) from exc
        except Exception as exc:
            LOGGER.error(
                "transcript_read_failed",
                error_type=type(exc).__name__,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError("The transcript could not be read.") from exc

        LOGGER.info(
            "transcript_read",
            transcript_id=response.transcript_id,
            source_path=response.source_path,
            transcript_format=response.format.value,
            byte_size=response.byte_size,
            char_count=response.char_count,
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
        )
        return response.model_dump(mode="json")

    return mcp


def main() -> None:
    settings = get_settings()
    run_service(
        service_name=SERVICE_NAME,
        port=settings.file_ingestion_mcp_port,
        server_factory=build_server,
    )


if __name__ == "__main__":
    main()
