"""FastMCP entrypoint for the read-only policy RAG server (port 8768)."""

from __future__ import annotations

import atexit
import time
from typing import Any

import anyio
from core.config import Settings, get_settings
from core.logging import get_logger
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from mcp_servers.common.errors import ToolServiceError
from mcp_servers.common.runtime import create_mcp_server, run_service
from mcp_servers.policy_retriever.service import PolicyRetrieverService

LOGGER = get_logger(__name__)
SERVICE_NAME = "policy-retriever-mcp"
INSTRUCTIONS = (
    "Read-only semantic search over the local regulatory policy corpus. "
    "Accepts only redacted text and returns ranked clause_code citations with "
    "clause text and cosine similarity. Never pass raw PII."
)


def build_server(settings: Settings) -> FastMCP[Any]:
    service = PolicyRetrieverService(settings)
    atexit.register(service.close)

    async def readiness() -> tuple[bool, dict[str, Any]]:
        return await anyio.to_thread.run_sync(service.readiness)

    mcp = create_mcp_server(
        name=SERVICE_NAME,
        instructions=INSTRUCTIONS,
        settings=settings,
        port=settings.policy_retriever_mcp_port,
        readiness_check=readiness,
    )

    @mcp.tool(
        name="retrieve_relevant_policies",
        description=(
            "Embed an already-redacted query with the local corpus model and "
            "return the top ranked policy clauses. Each result includes the "
            "real clause_code, framework, title, content, and similarity_score. "
            "Never send raw PII; use the PII Redactor first."
        ),
        structured_output=True,
    )
    async def retrieve_relevant_policies(
        redacted_query: str,
        top_k: int = 4,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            response = await anyio.to_thread.run_sync(service.retrieve, redacted_query, top_k)
        except ToolServiceError as exc:
            LOGGER.warning(
                "policy_retrieval_rejected",
                error_code=exc.code,
                error_type=type(exc).__name__,
                query_chars=len(redacted_query),
                top_k=top_k,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError(exc.public_message) from exc
        except Exception as exc:
            LOGGER.error(
                "policy_retrieval_failed",
                error_type=type(exc).__name__,
                query_chars=len(redacted_query),
                top_k=top_k,
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
            )
            raise ToolError("The policy corpus could not be searched.") from exc

        LOGGER.info(
            "policy_retrieval_completed",
            result_count=response.result_count,
            embedding_model=response.embedding_model,
            query_chars=response.query_chars,
            top_k=top_k,
            top_score=round(response.results[0].similarity_score, 4) if response.results else None,
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
        )
        return response.model_dump(mode="json")

    return mcp


def main() -> None:
    settings = get_settings()
    run_service(
        service_name=SERVICE_NAME,
        port=settings.policy_retriever_mcp_port,
        server_factory=build_server,
    )


if __name__ == "__main__":
    main()
