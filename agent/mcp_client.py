"""LangChain MCP adapter bridge for the four local tool servers.

The bridge owns connection setup, bearer auth, bounded retries, and safe error
wrapping. Tool arguments (which may contain raw PII) are never logged: only
argument *names* and error types appear in structured logs.
"""

from __future__ import annotations

import asyncio
import json
from types import TracebackType
from typing import Any

from core.config import Settings
from core.logging import get_logger
from langchain_core.tools import BaseTool
from langchain_mcp_adapters.client import MultiServerMCPClient

LOGGER = get_logger(__name__)


class McpToolInvocationError(RuntimeError):
    """A tool failed after bounded retries; the message is safe to log."""


def build_connections(settings: Settings) -> dict[str, Any]:
    """Build adapter connection configs bound to the shared bearer secret."""
    token = settings.mcp_shared_secret.get_secret_value()
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
    }
    common: dict[str, Any] = {
        "transport": "streamable_http",
        "headers": headers,
        "timeout": settings.mcp_request_timeout_seconds,
        "sse_read_timeout": settings.mcp_request_timeout_seconds * 2,
    }
    return {
        "file_ingestion": {
            "url": settings.mcp_url(settings.file_ingestion_mcp_port),
            **common,
        },
        "pii_redactor": {
            "url": settings.mcp_url(settings.pii_redactor_mcp_port),
            **common,
        },
        "db_writer": {
            "url": settings.mcp_url(settings.db_writer_mcp_port),
            **common,
        },
        "policy_retriever": {
            "url": settings.mcp_url(settings.policy_retriever_mcp_port),
            **common,
        },
    }


def _normalize_result(result: Any) -> dict[str, Any]:
    """Convert a LangChain tool result into the dict the contracts expect.

    langchain-mcp-adapters returns a list of ``TextContent`` blocks whose
    ``text`` is the JSON-encoded structured tool result.
    """
    if isinstance(result, dict):
        return result
    if isinstance(result, str):
        parsed = json.loads(result)
        if isinstance(parsed, dict):
            return parsed
    if isinstance(result, list):
        for item in result:
            if not isinstance(item, dict) or item.get("type") != "text":
                continue
            text = item.get("text")
            if isinstance(text, str):
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    return parsed
    raise McpToolInvocationError("Tool returned an unexpected result shape.")


class McpToolBridge:
    """Async context manager exposing the four registered MCP tool servers."""

    def __init__(self, settings: Settings, *, max_retries: int | None = None) -> None:
        self._settings = settings
        self._max_retries = settings.mcp_max_retries if max_retries is None else max_retries
        self._client: MultiServerMCPClient | None = None
        self._tools: dict[str, BaseTool] = {}

    async def __aenter__(self) -> McpToolBridge:
        # langchain-mcp-adapters >=0.1.0 removed client context-manager support:
        # get_tools() opens and closes its own per-call sessions.
        client = MultiServerMCPClient(connections=build_connections(self._settings))
        tools = await client.get_tools()
        self._client = client
        self._tools = {tool.name: tool for tool in tools}
        LOGGER.info(
            "mcp_bridge_connected",
            servers=sorted({"file_ingestion", "pii_redactor", "db_writer", "policy_retriever"}),
            tools=sorted(self._tools),
        )
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._client = None
        LOGGER.info("mcp_bridge_closed", tools=len(self._tools))

    async def call(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        tool_timeout: float | None = None,
    ) -> dict[str, Any]:
        """Invoke a tool with bounded retries on transient failures."""
        tool = self._tools.get(name)
        if tool is None:
            raise McpToolInvocationError(f"Tool {name} is not registered.")

        limit = tool_timeout or self._settings.mcp_request_timeout_seconds
        last_error: BaseException | None = None
        for attempt in range(1, self._max_retries + 1):
            try:
                result = await asyncio.wait_for(tool.ainvoke(arguments), timeout=limit)
                return _normalize_result(result)
            except Exception as exc:
                last_error = exc
                LOGGER.warning(
                    "mcp_tool_attempt_failed",
                    tool=name,
                    attempt=attempt,
                    max_attempts=self._max_retries,
                    error_type=type(exc).__name__,
                    argument_names=sorted(arguments),
                )
                if attempt < self._max_retries:
                    await asyncio.sleep(self._settings.db_retry_backoff_seconds * attempt)
        raise McpToolInvocationError(
            f"Tool {name} failed after {self._max_retries} attempts."
        ) from last_error
