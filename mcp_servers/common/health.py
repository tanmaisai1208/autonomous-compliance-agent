"""Unauthenticated liveness and authenticated-dependency readiness routes."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from core.config import APP_VERSION
from core.logging import get_logger
from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

LOGGER = get_logger(__name__)
ReadinessCheck = Callable[[], Awaitable[tuple[bool, dict[str, Any]]]]


def register_health_routes(
    mcp: FastMCP[Any],
    *,
    service: str,
    port: int,
    readiness_check: ReadinessCheck,
) -> None:
    """Register /healthz (liveness) and /readyz (dependency readiness).

    FastMCP custom routes bypass MCP auth by design; neither route exposes
    secrets, transcript data, or database contents.
    """
    started_at = time.monotonic()

    @mcp.custom_route(  # type: ignore[untyped-decorator]
        "/healthz", methods=["GET"], include_in_schema=False
    )
    async def healthz(_: Request) -> Response:
        return JSONResponse(
            {
                "status": "alive",
                "service": service,
                "version": APP_VERSION,
                "port": port,
                "uptime_seconds": round(time.monotonic() - started_at, 3),
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )

    @mcp.custom_route(  # type: ignore[untyped-decorator]
        "/readyz", methods=["GET"], include_in_schema=False
    )
    async def readyz(_: Request) -> Response:
        try:
            ready, checks = await readiness_check()
        except Exception as exc:
            LOGGER.warning(
                "readiness_check_failed",
                service=service,
                error_type=type(exc).__name__,
            )
            return JSONResponse(
                {
                    "status": "not_ready",
                    "service": service,
                    "version": APP_VERSION,
                    "checks": {"error": type(exc).__name__},
                },
                status_code=503,
            )
        payload = {
            "status": "ready" if ready else "not_ready",
            "service": service,
            "version": APP_VERSION,
            "checks": checks,
        }
        return JSONResponse(payload, status_code=200 if ready else 503)
