"""Shared FastMCP server construction and hardened loopback serving."""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import structlog
import uvicorn
from core.config import APP_VERSION, Settings, get_settings
from core.logging import configure_logging, get_logger
from core.paths import ensure_runtime_directories
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp

from mcp_servers.common.auth import build_auth
from mcp_servers.common.health import ReadinessCheck, register_health_routes

LOGGER = get_logger(__name__)
ServerFactory = Callable[[Settings], FastMCP[Any]]
LifespanFactory = Callable[[FastMCP[Any]], AbstractAsyncContextManager[Any]]


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """One structured log line per HTTP request, never including bodies."""

    def __init__(self, app: ASGIApp, *, service: str) -> None:
        super().__init__(app)
        self._service = service

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        started = time.perf_counter()
        with structlog.contextvars.bound_contextvars(
            request_id=request_id,
            http_method=request.method,
            http_path=request.url.path,
        ):
            try:
                response = await call_next(request)
            except Exception as exc:
                LOGGER.error(
                    "http_request_failed",
                    service=self._service,
                    error_type=type(exc).__name__,
                    duration_ms=round((time.perf_counter() - started) * 1000, 2),
                )
                raise
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            response.headers["X-Request-ID"] = request_id
            LOGGER.info(
                "http_request",
                service=self._service,
                status_code=response.status_code,
                duration_ms=duration_ms,
                client=request.client.host if request.client else None,
            )
            return response


def create_mcp_server(
    *,
    name: str,
    instructions: str,
    settings: Settings,
    port: int,
    lifespan: LifespanFactory | None = None,
    readiness_check: ReadinessCheck,
) -> FastMCP[Any]:
    """Create a FastMCP server with shared auth, limits, and health routes."""
    auth_settings, verifier = build_auth(settings, port)
    mcp: FastMCP[Any] = FastMCP(
        name=name,
        instructions=instructions,
        host=settings.mcp_host,
        port=port,
        auth=auth_settings,
        token_verifier=verifier,
        lifespan=lifespan,
        max_request_body_size=settings.mcp_max_request_body_bytes,
        log_level=settings.log_level,
        debug=False,
    )
    register_health_routes(
        mcp,
        service=name,
        port=port,
        readiness_check=readiness_check,
    )
    return mcp


def _build_asgi_app(mcp: FastMCP[Any], settings: Settings, service: str) -> Starlette:
    app = mcp.sse_app() if settings.mcp_transport == "sse" else mcp.streamable_http_app()
    app.add_middleware(RequestLoggingMiddleware, service=service)
    return app


def serve_http(mcp: FastMCP[Any], settings: Settings, *, service: str, port: int) -> None:
    """Serve the MCP app with our JSON logging stack instead of Uvicorn's."""
    app = _build_asgi_app(mcp, settings, service)
    config = uvicorn.Config(
        app,
        host=settings.mcp_host,
        port=port,
        log_config=None,
        log_level=settings.log_level.lower(),
        access_log=False,
        server_header=False,
        date_header=True,
        proxy_headers=False,
    )
    server = uvicorn.Server(config)
    LOGGER.info(
        "mcp_server_starting",
        service=service,
        host=settings.mcp_host,
        port=port,
        transport=settings.mcp_transport,
        path="/sse" if settings.mcp_transport == "sse" else "/mcp",
    )
    server.run()
    if not server.started:  # pragma: no cover - exercised only on bind failure
        LOGGER.error("mcp_server_failed_to_start", service=service, port=port)
        raise SystemExit(1)
    LOGGER.info("mcp_server_stopped", service=service, port=port)


def run_service(
    *,
    service_name: str,
    port: int,
    server_factory: ServerFactory,
) -> None:
    """Shared process entrypoint used by all three MCP server modules."""
    settings = get_settings()
    configure_logging(service_name, settings)
    ensure_runtime_directories(settings)
    LOGGER.info(
        "mcp_service_bootstrap",
        service=service_name,
        version=APP_VERSION,
        python_pid=os.getpid(),
    )
    mcp = server_factory(settings)
    serve_http(mcp, settings, service=service_name, port=port)
