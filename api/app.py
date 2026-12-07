"""FastAPI application with an in-process durable worker (Phase 5)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any

import anyio
import httpx
from agent.checkpoint import checkpointer_for
from core.config import APP_VERSION, get_settings
from core.logging import configure_logging, get_logger
from core.paths import ensure_runtime_directories
from db.session import create_app_database, probe_database
from fastapi import FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse
from worker.runner import worker_loop

from api.metrics import MetricsUnavailableError, collect_metrics, render_prometheus
from api.routes import router

LOGGER = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging("compliance-api", settings)
    ensure_runtime_directories(settings)
    async with checkpointer_for(settings) as saver:
        stop_event = asyncio.Event()
        app.state.settings = settings
        app.state.saver = saver
        app.state.stop_event = stop_event
        task = asyncio.create_task(worker_loop(settings, saver, stop_event))
        app.state.worker_task = task
        LOGGER.info(
            "api_started",
            version=APP_VERSION,
            host=settings.api_host,
            port=settings.api_port,
            checkpoint_backend=settings.agent_checkpoint_backend,
        )
        yield
        stop_event.set()
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        LOGGER.info("api_stopped")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Autonomous Compliance Agent API",
        version=APP_VERSION,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
    )
    app.include_router(router)

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> JSONResponse:
        return JSONResponse(
            {"status": "alive", "service": "compliance-api", "version": APP_VERSION}
        )

    @app.get("/metrics", include_in_schema=False, response_class=PlainTextResponse)
    async def prometheus_metrics() -> PlainTextResponse:
        # Prometheus scrapes are unauthenticated, but expose aggregate counters
        # and real clause codes only — never transcript or PII values.
        settings: Any = app.state.settings
        try:
            summary = await anyio.to_thread.run_sync(collect_metrics, settings)
        except MetricsUnavailableError:
            return PlainTextResponse(
                "# compliance metrics source unavailable\n",
                status_code=503,
                media_type="text/plain; version=0.0.4; charset=utf-8",
            )
        return PlainTextResponse(
            render_prometheus(summary),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/readyz", include_in_schema=False)
    async def readyz() -> JSONResponse:
        settings: Any = app.state.settings
        checks: dict[str, Any] = {}
        try:
            db = create_app_database(settings)
            try:
                role, schema = probe_database(db.engine)
                checks["database"] = {"ok": True, "role": role, "schema": schema}
            finally:
                db.dispose()
        except Exception as exc:
            checks["database"] = {"ok": False, "error": type(exc).__name__}

        mcp_ok = True
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            for name, port in (
                ("file_ingestion", settings.file_ingestion_mcp_port),
                ("pii_redactor", settings.pii_redactor_mcp_port),
                ("db_writer", settings.db_writer_mcp_port),
                ("policy_retriever", settings.policy_retriever_mcp_port),
            ):
                try:
                    response = await client.get(f"http://{settings.mcp_host}:{port}/readyz")
                    ok = response.status_code == 200 and response.json().get("status") == "ready"
                except Exception as exc:
                    ok = False
                    LOGGER.warning(
                        "api_mcp_ready_failed", service=name, error_type=type(exc).__name__
                    )
                checks[name] = {"ok": ok}
                mcp_ok = mcp_ok and ok

        ready = bool(checks["database"]["ok"]) and mcp_ok
        return JSONResponse(
            {"status": "ready" if ready else "not_ready", "checks": checks},
            status_code=200 if ready else 503,
        )

    return app


app = create_app()
