"""Checkpointer factory for the Phase 5 durable agent.

Production uses LangGraph's ``AsyncPostgresSaver`` against the ``compliance``
schema. An in-memory saver is available only for isolated unit tests via
``AGENT_CHECKPOINT_BACKEND=memory``; it is never used by the API/worker.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from core.config import Settings
from core.logging import get_logger
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

LOGGER = get_logger(__name__)

# RiskAnalysis is a Pydantic model in graph state. Allow it explicitly so a
# future LangGraph strict-serde default cannot break resuming paused audits.
_CHECKPOINT_SERDE = JsonPlusSerializer(allowed_msgpack_modules=[("agent.state", "RiskAnalysis")])


@asynccontextmanager
async def checkpointer_for(settings: Settings) -> AsyncIterator[Any]:
    """Yield a checkpointer bound to the configured backend."""
    if settings.agent_checkpoint_backend == "memory":
        LOGGER.info("checkpointer_selected", backend="memory")
        yield MemorySaver()
        return
    LOGGER.info("checkpointer_selected", backend="postgres", schema=settings.db_schema)
    # Tables, indexes, grants, and the library migration version are created by
    # Alembic 0002 as compliance_owner. The app role therefore only needs DML;
    # calling setup() here would require CREATE on the schema.
    async with AsyncPostgresSaver.from_conn_string(
        settings.app_psql_dsn(), serde=_CHECKPOINT_SERDE
    ) as saver:
        yield saver
