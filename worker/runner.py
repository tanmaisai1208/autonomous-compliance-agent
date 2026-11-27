"""Background worker loop for queued audits and HITL resumption."""

from __future__ import annotations

import asyncio
from typing import Any

from agent.analyzer import build_analyzer
from agent.graph import resume_audit, run_audit
from agent.mcp_client import McpToolBridge
from core.config import Settings
from core.logging import get_logger

from worker import queue

LOGGER = get_logger(__name__)


def _channel_values(tuple_: Any) -> dict[str, Any]:
    checkpoint = getattr(tuple_, "checkpoint", None) or {}
    if not isinstance(checkpoint, dict):
        return {}
    values = checkpoint.get("channel_values") or {}
    return values if isinstance(values, dict) else {}


def _as_dict(value: Any) -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        return dict(value.model_dump())
    return dict(value) if isinstance(value, dict) else {}


async def checkpoint_snapshot(saver: Any, thread_id: str) -> dict[str, Any]:
    """Return safe, redacted-only state for API responses and crash recovery."""
    tuple_ = await saver.aget_tuple({"configurable": {"thread_id": thread_id}})
    if tuple_ is None:
        return {}
    values = _channel_values(tuple_)
    analysis = _as_dict(values.get("risk_analysis"))
    db_status = _as_dict(values.get("db_status"))
    has_interrupt = bool(values.get("__interrupt__")) or bool(getattr(tuple_, "pending_writes", ()))
    return {
        "risk_level": analysis.get("risk_level"),
        "regulatory_flags": list(analysis.get("regulatory_flags") or []),
        "redacted_summary": str(analysis.get("summary") or ""),
        "redacted_text": str(values.get("redacted_text") or ""),
        "db_status": db_status.get("status"),
        "run_id": None,  # filled from the job row, never from checkpoint state
        "has_interrupt": has_interrupt,
    }


async def process_job(
    job: dict[str, Any],
    saver: Any,
    settings: Settings,
    bridge: McpToolBridge,
    analyzer: Any,
) -> None:
    """Execute one claimed job, pausing (not blocking) at the HITL gate."""
    job_id = str(job["job_id"])
    try:
        result = await run_audit(
            str(job["file_path"]),
            settings=settings,
            auto_approve=bool(job["auto_approve"]),
            thread_id=str(job["thread_id"]),
            bridge=bridge,
            analyzer=analyzer,
            checkpointer=saver,
            stop_at_review=True,
        )
        if result.get("__interrupt__"):
            queue.mark_awaiting_review(settings, job_id)
            LOGGER.info("job_awaiting_review", job_id=job_id, thread_id=job["thread_id"])
            return
        db_status = _as_dict(result.get("db_status"))
        status = db_status.get("status")
        if status == "PERSISTED":
            queue.complete_job(settings, job_id, result.get("run_id"))
            LOGGER.info("job_completed", job_id=job_id, status=status)
        else:
            queue.fail_job(settings, job_id, f"unexpected_status:{status}", requeue=False)
    except Exception as exc:
        LOGGER.warning("job_failed", job_id=job_id, error_type=type(exc).__name__)
        queue.fail_job(settings, job_id, type(exc).__name__, requeue=True)


async def resume_job(
    settings: Settings,
    saver: Any,
    job_id: str,
    *,
    approved: bool,
    reviewer_note: str | None = None,
) -> dict[str, Any] | None:
    """Resume a paused job from its Postgres checkpoint after operator review."""
    job = queue.claim_review(settings, job_id)
    if job is None:
        return None
    LOGGER.info(
        "job_review_resume",
        job_id=job_id,
        thread_id=job["thread_id"],
        decision="approved" if approved else "rejected",
    )
    try:
        async with McpToolBridge(settings, max_retries=1) as bridge:
            analyzer = build_analyzer(settings)
            result = await resume_audit(
                str(job["thread_id"]),
                approved=approved,
                settings=settings,
                bridge=bridge,
                analyzer=analyzer,
                checkpointer=saver,
            )
        db_status = _as_dict(result.get("db_status"))
        status = db_status.get("status")
        if status == "PERSISTED":
            queue.complete_job(settings, job_id, result.get("run_id"))
        elif status == "NOT_PERSISTED":
            queue.reject_job(settings, job_id, reviewer_note)
        else:
            queue.fail_job(
                settings,
                job_id,
                f"unexpected_status:{status}",
                requeue=False,
                back_to_review=True,
            )
        LOGGER.info("job_review_finished", job_id=job_id, status=status)
    except Exception as exc:
        queue.fail_job(
            settings,
            job_id,
            type(exc).__name__,
            requeue=False,
            back_to_review=True,
        )
        LOGGER.warning("job_review_failed", job_id=job_id, error_type=type(exc).__name__)
    return queue.get_job(settings, job_id)


async def recover_stale(settings: Settings, saver: Any) -> None:
    """Reclaim RUNNING jobs whose worker died, using the checkpoint as truth."""
    for job in queue.stale_running(settings, settings.job_lease_seconds):
        job_id = str(job["job_id"])
        snapshot = await checkpoint_snapshot(saver, str(job["thread_id"]))
        try:
            if snapshot.get("db_status") == "PERSISTED":
                queue.complete_job(
                    settings, job_id, str(job.get("run_id")) if job.get("run_id") else None
                )
            elif snapshot.get("has_interrupt") or snapshot.get("risk_level"):
                queue.mark_awaiting_review(settings, job_id)
            else:
                queue.reset_to_queued(settings, job_id)
            LOGGER.warning("job_stale_recovered", job_id=job_id)
        except Exception as exc:
            LOGGER.warning(
                "job_stale_recovery_failed", job_id=job_id, error_type=type(exc).__name__
            )


async def worker_loop(
    settings: Settings,
    saver: Any,
    stop_event: asyncio.Event,
) -> None:
    """Claim and process QUEUED jobs until the FastAPI lifespan shuts down."""
    LOGGER.info("worker_loop_started", poll_interval=settings.worker_poll_interval_seconds)
    while not stop_event.is_set():
        try:
            await recover_stale(settings, saver)
            job = queue.claim_next(settings)
            if job is None:
                await asyncio.sleep(settings.worker_poll_interval_seconds)
                continue
            async with McpToolBridge(settings, max_retries=1) as bridge:
                analyzer = build_analyzer(settings)
                await process_job(job, saver, settings, bridge, analyzer)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            LOGGER.error("worker_loop_error", error_type=type(exc).__name__)
            await asyncio.sleep(settings.worker_poll_interval_seconds)
    LOGGER.info("worker_loop_stopped")
