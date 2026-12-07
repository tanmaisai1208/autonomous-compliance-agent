"""REST routes for enqueueing, polling, reviewing, and resuming audits."""

from __future__ import annotations

from functools import partial
from pathlib import Path
from typing import Any, Literal

import anyio
from core.config import PROJECT_ROOT
from core.logging import get_logger
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from worker import queue
from worker.runner import checkpoint_snapshot, resume_job

from api.auth import require_bearer
from api.export import ExportUnavailableError, fetch_export_rows, render_csv, render_json
from api.metrics import MetricsSummary, MetricsUnavailableError, collect_metrics
from api.schemas import AuditJobResponse, EnqueueRequest, EnqueueResponse, ReviewRequest

LOGGER = get_logger(__name__)
router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_bearer)])


def _normalize_path(raw: str, settings: Any) -> str:
    path = Path(raw)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise HTTPException(status_code=400, detail="Transcript path does not exist") from None
    if not resolved.is_relative_to(settings.data_raw_dir) or not resolved.is_file():
        raise HTTPException(status_code=400, detail="Transcript outside data/raw")
    if resolved.suffix.lower() not in settings.allowed_extensions:
        raise HTTPException(status_code=400, detail="Unsupported transcript format")
    return resolved.relative_to(settings.data_raw_dir).as_posix()


async def _job_response(request: Request, job: dict[str, Any]) -> AuditJobResponse:
    snapshot = await checkpoint_snapshot(request.app.state.saver, str(job["thread_id"]))
    return AuditJobResponse(
        job_id=str(job["job_id"]),
        thread_id=str(job["thread_id"]),
        status=str(job["status"]),
        file_path=str(job["file_path"]),
        auto_approve=bool(job["auto_approve"]),
        attempts=int(job["attempts"]),
        run_id=job.get("run_id"),
        risk_level=snapshot.get("risk_level"),
        regulatory_flags=list(snapshot.get("regulatory_flags") or []),
        redacted_summary=str(snapshot.get("redacted_summary") or ""),
        redacted_text=str(snapshot.get("redacted_text") or ""),
        error_message=job.get("error_message"),
        reviewer_note=job.get("reviewer_note"),
        created_at=job.get("created_at"),
        updated_at=job.get("updated_at"),
    )


@router.post("/audits", response_model=EnqueueResponse, status_code=status.HTTP_202_ACCEPTED)
async def enqueue_audits(request: Request, payload: EnqueueRequest) -> EnqueueResponse:
    settings = request.app.state.settings
    paths = [_normalize_path(raw, settings) for raw in payload.paths]
    jobs = queue.enqueue(settings, paths, auto_approve=payload.auto_approve)
    LOGGER.info("api_audits_enqueued", count=len(jobs), auto_approve=payload.auto_approve)
    return EnqueueResponse(job_ids=[str(job["job_id"]) for job in jobs], accepted=len(jobs))


@router.get("/audits/pending-reviews", response_model=list[AuditJobResponse])
async def pending_reviews(request: Request) -> list[AuditJobResponse]:
    settings = request.app.state.settings
    jobs = queue.list_pending_reviews(settings)
    return [await _job_response(request, job) for job in jobs]


@router.get("/audits/export")
async def export_audits(
    request: Request,
    format: Literal["csv", "json"] = "csv",
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None,
    limit: int = Query(default=500, ge=1, le=5000),
) -> Response:
    settings = request.app.state.settings
    try:
        rows = await anyio.to_thread.run_sync(
            partial(fetch_export_rows, settings, risk_level=risk_level, limit=limit)
        )
    except ExportUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Audit export source unavailable") from exc
    content = render_csv(rows) if format == "csv" else render_json(rows)
    media_type = "text/csv; charset=utf-8" if format == "csv" else "application/json"
    LOGGER.info(
        "api_audits_exported",
        format=format,
        risk_level=risk_level,
        row_count=len(rows),
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="compliance-audit-export.{format}"'},
    )


@router.get("/metrics/summary", response_model=MetricsSummary)
async def metrics_summary(request: Request) -> MetricsSummary:
    settings = request.app.state.settings
    try:
        return await anyio.to_thread.run_sync(collect_metrics, settings)
    except MetricsUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Metrics source unavailable") from exc


@router.get("/audits/{job_id}", response_model=AuditJobResponse)
async def get_audit(request: Request, job_id: str) -> AuditJobResponse:
    settings = request.app.state.settings
    job = queue.get_job(settings, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return await _job_response(request, job)


@router.post("/audits/{job_id}/review", response_model=AuditJobResponse)
async def review_audit(request: Request, job_id: str, payload: ReviewRequest) -> AuditJobResponse:
    settings = request.app.state.settings
    job = queue.get_job(settings, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    if job["status"] != "AWAITING_REVIEW":
        raise HTTPException(status_code=409, detail="Job is not awaiting review")
    updated = await resume_job(
        settings,
        request.app.state.saver,
        job_id,
        approved=payload.approved,
        reviewer_note=payload.reviewer_note,
    )
    if updated is None:
        raise HTTPException(status_code=409, detail="Job state changed during review")
    return await _job_response(request, updated)
