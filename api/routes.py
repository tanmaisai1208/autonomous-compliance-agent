"""REST routes for enqueueing, polling, reviewing, and resuming audits."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.config import PROJECT_ROOT
from core.logging import get_logger
from fastapi import APIRouter, Depends, HTTPException, Request, status
from worker import queue
from worker.runner import checkpoint_snapshot, resume_job

from api.auth import require_bearer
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
