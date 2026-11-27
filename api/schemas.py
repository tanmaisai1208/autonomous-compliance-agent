"""Request/response contracts for the Phase 5 REST API."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class EnqueueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    paths: list[str] = Field(min_length=1, max_length=100)
    auto_approve: bool = False


class EnqueueResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_ids: list[str]
    accepted: int
    status: str = "ACCEPTED"


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool
    reviewer_note: str | None = Field(default=None, max_length=2000)


class AuditJobResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str
    thread_id: str
    status: str
    file_path: str
    auto_approve: bool
    attempts: int
    run_id: str | None = None
    risk_level: str | None = None
    regulatory_flags: list[str] = Field(default_factory=list)
    redacted_summary: str = ""
    redacted_text: str = ""
    error_message: str | None = None
    reviewer_note: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
