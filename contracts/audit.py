"""Contracts for transactional audit persistence."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from contracts.enums import AuditStatus, RiskLevel
from contracts.pii import PiiMetadata


class WriteAuditResultsRequest(BaseModel):
    """Fully validated payload used by the DB Writer service.

    Required fields mirror the public MCP tool. Source hashes/paths are optional
    so the agent can supply them when available; the server uses a clearly
    labelled synthetic fallback when they are not.
    """

    model_config = ConfigDict(extra="forbid")

    transcript_id: str = Field(
        min_length=8,
        max_length=128,
        pattern=r"^[A-Za-z0-9._:-]+$",
        description="Stable idempotency key, ideally the ingestion SHA-256.",
    )
    redacted_text: str = Field(min_length=1, max_length=10_000_000)
    risk_summary: str = Field(min_length=1, max_length=20_000)
    pii_metadata: PiiMetadata

    source_path: str | None = Field(default=None, min_length=1, max_length=4096)
    source_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
    )
    risk_level: RiskLevel | None = None
    risk_score: float | None = Field(default=None, ge=0.0, le=100.0)
    # Structured regulatory flags from the Pydantic risk analysis. Stored in
    # risk_findings.regulation_refs as a JSONB array of opaque labels.
    regulation_refs: list[str] | None = None
    risk_category: str = Field(
        default="GENERAL_COMPLIANCE",
        min_length=1,
        max_length=128,
    )
    language: str = Field(default="en", min_length=2, max_length=16)


class WriteAuditResultsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    audit_run_id: UUID
    transcript_row_id: UUID
    idempotency_key: str
    status: AuditStatus
    risk_level: RiskLevel
    risk_level_defaulted: bool
    redaction_count: int = Field(ge=0)
    pii_findings_stored: int = Field(ge=0)
    risk_findings_stored: int = Field(ge=0)
    duplicate: bool = False
    stored_at: datetime


class AuditPersistenceHealth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    database: str
    role: str
    ok: bool
