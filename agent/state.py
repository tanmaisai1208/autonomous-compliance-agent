"""Typed state and structured risk output for the compliance audit graph.

``raw_text`` exists only in this in-memory state and is cleared immediately
after the redaction node. It is never logged, persisted, or sent to the LLM.
"""

from __future__ import annotations

from typing import Any, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field

RiskLevelLiteral = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class RiskAnalysis(BaseModel):
    """Structured output extracted from redacted text only."""

    model_config = ConfigDict(extra="forbid")

    risk_level: RiskLevelLiteral
    regulatory_flags: list[str] = Field(default_factory=list, max_length=20)
    summary: str = Field(min_length=1, max_length=4000)
    requires_human_review: bool = False


class AgentState(TypedDict, total=False):
    """Mutable graph state. All keys are optional until their node runs."""

    file_path: str
    thread_id: str
    run_id: str
    transcript_id: str
    source_path: str
    source_sha256: str

    # Strictly in-memory; cleared by redact_node before any LLM call.
    raw_text: str | None
    redacted_text: str
    pii_metadata: dict[str, Any]
    entities_found: dict[str, int]

    risk_analysis: RiskAnalysis
    # The exact (redacted-only) prompt sent to the LLM, for leakage audits.
    analysis_prompt: str
    # Public clauses retrieved after redaction; used to ground the analysis.
    policy_query: str
    retrieved_policies: list[dict[str, Any]]
    llm_mode: str
    token_usage: dict[str, int]

    db_status: dict[str, Any]
    retry_count: int
    error_log: list[str]
    failed_node: str | None

    auto_approve: bool
    approval_decision: bool
    approval_prompt: dict[str, Any]
