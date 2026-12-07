"""Contracts for the read-only regulatory policy retriever."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class PolicyMatch(BaseModel):
    """One ranked clause chunk returned by vector search."""

    model_config = ConfigDict(extra="forbid")

    chunk_id: str
    framework: str
    clause_code: str
    chunk_index: int = Field(ge=0)
    title: str
    content: str
    similarity_score: float = Field(ge=-1.0, le=1.0)


class RetrievePoliciesRequest(BaseModel):
    """Validated tool input. The query must already be redacted."""

    model_config = ConfigDict(extra="forbid")

    redacted_query: str = Field(min_length=3, max_length=20_000)
    top_k: int = Field(default=4, ge=1, le=10)


class RetrievePoliciesResponse(BaseModel):
    """Ranked clauses plus non-reversible query metadata."""

    model_config = ConfigDict(extra="forbid")

    query_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    query_chars: int = Field(ge=0)
    embedding_model: str
    result_count: int = Field(ge=0)
    results: list[PolicyMatch] = Field(default_factory=list)
