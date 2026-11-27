"""Contracts for the File Ingestion MCP server."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from contracts.enums import TranscriptFormat


class ReadTranscriptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(
        min_length=1,
        max_length=4096,
        description=(
            "Path to a .txt/.json transcript. Relative paths are resolved under "
            "data/raw/; absolute paths must also remain inside data/raw/."
        ),
    )


class IngestTranscriptResponse(BaseModel):
    """Validated transcript returned to the agent.

    ``content`` is the only place raw transcript text exists in transit; it must
    never be logged or persisted directly.
    """

    model_config = ConfigDict(extra="forbid")

    transcript_id: str = Field(
        min_length=64,
        max_length=64,
        description="SHA-256 of the raw file; use as an idempotency key.",
    )
    source_path: str = Field(description="Path relative to data/raw/.")
    format: TranscriptFormat
    encoding: str = "utf-8"
    byte_size: int = Field(ge=1)
    char_count: int = Field(ge=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    content: str = Field(min_length=1)
