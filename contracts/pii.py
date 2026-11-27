"""Contracts for deterministic PII detection and redaction."""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel, ConfigDict, Field, model_validator

from contracts.enums import RedactionStyle


class DetectPiiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1)


class PiiFinding(BaseModel):
    """Metadata about one detected entity; deliberately excludes the raw value."""

    model_config = ConfigDict(extra="forbid")

    entity_type: str = Field(min_length=1, max_length=128)
    placeholder: str = Field(min_length=1, max_length=256)
    start_offset: int = Field(ge=0)
    end_offset: int = Field(gt=0)
    score: float = Field(ge=0.0, le=1.0)
    recognizer_name: str = Field(default="unknown", max_length=256)

    @model_validator(mode="after")
    def _validate_span(self) -> PiiFinding:
        if self.end_offset <= self.start_offset:
            raise ValueError("end_offset must be greater than start_offset")
        return self


class PiiMetadata(BaseModel):
    """Counts and non-reversible findings safe to persist in PostgreSQL."""

    model_config = ConfigDict(extra="forbid")

    entities_found: dict[str, int] = Field(default_factory=dict)
    findings: list[PiiFinding] = Field(default_factory=list)
    redaction_style: RedactionStyle = RedactionStyle.PLACEHOLDER

    @model_validator(mode="after")
    def _normalize_and_verify(self) -> PiiMetadata:
        normalized = {
            str(entity_type).upper(): int(count)
            for entity_type, count in self.entities_found.items()
        }
        if any(count < 0 for count in normalized.values()):
            raise ValueError("entities_found counts must be non-negative")

        for finding in self.findings:
            finding.entity_type = finding.entity_type.upper()

        if self.findings:
            derived = Counter(f.entity_type for f in self.findings)
            if normalized and normalized != dict(derived):
                raise ValueError("entities_found does not match the provided findings")
            normalized = dict(derived)

        self.entities_found = dict(sorted(normalized.items()))
        return self

    @property
    def total_entities(self) -> int:
        return sum(self.entities_found.values())


class DetectPiiResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    redacted_text: str = Field(min_length=1)
    entities_found: dict[str, int]
    pii_metadata: PiiMetadata
    language: str = "en"
    redaction_style: RedactionStyle = RedactionStyle.PLACEHOLDER
    analyzer_engine: str = "presidio"
