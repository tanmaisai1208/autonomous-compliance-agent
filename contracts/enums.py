"""Shared domain enums used by tool contracts and persistence."""

from __future__ import annotations

from enum import StrEnum


class AuditStatus(StrEnum):
    PENDING = "PENDING"
    INGESTED = "INGESTED"
    REDACTED = "REDACTED"
    ANALYZED = "ANALYZED"
    PERSISTED = "PERSISTED"
    FAILED = "FAILED"


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RedactionStyle(StrEnum):
    PLACEHOLDER = "placeholder"
    MASK = "mask"


class TranscriptFormat(StrEnum):
    TXT = "txt"
    JSON = "json"
