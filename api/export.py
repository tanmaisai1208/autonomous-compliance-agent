"""Regulator-ready audit report export, backed only by ``compliance_reader``.

Exports contain identifiers, aggregate counts, real clause codes, and already
redacted summaries. A final pattern scrub is applied to every free-text field so
an upstream defect can never leak a raw identifier into a downloaded report.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime

from core.config import Settings
from db.session import create_reader_database, probe_database
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

_EXPORT_SQL = text(
    """
    SELECT
        r.id::text AS run_id,
        r.created_at,
        r.risk_level,
        r.redaction_count,
        COALESCE((
            SELECT jsonb_agg(DISTINCT ref.code ORDER BY ref.code)
            FROM compliance.risk_findings f,
                 jsonb_array_elements_text(f.regulation_refs) AS ref(code)
            WHERE f.run_id = r.id
              AND ref.code ~ '^(FINRA|SEC|GDPR)-'
              AND EXISTS (
                  SELECT 1 FROM compliance.policy_chunks c
                  WHERE c.clause_code = ref.code
              )
        ), '[]'::jsonb) AS regulation_refs,
        COALESCE((
            SELECT f.summary FROM compliance.risk_findings f
            WHERE f.run_id = r.id
            ORDER BY f.created_at DESC
            LIMIT 1
        ), '') AS summary
    FROM compliance.audit_runs r
    WHERE (:risk_level IS NULL OR r.risk_level = :risk_level)
    ORDER BY r.created_at DESC
    LIMIT :limit
    """
)

# Last line of defence: replace obvious raw identifiers even if an upstream
# component accidentally wrote one into a summary.
_SCRUB_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"),
    re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
    re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"),
)
_REDACTED = "[REDACTED]"


class ExportUnavailableError(RuntimeError):
    """The read-only export source could not be queried."""


class AuditExportRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    created_at: datetime
    risk_level: str | None = None
    regulation_refs: list[str] = Field(default_factory=list)
    redaction_count: int = Field(ge=0)
    summary: str


def scrub_text(value: str) -> str:
    """Replace raw identifier patterns with an opaque marker."""
    result = value
    for pattern in _SCRUB_PATTERNS:
        result = pattern.sub(_REDACTED, result)
    return result


def fetch_export_rows(
    settings: Settings,
    *,
    risk_level: str | None = None,
    limit: int = 500,
) -> list[AuditExportRow]:
    """Fetch redacted report rows as the read-only compliance_reader role."""
    database = create_reader_database(settings)
    try:
        role, _schema = probe_database(database.engine)
        if role != settings.db_reader_user:
            raise ExportUnavailableError()
        with database.engine.connect() as connection:
            rows = (
                connection.execute(_EXPORT_SQL, {"risk_level": risk_level, "limit": limit})
                .mappings()
                .all()
            )
    except Exception as exc:
        raise ExportUnavailableError() from exc
    finally:
        database.dispose()

    return [
        AuditExportRow(
            run_id=str(row["run_id"]),
            created_at=row["created_at"],
            risk_level=str(row["risk_level"]) if row["risk_level"] is not None else None,
            regulation_refs=[str(ref) for ref in (row["regulation_refs"] or [])],
            redaction_count=int(row["redaction_count"]),
            summary=scrub_text(str(row["summary"] or "")),
        )
        for row in rows
    ]


def render_csv(rows: list[AuditExportRow]) -> str:
    """Render a regulator-ready CSV with a stable header."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(
        ["run_id", "created_at", "risk_level", "regulation_refs", "redaction_count", "summary"]
    )
    for row in rows:
        writer.writerow(
            [
                row.run_id,
                row.created_at.isoformat(),
                row.risk_level or "",
                json.dumps(row.regulation_refs),
                row.redaction_count,
                row.summary.replace("\n", " ").replace("\r", " "),
            ]
        )
    return output.getvalue()


def render_json(rows: list[AuditExportRow]) -> str:
    """Render the same rows as structured JSON."""
    return (
        json.dumps([row.model_dump(mode="json") for row in rows], indent=2, ensure_ascii=False)
        + "\n"
    )
