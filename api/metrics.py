"""Read-only operational metrics for the compliance API (Phase 7).

Every query runs as ``compliance_reader`` and returns aggregate counts only. No
transcript text, placeholder value, or raw PII ever reaches a metric label.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.config import Settings
from db.session import create_reader_database, probe_database
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

_RUN_STATUSES = ("PERSISTED", "REJECTED", "FAILED")
_RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
_JOB_STATUSES = ("QUEUED", "RUNNING", "AWAITING_REVIEW", "COMPLETED", "REJECTED", "FAILED")
_TOP_CLAUSE_LIMIT = 10

_STATUS_SQL = text("SELECT status AS key, count(*) AS n FROM compliance.audit_runs GROUP BY status")
_RISK_SQL = text(
    "SELECT risk_level AS key, count(*) AS n FROM compliance.audit_runs "
    "WHERE risk_level IS NOT NULL GROUP BY risk_level"
)
_PII_SQL = text(
    "SELECT entity_type AS key, count(*) AS n FROM compliance.pii_findings GROUP BY entity_type"
)
_CLAUSE_SQL = text(
    """
    SELECT ref.code AS key, count(*) AS n
    FROM compliance.risk_findings f,
         jsonb_array_elements_text(f.regulation_refs) AS ref(code)
    WHERE ref.code ~ '^(FINRA|SEC|GDPR)-'
      AND EXISTS (
          SELECT 1 FROM compliance.policy_chunks c WHERE c.clause_code = ref.code
      )
    GROUP BY ref.code
    ORDER BY n DESC, ref.code
    LIMIT :limit
    """
)
_JOB_SQL = text("SELECT status AS key, count(*) AS n FROM compliance.audit_jobs GROUP BY status")


class MetricsUnavailableError(RuntimeError):
    """The read-only metrics source could not be queried."""


class ClauseCitation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    clause_code: str
    count: int = Field(ge=0)


class MetricsSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    role: str
    db_schema: str
    audit_runs_by_status: dict[str, int]
    audit_runs_by_risk_level: dict[str, int]
    pii_entities_by_type: dict[str, int]
    top_cited_clauses: list[ClauseCitation]
    job_queue_depth_by_status: dict[str, int]


def _counts(
    rows: Any,
    allowed: tuple[str, ...],
) -> dict[str, int]:
    result = {name: 0 for name in allowed}
    for row in rows:
        key = str(row["key"])
        if key in result:
            result[key] = int(row["n"])
    return result


def collect_metrics(settings: Settings) -> MetricsSummary:
    """Query the live database as the reader role and build a safe summary."""
    database = create_reader_database(settings)
    try:
        role, schema = probe_database(database.engine)
        if role != settings.db_reader_user:
            raise MetricsUnavailableError()
        with database.engine.connect() as connection:
            statuses = _counts(connection.execute(_STATUS_SQL).mappings().all(), _RUN_STATUSES)
            risks = _counts(connection.execute(_RISK_SQL).mappings().all(), _RISK_LEVELS)
            pii = {
                name: 0
                for name in (
                    "PERSON",
                    "EMAIL_ADDRESS",
                    "PHONE_NUMBER",
                    "CREDIT_CARD",
                    "US_SSN",
                    "IBAN_CODE",
                )
            }
            # Any other detected type is still safe to expose: it is an entity
            # *type*, never a matched value.
            for row in connection.execute(_PII_SQL).mappings().all():
                pii[str(row["key"])] = int(row["n"])
            clauses = [
                ClauseCitation(clause_code=str(row["key"]), count=int(row["n"]))
                for row in connection.execute(_CLAUSE_SQL, {"limit": _TOP_CLAUSE_LIMIT})
                .mappings()
                .all()
            ]
            jobs = _counts(connection.execute(_JOB_SQL).mappings().all(), _JOB_STATUSES)
    except Exception as exc:
        raise MetricsUnavailableError() from exc
    finally:
        database.dispose()

    return MetricsSummary(
        generated_at=datetime.now(UTC),
        role=role,
        db_schema=schema,
        audit_runs_by_status=statuses,
        audit_runs_by_risk_level=risks,
        pii_entities_by_type=pii,
        top_cited_clauses=clauses,
        job_queue_depth_by_status=jobs,
    )


def _label(value: str) -> str:
    """Escape a Prometheus label value."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus(summary: MetricsSummary) -> str:
    """Render aggregate counts in the Prometheus text exposition format."""
    lines = [
        "# HELP compliance_metrics_info Compliance metrics metadata.",
        "# TYPE compliance_metrics_info gauge",
        f'compliance_metrics_info{{role="{_label(summary.role)}",'
        f'schema="{_label(summary.db_schema)}"}} 1',
    ]
    series: tuple[tuple[str, str, str, dict[str, int]], ...] = (
        (
            "compliance_audit_runs_by_status",
            "Audit runs grouped by terminal status.",
            "status",
            summary.audit_runs_by_status,
        ),
        (
            "compliance_audit_runs_by_risk_level",
            "Audit runs grouped by validated risk level.",
            "risk_level",
            summary.audit_runs_by_risk_level,
        ),
        (
            "compliance_pii_entities_masked",
            "PII entities masked, grouped by entity type (never by value).",
            "entity_type",
            summary.pii_entities_by_type,
        ),
        (
            "compliance_job_queue_depth",
            "Background job queue depth grouped by status.",
            "status",
            summary.job_queue_depth_by_status,
        ),
    )
    for name, help_text, label_name, values in series:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        for key in sorted(values):
            lines.append(f'{name}{{{label_name}="{_label(key)}"}} {values[key]}')

    name = "compliance_clause_citations"
    lines.append(f"# HELP {name} Ranked citations of real policy clause codes.")
    lines.append(f"# TYPE {name} gauge")
    for citation in summary.top_cited_clauses:
        lines.append(f'{name}{{clause_code="{_label(citation.clause_code)}"}} {citation.count}')
    return "\n".join(lines) + "\n"
