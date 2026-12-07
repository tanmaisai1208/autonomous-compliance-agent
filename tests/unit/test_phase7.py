"""Phase 7 metrics rendering and export-scrubbing tests (no live services)."""

from __future__ import annotations

from datetime import UTC, datetime

from api.export import scrub_text
from api.metrics import ClauseCitation, MetricsSummary, render_prometheus


def _summary() -> MetricsSummary:
    return MetricsSummary(
        generated_at=datetime.now(UTC),
        role="compliance_reader",
        db_schema="compliance",
        audit_runs_by_status={"PERSISTED": 3, "REJECTED": 1, "FAILED": 0},
        audit_runs_by_risk_level={"LOW": 1, "MEDIUM": 1, "HIGH": 1, "CRITICAL": 0},
        pii_entities_by_type={"PERSON": 5, "EMAIL_ADDRESS": 2},
        top_cited_clauses=[ClauseCitation(clause_code="FINRA-2210-D-1", count=3)],
        job_queue_depth_by_status={
            "QUEUED": 0,
            "RUNNING": 1,
            "AWAITING_REVIEW": 0,
            "COMPLETED": 2,
            "REJECTED": 0,
            "FAILED": 0,
        },
    )


def test_prometheus_output_has_help_type_and_series() -> None:
    text = render_prometheus(_summary())

    assert "# TYPE compliance_audit_runs_by_status gauge" in text
    assert 'compliance_audit_runs_by_status{status="PERSISTED"} 3' in text
    assert 'compliance_audit_runs_by_risk_level{risk_level="HIGH"} 1' in text
    assert 'compliance_pii_entities_masked{entity_type="PERSON"} 5' in text
    assert 'compliance_clause_citations{clause_code="FINRA-2210-D-1"} 3' in text
    assert 'compliance_job_queue_depth{status="RUNNING"} 1' in text


def test_prometheus_labels_are_escaped() -> None:
    summary = _summary().model_copy(update={"pii_entities_by_type": {'WEIRD"TYPE\\X': 1}})

    text = render_prometheus(summary)

    assert 'entity_type="WEIRD\\"TYPE\\\\X"' in text


def test_scrub_text_removes_raw_identifiers() -> None:
    text = (
        "Contact jordan.blake@example.com or (415) 555-0132. "
        "SSN 219-09-9999 and card 4111 1111 1111 1111 were mentioned."
    )

    scrubbed = scrub_text(text)

    for needle in (
        "jordan.blake@example.com",
        "(415) 555-0132",
        "219-09-9999",
        "4111 1111 1111 1111",
    ):
        assert needle not in scrubbed
    assert scrubbed.count("[REDACTED]") == 4


def test_scrub_text_preserves_placeholders() -> None:
    assert scrub_text("<PERSON_1> called about <EMAIL_ADDRESS_1>.") == (
        "<PERSON_1> called about <EMAIL_ADDRESS_1>."
    )
