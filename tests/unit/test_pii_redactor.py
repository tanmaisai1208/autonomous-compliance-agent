"""PII planning tests plus the startup-readiness regression tests.

The full Presidio/spaCy stack is exercised by ``scripts.verify_phase2``. These
tests stay fast by testing span planning and the warm-up state machine directly.
"""

from __future__ import annotations

from typing import Any

import pytest
from contracts.pii import PiiMetadata
from core.config import Settings
from mcp_servers.pii_redactor.service import PiiRedactorService
from presidio_analyzer import RecognizerResult


def _result(entity_type: str, start: int, end: int, score: float = 0.9) -> RecognizerResult:
    return RecognizerResult(
        entity_type=entity_type,
        start=start,
        end=end,
        score=score,
    )


def test_resolve_overlaps_prefers_longer_spans(settings: Settings) -> None:
    text = "Alice alice@example.com"
    results = [
        _result("PERSON", 0, 5, 0.99),
        _result("EMAIL_ADDRESS", 0, len(text), 0.80),
        _result("PERSON", 0, 5, 0.95),
    ]

    selected = PiiRedactorService(settings)._resolve_overlaps(results, len(text))

    assert [(item.entity_type, item.start, item.end) for item in selected] == [
        ("EMAIL_ADDRESS", 0, len(text))
    ]


def test_resolve_overlaps_preserves_adjacent_spans(settings: Settings) -> None:
    text = "Alice4155550132"
    results = [
        _result("PERSON", 0, 5),
        _result("PHONE_NUMBER", 5, len(text)),
    ]

    selected = PiiRedactorService(settings)._resolve_overlaps(results, len(text))

    assert [item.entity_type for item in selected] == ["PERSON", "PHONE_NUMBER"]


def test_placeholder_plan_is_non_reversible(settings: Settings) -> None:
    text = "Alice met Alice"
    selected = [_result("PERSON", 0, 5), _result("PERSON", 10, 15)]

    plan = PiiRedactorService(settings)._build_plan(selected, text)

    assert plan.replacements["PERSON"] == ["<PERSON_1>", "<PERSON_2>"]
    assert [finding.placeholder for finding in plan.findings] == [
        "<PERSON_1>",
        "<PERSON_2>",
    ]
    metadata = PiiMetadata(entities_found=dict(plan.counts), findings=plan.findings)
    assert metadata.total_entities == 2
    assert all("Alice" not in finding.placeholder for finding in plan.findings)


def test_mask_style_keeps_only_last_four_for_identifiers(settings: Settings) -> None:
    mask_settings = settings.model_copy(update={"pii_redaction_style": "mask"})
    text = "4111111111111111"
    selected = [_result("CREDIT_CARD", 0, len(text))]

    plan = PiiRedactorService(mask_settings)._build_plan(selected, text)

    assert plan.replacements["CREDIT_CARD"] == ["************1111"]
    assert plan.findings[0].placeholder == "<CREDIT_CARD_1>"


def test_start_warm_up_transitions_to_ready(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Analyzer:
        def analyze(self, **_: Any) -> list[RecognizerResult]:
            return []

    class _Engines:
        analyzer = _Analyzer()

    service = PiiRedactorService(settings)
    assert service.warm_up_state == "not_started"
    monkeypatch.setattr(service, "_ensure_engines", lambda: _Engines())

    service.start_warm_up()

    thread = service._warm_up_thread
    assert thread is not None
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert service.warm_up_state == "ready"
    assert service.warm_up_error is None


def test_start_warm_up_records_failure_without_exposing_message(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Analyzer:
        def analyze(self, **_: Any) -> list[RecognizerResult]:
            raise RuntimeError("synthetic model failure")

    class _Engines:
        analyzer = _Analyzer()

    service = PiiRedactorService(settings)
    monkeypatch.setattr(service, "_ensure_engines", lambda: _Engines())

    service.start_warm_up()

    thread = service._warm_up_thread
    assert thread is not None
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert service.warm_up_state == "failed"
    assert service.warm_up_error == "RuntimeError"
