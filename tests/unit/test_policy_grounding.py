"""Citation grounding and redacted-query guard tests."""

from __future__ import annotations

import pytest
from agent.analyzer import DeterministicRiskAnalyzer, _ground_analysis
from agent.state import RiskAnalysis
from mcp_servers.policy_retriever.service import (
    UnsafePolicyQueryError,
    assert_redacted_query,
)

_POLICIES = [
    {
        "clause_code": "FINRA-2210-D-1",
        "framework": "FINRA",
        "title": "Misleading Claims and Guaranteed Returns",
        "content": "Guaranteed returns are prohibited.",
    },
    {
        "clause_code": "SEC-10B-5",
        "framework": "SEC",
        "title": "Manipulative and Deceptive Devices",
        "content": "Concealing fees may be fraudulent.",
    },
]


def test_grounding_adds_real_codes_and_drops_invented_codes() -> None:
    analysis = RiskAnalysis(
        risk_level="HIGH",
        regulatory_flags=["GUARANTEED_RETURNS", "FINRA-9999-X"],
        summary="Guaranteed returns and hidden fees were found.",
        requires_human_review=True,
    )

    grounded, citations = _ground_analysis(analysis, _POLICIES)

    assert citations == ["FINRA-2210-D-1", "SEC-10B-5"]
    assert set(citations) <= set(grounded.regulatory_flags)
    assert "GUARANTEED_RETURNS" in grounded.regulatory_flags
    assert "FINRA-9999-X" not in grounded.regulatory_flags
    assert all(code in grounded.summary for code in citations)
    assert grounded.requires_human_review is True


def test_grounding_without_corpus_keeps_semantic_labels_only() -> None:
    analysis = RiskAnalysis(
        risk_level="MEDIUM",
        regulatory_flags=["MISSING_DISCLOSURE", "SEC-9999-Z"],
        summary="Disclosure was missing.",
    )

    grounded, citations = _ground_analysis(analysis, [])

    assert citations == []
    assert grounded.regulatory_flags == ["MISSING_DISCLOSURE"]


@pytest.mark.asyncio
async def test_deterministic_analyzer_cites_retrieved_codes() -> None:
    analyzer = DeterministicRiskAnalyzer()
    text = (
        "Advisor: I am not licensed, but this fund offers guaranteed returns. "
        "Do not tell your spouse about the fee. Act now; limited time."
    )

    result = await analyzer.analyze(text, {}, policies=_POLICIES)

    assert result.mode == "deterministic_offline"
    assert result.policy_citations == ["FINRA-2210-D-1", "SEC-10B-5"]
    assert set(result.policy_citations) <= set(result.analysis.regulatory_flags)
    assert "FINRA-2210-D-1" in result.analysis.summary
    assert "POLICY BASIS" in result.prompt


def test_redacted_query_guard_accepts_placeholders() -> None:
    assert_redacted_query("Customer <PERSON_1> called from <PHONE_NUMBER_1>.")


@pytest.mark.parametrize(
    "query",
    [
        "Email jordan.blake@example.com about the fee.",
        "Call (415) 555-0132 about the account.",
        "SSN 219-09-9999 was read aloud.",
        "Card 4111 1111 1111 1111 was stored.",
    ],
)
def test_redacted_query_guard_rejects_raw_identifiers(query: str) -> None:
    with pytest.raises(UnsafePolicyQueryError):
        assert_redacted_query(query)
