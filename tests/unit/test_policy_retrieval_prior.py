"""Retrieval domain-prior tests.

The prior is deliberately small and inspectable: it only nudges the ranking
when the redacted transcript clearly belongs to one policy family. Mixed
transcripts must keep the full corpus in play.
"""

from __future__ import annotations

from mcp_servers.policy_retriever.service import _framework_prior


def test_pii_only_query_prioritises_gdpr() -> None:
    prior = _framework_prior("Customer card <CREDIT_CARD_1> and email <EMAIL_ADDRESS_1>")

    assert prior == {"GDPR": 0.05}


def test_financial_query_prioritises_finra_and_sec() -> None:
    prior = _framework_prior("This fund offers guaranteed returns and the fee is hidden")

    assert prior == {"FINRA": 0.05, "SEC": 0.05}


def test_mixed_query_has_no_prior() -> None:
    prior = _framework_prior("The advisor asked for card <CREDIT_CARD_1> before the fund purchase")

    assert prior == {}
