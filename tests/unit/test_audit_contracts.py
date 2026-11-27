"""Contract and deterministic-fallback tests for the DB Writer layer."""

from __future__ import annotations

import hashlib

import pytest
from contracts.audit import WriteAuditResultsRequest
from contracts.pii import PiiFinding, PiiMetadata
from db.repositories.audit_repository import _redacted_sha256, _source_sha256
from pydantic import ValidationError


def _request(transcript_id: str) -> WriteAuditResultsRequest:
    return WriteAuditResultsRequest(
        transcript_id=transcript_id,
        redacted_text="<PERSON_1> called about an account.",
        risk_summary="Synthetic risk summary.",
        pii_metadata=PiiMetadata(),
    )


def test_pii_metadata_rejects_inconsistent_counts() -> None:
    with pytest.raises(ValidationError):
        PiiMetadata(
            entities_found={"PERSON": 2},
            findings=[
                PiiFinding(
                    entity_type="PERSON",
                    placeholder="<PERSON_1>",
                    start_offset=0,
                    end_offset=5,
                    score=0.9,
                )
            ],
        )


def test_source_hash_uses_hex_transcript_id() -> None:
    transcript_id = "A" * 64
    assert _source_sha256(_request(transcript_id)) == "a" * 64


def test_source_hash_fallback_is_deterministic() -> None:
    expected = hashlib.sha256(b"transcript-id:call-0001").hexdigest()
    assert _source_sha256(_request("call-0001")) == expected


def test_redacted_hash_matches_utf8_bytes() -> None:
    text = "Redacted <EMAIL_ADDRESS_1> text."
    assert _redacted_sha256(text) == hashlib.sha256(text.encode("utf-8")).hexdigest()
