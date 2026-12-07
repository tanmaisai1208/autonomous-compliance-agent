"""Policy corpus parsing and deterministic chunking tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from core.config import PROJECT_ROOT
from core.policies import (
    PolicyCorpusError,
    chunk_text,
    clause_chunks,
    load_policy_corpus,
    parse_policy_file,
)

_POLICY = """---
framework: FINRA
document: Synthetic test policy
---

## FINRA-TEST-1 - First Clause

Guaranteed returns are prohibited. Fees must be disclosed clearly.

## FINRA-TEST-2 - Second Clause

Consent must be specific, informed, and unambiguous.
"""


def _write(directory: Path, name: str, content: str) -> Path:
    path = directory / name
    path.write_text(content, encoding="utf-8")
    return path


def test_parse_policy_file_extracts_citation_metadata(tmp_path: Path) -> None:
    path = _write(tmp_path, "policy.md", _POLICY)

    clauses = parse_policy_file(path)

    assert [clause.clause_code for clause in clauses] == ["FINRA-TEST-1", "FINRA-TEST-2"]
    assert clauses[0].framework == "FINRA"
    assert clauses[0].title == "First Clause"
    assert "Guaranteed returns" in clauses[0].content


def test_parse_policy_file_requires_front_matter(tmp_path: Path) -> None:
    path = _write(tmp_path, "policy.md", "## FINRA-TEST-1 - Missing metadata\n\nBody.\n")

    with pytest.raises(PolicyCorpusError):
        parse_policy_file(path)


def test_load_policy_corpus_rejects_duplicate_codes(tmp_path: Path) -> None:
    _write(tmp_path, "one.md", _POLICY)
    _write(tmp_path, "two.md", _POLICY)

    with pytest.raises(PolicyCorpusError):
        load_policy_corpus(tmp_path)


def test_chunk_text_respects_max_chars_and_preserves_content() -> None:
    text = " ".join(f"Sentence {index} about regulatory obligations." for index in range(40))

    chunks = chunk_text(text, max_chars=200)

    assert len(chunks) > 1
    assert all(len(chunk) <= 200 for chunk in chunks)
    assert "Sentence 0" in chunks[0]
    assert "Sentence 39" in chunks[-1]


def test_clause_chunks_never_exceed_limit() -> None:
    path = PROJECT_ROOT / "data" / "policies" / "gdpr_pii_handling.md"
    clause = parse_policy_file(path)[0]

    chunks = clause_chunks(clause, max_chars=240)

    assert chunks
    assert all(len(chunk) <= 240 for chunk in chunks)


def test_committed_corpus_covers_all_three_frameworks() -> None:
    clauses = load_policy_corpus(PROJECT_ROOT / "data" / "policies")

    assert {clause.framework for clause in clauses} == {"FINRA", "SEC", "GDPR"}
    assert len(clauses) >= 13
    codes = {clause.clause_code for clause in clauses}
    assert {"FINRA-2210-D-1", "SEC-10B-5", "GDPR-5-1-C"} <= codes
