"""File Ingestion boundary tests: path confinement and format handling."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from contracts.enums import TranscriptFormat
from core.config import Settings
from mcp_servers.common.errors import (
    InvalidPathError,
    TranscriptNotFoundError,
    TranscriptTooLargeError,
    UnsupportedFormatError,
)
from mcp_servers.file_ingestion.service import FileIngestionService


def test_reads_txt_from_raw_root(settings: Settings) -> None:
    payload = "Customer: synthetic transcript\n"
    (settings.data_raw_dir / "sample.txt").write_bytes(payload.encode("utf-8"))

    result = FileIngestionService(settings).read_transcript("sample.txt")

    assert result.content == payload
    assert result.transcript_id == hashlib.sha256(payload.encode("utf-8")).hexdigest()
    assert result.sha256 == result.transcript_id
    assert result.format is TranscriptFormat.TXT
    assert result.source_path == "sample.txt"
    assert result.byte_size == len(payload.encode("utf-8"))
    assert result.char_count == len(payload)


def test_blocks_path_traversal(settings: Settings, tmp_path: Path) -> None:
    (tmp_path / "outside.txt").write_text("do not read", encoding="utf-8")

    with pytest.raises(InvalidPathError):
        FileIngestionService(settings).read_transcript("../outside.txt")


def test_missing_file_is_reported_safely(settings: Settings) -> None:
    with pytest.raises(TranscriptNotFoundError):
        FileIngestionService(settings).read_transcript("absent.txt")


def test_rejects_unsupported_extension(settings: Settings) -> None:
    (settings.data_raw_dir / "notes.md").write_text("not allowed", encoding="utf-8")

    with pytest.raises(UnsupportedFormatError):
        FileIngestionService(settings).read_transcript("notes.md")


def test_rejects_oversized_transcript(settings: Settings) -> None:
    small = settings.model_copy(update={"max_transcript_bytes": 1024})
    (settings.data_raw_dir / "large.txt").write_text("a" * 2048, encoding="utf-8")

    with pytest.raises(TranscriptTooLargeError):
        FileIngestionService(small).read_transcript("large.txt")


def test_extracts_json_messages(settings: Settings) -> None:
    payload = {
        "messages": [
            {"role": "customer", "content": "Hello"},
            {"role": "agent", "content": "Hi"},
        ]
    }
    raw = json.dumps(payload).encode("utf-8")
    (settings.data_raw_dir / "call.json").write_bytes(raw)

    result = FileIngestionService(settings).read_transcript("call.json")

    assert result.content == "customer: Hello\nagent: Hi"
    assert result.format is TranscriptFormat.JSON
    assert result.byte_size == len(raw)
    assert result.char_count == len(result.content)
