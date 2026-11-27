"""Traversal-safe transcript reading from the data/raw directory."""

from __future__ import annotations

import hashlib
import json
import os
import stat as stat_module
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from contracts.enums import TranscriptFormat
from contracts.ingestion import IngestTranscriptResponse, ReadTranscriptRequest
from core.config import Settings
from pydantic import ValidationError

from mcp_servers.common.errors import (
    InvalidPathError,
    InvalidToolInputError,
    TranscriptAccessError,
    TranscriptNotFoundError,
    TranscriptParseError,
    TranscriptTooLargeError,
    UnsupportedFormatError,
    describe_validation_error,
)

_JSON_TEXT_KEYS = ("text", "transcript", "content", "body", "message")
_JSON_LIST_KEYS = ("messages", "turns", "conversation", "dialogue")


@dataclass(frozen=True, slots=True)
class FileIngestionService:
    """Reads untrusted transcript files without ever leaving data/raw."""

    settings: Settings

    def read_transcript(self, file_path: str) -> IngestTranscriptResponse:
        try:
            request = ReadTranscriptRequest(file_path=file_path)
        except ValidationError as exc:
            raise InvalidToolInputError(
                f"Invalid file_path: {describe_validation_error(exc)}"
            ) from exc

        path = self._resolve_within_root(request.file_path)
        extension = path.suffix.lower()
        allowed = self.settings.allowed_extensions
        if extension not in allowed:
            raise UnsupportedFormatError()
        transcript_format = TranscriptFormat.JSON if extension == ".json" else TranscriptFormat.TXT

        size = self._file_size(path)
        if size > self.settings.max_transcript_bytes:
            raise TranscriptTooLargeError()
        if size == 0:
            raise TranscriptParseError()

        raw = self._read_bytes(path)
        if len(raw) > self.settings.max_transcript_bytes:
            raise TranscriptTooLargeError()
        if not raw:
            raise TranscriptParseError()

        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise TranscriptParseError("The transcript must be valid UTF-8 text.") from exc

        content = (
            self._extract_json_text(text) if transcript_format is TranscriptFormat.JSON else text
        )
        if not content.strip():
            raise TranscriptParseError()

        sha256 = hashlib.sha256(raw).hexdigest()
        relative = path.relative_to(self.settings.data_raw_dir).as_posix()
        return IngestTranscriptResponse(
            transcript_id=sha256,
            source_path=relative,
            format=transcript_format,
            encoding="utf-8",
            byte_size=len(raw),
            char_count=len(content),
            sha256=sha256,
            content=content,
        )

    def _resolve_within_root(self, raw_path: str) -> Path:
        if "\x00" in raw_path:
            raise InvalidPathError()

        root = self.settings.data_raw_dir
        supplied = Path(raw_path)
        lexical = Path(os.path.abspath(supplied if supplied.is_absolute() else root / supplied))
        if not lexical.is_relative_to(root):
            raise InvalidPathError()

        try:
            resolved = lexical.resolve(strict=True)
        except FileNotFoundError as exc:
            raise TranscriptNotFoundError() from exc
        except PermissionError as exc:
            raise TranscriptAccessError() from exc
        except (OSError, RuntimeError) as exc:
            raise InvalidPathError() from exc

        # Symlinks are followed by resolve(); re-check after following them.
        if not resolved.is_relative_to(root):
            raise InvalidPathError()
        return resolved

    @staticmethod
    def _file_size(path: Path) -> int:
        try:
            info = path.stat()
        except FileNotFoundError as exc:
            raise TranscriptNotFoundError() from exc
        except PermissionError as exc:
            raise TranscriptAccessError() from exc
        except OSError as exc:
            raise TranscriptAccessError() from exc
        if not stat_module.S_ISREG(info.st_mode):
            raise TranscriptAccessError("The requested path is not a regular file.")
        return info.st_size

    @staticmethod
    def _read_bytes(path: Path) -> bytes:
        try:
            with path.open("rb") as handle:
                return handle.read()
        except FileNotFoundError as exc:
            raise TranscriptNotFoundError() from exc
        except PermissionError as exc:
            raise TranscriptAccessError() from exc
        except OSError as exc:
            raise TranscriptAccessError() from exc

    @staticmethod
    def _extract_json_text(text: str) -> str:
        try:
            payload: Any = json.loads(text)
        except json.JSONDecodeError as exc:
            raise TranscriptParseError("The .json transcript is not valid JSON.") from exc

        if isinstance(payload, str):
            return payload
        if isinstance(payload, dict):
            for key in _JSON_TEXT_KEYS:
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value
            for key in _JSON_LIST_KEYS:
                value = payload.get(key)
                if isinstance(value, list):
                    return FileIngestionService._join_messages(value)
        if isinstance(payload, list):
            return FileIngestionService._join_messages(payload)
        raise TranscriptParseError(
            "JSON transcripts must contain a text field or a messages array."
        )

    @staticmethod
    def _join_messages(messages: list[Any]) -> str:
        lines: list[str] = []
        for item in messages:
            if isinstance(item, str):
                if item.strip():
                    lines.append(item)
                continue
            if not isinstance(item, dict):
                raise TranscriptParseError("JSON message entries must be strings or objects.")
            body = next(
                (
                    item[key]
                    for key in ("content", "text", "message")
                    if isinstance(item.get(key), str)
                ),
                None,
            )
            if body is None:
                raise TranscriptParseError("Each JSON message must contain a string content field.")
            role = next(
                (
                    item[key]
                    for key in ("role", "speaker", "author")
                    if isinstance(item.get(key), str)
                ),
                None,
            )
            lines.append(f"{role}: {body}" if role else body)
        if not lines:
            raise TranscriptParseError()
        return "\n".join(lines)
