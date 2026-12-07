"""Policy corpus parsing and deterministic clause chunking.

Each Markdown file starts with a small front-matter block and contains one or
more ``## CLAUSE-CODE - Title`` sections. Every section is a citation-ready
policy clause; long sections are split at paragraph/sentence boundaries into
numbered chunks while preserving the clause code.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

_FRONT_MATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_HEADING_RE = re.compile(
    r"^##\s+(?P<code>[A-Z0-9][A-Z0-9_-]{2,63})\s*[-\u2013\u2014]\s*(?P<title>.+?)\s*$",
    re.MULTILINE,
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


class PolicyCorpusError(RuntimeError):
    """Raised when a policy file is missing required metadata or clauses."""


@dataclass(frozen=True, slots=True)
class PolicyClause:
    framework: str
    document: str
    clause_code: str
    title: str
    content: str
    source_file: str


def _front_matter(text: str, source: Path) -> dict[str, str]:
    match = _FRONT_MATTER_RE.match(text)
    if match is None:
        raise PolicyCorpusError(f"Missing front matter in {source.name}")
    values: dict[str, str] = {}
    for line in match.group(1).splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        values[key.strip().lower()] = value.strip()
    if not values.get("framework"):
        raise PolicyCorpusError(f"Missing framework in {source.name}")
    return values


def parse_policy_file(path: Path) -> list[PolicyClause]:
    """Parse one Markdown policy file into clause records."""
    text = path.read_text(encoding="utf-8")
    metadata = _front_matter(text, path)
    body = _FRONT_MATTER_RE.sub("", text, count=1)
    matches = list(_HEADING_RE.finditer(body))
    if not matches:
        raise PolicyCorpusError(f"No clause headings found in {path.name}")

    clauses: list[PolicyClause] = []
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        content = body[start:end].strip()
        if not content:
            raise PolicyCorpusError(f"Empty clause {match.group('code')} in {path.name}")
        clauses.append(
            PolicyClause(
                framework=metadata["framework"].upper(),
                document=metadata.get("document", path.stem),
                clause_code=match.group("code").upper(),
                title=match.group("title").strip(),
                content=content,
                source_file=path.name,
            )
        )
    return clauses


def load_policy_corpus(directory: Path) -> list[PolicyClause]:
    """Load every ``*.md`` policy file, rejecting duplicate clause codes."""
    if not directory.is_dir():
        raise PolicyCorpusError(f"Policy directory does not exist: {directory}")
    clauses: list[PolicyClause] = []
    seen: set[str] = set()
    for path in sorted(directory.glob("*.md")):
        for clause in parse_policy_file(path):
            if clause.clause_code in seen:
                raise PolicyCorpusError(f"Duplicate clause code: {clause.clause_code}")
            seen.add(clause.clause_code)
            clauses.append(clause)
    if not clauses:
        raise PolicyCorpusError(f"No policy clauses found in {directory}")
    return clauses


def chunk_text(text: str, *, max_chars: int = 1200) -> list[str]:
    """Split text into chunks <= max_chars, preferring paragraph boundaries."""
    normalized = re.sub(r"[ \t]+", " ", text).strip()
    if len(normalized) <= max_chars:
        return [normalized]

    units: list[str] = []
    for paragraph in re.split(r"\n\s*\n", normalized):
        paragraph = paragraph.strip()
        if not paragraph:
            continue
        if len(paragraph) <= max_chars:
            units.append(paragraph)
            continue
        for sentence in _SENTENCE_SPLIT_RE.split(paragraph):
            sentence = sentence.strip()
            if not sentence:
                continue
            if len(sentence) <= max_chars:
                units.append(sentence)
            else:
                units.extend(
                    sentence[offset : offset + max_chars]
                    for offset in range(0, len(sentence), max_chars)
                )

    chunks: list[str] = []
    current = ""
    for unit in units:
        candidate = f"{current}\n\n{unit}".strip() if current else unit
        if len(candidate) <= max_chars:
            current = candidate
            continue
        if current:
            chunks.append(current)
        current = unit
    if current:
        chunks.append(current)
    return chunks or [normalized[:max_chars]]


def clause_chunks(clause: PolicyClause, *, max_chars: int = 1200) -> list[str]:
    return chunk_text(clause.content, max_chars=max_chars)


def content_sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
