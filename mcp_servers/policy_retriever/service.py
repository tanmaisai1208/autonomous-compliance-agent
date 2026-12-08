"""Read-only pgvector search over the local regulatory policy corpus.

The service connects as ``compliance_reader`` (SELECT only), embeds the query
with the exact model recorded in ``policy_chunks``, and never logs or returns
the query text. A defensive pattern check refuses obviously unredacted input
before any embedding or SQL runs.
"""

from __future__ import annotations

import hashlib
import re
import threading

from contracts.policy import (
    PolicyMatch,
    RetrievePoliciesRequest,
    RetrievePoliciesResponse,
)
from core.config import Settings
from core.embeddings import Embedder, build_embedder_for_model
from core.logging import get_logger
from db.session import Database, create_reader_database, probe_database
from pydantic import ValidationError
from sqlalchemy import text

from mcp_servers.common.errors import (
    InvalidToolInputError,
    ToolServiceError,
    describe_validation_error,
)

LOGGER = get_logger(__name__)

# Defense in depth: the graph must pass redacted text, and these patterns make
# an accidental raw-PII call fail closed instead of embedding customer data.
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    (
        "phone",
        re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"),
    ),
    ("ssn", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")),
    ("card", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")),
)
_MAX_SIMILARITY = 1.0
_MIN_SIMILARITY = -1.0
_MAX_CANDIDATES = 100
_FRAMEWORK_PRIOR = 0.05

# A redacted transcript that contains PII placeholders but no investment
# language is a data-protection review; the reverse is a financial-advice
# review. A small, transparent prior keeps cross-domain clauses from crowding
# out the policy family the transcript actually concerns. Mixed transcripts
# get no prior, because both families are legitimately in scope.
_FINANCIAL_TERM_RE = re.compile(
    r"\b(?:invest(?:ment|or|ing)?|fund|portfolio|securit(?:y|ies)|stock|bond|"
    r"advisor|adviser|returns?|yield|fiduciary|brokerage|annuity|401k|ira|allocation)\b",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(r"<[A-Z][A-Z0-9_]*_\d+>")

_SELECT_SQL = text(
    """
    SELECT
        chunk_id::text AS chunk_id,
        framework,
        clause_code,
        chunk_index,
        title,
        content,
        1 - (embedding <=> CAST(:embedding AS vector)) AS similarity_score
    FROM compliance.policy_chunks
    WHERE embedding_model = :embedding_model
    ORDER BY embedding <=> CAST(:embedding AS vector)
    LIMIT :candidate_k
    """
)
_MODEL_SQL = text(
    """
    SELECT embedding_model, count(*) AS chunk_count
    FROM compliance.policy_chunks
    GROUP BY embedding_model
    ORDER BY count(*) DESC, embedding_model
    LIMIT 1
    """
)


class PolicyRetrievalError(ToolServiceError):
    code = "policy_retrieval_failed"
    public_message = "The policy corpus could not be searched."


class PolicyCorpusUnavailableError(PolicyRetrievalError):
    code = "policy_corpus_unavailable"
    public_message = "The policy corpus is empty or unavailable."


class UnsafePolicyQueryError(ToolServiceError):
    code = "unsafe_policy_query"
    public_message = "The policy query must be redacted before retrieval."


def assert_redacted_query(query: str) -> None:
    """Fail closed when the query still contains obvious raw identifiers."""
    for _name, pattern in _PII_PATTERNS:
        if pattern.search(query):
            raise UnsafePolicyQueryError()


def _vector_literal(vector: list[float]) -> str:
    return "[" + ",".join(f"{value:.8f}" for value in vector) + "]"


def _framework_prior(query: str) -> dict[str, float]:
    """Return a small domain prior for an unambiguous redacted query."""
    has_pii = _PLACEHOLDER_RE.search(query) is not None
    has_financial = _FINANCIAL_TERM_RE.search(query) is not None
    if has_pii and not has_financial:
        return {"GDPR": _FRAMEWORK_PRIOR}
    if has_financial and not has_pii:
        return {"FINRA": _FRAMEWORK_PRIOR, "SEC": _FRAMEWORK_PRIOR}
    return {}


class PolicyRetrieverService:
    """Resolve the corpus embedding model once, then serve ranked clauses."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._database: Database = create_reader_database(settings)
        self._lock = threading.Lock()
        self._embedder: Embedder | None = None
        self._embedding_model: str | None = None

    def retrieve(self, redacted_query: str, top_k: int = 4) -> RetrievePoliciesResponse:
        try:
            request = RetrievePoliciesRequest(redacted_query=redacted_query, top_k=top_k)
        except ValidationError as exc:
            raise InvalidToolInputError(
                f"Invalid policy query: {describe_validation_error(exc)}"
            ) from exc

        assert_redacted_query(request.redacted_query)
        embedder = self._resolve_embedder()
        vector = embedder.embed_query(request.redacted_query)

        try:
            with self._database.engine.connect() as connection:
                rows = connection.execute(
                    _SELECT_SQL,
                    {
                        "embedding": _vector_literal(vector),
                        "embedding_model": embedder.model_name,
                        "candidate_k": min(max(request.top_k * 4, 12), _MAX_CANDIDATES),
                    },
                ).mappings()
                matches = [
                    PolicyMatch(
                        chunk_id=str(row["chunk_id"]),
                        framework=str(row["framework"]),
                        clause_code=str(row["clause_code"]),
                        chunk_index=int(row["chunk_index"]),
                        title=str(row["title"]),
                        content=str(row["content"]),
                        similarity_score=max(
                            _MIN_SIMILARITY,
                            min(_MAX_SIMILARITY, float(row["similarity_score"])),
                        ),
                    )
                    for row in rows
                ]
        except Exception as exc:
            raise PolicyRetrievalError() from exc

        prior = _framework_prior(request.redacted_query)
        if prior:
            matches.sort(
                key=lambda match: (
                    -(match.similarity_score + prior.get(match.framework, 0.0)),
                    -match.similarity_score,
                    match.clause_code,
                )
            )
        matches = matches[: request.top_k]

        return RetrievePoliciesResponse(
            query_sha256=hashlib.sha256(request.redacted_query.encode("utf-8")).hexdigest(),
            query_chars=len(request.redacted_query),
            embedding_model=embedder.model_name,
            result_count=len(matches),
            results=matches,
        )

    def _resolve_embedder(self) -> Embedder:
        with self._lock:
            if self._embedder is not None:
                return self._embedder
            try:
                with self._database.engine.connect() as connection:
                    row = connection.execute(_MODEL_SQL).mappings().first()
            except Exception as exc:
                raise PolicyCorpusUnavailableError() from exc
            if row is None:
                raise PolicyCorpusUnavailableError()
            model_name = str(row["embedding_model"])
            try:
                embedder = build_embedder_for_model(self._settings, model_name)
            except Exception as exc:
                raise PolicyCorpusUnavailableError() from exc
            self._embedding_model = model_name
            self._embedder = embedder
            LOGGER.info(
                "policy_retriever_model_resolved",
                embedding_model=model_name,
                chunk_count=int(row["chunk_count"]),
            )
            return embedder

    def readiness(self) -> tuple[bool, dict[str, object]]:
        try:
            role, schema = probe_database(self._database.engine)
            with self._database.engine.connect() as connection:
                count = connection.execute(
                    text("SELECT count(*) FROM compliance.policy_chunks")
                ).scalar_one()
            embedder = self._resolve_embedder()
        except Exception as exc:
            return False, {
                "database": self._settings.db_name,
                "error": type(exc).__name__,
            }
        return True, {
            "database": self._settings.db_name,
            "role": role,
            "schema": schema,
            "policy_chunks": int(count),
            "embedding_model": embedder.model_name,
        }

    def close(self) -> None:
        self._database.dispose()
