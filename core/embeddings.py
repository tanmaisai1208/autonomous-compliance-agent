"""Local, zero-cost embeddings for policy retrieval.

The primary backend is ``fastembed``'s ONNX BAAI/bge-small-en-v1.5 model (384
dimensions, CPU only, no API key). A deterministic hashed bag-of-words backend
keeps ingestion and retrieval fully functional on an offline CI machine or when
the model cannot be downloaded. The selected backend is persisted per chunk, so
the retriever always embeds queries with the same model that produced the
corpus.
"""

from __future__ import annotations

import hashlib
import math
import re
import threading
from dataclasses import dataclass
from typing import Any, Protocol

from core.config import Settings
from core.logging import get_logger

LOGGER = get_logger(__name__)

EMBEDDING_DIM = 384
DEFAULT_FASTEMBED_MODEL = "BAAI/bge-small-en-v1.5"
HASH_MODEL_NAME = "hash-v1"
_TOKEN_RE = re.compile(r"[a-z0-9]+")


class EmbeddingConfigurationError(RuntimeError):
    """Raised when a requested embedding backend cannot be initialised."""


class Embedder(Protocol):
    """Minimal synchronous embedding contract shared by all backends."""

    @property
    def model_name(self) -> str: ...

    def embed_documents(self, texts: list[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


def _normalize(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(value * value for value in vector))
    if norm == 0.0:
        return vector
    return [value / norm for value in vector]


@dataclass(slots=True)
class HashEmbedder:
    """Deterministic feature hashing; stable across processes and machines."""

    dimension: int = EMBEDDING_DIM

    @property
    def model_name(self) -> str:
        return HASH_MODEL_NAME

    def _embed_one(self, text: str) -> list[float]:
        vector = [0.0] * self.dimension
        tokens = _TOKEN_RE.findall(text.lower())
        if not tokens:
            return vector
        counts: dict[str, int] = {}
        for token in tokens:
            counts[token] = counts.get(token, 0) + 1
            # Character trigrams add robustness to inflections and typos.
            padded = f"#{token}#"
            for index in range(len(padded) - 2):
                gram = padded[index : index + 3]
                counts[f"~{gram}"] = counts.get(f"~{gram}", 0) + 1
        for token, count in counts.items():
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            bucket = int.from_bytes(digest[:4], "big") % self.dimension
            sign = 1.0 if digest[4] & 1 else -1.0
            weight = 1.0 + math.log(count)
            if token.startswith("~"):
                weight *= 0.35
            vector[bucket] += sign * weight
        return _normalize(vector)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed_one(text)


class FastEmbedEmbedder:
    """Lazy ONNX sentence-transformer backend (downloads once, then offline)."""

    def __init__(self, model_name: str, cache_dir: str) -> None:
        self._model_name = model_name
        self._cache_dir = cache_dir
        self._model: Any = None
        self._lock = threading.Lock()

    @property
    def model_name(self) -> str:
        return f"fastembed:{self._model_name}"

    def _ensure_model(self) -> Any:
        with self._lock:
            if self._model is not None:
                return self._model
            try:
                from fastembed import TextEmbedding
            except Exception as exc:  # pragma: no cover - import environment specific
                raise EmbeddingConfigurationError(
                    "fastembed is not installed; use POLICY_EMBEDDING_BACKEND=hash"
                ) from exc
            try:
                model = TextEmbedding(
                    model_name=self._model_name,
                    cache_dir=self._cache_dir,
                )
                size = int(model.embedding_size)
            except Exception as exc:
                raise EmbeddingConfigurationError(
                    "The fastembed model could not be loaded; use the hash fallback"
                ) from exc
            if size != EMBEDDING_DIM:
                raise EmbeddingConfigurationError(
                    f"Embedding model dimension {size} does not match schema {EMBEDDING_DIM}"
                )
            self._model = model
            return model

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        model = self._ensure_model()
        # fastembed's passage_embed applies the model's passage instruction.
        vectors = model.passage_embed(texts)
        return [[float(value) for value in vector] for vector in vectors]

    def embed_query(self, text: str) -> list[float]:
        model = self._ensure_model()
        vector = next(iter(model.query_embed([text])))
        return [float(value) for value in vector]


def build_embedder(settings: Settings) -> Embedder:
    """Build the configured embedder, falling back to deterministic hashing."""
    backend = settings.policy_embedding_backend
    if backend == "hash":
        return HashEmbedder()
    if backend == "fastembed":
        return FastEmbedEmbedder(
            settings.policy_embedding_model,
            str(settings.policy_embedding_cache_dir),
        )
    try:
        embedder = FastEmbedEmbedder(
            settings.policy_embedding_model,
            str(settings.policy_embedding_cache_dir),
        )
        # Force model resolution now so auto mode can fall back before any rows
        # are written with a model the retriever may not be able to load.
        embedder.embed_query("policy embedding probe")
        LOGGER.info("policy_embedder_selected", backend="fastembed", model=embedder.model_name)
        return embedder
    except Exception as exc:
        LOGGER.warning(
            "policy_embedder_fallback",
            backend="hash",
            error_type=type(exc).__name__,
        )
        return HashEmbedder()


def build_embedder_for_model(settings: Settings, model_name: str) -> Embedder:
    """Recreate the exact backend recorded in ``policy_chunks``."""
    if model_name == HASH_MODEL_NAME:
        return HashEmbedder()
    prefix = "fastembed:"
    if model_name.startswith(prefix):
        model = model_name[len(prefix) :]
        if model != settings.policy_embedding_model:
            LOGGER.info("policy_embedder_model_override", corpus_model=model)
        return FastEmbedEmbedder(model, str(settings.policy_embedding_cache_dir))
    raise EmbeddingConfigurationError(f"Unsupported policy embedding model: {model_name}")
