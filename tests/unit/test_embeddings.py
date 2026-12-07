"""Local embedding backends must stay deterministic and schema-compatible."""

from __future__ import annotations

import math

import pytest
from core.config import Settings
from core.embeddings import (
    EMBEDDING_DIM,
    HASH_MODEL_NAME,
    EmbeddingConfigurationError,
    HashEmbedder,
    build_embedder_for_model,
)


def test_hash_embedder_is_deterministic_and_normalized() -> None:
    embedder = HashEmbedder()
    document = embedder.embed_documents(["guaranteed returns and hidden fees"])[0]
    query = embedder.embed_query("guaranteed returns and hidden fees")

    assert document == query
    assert len(document) == EMBEDDING_DIM
    assert math.isclose(math.sqrt(sum(value * value for value in document)), 1.0)


def test_hash_embedder_separates_unrelated_text() -> None:
    embedder = HashEmbedder()
    finance = embedder.embed_query("guaranteed returns and hidden fees")
    privacy = embedder.embed_query("data minimisation and consent")

    similarity = sum(a * b for a, b in zip(finance, privacy, strict=True))
    assert similarity < 0.5


def test_model_factory_recreates_hash_backend(settings: Settings) -> None:
    embedder = build_embedder_for_model(settings, HASH_MODEL_NAME)

    assert isinstance(embedder, HashEmbedder)
    assert embedder.model_name == HASH_MODEL_NAME


def test_unknown_embedding_model_is_rejected(settings: Settings) -> None:
    with pytest.raises(EmbeddingConfigurationError):
        build_embedder_for_model(settings, "unknown-model")
