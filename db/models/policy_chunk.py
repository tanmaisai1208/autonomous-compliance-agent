"""SQLAlchemy model for pgvector-backed regulatory policy chunks."""

from __future__ import annotations

import datetime as dt
import uuid

from core.embeddings import EMBEDDING_DIM
from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    CHAR,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from db.base import Base


class PolicyChunk(Base):
    """A citation-ready clause chunk plus its local embedding.

    Policy text is public regulatory material, so this table is readable by both
    the app and reader roles. Only the ingestion owner may write it.
    """

    __tablename__ = "policy_chunks"
    __table_args__ = (
        CheckConstraint("length(framework) BETWEEN 2 AND 32", name="policy_chunks_framework_check"),
        CheckConstraint(
            "clause_code ~ '^[A-Z0-9][A-Z0-9-]{2,63}$'",
            name="policy_chunks_clause_code_check",
        ),
        CheckConstraint("chunk_index >= 0", name="policy_chunks_chunk_index_check"),
        CheckConstraint("length(title) > 0", name="policy_chunks_title_check"),
        CheckConstraint("length(content) > 0", name="policy_chunks_content_check"),
        CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name="policy_chunks_content_sha256_check",
        ),
        UniqueConstraint("clause_code", "chunk_index", name="policy_chunks_clause_chunk_key"),
        {
            "comment": (
                "Public regulatory policy clauses and local embeddings. "
                "Raw transcript text and PII are never stored here."
            )
        },
    )

    chunk_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    framework: Mapped[str] = mapped_column(Text, nullable=False)
    clause_code: Mapped[str] = mapped_column(Text, nullable=False)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    title: Mapped[str] = mapped_column(Text, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[list[float]] = mapped_column(Vector(EMBEDDING_DIM), nullable=False)
    embedding_model: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


Index("idx_policy_chunks_framework", PolicyChunk.framework)
Index("idx_policy_chunks_clause_code", PolicyChunk.clause_code)
Index(
    "idx_policy_chunks_embedding_hnsw",
    PolicyChunk.embedding,
    postgresql_using="hnsw",
    postgresql_ops={"embedding": "vector_cosine_ops"},
    postgresql_with={"m": 16, "ef_construction": 64},
)
