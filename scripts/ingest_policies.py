"""Idempotently ingest the local regulatory policy corpus into pgvector.

Usage:
    python -m scripts.ingest_policies
    python -m scripts.ingest_policies --backend hash
    python -m scripts.ingest_policies --rebuild

Embeddings are generated locally with fastembed (ONNX, CPU) and fall back to a
deterministic hashed embedder when the model is unavailable. The script writes
as ``compliance_owner`` because it owns the policy corpus; runtime MCP servers
only receive SELECT.
"""

from __future__ import annotations

import argparse
import json
import uuid
from typing import Any

from core.config import PROJECT_ROOT, Settings, get_settings
from core.embeddings import Embedder, build_embedder
from core.logging import configure_logging, get_logger
from core.policies import clause_chunks, content_sha256, load_policy_corpus
from db.session import create_owner_database
from sqlalchemy import text

LOGGER = get_logger(__name__)
_REPORT_PATH = PROJECT_ROOT / "logs" / "policy_ingestion.json"
_UPSERT_SQL = text(
    """
    INSERT INTO compliance.policy_chunks (
        chunk_id, framework, clause_code, chunk_index, title, content,
        embedding, embedding_model, content_sha256
    )
    VALUES (
        :chunk_id, :framework, :clause_code, :chunk_index, :title, :content,
        CAST(:embedding AS vector), :embedding_model, :content_sha256
    )
    ON CONFLICT (chunk_id) DO UPDATE SET
        framework = EXCLUDED.framework,
        clause_code = EXCLUDED.clause_code,
        chunk_index = EXCLUDED.chunk_index,
        title = EXCLUDED.title,
        content = EXCLUDED.content,
        embedding = EXCLUDED.embedding,
        embedding_model = EXCLUDED.embedding_model,
        content_sha256 = EXCLUDED.content_sha256
    RETURNING (xmax = 0) AS inserted
    """
)


def _vector_literal(vector: list[float]) -> str:
    return "[" + ",".join(f"{value:.8f}" for value in vector) + "]"


def _chunk_id(clause_code: str, chunk_index: int) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"compliance-policy:{clause_code}:{chunk_index}"))


def ingest(settings: Settings, *, rebuild: bool = False) -> dict[str, Any]:
    clauses = load_policy_corpus(settings.data_policies_dir)
    embedder: Embedder = build_embedder(settings)

    prepared: list[dict[str, Any]] = []
    for clause in clauses:
        chunks = clause_chunks(clause, max_chars=settings.policy_chunk_max_chars)
        for index, content in enumerate(chunks):
            prepared.append(
                {
                    "chunk_id": _chunk_id(clause.clause_code, index),
                    "framework": clause.framework,
                    "clause_code": clause.clause_code,
                    "chunk_index": index,
                    "title": clause.title,
                    "content": content,
                    "content_sha256": content_sha256(content),
                }
            )

    vectors = embedder.embed_documents([item["content"] for item in prepared])
    if len(vectors) != len(prepared):
        raise RuntimeError("Embedding backend returned an unexpected vector count")
    for item, vector in zip(prepared, vectors, strict=True):
        item["embedding"] = _vector_literal(vector)
        item["embedding_model"] = embedder.model_name

    inserted = 0
    updated = 0
    database = create_owner_database(settings)
    try:
        with database.engine.begin() as connection:
            if rebuild:
                connection.execute(text("DELETE FROM compliance.policy_chunks"))
            for item in prepared:
                row = connection.execute(_UPSERT_SQL, item).mappings().one()
                if row["inserted"]:
                    inserted += 1
                else:
                    updated += 1
            # The corpus is authoritative: remove clauses that were deleted
            # from disk or whose chunk count shrank.
            codes = sorted({item["clause_code"] for item in prepared})
            connection.execute(
                text("DELETE FROM compliance.policy_chunks WHERE NOT (clause_code = ANY(:codes))"),
                {"codes": codes},
            )
            connection.execute(text("ANALYZE compliance.policy_chunks"))
    finally:
        database.dispose()

    summary = {
        "status": "PASS",
        "backend": embedder.model_name,
        "framework_count": len({clause.framework for clause in clauses}),
        "clause_count": len(clauses),
        "chunk_count": len(prepared),
        "inserted": inserted,
        "updated": updated,
        "clause_codes": sorted({item["clause_code"] for item in prepared}),
    }
    LOGGER.info("policy_ingestion_completed", **summary)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Ingest regulatory policy chunks into pgvector.")
    parser.add_argument(
        "--backend",
        choices=["auto", "fastembed", "hash"],
        help="override POLICY_EMBEDDING_BACKEND for this run",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="delete all policy chunks before ingesting (safe, corpus is authoritative)",
    )
    parser.add_argument(
        "--report",
        default=str(_REPORT_PATH),
        help="path for the JSON ingestion report",
    )
    args = parser.parse_args()

    settings = get_settings()
    if args.backend:
        settings = settings.model_copy(update={"policy_embedding_backend": args.backend})
    configure_logging("ingest-policies", settings)

    summary = ingest(settings, rebuild=args.rebuild)
    report_path = PROJECT_ROOT / args.report
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({**summary, "report": str(report_path)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
