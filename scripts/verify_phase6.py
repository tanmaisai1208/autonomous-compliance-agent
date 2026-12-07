"""Live Phase 6 verification: pgvector RAG, fourth MCP server, grounded audits.

Usage (with Docker Postgres and all four MCP servers running):
    python -m scripts.verify_phase6

The script proves:

* pgvector, the HNSW index, the corpus, and reader-only grants are present.
* All four MCP servers are ready; the retriever runs as ``compliance_reader``.
* Redaction removes every synthetic PII value before policy retrieval.
* A PII-heavy audit persists GDPR clause codes, not raw identifiers.
* A high-risk advisory audit persists real FINRA/SEC clause codes.
* Neither ``policy_chunks`` nor the retriever log contains raw PII.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Any

import httpx
from agent.analyzer import DeterministicRiskAnalyzer
from agent.graph import run_audit
from agent.mcp_client import McpToolBridge
from core.config import PROJECT_ROOT, Settings, get_settings
from core.logging import configure_logging, get_logger
from db.session import create_reader_database
from sqlalchemy import text

LOGGER = get_logger(__name__)
REPORT_PATH = PROJECT_ROOT / "logs" / "phase6_verification.json"
RAW_DIR = PROJECT_ROOT / "data" / "raw"
PII_NEEDLES = [
    "Jordan Blake",
    "(415) 555-0132",
    "jordan.blake@example.com",
    "4111 1111 1111 1111",
    "219-09-9999",
]


class VerificationFailure(RuntimeError):
    """One required Phase 6 invariant did not hold."""


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.details: dict[str, Any] = {}

    def require(self, name: str, condition: bool, **detail: Any) -> None:
        entry = {"check": name, "ok": bool(condition), **detail}
        self.checks.append(entry)
        LOGGER.info("phase6_check", **entry)
        if not condition:
            raise VerificationFailure(name)


def _check_database(settings: Settings, report: Report) -> list[str]:
    database = create_reader_database(settings)
    try:
        with database.engine.connect() as connection:
            extension = connection.execute(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            ).scalar()
            report.require("db:pgvector-extension", bool(extension), version=extension)

            chunk_count = int(
                connection.execute(
                    text("SELECT count(*) FROM compliance.policy_chunks")
                ).scalar_one()
            )
            report.require("db:policy-corpus-present", chunk_count >= 13, chunks=chunk_count)

            models = [
                str(row[0])
                for row in connection.execute(
                    text(
                        "SELECT DISTINCT embedding_model FROM compliance.policy_chunks "
                        "ORDER BY embedding_model"
                    )
                ).all()
            ]
            report.require("db:single-embedding-model", len(models) == 1, models=models)

            index = connection.execute(
                text(
                    "SELECT indexdef FROM pg_indexes "
                    "WHERE schemaname = :schema AND tablename = 'policy_chunks' "
                    "AND indexname = 'idx_policy_chunks_embedding_hnsw'"
                ),
                {"schema": settings.db_schema},
            ).scalar()
            report.require(
                "db:hnsw-index",
                bool(index) and "hnsw" in str(index) and "vector_cosine_ops" in str(index),
                index=str(index) if index else None,
            )

            reader_grants = {
                str(row[0])
                for row in connection.execute(
                    text(
                        "SELECT privilege_type FROM information_schema.role_table_grants "
                        "WHERE table_schema = :schema AND table_name = 'policy_chunks' "
                        "AND grantee = :role"
                    ),
                    {"schema": settings.db_schema, "role": settings.db_reader_user},
                ).all()
            }
            report.require(
                "db:reader-select-only",
                reader_grants == {"SELECT"},
                grants=sorted(reader_grants),
            )

            codes = [
                str(row[0])
                for row in connection.execute(
                    text(
                        "SELECT DISTINCT clause_code FROM compliance.policy_chunks "
                        "ORDER BY clause_code"
                    )
                ).all()
            ]
            report.require("db:clause-codes", len(codes) >= 13, codes=codes)
    finally:
        database.dispose()

    report.details["database"] = {
        "extension": extension,
        "chunks": chunk_count,
        "models": models,
        "codes": codes,
    }
    return codes


async def _check_servers(settings: Settings, report: Report) -> None:
    async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
        for name, port in (
            ("file_ingestion", settings.file_ingestion_mcp_port),
            ("pii_redactor", settings.pii_redactor_mcp_port),
            ("db_writer", settings.db_writer_mcp_port),
            ("policy_retriever", settings.policy_retriever_mcp_port),
        ):
            response = await client.get(f"http://{settings.mcp_host}:{port}/readyz")
            payload = response.json() if response.status_code == 200 else {}
            report.require(
                f"mcp:{name}-ready",
                response.status_code == 200 and payload.get("status") == "ready",
                status_code=response.status_code,
                port=port,
            )
            if name == "policy_retriever":
                checks = payload.get("checks") or {}
                report.require(
                    "mcp:policy-retriever-reader-role",
                    checks.get("role") == settings.db_reader_user,
                    role=checks.get("role"),
                )
                report.require(
                    "mcp:policy-retriever-corpus-loaded",
                    int(checks.get("policy_chunks") or 0) >= 13,
                    chunks=checks.get("policy_chunks"),
                    embedding_model=checks.get("embedding_model"),
                )


async def _check_redaction_and_retrieval(settings: Settings, report: Report) -> list[str]:
    raw = (RAW_DIR / "sample_02_heavy_pii.txt").read_text(encoding="utf-8")
    async with McpToolBridge(settings, max_retries=1) as bridge:
        masked = await bridge.call("detect_and_mask_pii", {"text": raw})
        redacted = str(masked["redacted_text"])
        leaks = [needle for needle in PII_NEEDLES if needle in redacted]
        report.require("pii:presidio-removes-synthetic-values", not leaks, leaks=leaks)

        result = await bridge.call(
            "retrieve_relevant_policies",
            {"redacted_query": redacted, "top_k": settings.policy_top_k},
        )
        matches = list(result.get("results") or [])
        report.require("rag:retrieval-returns-clauses", bool(matches), count=len(matches))
        codes = [str(item.get("clause_code")) for item in matches]
        report.require(
            "rag:retrieval-codes-present",
            all(code.startswith(("FINRA-", "SEC-", "GDPR-")) for code in codes),
            codes=codes,
        )
        response_text = json.dumps(result)
        response_leaks = [needle for needle in PII_NEEDLES if needle in response_text]
        report.require("pii:retriever-response-clean", not response_leaks, leaks=response_leaks)
        report.details["retrieval"] = {
            "embedding_model": result.get("embedding_model"),
            "codes": codes,
            "top_scores": [
                {
                    "clause_code": item.get("clause_code"),
                    "similarity_score": item.get("similarity_score"),
                }
                for item in matches
            ],
        }
    return codes


def _check_policy_table_clean(settings: Settings, report: Report) -> None:
    database = create_reader_database(settings)
    try:
        with database.engine.connect() as connection:
            hits = [
                needle
                for needle in PII_NEEDLES
                if int(
                    connection.execute(
                        text(
                            "SELECT count(*) FROM compliance.policy_chunks "
                            "WHERE position(:needle in content) > 0"
                        ),
                        {"needle": needle},
                    ).scalar_one()
                )
                > 0
            ]
    finally:
        database.dispose()
    report.require("pii:policy-chunks-clean", not hits, hits=hits)


def _check_retriever_log_clean(settings: Settings, report: Report) -> None:
    log_path = settings.log_dir / "policy-retriever-mcp.log"
    if not log_path.exists():
        report.require("pii:retriever-log-exists", False, path=str(log_path))
        return
    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    hits = [needle for needle in PII_NEEDLES if needle in log_text]
    report.require("pii:retriever-log-clean", not hits, hits=hits)


def _persisted_refs(settings: Settings, run_id: str) -> list[str]:
    database = create_reader_database(settings)
    try:
        with database.engine.connect() as connection:
            refs = connection.execute(
                text("SELECT regulation_refs FROM compliance.risk_findings WHERE run_id = :run_id"),
                {"run_id": run_id},
            ).scalar_one()
    finally:
        database.dispose()
    return [str(ref) for ref in (refs or [])]


def _fixture(settings: Settings, source_name: str) -> Path:
    source = (RAW_DIR / source_name).read_text(encoding="utf-8")
    path = settings.data_raw_dir / f"phase6_verification_{uuid.uuid4().hex}.txt"
    path.write_text(
        source + f"\nPhase 6 verification run {uuid.uuid4().hex}.\n",
        encoding="utf-8",
    )
    return path


async def _check_grounded_audit(
    settings: Settings,
    report: Report,
    *,
    source_name: str,
    label: str,
    required_frameworks: set[str],
) -> dict[str, Any]:
    fixture = _fixture(settings, source_name)
    try:
        result = await run_audit(
            str(fixture),
            settings=settings,
            analyzer=DeterministicRiskAnalyzer(),
            auto_approve=True,
            thread_id=f"phase6-{uuid.uuid4().hex}",
        )
    finally:
        fixture.unlink(missing_ok=True)

    policies = [dict(item) for item in result.get("retrieved_policies") or []]
    codes = [str(item.get("clause_code")) for item in policies]
    frameworks = {str(item.get("framework")).upper() for item in policies}
    report.require(f"audit:{label}-policies-retrieved", bool(policies), codes=codes)
    report.require(
        f"audit:{label}-framework-coverage",
        bool(frameworks & required_frameworks),
        frameworks=sorted(frameworks),
        required=sorted(required_frameworks),
    )

    policy_query = str(result.get("policy_query") or "")
    query_leaks = [needle for needle in PII_NEEDLES if needle in policy_query]
    report.require(f"audit:{label}-policy-query-redacted", not query_leaks, leaks=query_leaks)
    prompt = str(result.get("analysis_prompt") or "")
    prompt_leaks = [needle for needle in PII_NEEDLES if needle in prompt]
    report.require(f"audit:{label}-prompt-clean", not prompt_leaks, leaks=prompt_leaks)

    analysis = result.get("risk_analysis")
    report.require(f"audit:{label}-analysis-present", analysis is not None)
    flags = list(analysis.regulatory_flags) if analysis is not None else []
    summary = str(analysis.summary) if analysis is not None else ""
    report.require(
        f"audit:{label}-flags-cite-retrieved",
        bool(codes) and set(codes) <= set(flags),
        codes=codes,
        flags=flags,
    )
    report.require(
        f"audit:{label}-summary-cites-retrieved",
        bool(codes) and all(code in summary for code in codes),
        summary=summary,
    )

    db_status = dict(result.get("db_status") or {})
    report.require(
        f"audit:{label}-persisted",
        db_status.get("status") == "PERSISTED",
        status=db_status.get("status"),
    )
    run_id = str(db_status.get("audit_run_id") or "")
    report.require(f"audit:{label}-run-id", bool(run_id), run_id=run_id)
    persisted = _persisted_refs(settings, run_id)
    report.require(
        f"db:{label}-persisted-cites-retrieved",
        bool(codes) and set(codes) <= set(persisted),
        codes=codes,
        persisted=persisted,
    )

    detail = {
        "run_id": run_id,
        "risk_level": analysis.risk_level if analysis is not None else None,
        "codes": codes,
        "frameworks": sorted(frameworks),
        "flags": flags,
        "persisted_refs": persisted,
    }
    report.details[label] = detail
    return detail


def main() -> int:
    settings = get_settings()
    configure_logging("verify-phase6", settings)
    report = Report()
    try:
        _check_database(settings, report)
        asyncio.run(_check_servers(settings, report))
        asyncio.run(_check_redaction_and_retrieval(settings, report))
        _check_policy_table_clean(settings, report)
        _check_retriever_log_clean(settings, report)
        asyncio.run(
            _check_grounded_audit(
                settings,
                report,
                source_name="sample_02_heavy_pii.txt",
                label="pii_heavy",
                required_frameworks={"GDPR"},
            )
        )
        asyncio.run(
            _check_grounded_audit(
                settings,
                report,
                source_name="sample_03_high_risk.txt",
                label="high_risk",
                required_frameworks={"FINRA", "SEC"},
            )
        )

        report.details["checks_passed"] = len(report.checks)
        REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text(
            json.dumps({"status": "PASS", **report.details}, indent=2, default=str) + "\n",
            encoding="utf-8",
        )
        print(
            json.dumps({"status": "PASS", "checks": len(report.checks), "report": str(REPORT_PATH)})
        )
        return 0
    except Exception as exc:
        LOGGER.error(
            "phase6_verification_failed",
            error_type=type(exc).__name__,
            message=str(exc),
        )
        REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text(
            json.dumps(
                {"status": "FAIL", "error": type(exc).__name__, "checks": report.checks},
                indent=2,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        print(json.dumps({"status": "FAIL", "error": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
