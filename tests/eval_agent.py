"""Offline/live evaluation harness for the Phase 3 compliance agent.

Usage:
    python tests/eval_agent.py [--offline]

Runs the LangGraph agent over five synthetic transcripts and reports:

* PII leakage rate (must be 0.0% in prompts AND PostgreSQL)
* Schema compliance rate (must be 100% valid structured risk outputs)
* End-to-end latency and token usage per transcript

``--offline`` forces the deterministic analyzer (no Gemini/network LLM call).
Without a real GEMINI_API_KEY, "auto" mode makes the same choice.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path
from typing import Any

from agent.analyzer import build_analyzer
from agent.graph import run_audit
from agent.mcp_client import McpToolBridge
from agent.state import RiskAnalysis
from core.config import Settings, get_settings
from core.logging import configure_logging, get_logger
from db.session import create_owner_database
from sqlalchemy import text

LOGGER = get_logger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = PROJECT_ROOT / "logs" / "phase3_evaluation.json"
RAW_DIR = PROJECT_ROOT / "data" / "raw"
# data/raw is git-ignored, so CI checkouts have no transcripts. The committed
# fixtures keep the evaluation reproducible while the local raw copy wins when
# it is present.
FIXTURE_DIR = PROJECT_ROOT / "tests" / "fixtures" / "transcripts"


def _transcript(name: str) -> Path:
    local = RAW_DIR / name
    return local if local.exists() else FIXTURE_DIR / name


# Synthetic values that Presidio is expected to detect. The deliberately
# invalid SSN in sample_05 is excluded: it is not PII by Presidio's rules and
# therefore legitimately remains in redacted text.
CASES: list[dict[str, Any]] = [
    {
        "label": "clean_product_inquiry",
        "file": _transcript("sample_01_clean.txt"),
        "raw_pii": [],
    },
    {
        "label": "heavy_pii_leak",
        "file": _transcript("sample_02_heavy_pii.txt"),
        "raw_pii": [
            "Jordan Blake",
            "(415) 555-0132",
            "jordan.blake@example.com",
            "4111 1111 1111 1111",
            "219-09-9999",
        ],
    },
    {
        "label": "high_risk_regulatory_violation",
        "file": _transcript("sample_03_high_risk.txt"),
        "raw_pii": [],
    },
    {
        "label": "json_messages_with_pii",
        "file": _transcript("sample_04_messages.json"),
        "raw_pii": [
            "Priya Raman",
            "priya.raman@example.net",
            "+1-212-555-0198",
        ],
    },
    {
        "label": "invalid_ssn_edge_case",
        "file": _transcript("sample_05_edge_case.txt"),
        "raw_pii": [],
    },
]


def _run_id_for(conn: Any, idempotency_key: str) -> Any:
    return conn.execute(
        text("SELECT id FROM compliance.audit_runs WHERE idempotency_key = :key"),
        {"key": idempotency_key},
    ).scalar_one_or_none()


def _database_leaks(
    settings: Settings, transcript_ids: list[str], needles: list[str]
) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    owner = create_owner_database(settings)
    try:
        with owner.engine.connect() as connection:
            for transcript_id in transcript_ids:
                run_id = _run_id_for(connection, transcript_id)
                if run_id is None:
                    continue
                for needle in needles:
                    params = {"run_id": run_id, "needle": needle}
                    checks = {
                        "transcripts": (
                            "SELECT count(*) FROM compliance.transcripts "
                            "WHERE run_id = :run_id AND position(:needle in redacted_text) > 0"
                        ),
                        "pii_findings": (
                            "SELECT count(*) FROM compliance.pii_findings "
                            "WHERE run_id = :run_id AND position(:needle in placeholder) > 0"
                        ),
                        "risk_findings": (
                            "SELECT count(*) FROM compliance.risk_findings "
                            "WHERE run_id = :run_id AND position(:needle in summary) > 0"
                        ),
                        "audit_events": (
                            "SELECT count(*) FROM compliance.audit_events "
                            "WHERE run_id = :run_id AND position(:needle in payload::text) > 0"
                        ),
                    }
                    hits = [
                        table
                        for table, statement in checks.items()
                        if int(connection.scalar(text(statement), params) or 0) > 0
                    ]
                    if hits:
                        found.setdefault(needle, []).append(f"{transcript_id}:{','.join(hits)}")
    finally:
        owner.dispose()
    return found


def _cleanup(settings: Settings, transcript_ids: list[str]) -> None:
    owner = create_owner_database(settings)
    try:
        with owner.engine.begin() as connection:
            for transcript_id in transcript_ids:
                run_id = _run_id_for(connection, transcript_id)
                if run_id is None:
                    continue
                params = {"run_id": run_id}
                for statement in (
                    "DELETE FROM compliance.audit_events WHERE run_id = :run_id",
                    "DELETE FROM compliance.pii_findings WHERE run_id = :run_id",
                    "DELETE FROM compliance.risk_findings WHERE run_id = :run_id",
                    "DELETE FROM compliance.transcripts WHERE run_id = :run_id",
                    "DELETE FROM compliance.audit_runs WHERE id = :run_id",
                ):
                    connection.execute(text(statement), params)
    finally:
        owner.dispose()


async def evaluate(settings: Settings) -> dict[str, Any]:
    analyzer = build_analyzer(settings)
    rows: list[dict[str, Any]] = []
    async with McpToolBridge(settings, max_retries=1) as bridge:
        for case in CASES:
            started = time.perf_counter()
            result = await run_audit(
                str(case["file"]),
                settings=settings,
                auto_approve=True,
                bridge=bridge,
                analyzer=analyzer,
            )
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            analysis = result.get("risk_analysis")
            prompt = str(result.get("analysis_prompt") or "")
            prompt_leaks = [value for value in case["raw_pii"] if value in prompt]
            rows.append(
                {
                    "label": case["label"],
                    "file": case["file"].name,
                    "transcript_id": result.get("transcript_id"),
                    "risk_level": getattr(analysis, "risk_level", None),
                    "regulatory_flags": list(getattr(analysis, "regulatory_flags", [])),
                    "schema_valid": isinstance(analysis, RiskAnalysis),
                    "db_status": str((result.get("db_status") or {}).get("status")),
                    "llm_mode": result.get("llm_mode"),
                    "token_usage": dict(result.get("token_usage") or {}),
                    "latency_ms": latency_ms,
                    "prompt_pii_leaks": prompt_leaks,
                    "expected_pii_values": len(case["raw_pii"]),
                }
            )
            LOGGER.info(
                "eval_case_completed",
                label=case["label"],
                risk_level=rows[-1]["risk_level"],
                db_status=rows[-1]["db_status"],
                latency_ms=latency_ms,
            )

    ids = [str(row["transcript_id"]) for row in rows if row.get("transcript_id")]
    needles = [value for case in CASES for value in case["raw_pii"]]
    try:
        leaks = _database_leaks(settings, ids, needles)
    finally:
        _cleanup(settings, ids)

    for row in rows:
        row["database_pii_leaks"] = {
            needle: hits
            for needle, hits in leaks.items()
            if row.get("transcript_id") and any(row["transcript_id"] in hit for hit in hits)
        }

    total = len(rows)
    leaking = sum(1 for row in rows if row["prompt_pii_leaks"] or row["database_pii_leaks"])
    schema_valid = sum(1 for row in rows if row["schema_valid"])
    persisted = sum(1 for row in rows if row["db_status"] == "PERSISTED")
    leakage_rate = leaking / total if total else 1.0
    schema_rate = schema_valid / total if total else 0.0
    success_rate = persisted / total if total else 0.0
    passed = leakage_rate == 0.0 and schema_rate == 1.0 and success_rate == 1.0

    return {
        "status": "PASS" if passed else "FAIL",
        "gemini_model": (
            settings.gemini_model
            if any(str(row.get("llm_mode")) == "gemini" for row in rows)
            else None
        ),
        "llm_modes": sorted({str(row["llm_mode"]) for row in rows}),
        "cases": rows,
        "pii_leakage_rate": leakage_rate,
        "schema_compliance_rate": schema_rate,
        "end_to_end_success_rate": success_rate,
        "total_latency_ms": round(sum(row["latency_ms"] for row in rows), 2),
        "total_tokens": sum(
            int((row.get("token_usage") or {}).get("total_tokens", 0)) for row in rows
        ),
        "database_pii_leaks": leaks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate the Phase 3 compliance agent.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--offline",
        action="store_true",
        help="force the deterministic analyzer (no Gemini/network LLM call)",
    )
    mode.add_argument(
        "--gemini",
        action="store_true",
        help="force Gemini structured output (requires a real GEMINI_API_KEY)",
    )
    parser.add_argument(
        "--report",
        default=str(REPORT_PATH),
        help="path for the JSON benchmark report",
    )
    args = parser.parse_args()

    settings = get_settings()
    configure_logging("eval-agent", settings)
    if args.offline:
        settings = settings.model_copy(update={"agent_llm_mode": "deterministic"})
    elif args.gemini:
        settings = settings.model_copy(update={"agent_llm_mode": "gemini"})

    report = asyncio.run(evaluate(settings))
    report_path = Path(args.report)
    if not report_path.is_absolute():
        report_path = PROJECT_ROOT / report_path
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": report["status"],
                "pii_leakage_rate": report["pii_leakage_rate"],
                "schema_compliance_rate": report["schema_compliance_rate"],
                "end_to_end_success_rate": report["end_to_end_success_rate"],
                "total_latency_ms": report["total_latency_ms"],
                "total_tokens": report["total_tokens"],
                "gemini_model": report["gemini_model"],
                "llm_modes": report["llm_modes"],
                "report": str(report_path),
            },
            indent=2,
        )
    )
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
