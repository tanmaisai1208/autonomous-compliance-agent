"""Live Phase 3 verification: Docker, MCP stack, evaluation, CLI, and HITL.

Usage (with the MCP stack already running via scripts.run_all_servers):
    python -m scripts.verify_phase3
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import httpx
from core.config import get_settings
from core.logging import configure_logging, get_logger
from db.session import create_owner_database
from sqlalchemy import text

LOGGER = get_logger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = PROJECT_ROOT / "logs" / "phase3_verification.json"
EVAL_REPORT_PATH = PROJECT_ROOT / "logs" / "phase3_evaluation.json"
CLI_OUTPUT_PATH = PROJECT_ROOT / "logs" / "phase3_cli_audit.json"
HIGH_RISK = PROJECT_ROOT / "data" / "raw" / "sample_03_high_risk.txt"
CLEAN = PROJECT_ROOT / "data" / "raw" / "sample_01_clean.txt"


class VerificationFailure(RuntimeError):
    pass


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.details: dict[str, Any] = {}

    def require(self, name: str, condition: bool, **detail: Any) -> None:
        entry = {"check": name, "ok": bool(condition), **detail}
        self.checks.append(entry)
        if condition:
            LOGGER.info("phase3_check", **entry)
            return
        LOGGER.error("phase3_check", **entry)
        raise VerificationFailure(name)


def _check_docker(report: Report) -> None:
    result = subprocess.run(
        ["docker", "compose", "ps"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    report.require(
        "docker:postgres-up",
        result.returncode == 0 and "compliance-postgres" in result.stdout and "Up" in result.stdout,
        returncode=result.returncode,
    )


async def _check_servers(settings: Any, report: Report) -> None:
    ports = [
        ("file-ingestion-mcp", settings.file_ingestion_mcp_port),
        ("pii-redactor-mcp", settings.pii_redactor_mcp_port),
        ("db-writer-mcp", settings.db_writer_mcp_port),
    ]
    async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
        for name, port in ports:
            health = await client.get(f"http://{settings.mcp_host}:{port}/healthz")
            ready = await client.get(f"http://{settings.mcp_host}:{port}/readyz")
            report.require(
                f"{name}:healthz",
                health.status_code == 200 and health.json().get("status") == "alive",
                status_code=health.status_code,
            )
            report.require(
                f"{name}:readyz",
                ready.status_code == 200 and ready.json().get("status") == "ready",
                status_code=ready.status_code,
                checks=ready.json().get("checks"),
            )


def _run_eval(report: Report) -> dict[str, Any]:
    result = subprocess.run(
        [sys.executable, "-m", "tests.eval_agent", "--offline"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=900,
    )
    report.require(
        "eval:harness-exit",
        result.returncode == 0,
        returncode=result.returncode,
        stderr_tail=result.stderr[-800:],
    )
    payload = cast(dict[str, Any], json.loads(EVAL_REPORT_PATH.read_text(encoding="utf-8")))
    report.details["evaluation"] = payload
    report.require("eval:zero-pii-leakage", payload["pii_leakage_rate"] == 0.0)
    report.require("eval:schema-compliance", payload["schema_compliance_rate"] == 1.0)
    report.require("eval:end-to-end", payload["end_to_end_success_rate"] == 1.0)
    return payload


def _run_cli(report: Report, ids: list[str]) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.run_audit",
            str(CLEAN),
            "--auto-approve",
            "--offline",
            "--output",
            str(CLI_OUTPUT_PATH),
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    report.require(
        "cli:exit",
        result.returncode == 0,
        returncode=result.returncode,
        stderr_tail=result.stderr[-800:],
    )
    payload = json.loads(CLI_OUTPUT_PATH.read_text(encoding="utf-8"))
    outcomes = payload.get("results", [])
    report.require(
        "cli:persisted",
        bool(outcomes) and outcomes[0].get("db_status") == "PERSISTED",
        result=outcomes,
    )
    if outcomes and outcomes[0].get("transcript_id"):
        ids.append(str(outcomes[0]["transcript_id"]))


async def _check_human_review(settings: Any, report: Report, ids: list[str]) -> None:
    # Import lazily so static checks and the CLI path do not require a live stack.
    from agent.graph import run_audit

    seen: list[dict[str, Any]] = []

    async def approve(payload: dict[str, Any]) -> bool:
        seen.append(payload)
        return True

    async def deny(payload: dict[str, Any]) -> bool:
        seen.append(payload)
        return False

    approved = await run_audit(
        str(HIGH_RISK),
        settings=settings,
        auto_approve=False,
        approval_resolver=approve,
    )
    report.require(
        "hitl:interrupt-triggered",
        len(seen) == 1 and seen[0].get("risk_level") in {"HIGH", "CRITICAL"},
        payloads=seen,
    )
    report.require(
        "hitl:approved-persisted",
        (approved.get("db_status") or {}).get("status") == "PERSISTED",
    )
    if approved.get("transcript_id"):
        ids.append(str(approved["transcript_id"]))

    denied = await run_audit(
        str(HIGH_RISK),
        settings=settings,
        auto_approve=False,
        approval_resolver=deny,
    )
    report.require(
        "hitl:denied-not-persisted",
        (denied.get("db_status") or {}).get("status") == "NOT_PERSISTED",
    )
    if denied.get("transcript_id"):
        ids.append(str(denied["transcript_id"]))


def _check_database_no_raw_pii(settings: Any, report: Report, ids: list[str]) -> None:
    needles = [
        "Jordan Blake",
        "(415) 555-0132",
        "jordan.blake@example.com",
        "4111 1111 1111 1111",
        "219-09-9999",
        "Priya Raman",
        "priya.raman@example.net",
        "+1-212-555-0198",
    ]
    owner = create_owner_database(settings)
    try:
        with owner.engine.connect() as connection:
            for transcript_id in ids:
                run_id = connection.execute(
                    text("SELECT id FROM compliance.audit_runs WHERE idempotency_key = :key"),
                    {"key": transcript_id},
                ).scalar_one_or_none()
                if run_id is None:
                    continue
                for needle in needles:
                    params = {"run_id": run_id, "needle": needle}
                    hits = [
                        int(
                            connection.scalar(
                                text(
                                    f"SELECT count(*) FROM compliance.{table} "
                                    f"WHERE run_id = :run_id AND position(:needle in {column}) > 0"
                                ),
                                params,
                            )
                            or 0
                        )
                        for table, column in (
                            ("transcripts", "redacted_text"),
                            ("pii_findings", "placeholder"),
                            ("risk_findings", "summary"),
                            ("audit_events", "payload::text"),
                        )
                    ]
                    report.require(
                        "db:no-raw-pii",
                        not any(hits),
                        transcript_id=transcript_id,
                        leaked_columns=hits,
                    )
    finally:
        owner.dispose()


def _cleanup(settings: Any, ids: list[str]) -> None:
    if not ids:
        return
    owner = create_owner_database(settings)
    try:
        with owner.engine.begin() as connection:
            for transcript_id in set(ids):
                run_id = connection.execute(
                    text("SELECT id FROM compliance.audit_runs WHERE idempotency_key = :key"),
                    {"key": transcript_id},
                ).scalar_one_or_none()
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
    LOGGER.info("phase3_artifacts_cleaned", runs=len(set(ids)))


async def run(settings: Any, report: Report, ids: list[str]) -> None:
    _check_docker(report)
    await _check_servers(settings, report)
    _run_eval(report)
    _run_cli(report, ids)
    await _check_human_review(settings, report, ids)
    _check_database_no_raw_pii(settings, report, ids)


def main() -> int:
    settings = get_settings().model_copy(update={"agent_llm_mode": "deterministic"})
    configure_logging("verify-phase3", settings)
    report = Report()
    ids: list[str] = []
    exit_code = 0
    try:
        asyncio.run(run(settings, report, ids))
    except Exception as exc:
        exit_code = 1
        LOGGER.error(
            "phase3_verification_failed",
            error_type=type(exc).__name__,
            message=str(exc),
        )
        report.checks.append(
            {"check": "verification:exception", "ok": False, "error_type": type(exc).__name__}
        )
    finally:
        try:
            _cleanup(settings, ids)
        except Exception as exc:  # pragma: no cover - cleanup is best effort
            LOGGER.error("phase3_cleanup_failed", error_type=type(exc).__name__)
            exit_code = 1

    payload = {
        "status": "PASS" if exit_code == 0 else "FAIL",
        "checks_passed": sum(1 for item in report.checks if item["ok"]),
        "checks_total": len(report.checks),
        "checks": report.checks,
        "details": report.details,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": payload["status"],
                "checks_passed": payload["checks_passed"],
                "checks_total": payload["checks_total"],
                "report": str(REPORT_PATH),
            },
            indent=2,
        )
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
