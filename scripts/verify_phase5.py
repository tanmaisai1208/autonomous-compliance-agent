"""Live Phase 5 verification: durable checkpoint survives a hard API crash.

Usage (with the MCP stack already running):
    python -m scripts.verify_phase5

The script starts/stops the FastAPI service itself, kills it while a job is
AWAITING_REVIEW, restarts it, approves the review, and verifies persistence.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from typing import Any

import httpx
from core.config import PROJECT_ROOT, Settings, get_settings
from core.logging import configure_logging, get_logger
from db.session import create_owner_database
from sqlalchemy import text
from tests.eval_agent import CASES

LOGGER = get_logger(__name__)
REPORT_PATH = PROJECT_ROOT / "logs" / "phase5_verification.json"
HIGH_RISK = "data/raw/sample_03_high_risk.txt"
API_BASE = "http://127.0.0.1:8080"
NEEDLES = sorted({value for case in CASES for value in case["raw_pii"]})


class VerificationFailure(RuntimeError):
    pass


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.details: dict[str, Any] = {}

    def require(self, name: str, condition: bool, **detail: Any) -> None:
        entry = {"check": name, "ok": bool(condition), **detail}
        self.checks.append(entry)
        LOGGER.info("phase5_check", **entry)
        if not condition:
            raise VerificationFailure(name)


def _settings() -> Settings:
    return get_settings().model_copy(
        update={"agent_checkpoint_backend": "postgres", "api_port": 8080}
    )


def _headers(settings: Settings) -> dict[str, str]:
    return {"Authorization": f"Bearer {settings.mcp_shared_secret.get_secret_value()}"}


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
        result.returncode == 0
        and "compliance-postgres" in result.stdout
        and "127.0.0.1:55432" in result.stdout,
        returncode=result.returncode,
    )


async def _check_mcp(settings: Settings, report: Report) -> None:
    async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
        for name, port in (
            ("file-ingestion", settings.file_ingestion_mcp_port),
            ("pii-redactor", settings.pii_redactor_mcp_port),
            ("db-writer", settings.db_writer_mcp_port),
        ):
            response = await client.get(f"http://{settings.mcp_host}:{port}/readyz")
            report.require(
                f"{name}:readyz",
                response.status_code == 200 and response.json().get("status") == "ready",
                status_code=response.status_code,
            )


def _start_api() -> subprocess.Popen[bytes]:
    log_path = PROJECT_ROOT / "logs" / "phase5_api.log"
    handle = log_path.open("ab", buffering=0)
    env = os.environ.copy()
    env.setdefault("GEMINI_MODEL", "gemini-3.6-flash")
    process = subprocess.Popen(
        [sys.executable, "-m", "scripts.run_api"],
        cwd=PROJECT_ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    deadline = time.monotonic() + 90
    with httpx.Client(timeout=3.0, trust_env=False) as client:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise VerificationFailure(f"API exited with code {process.returncode}")
            try:
                response = client.get(f"{API_BASE}/readyz")
                if response.status_code == 200:
                    return process
            except httpx.HTTPError:
                pass
            time.sleep(1)
    process.terminate()
    raise VerificationFailure("API readiness timeout")


def _stop_api(process: subprocess.Popen[bytes], *, hard: bool = False) -> None:
    if process.poll() is not None:
        return
    process.kill() if hard else process.terminate()
    deadline = time.monotonic() + 15
    while process.poll() is None and time.monotonic() < deadline:
        time.sleep(0.2)
    if process.poll() is None:  # pragma: no cover - defensive
        process.kill()


def _wait_port_closed() -> bool:
    deadline = time.monotonic() + 30
    with httpx.Client(timeout=1.0, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                client.get(f"{API_BASE}/healthz")
            except httpx.HTTPError:
                return True
            time.sleep(0.5)
    return False


def _db_scalar(settings: Settings, sql: str, params: dict[str, Any] | None = None) -> Any:
    db = create_owner_database(settings)
    try:
        with db.engine.connect() as connection:
            return connection.execute(text(sql), params or {}).scalar()
    finally:
        db.dispose()


def _pii_leaks(settings: Settings, needles: list[str]) -> dict[str, list[str]]:
    checks = {
        "checkpoints": (
            "SELECT count(*) FROM compliance.checkpoints "
            "WHERE position(:needle in checkpoint::text) > 0"
        ),
        "checkpoint_blobs": (
            "SELECT count(*) FROM compliance.checkpoint_blobs "
            "WHERE encode(blob, 'escape') LIKE :needle"
        ),
        "checkpoint_writes": (
            "SELECT count(*) FROM compliance.checkpoint_writes "
            "WHERE encode(blob, 'escape') LIKE :needle"
        ),
        "audit_jobs": (
            "SELECT count(*) FROM compliance.audit_jobs "
            "WHERE position(:needle in file_path) > 0 "
            "OR position(:needle in coalesce(error_message, '')) > 0 "
            "OR position(:needle in coalesce(reviewer_note, '')) > 0"
        ),
        "transcripts": (
            "SELECT count(*) FROM compliance.transcripts "
            "WHERE position(:needle in redacted_text) > 0"
        ),
        "risk_findings": (
            "SELECT count(*) FROM compliance.risk_findings WHERE position(:needle in summary) > 0"
        ),
    }
    found: dict[str, list[str]] = {}
    db = create_owner_database(settings)
    try:
        with db.engine.connect() as connection:
            for needle in needles:
                for table, statement in checks.items():
                    param = f"%{needle}%" if "LIKE" in statement else needle
                    hits = int(connection.execute(text(statement), {"needle": param}).scalar() or 0)
                    if hits:
                        found.setdefault(table, []).append(needle)
    finally:
        db.dispose()
    return found


def _cleanup(settings: Settings, job_id: str, thread_id: str) -> None:
    db = create_owner_database(settings)
    try:
        with db.engine.begin() as connection:
            connection.execute(
                text("DELETE FROM compliance.audit_jobs WHERE job_id = :job_id"),
                {"job_id": job_id},
            )
            for table in ("checkpoint_writes", "checkpoint_blobs", "checkpoints"):
                connection.execute(
                    text(f"DELETE FROM compliance.{table} WHERE thread_id = :thread_id"),
                    {"thread_id": thread_id},
                )
            connection.execute(text("DELETE FROM compliance.checkpoint_migrations WHERE v > 9"))
    finally:
        db.dispose()


def main() -> int:
    settings = _settings()
    configure_logging("verify-phase5", settings)
    report = Report()
    api: subprocess.Popen[bytes] | None = None
    job_id = ""
    thread_id = ""
    try:
        _check_docker(report)
        asyncio.run(_check_mcp(settings, report))

        api = _start_api()
        report.require("api:ready-after-first-start", True)
        headers = _headers(settings)
        with httpx.Client(timeout=15.0, trust_env=False, headers=headers) as client:
            response = client.post(
                f"{API_BASE}/api/v1/audits",
                json={"paths": [HIGH_RISK], "auto_approve": False},
            )
            report.require(
                "api:enqueue-202", response.status_code == 202, status=response.status_code
            )
            job_id = response.json()["job_ids"][0]
            report.details["job_id"] = job_id

            awaiting = False
            for _ in range(90):
                time.sleep(2)
                payload = client.get(f"{API_BASE}/api/v1/audits/{job_id}").json()
                if payload["status"] == "AWAITING_REVIEW":
                    awaiting = True
                    report.details["paused"] = payload
                    break
                if payload["status"] in {"FAILED", "REJECTED", "COMPLETED"}:
                    break
            report.require("job:awaiting-review", awaiting, last_status=payload["status"])
            thread_id = str(payload["thread_id"])
            report.require(
                "checkpoint:flags-present",
                bool(payload.get("regulatory_flags")),
                flags=payload.get("regulatory_flags"),
            )
            report.require(
                "checkpoint:redacted-text-present",
                bool(payload.get("redacted_text")),
                chars=len(payload.get("redacted_text") or ""),
            )

            leaks = _pii_leaks(settings, NEEDLES)
            report.require("pii:checkpoints-and-jobs-clean", not leaks, leaks=leaks)

            # --- simulate a hard crash -----------------------------------------
            _stop_api(api, hard=True)
            api = None
            report.require("crash:port-closed", _wait_port_closed())
            stored_status = _db_scalar(
                settings,
                "SELECT status FROM compliance.audit_jobs WHERE job_id = :job_id",
                {"job_id": job_id},
            )
            report.require(
                "crash:job-still-awaiting", stored_status == "AWAITING_REVIEW", status=stored_status
            )
            checkpoint_count = _db_scalar(
                settings,
                "SELECT count(*) FROM compliance.checkpoints WHERE thread_id = :thread_id",
                {"thread_id": thread_id},
            )
            report.require(
                "crash:checkpoint-durable", int(checkpoint_count or 0) > 0, count=checkpoint_count
            )

            # --- fresh API process resumes the old checkpoint -------------------
            api = _start_api()
            report.require("api:ready-after-restart", True)
            pending = client.get(f"{API_BASE}/api/v1/audits/pending-reviews").json()
            report.require(
                "review:pending-list-contains-job",
                any(item["job_id"] == job_id for item in pending),
                count=len(pending),
            )
            review = client.post(
                f"{API_BASE}/api/v1/audits/{job_id}/review",
                json={"approved": True, "reviewer_note": "Phase5 verification approval"},
            )
            report.require(
                "review:approved-200", review.status_code == 200, status=review.status_code
            )

            completed = False
            final: dict[str, Any] = {}
            for _ in range(90):
                time.sleep(2)
                final = client.get(f"{API_BASE}/api/v1/audits/{job_id}").json()
                if final["status"] in {"COMPLETED", "FAILED", "REJECTED"}:
                    completed = True
                    break
            report.require(
                "resume:job-completed",
                completed and final.get("status") == "COMPLETED",
                status=final.get("status"),
            )
            run_id = final.get("run_id")
            report.require("resume:run-id-linked", bool(run_id), run_id=run_id)

            run_status = _db_scalar(
                settings,
                "SELECT status FROM compliance.audit_runs WHERE id = :run_id",
                {"run_id": run_id},
            )
            report.require("db:run-persisted", run_status == "PERSISTED", status=run_status)
            report.details["final"] = final

            leaks = _pii_leaks(settings, NEEDLES)
            report.require("pii:after-resume-clean", not leaks, leaks=leaks)

        report.details["checks_passed"] = len(report.checks)
        report_path = REPORT_PATH
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps({"status": "PASS", **report.details}, indent=2, default=str) + "\n",
            encoding="utf-8",
        )
        print(
            json.dumps({"status": "PASS", "checks": len(report.checks), "report": str(report_path)})
        )
        return 0
    except Exception as exc:
        LOGGER.error("phase5_verification_failed", error_type=type(exc).__name__, message=str(exc))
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
    finally:
        if api is not None:
            _stop_api(api)
        if job_id and thread_id:
            _cleanup(settings, job_id, thread_id)


if __name__ == "__main__":
    raise SystemExit(main())
