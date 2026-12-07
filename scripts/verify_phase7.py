"""Live Phase 7 verification: SRE metrics, auditor exports, and clean shutdown.

Usage:
    python -m scripts.verify_phase7

The script starts the four MCP servers and the FastAPI service itself, runs one
fresh offline audit, compares every endpoint against direct read-only SQL, and
finally stops the whole stack. No API key or paid service is used.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import socket
import subprocess
import sys
import uuid
from itertools import chain
from pathlib import Path
from typing import Any

import httpx
from agent.analyzer import DeterministicRiskAnalyzer
from agent.graph import run_audit
from core.config import PROJECT_ROOT, Settings, get_settings
from core.logging import configure_logging, get_logger
from db.session import create_reader_database
from sqlalchemy import text
from tests.eval_agent import CASES

LOGGER = get_logger(__name__)
REPORT_PATH = PROJECT_ROOT / "logs" / "phase7_verification.json"
API_BASE = "http://127.0.0.1:8080"
LEGACY_MCP_PORTS = (8765, 8766, 8767, 8768)
NEEDLES = sorted({value for case in CASES for value in case["raw_pii"]})
TERMINAL_STATUSES = ("PERSISTED", "REJECTED", "FAILED")
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
JOB_STATUSES = ("QUEUED", "RUNNING", "AWAITING_REVIEW", "COMPLETED", "REJECTED", "FAILED")


class VerificationFailure(RuntimeError):
    """One required Phase 7 invariant did not hold."""


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.details: dict[str, Any] = {}

    def require(self, name: str, condition: bool, **detail: Any) -> None:
        entry = {"check": name, "ok": bool(condition), **detail}
        self.checks.append(entry)
        LOGGER.info("phase7_check", **entry)
        if not condition:
            raise VerificationFailure(name)


def _run(module: str) -> None:
    subprocess.run([sys.executable, "-m", module], cwd=PROJECT_ROOT, check=True)


def _spawn_services() -> None:
    for module in ("scripts.run_all_servers", "scripts.run_api"):
        process = subprocess.Popen(
            [sys.executable, "-m", module],
            cwd=PROJECT_ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        LOGGER.info("phase7_service_started", pid=process.pid)


def _reader_rows(settings: Settings, sql: str, params: dict[str, Any] | None = None) -> list[Any]:
    database = create_reader_database(settings)
    try:
        with database.engine.connect() as connection:
            return list(connection.execute(text(sql), params or {}).mappings().all())
    finally:
        database.dispose()


def _reader_counts(settings: Settings, sql: str) -> dict[str, int]:
    return {str(row["key"]): int(row["n"]) for row in _reader_rows(settings, sql)}


def _mcp_ports(settings: Settings) -> tuple[int, ...]:
    return (
        settings.file_ingestion_mcp_port,
        settings.pii_redactor_mcp_port,
        settings.db_writer_mcp_port,
        settings.policy_retriever_mcp_port,
    )


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _manifests_removed() -> bool:
    return (
        not (PROJECT_ROOT / "logs" / "mcp_servers.pid.json").exists()
        and not (PROJECT_ROOT / "logs" / "api.pid.json").exists()
    )


async def _wait_for_stack(client: httpx.AsyncClient, ports: tuple[int, ...]) -> None:
    for _attempt in range(90):
        results = await asyncio.gather(
            *(client.get(f"http://127.0.0.1:{port}/readyz", timeout=3.0) for port in ports),
            return_exceptions=True,
        )
        if all(
            isinstance(response, httpx.Response)
            and response.status_code == 200
            and response.json().get("status") == "ready"
            for response in results
        ):
            return
        await asyncio.sleep(1.0)
    raise VerificationFailure("stack_not_ready")


async def _fresh_audit(settings: Settings) -> str:
    source_path = PROJECT_ROOT / "data" / "raw" / "sample_03_high_risk.txt"
    source = await asyncio.to_thread(source_path.read_text, encoding="utf-8")
    fixture: Path = settings.data_raw_dir / f"phase7_verification_{uuid.uuid4().hex}.txt"
    content = source + f"\nPhase 7 check {uuid.uuid4().hex}.\n"
    await asyncio.to_thread(fixture.write_text, content, encoding="utf-8")
    try:
        result = await run_audit(
            str(fixture),
            settings=settings,
            analyzer=DeterministicRiskAnalyzer(),
            auto_approve=True,
            thread_id=f"phase7-{uuid.uuid4().hex}",
        )
    finally:
        await asyncio.to_thread(fixture.unlink, missing_ok=True)
    status = dict(result.get("db_status") or {}).get("status")
    if status != "PERSISTED":
        raise VerificationFailure(f"fresh_audit_status={status}")
    return str(dict(result.get("db_status") or {}).get("audit_run_id") or "")


def _assert_clean(report: Report, name: str, text: str) -> None:
    leaks = [needle for needle in NEEDLES if needle in text]
    report.require(f"pii:{name}", not leaks, leaks=leaks)


async def _verify(settings: Settings, report: Report) -> None:
    # Clear any stale stack before starting our own processes.
    await asyncio.to_thread(_run, "scripts.stop_all_servers")
    mcp_ports = _mcp_ports(settings)
    api_port = settings.api_port
    all_ports = (api_port, *mcp_ports, *LEGACY_MCP_PORTS)
    report.details["ports"] = {"api": api_port, "mcp": list(mcp_ports)}
    await asyncio.to_thread(_spawn_services)

    token = settings.mcp_shared_secret.get_secret_value()
    headers = {"Authorization": f"Bearer {token}"}
    try:
        async with httpx.AsyncClient(timeout=30.0, trust_env=False) as client:
            await _wait_for_stack(client, (api_port, *mcp_ports))

            for name, port in chain((("mcp", p) for p in mcp_ports), (("api", api_port),)):
                response = await client.get(f"http://127.0.0.1:{port}/readyz")
                report.require(
                    f"stack:{name}-{port}-ready",
                    response.status_code == 200 and response.json().get("status") == "ready",
                    status_code=response.status_code,
                )

            for path in (
                "/api/v1/metrics/summary",
                "/api/v1/audits/export?format=csv",
                "/api/v1/audits/pending-reviews",
            ):
                response = await client.get(API_BASE + path)
                report.require(
                    f"auth:401-{path.split('?')[0]}",
                    response.status_code == 401,
                    status_code=response.status_code,
                )

            run_id = await _fresh_audit(settings)
            report.require("audit:fresh-run-id", bool(run_id), run_id=run_id)

            statuses = {
                key: value
                for key, value in _reader_counts(
                    settings,
                    "SELECT status AS key, count(*) AS n "
                    "FROM compliance.audit_runs GROUP BY status",
                ).items()
                if key in TERMINAL_STATUSES
            }
            risks = _reader_counts(
                settings,
                "SELECT risk_level AS key, count(*) AS n FROM compliance.audit_runs "
                "WHERE risk_level IS NOT NULL GROUP BY risk_level",
            )
            pii = _reader_counts(
                settings,
                "SELECT entity_type AS key, count(*) AS n FROM compliance.pii_findings "
                "GROUP BY entity_type",
            )
            jobs = _reader_counts(
                settings,
                "SELECT status AS key, count(*) AS n FROM compliance.audit_jobs GROUP BY status",
            )
            clause_rows = _reader_rows(
                settings,
                """
                SELECT ref.code AS key, count(*) AS n
                FROM compliance.risk_findings f,
                     jsonb_array_elements_text(f.regulation_refs) AS ref(code)
                WHERE ref.code ~ '^(FINRA|SEC|GDPR)-'
                  AND EXISTS (
                      SELECT 1 FROM compliance.policy_chunks c WHERE c.clause_code = ref.code
                  )
                GROUP BY ref.code ORDER BY n DESC, ref.code LIMIT 10
                """,
            )
            expected_clauses = [
                {"clause_code": str(row["key"]), "count": int(row["n"])} for row in clause_rows
            ]

            response = await client.get(API_BASE + "/api/v1/metrics/summary", headers=headers)
            report.require(
                "endpoint:metrics-summary-200",
                response.status_code == 200,
                status_code=response.status_code,
            )
            summary = dict(response.json())
            report.require(
                "metrics:reader-role",
                summary.get("role") == settings.db_reader_user
                and summary.get("db_schema") == settings.db_schema,
                role=summary.get("role"),
            )
            report.require(
                "metrics:runs-by-status",
                {k: summary.get("audit_runs_by_status", {}).get(k) for k in TERMINAL_STATUSES}
                == {k: statuses.get(k, 0) for k in TERMINAL_STATUSES},
                endpoint=summary.get("audit_runs_by_status"),
                database=statuses,
            )
            report.require(
                "metrics:runs-by-risk",
                {k: summary.get("audit_runs_by_risk_level", {}).get(k) for k in RISK_LEVELS}
                == {k: risks.get(k, 0) for k in RISK_LEVELS},
                endpoint=summary.get("audit_runs_by_risk_level"),
                database=risks,
            )
            pii_keys = sorted(set(pii) | set(summary.get("pii_entities_by_type", {})))
            expected_pii = {key: pii.get(key, 0) for key in pii_keys}
            endpoint_pii = {
                key: int(summary.get("pii_entities_by_type", {}).get(key, 0)) for key in pii_keys
            }
            report.require(
                "metrics:pii-by-type",
                endpoint_pii == expected_pii,
                endpoint=endpoint_pii,
                database=expected_pii,
            )
            report.require(
                "metrics:top-clauses",
                summary.get("top_cited_clauses") == expected_clauses,
                endpoint=summary.get("top_cited_clauses"),
                database=expected_clauses,
            )
            report.require(
                "metrics:job-depth",
                {k: summary.get("job_queue_depth_by_status", {}).get(k) for k in JOB_STATUSES}
                == {k: jobs.get(k, 0) for k in JOB_STATUSES},
                endpoint=summary.get("job_queue_depth_by_status"),
                database=jobs,
            )
            _assert_clean(report, "metrics-summary", response.text)

            response = await client.get(API_BASE + "/metrics")
            report.require(
                "endpoint:prometheus-200",
                response.status_code == 200 and response.text.startswith("# HELP"),
                status_code=response.status_code,
            )
            for name in (
                "compliance_audit_runs_by_status",
                "compliance_audit_runs_by_risk_level",
                "compliance_pii_entities_masked",
                "compliance_clause_citations",
                "compliance_job_queue_depth",
            ):
                report.require(f"prometheus:{name}", f"# TYPE {name} gauge" in response.text)
            _assert_clean(report, "prometheus", response.text)

            all_runs = int(
                _reader_rows(settings, "SELECT count(*) AS n FROM compliance.audit_runs")[0]["n"]
            )
            high_runs = int(
                _reader_rows(
                    settings,
                    "SELECT count(*) AS n FROM compliance.audit_runs WHERE risk_level = 'HIGH'",
                )[0]["n"]
            )
            for fmt in ("csv", "json"):
                response = await client.get(
                    API_BASE + f"/api/v1/audits/export?format={fmt}", headers=headers
                )
                report.require(
                    f"endpoint:export-{fmt}-200",
                    response.status_code == 200,
                    status_code=response.status_code,
                )
                if fmt == "csv":
                    rows = list(csv.DictReader(io.StringIO(response.text)))
                    report.require(
                        "export:csv-header",
                        bool(rows)
                        and set(rows[0])
                        == {
                            "run_id",
                            "created_at",
                            "risk_level",
                            "regulation_refs",
                            "redaction_count",
                            "summary",
                        },
                        headers=sorted(rows[0]) if rows else [],
                    )
                    report.require(
                        "export:csv-row-count",
                        len(rows) == all_runs,
                        rows=len(rows),
                        database=all_runs,
                    )
                else:
                    rows = list(response.json())
                    report.require(
                        "export:json-fields",
                        bool(rows)
                        and set(rows[0])
                        == {
                            "run_id",
                            "created_at",
                            "risk_level",
                            "regulation_refs",
                            "redaction_count",
                            "summary",
                        },
                        fields=sorted(rows[0]) if rows else [],
                    )
                    report.require(
                        "export:json-row-count",
                        len(rows) == all_runs,
                        rows=len(rows),
                        database=all_runs,
                    )
                _assert_clean(report, f"export-{fmt}", response.text)

            response = await client.get(
                API_BASE + "/api/v1/audits/export?format=csv&risk_level=HIGH", headers=headers
            )
            filtered = list(csv.DictReader(io.StringIO(response.text)))
            report.require(
                "export:csv-risk-filter",
                response.status_code == 200 and len(filtered) == high_runs,
                rows=len(filtered),
                database=high_runs,
                status_code=response.status_code,
            )
            report.require(
                "export:csv-risk-values",
                all(row["risk_level"] == "HIGH" for row in filtered),
            )
            _assert_clean(report, "export-filtered", response.text)

            report.details["fresh_run_id"] = run_id
            report.details["metrics"] = summary
    finally:
        await asyncio.to_thread(_run, "scripts.stop_all_servers")
        for _attempt in range(120):
            if not any(_port_open(port) for port in all_ports):
                break
            await asyncio.sleep(0.25)
        open_ports = [port for port in all_ports if _port_open(port)]
        report.require("shutdown:ports-closed", not open_ports, open_ports=open_ports)
        manifests_removed = await asyncio.to_thread(_manifests_removed)
        report.require("shutdown:manifests-removed", manifests_removed)


def main() -> int:
    settings = get_settings()
    configure_logging("verify-phase7", settings)
    report = Report()
    try:
        asyncio.run(_verify(settings, report))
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
        LOGGER.error("phase7_verification_failed", error_type=type(exc).__name__, message=str(exc))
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
