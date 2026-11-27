"""Live Phase 2 verification against all three MCP servers and PostgreSQL.

Usage:
    python -m scripts.verify_phase2

Checks:
1. /healthz and /readyz on ports 8765/8766/8767.
2. Unauthenticated and wrong-token MCP requests are rejected with 401.
3. File ingestion returns the exact transcript and SHA-256.
4. Presidio removes every required raw value and returns counts/metadata.
5. DB Writer persists one transaction as compliance_user and is idempotent.
6. Stored evidence contains only redacted text, correct hashes, and no raw PII.
7. Verification artifacts are cleaned up via the owner role.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from core.config import PROJECT_ROOT, Settings, get_settings
from core.logging import configure_logging, get_logger
from db.session import create_owner_database
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.types import TextContent
from sqlalchemy import text

LOGGER = get_logger(__name__)
REPORT_PATH = PROJECT_ROOT / "logs" / "phase2_verification.json"


class VerificationFailure(RuntimeError):
    pass


@dataclass(slots=True)
class Report:
    checks: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def require(self, name: str, condition: bool, **detail: Any) -> None:
        entry = {
            "check": name,
            "ok": bool(condition),
            **detail,
        }
        self.checks.append(entry)
        if condition:
            LOGGER.info("verification_check", **entry)
            return
        LOGGER.error("verification_check", **entry)
        raise VerificationFailure(name)


@dataclass(frozen=True, slots=True)
class McpTarget:
    name: str
    base_url: str
    mcp_url: str


def _targets(settings: Settings) -> list[McpTarget]:
    host = settings.mcp_host
    ports = [
        ("file-ingestion-mcp", settings.file_ingestion_mcp_port),
        ("pii-redactor-mcp", settings.pii_redactor_mcp_port),
        ("db-writer-mcp", settings.db_writer_mcp_port),
    ]
    return [
        McpTarget(
            name=name,
            base_url=f"http://{host}:{port}",
            mcp_url=f"http://{host}:{port}/mcp",
        )
        for name, port in ports
    ]


def _auth_headers(settings: Settings) -> dict[str, str]:
    return {"Authorization": f"Bearer {settings.mcp_shared_secret.get_secret_value()}"}


async def _call_tool(
    target: McpTarget,
    headers: dict[str, str],
    tool: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    async with (
        streamablehttp_client(
            target.mcp_url,
            headers=headers,
            timeout=60.0,
        ) as (read_stream, write_stream, _),
        ClientSession(
            read_stream,
            write_stream,
            read_timeout_seconds=timedelta(seconds=120),
        ) as session,
    ):
        await session.initialize()
        result = await session.call_tool(tool, arguments)
        if getattr(result, "isError", False):
            messages = [item.text for item in result.content if isinstance(item, TextContent)]
            raise VerificationFailure(f"{target.name}.{tool} returned an error: {messages}")
        structured = getattr(result, "structuredContent", None)
        if structured is not None:
            if (
                isinstance(structured, dict)
                and set(structured) == {"result"}
                and isinstance(structured["result"], dict)
            ):
                return structured["result"]
            return dict(structured)
        for item in result.content:
            if isinstance(item, TextContent):
                parsed = json.loads(item.text)
                if isinstance(parsed, dict):
                    return parsed
        raise VerificationFailure(f"{target.name}.{tool} returned no structured content")


async def _list_tools(target: McpTarget, headers: dict[str, str]) -> list[str]:
    async with (
        streamablehttp_client(
            target.mcp_url,
            headers=headers,
            timeout=30.0,
        ) as (read_stream, write_stream, _),
        ClientSession(
            read_stream,
            write_stream,
            read_timeout_seconds=timedelta(seconds=60),
        ) as session,
    ):
        await session.initialize()
        response = await session.list_tools()
        return [tool.name for tool in response.tools]


async def _check_transport(settings: Settings, targets: list[McpTarget], report: Report) -> None:
    headers = _auth_headers(settings)
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        for target in targets:
            health = await client.get(f"{target.base_url}/healthz")
            report.require(
                f"{target.name}:healthz",
                health.status_code == 200 and health.json().get("status") == "alive",
                status_code=health.status_code,
            )
            ready = await client.get(f"{target.base_url}/readyz")
            report.require(
                f"{target.name}:readyz",
                ready.status_code == 200 and ready.json().get("status") == "ready",
                status_code=ready.status_code,
                checks=ready.json().get("checks"),
            )
            unauthenticated = await client.post(
                target.mcp_url,
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            report.require(
                f"{target.name}:rejects-missing-token",
                unauthenticated.status_code == 401,
                status_code=unauthenticated.status_code,
            )
            wrong_token = await client.post(
                target.mcp_url,
                headers={
                    **headers,
                    "Authorization": "Bearer definitely-wrong-token",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            report.require(
                f"{target.name}:rejects-wrong-token",
                wrong_token.status_code == 401,
                status_code=wrong_token.status_code,
            )

        names = {}
        for target in targets:
            names[target.name] = await _list_tools(target, headers)
        report.details["tools"] = names
        report.require(
            "file-ingestion:tool-registered",
            "read_unprocessed_transcript" in names["file-ingestion-mcp"],
        )
        report.require(
            "pii-redactor:tool-registered",
            "detect_and_mask_pii" in names["pii-redactor-mcp"],
        )
        report.require(
            "db-writer:tool-registered",
            "write_audit_results" in names["db-writer-mcp"],
        )


def _synthetic_transcript() -> tuple[str, dict[str, str]]:
    values = {
        "person": "Alice Johnson",
        "phone": "(415) 555-0132",
        "email": "alice.johnson@example.com",
        "credit_card": "4111 1111 1111 1111",
        "ssn": "219-09-9999",
    }
    body = (
        "Compliance interview transcript\n"
        f"Customer: {values['person']}\n"
        f"Phone: {values['phone']}\n"
        f"Email: {values['email']}\n"
        f"Credit card: {values['credit_card']}\n"
        f"SSN: {values['ssn']}\n"
        "Purpose: synthetic Phase 2 end-to-end verification data.\n"
    )
    return body, values


async def _verify_tools(
    settings: Settings,
    report: Report,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], str]:
    targets = {target.name: target for target in _targets(settings)}
    headers = _auth_headers(settings)
    body, raw_values = _synthetic_transcript()
    unique = uuid.uuid4().hex[:12]
    filename = f"phase2_verify_{unique}.txt"
    raw_path = settings.data_raw_dir / filename
    raw_bytes = body.encode("utf-8")
    raw_path.write_bytes(raw_bytes)
    report.details["verification_file"] = filename

    ingested = await _call_tool(
        targets["file-ingestion-mcp"],
        headers,
        "read_unprocessed_transcript",
        {"file_path": filename},
    )
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()
    report.details["ingestion"] = {
        "transcript_id": ingested.get("transcript_id"),
        "source_path": ingested.get("source_path"),
        "byte_size": ingested.get("byte_size"),
        "char_count": ingested.get("char_count"),
    }
    report.require(
        "ingestion:sha256",
        ingested.get("transcript_id") == expected_sha and ingested.get("sha256") == expected_sha,
    )
    report.require(
        "ingestion:content-and-size",
        ingested.get("content") == body
        and ingested.get("byte_size") == len(raw_bytes)
        and ingested.get("char_count") == len(body),
    )
    report.require(
        "ingestion:relative-path",
        ingested.get("source_path") == filename,
    )

    redaction = await _call_tool(
        targets["pii-redactor-mcp"],
        headers,
        "detect_and_mask_pii",
        {"text": body},
    )
    entities = redaction.get("entities_found", {})
    metadata = redaction.get("pii_metadata", {})
    findings = metadata.get("findings", [])
    raw_absent = all(
        value not in redaction.get("redacted_text", "") for value in raw_values.values()
    )
    required_entities = {
        "PERSON",
        "PHONE_NUMBER",
        "EMAIL_ADDRESS",
        "CREDIT_CARD",
        "US_SSN",
    }
    report.details["redaction"] = {
        "entities_found": entities,
        "findings": len(findings),
        "redaction_style": redaction.get("redaction_style"),
    }
    report.require(
        "pii:required-entities",
        required_entities.issubset(entities)
        and all(entities[name] >= 1 for name in required_entities),
        entities_found=entities,
    )
    report.require("pii:raw-values-removed", raw_absent)
    report.require(
        "pii:metadata-counts",
        sum(entities.values()) == len(findings) and metadata.get("entities_found") == entities,
    )
    report.require(
        "pii:metadata-no-raw-values",
        all(
            not any(value in str(finding) for value in raw_values.values()) for finding in findings
        ),
    )
    report.require(
        "pii:placeholder-tokens",
        all(
            finding.get("placeholder", "").startswith("<")
            and finding.get("placeholder", "").endswith(">")
            for finding in findings
        ),
    )

    risk_summary = (
        "Synthetic verification transcript contains direct identifiers, a "
        "payment card number, and an SSN. Presidio replaced all identifiers "
        "before persistence. Risk is HIGH."
    )
    write_args = {
        "transcript_id": ingested["transcript_id"],
        "redacted_text": redaction["redacted_text"],
        "risk_summary": risk_summary,
        "pii_metadata": metadata,
        "source_path": ingested["source_path"],
        "source_sha256": ingested["sha256"],
        "risk_level": "HIGH",
        "risk_score": 85.0,
        "risk_category": "PII_EXPOSURE",
    }
    persisted = await _call_tool(
        targets["db-writer-mcp"], headers, "write_audit_results", write_args
    )
    report.require(
        "persistence:first-write",
        persisted.get("status") == "PERSISTED"
        and persisted.get("duplicate") is False
        and persisted.get("risk_level") == "HIGH"
        and persisted.get("redaction_count") == sum(entities.values())
        and persisted.get("pii_findings_stored") == len(findings),
        response=persisted,
    )
    duplicate = await _call_tool(
        targets["db-writer-mcp"], headers, "write_audit_results", write_args
    )
    report.require(
        "persistence:idempotent-replay",
        duplicate.get("duplicate") is True
        and duplicate.get("audit_run_id") == persisted.get("audit_run_id")
        and duplicate.get("transcript_row_id") == persisted.get("transcript_row_id"),
        response=duplicate,
    )
    return ingested, redaction, metadata, persisted, filename


def _verify_database(
    settings: Settings,
    ingested: dict[str, Any],
    redaction: dict[str, Any],
    persisted: dict[str, Any],
    report: Report,
) -> None:
    owner = create_owner_database(settings)
    try:
        with owner.engine.begin() as connection:
            run = connection.execute(
                text(
                    "SELECT id, status, risk_level, risk_score, redaction_count, "
                    "source_path, source_sha256, completed_at IS NOT NULL AS completed "
                    "FROM audit_runs WHERE idempotency_key = :key"
                ),
                {"key": ingested["transcript_id"]},
            ).one_or_none()
            report.require("db:run-row", run is not None)
            assert run is not None
            report.require(
                "db:run-lifecycle",
                run.status == "PERSISTED"
                and run.risk_level == "HIGH"
                and int(run.redaction_count) == sum(redaction["entities_found"].values())
                and run.source_path == ingested["source_path"]
                and run.source_sha256.strip() == ingested["sha256"]
                and bool(run.completed),
                row=dict(run._mapping),
            )
            report.require(
                "db:single-run-per-idempotency-key",
                int(
                    connection.scalar(
                        text("SELECT count(*) FROM audit_runs WHERE idempotency_key = :key"),
                        {"key": ingested["transcript_id"]},
                    )
                    or 0
                )
                == 1,
            )

            transcript = connection.execute(
                text(
                    "SELECT id, redacted_text, redacted_sha256, char_count, language "
                    "FROM transcripts WHERE run_id = :run_id"
                ),
                {"run_id": run.id},
            ).one_or_none()
            report.require("db:transcript-row", transcript is not None)
            assert transcript is not None
            expected_hash = hashlib.sha256(redaction["redacted_text"].encode("utf-8")).hexdigest()
            report.require(
                "db:transcript-integrity",
                transcript.redacted_text == redaction["redacted_text"]
                and transcript.redacted_sha256.strip() == expected_hash
                and int(transcript.char_count) == len(redaction["redacted_text"]),
            )
            report.require(
                "db:transcript-row-id",
                str(transcript.id) == persisted["transcript_row_id"],
            )

            pii_count = int(
                connection.scalar(
                    text("SELECT count(*) FROM pii_findings WHERE run_id = :run_id"),
                    {"run_id": run.id},
                )
                or 0
            )
            risk_count = int(
                connection.scalar(
                    text("SELECT count(*) FROM risk_findings WHERE run_id = :run_id"),
                    {"run_id": run.id},
                )
                or 0
            )
            event_count = int(
                connection.scalar(
                    text("SELECT count(*) FROM audit_events WHERE run_id = :run_id"),
                    {"run_id": run.id},
                )
                or 0
            )
            report.require(
                "db:evidence-rows",
                pii_count == len(redaction["pii_metadata"]["findings"])
                and risk_count >= 1
                and event_count >= 1,
                pii_findings=pii_count,
                risk_findings=risk_count,
                audit_events=event_count,
            )

            raw_values = [
                "Alice Johnson",
                "(415) 555-0132",
                "alice.johnson@example.com",
                "4111 1111 1111 1111",
                "219-09-9999",
            ]
            for value in raw_values:
                params = {"run_id": run.id, "needle": value}
                leaks = [
                    int(
                        connection.scalar(
                            text(
                                "SELECT count(*) FROM transcripts "
                                "WHERE run_id = :run_id AND position(:needle in redacted_text) > 0"
                            ),
                            params,
                        )
                        or 0
                    ),
                    int(
                        connection.scalar(
                            text(
                                "SELECT count(*) FROM pii_findings "
                                "WHERE run_id = :run_id AND position(:needle in placeholder) > 0"
                            ),
                            params,
                        )
                        or 0
                    ),
                    int(
                        connection.scalar(
                            text(
                                "SELECT count(*) FROM risk_findings "
                                "WHERE run_id = :run_id AND position(:needle in summary) > 0"
                            ),
                            params,
                        )
                        or 0
                    ),
                    int(
                        connection.scalar(
                            text(
                                "SELECT count(*) FROM audit_events "
                                "WHERE run_id = :run_id AND position(:needle in payload::text) > 0"
                            ),
                            params,
                        )
                        or 0
                    ),
                ]
                report.require(
                    "db:no-raw-pii",
                    all(count == 0 for count in leaks),
                    leaked_columns=leaks,
                )
    finally:
        owner.dispose()


def _scan_logs(settings: Settings, report: Report) -> None:
    needles = [
        "Alice Johnson",
        "(415) 555-0132",
        "alice.johnson@example.com",
        "4111 1111 1111 1111",
        "219-09-9999",
    ]
    leaks: list[str] = []
    for path in settings.log_dir.glob("*.log"):
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(needle in content for needle in needles):
            leaks.append(path.name)
    report.require("logs:no-raw-pii", not leaks, leaked_files=leaks)


def _cleanup(
    settings: Settings,
    idempotency_key: str | None,
    raw_path: Path | None,
    report: Report,
) -> None:
    owner = create_owner_database(settings)
    try:
        if idempotency_key:
            with owner.engine.begin() as connection:
                run_id = connection.scalar(
                    text("SELECT id FROM audit_runs WHERE idempotency_key = :key"),
                    {"key": idempotency_key},
                )
                if run_id is not None:
                    params = {"run_id": run_id}
                    for statement in (
                        "DELETE FROM audit_events WHERE run_id = :run_id",
                        "DELETE FROM pii_findings WHERE run_id = :run_id",
                        "DELETE FROM risk_findings WHERE run_id = :run_id",
                        "DELETE FROM transcripts WHERE run_id = :run_id",
                        "DELETE FROM audit_runs WHERE id = :run_id",
                    ):
                        connection.execute(text(statement), params)
            report.require("cleanup:database", True)
        else:
            report.require("cleanup:database", True, skipped=True)
    finally:
        owner.dispose()
    if raw_path is not None:
        raw_path.unlink(missing_ok=True)
        report.require("cleanup:raw-file", not raw_path.exists())


async def run(settings: Settings) -> Report:
    report = Report()
    targets = _targets(settings)
    await _check_transport(settings, targets, report)

    filename: str | None = None
    idempotency_key: str | None = None
    raw_path: Path | None = None
    try:
        ingested, redaction, _, persisted, filename = await _verify_tools(settings, report)
        idempotency_key = ingested["transcript_id"]
        raw_path = settings.data_raw_dir / filename
        _verify_database(settings, ingested, redaction, persisted, report)
        _scan_logs(settings, report)
    finally:
        # Recover the key even if a post-write assertion failed, so failed
        # verifications never leave evidence rows behind.
        idempotency_key = idempotency_key or (
            report.details.get("ingestion", {}).get("transcript_id")
        )
        if raw_path is None:
            failed_filename = report.details.get("verification_file")
            if isinstance(failed_filename, str):
                raw_path = settings.data_raw_dir / failed_filename
        _cleanup(settings, idempotency_key, raw_path, report)
    return report


def main() -> int:
    settings = get_settings()
    configure_logging("verify-phase2", settings)
    started_at = datetime.now(UTC)
    started = time.perf_counter()
    report = Report()
    exit_code = 0
    try:
        report = asyncio.run(run(settings))
    except Exception as exc:
        exit_code = 1
        LOGGER.error(
            "verification_failed",
            error_type=type(exc).__name__,
            message=str(exc),
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
        )
        if not report.checks:
            report = Report()
        report.details["error"] = {
            "type": type(exc).__name__,
            "message": str(exc),
        }
    finished_at = datetime.now(UTC)
    payload = {
        "status": "PASS" if exit_code == 0 else "FAIL",
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_seconds": round(time.perf_counter() - started, 2),
        "checks_passed": sum(1 for item in report.checks if item["ok"]),
        "checks_total": len(report.checks),
        "checks": report.checks,
        "details": report.details,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(payload, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(payload, indent=2, default=str))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
