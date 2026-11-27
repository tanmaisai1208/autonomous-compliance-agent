"""Read-only audit inspector using the ``compliance_reader`` PostgreSQL role.

Usage:
    python -m scripts.inspect_audits --limit 10
    python -m scripts.inspect_audits --limit 5 --detail
    python -m scripts.inspect_audits --json

This exercises the third database role: the DB Writer uses ``compliance_user``,
Alembic uses ``compliance_owner``, and this CLI can only SELECT via
``compliance_reader`` (which also has read-only transactions enforced).
"""

from __future__ import annotations

import argparse
import json
import textwrap
from typing import Any

from core.config import get_settings
from core.logging import configure_logging, get_logger
from db.session import create_reader_database, probe_database
from sqlalchemy import text

LOGGER = get_logger(__name__)
_HEADERS = ("CREATED", "RUN", "STATUS", "RISK", "SCORE", "PII", "FLAGS", "SOURCE")


def _short(value: object, width: int) -> str:
    text_value = str(value) if value is not None else "-"
    return text_value if len(text_value) <= width else text_value[: width - 3] + "..."


def _fetch_runs(connection: Any, limit: int) -> list[dict[str, Any]]:
    result = connection.execute(
        text(
            "SELECT id, idempotency_key, source_path, status, risk_level, "
            "risk_score, redaction_count, created_at, completed_at "
            "FROM compliance.audit_runs ORDER BY created_at DESC LIMIT :limit"
        ),
        {"limit": limit},
    )
    return [dict(row) for row in result.mappings().all()]


def _fetch_detail(connection: Any, run_id: Any) -> dict[str, Any]:
    transcript = (
        connection.execute(
            text(
                "SELECT redacted_text, redacted_sha256, char_count, language "
                "FROM compliance.transcripts WHERE run_id = :run_id"
            ),
            {"run_id": run_id},
        )
        .mappings()
        .first()
    )
    pii_counts = (
        connection.execute(
            text(
                "SELECT entity_type, count(*) AS n FROM compliance.pii_findings "
                "WHERE run_id = :run_id GROUP BY entity_type "
                "ORDER BY n DESC, entity_type"
            ),
            {"run_id": run_id},
        )
        .mappings()
        .all()
    )
    risks = (
        connection.execute(
            text(
                "SELECT category, severity, summary, regulation_refs "
                "FROM compliance.risk_findings WHERE run_id = :run_id "
                "ORDER BY created_at DESC"
            ),
            {"run_id": run_id},
        )
        .mappings()
        .all()
    )
    event_count = int(
        connection.scalar(
            text("SELECT count(*) FROM compliance.audit_events WHERE run_id = :run_id"),
            {"run_id": run_id},
        )
        or 0
    )
    return {
        "transcript": dict(transcript) if transcript is not None else None,
        "pii_counts": [dict(row) for row in pii_counts],
        "risks": [dict(row) for row in risks],
        "audit_events": event_count,
    }


def _flags(detail: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for risk in detail["risks"]:
        refs = risk.get("regulation_refs") or []
        values.extend(str(ref) for ref in refs)
    return values


def _table(rows: list[dict[str, str]]) -> str:
    widths = [max([len(header)] + [len(row[header]) for row in rows]) for header in _HEADERS]
    header_line = "  ".join(
        header.ljust(width) for header, width in zip(_HEADERS, widths, strict=False)
    )
    separator = "  ".join("-" * width for width in widths)
    body = [
        "  ".join(row[header].ljust(width) for header, width in zip(_HEADERS, widths, strict=False))
        for row in rows
    ]
    return "\n".join([header_line, separator, *body])


def _print_detail(run: dict[str, Any], detail: dict[str, Any]) -> None:
    transcript = detail["transcript"] or {}
    print(f"\n--- Run {_short(run['idempotency_key'], 24)} ---")
    print(
        f"  transcript sha256 : {transcript.get('redacted_sha256', '-')} "
        f"({transcript.get('char_count', 0)} chars, "
        f"{transcript.get('language', '-')})"
    )
    counts = ", ".join(f"{row['entity_type']}={row['n']}" for row in detail["pii_counts"])
    print(f"  PII counts        : {counts or 'none'}")
    for risk in detail["risks"]:
        print(f"  risk              : {risk['severity']} [{risk['category']}]")
        print(
            textwrap.fill(
                str(risk["summary"]),
                width=96,
                initial_indent="      ",
                subsequent_indent="      ",
            )
        )
        refs = risk.get("regulation_refs") or []
        print(f"  flags             : {', '.join(str(ref) for ref in refs) or 'none'}")
    print(f"  audit events      : {detail['audit_events']}")
    redacted = transcript.get("redacted_text")
    if redacted:
        print("  redacted text     :")
        print(
            textwrap.fill(
                str(redacted).replace("\n", " "),
                width=96,
                initial_indent="      ",
                subsequent_indent="      ",
            )
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect recent compliance audit runs (read-only)."
    )
    parser.add_argument("--limit", type=int, default=10, help="maximum runs to show")
    parser.add_argument("--detail", action="store_true", help="show full run detail")
    parser.add_argument("--json", action="store_true", help="emit structured JSON")
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 100:
        parser.error("--limit must be between 1 and 100")

    settings = get_settings()
    # JSON mode must emit parseable JSON only; skip the startup log line.
    if not args.json:
        configure_logging("inspect-audits", settings)
    database = create_reader_database(settings)
    try:
        role, schema = probe_database(database.engine)
        if not args.json:
            print(f"Connected as {role} (schema={schema}, read-only)\n")
        with database.engine.connect() as connection:
            runs = _fetch_runs(connection, args.limit)
            if not runs:
                print("No audit runs found.")
                return 0

            if args.json:
                payload: list[dict[str, Any]] = []
                for run in runs:
                    item = dict(run)
                    item["detail"] = _fetch_detail(connection, run["id"])
                    payload.append(item)
                print(json.dumps(payload, indent=2, default=str))
                return 0

            table_rows: list[dict[str, str]] = []
            details: list[dict[str, Any]] = []
            for run in runs:
                detail = _fetch_detail(connection, run["id"])
                details.append(detail)
                created = run["created_at"]
                table_rows.append(
                    {
                        "CREATED": (created.strftime("%Y-%m-%d %H:%M") if created else "-"),
                        "RUN": _short(str(run["id"])[:8], 8),
                        "STATUS": str(run["status"]),
                        "RISK": str(run["risk_level"] or "-"),
                        "SCORE": str(run["risk_score"] if run["risk_score"] is not None else "-"),
                        "PII": str(run["redaction_count"]),
                        "FLAGS": _short(", ".join(_flags(detail)) or "-", 30),
                        "SOURCE": _short(run["source_path"], 36),
                    }
                )
            print(_table(table_rows))
            if args.detail:
                for run, detail in zip(runs, details, strict=False):
                    _print_detail(run, detail)
    finally:
        database.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
