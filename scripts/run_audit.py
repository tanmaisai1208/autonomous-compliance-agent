"""CLI runner for one transcript or a directory of transcripts.

Usage:
    python -m scripts.run_audit data/raw/sample_01_clean.txt
    python -m scripts.run_audit data/raw --auto-approve --output logs/audit.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from agent.analyzer import build_analyzer
from agent.graph import run_audit
from agent.mcp_client import McpToolBridge
from core.config import PROJECT_ROOT, get_settings
from core.logging import configure_logging, get_logger

LOGGER = get_logger(__name__)


async def _operator_approval(payload: dict[str, Any]) -> bool:
    if not sys.stdin.isatty():
        LOGGER.warning("non_interactive_review_denied")
        return False
    print("\nHUMAN REVIEW REQUIRED")
    print(f"  risk level: {payload.get('risk_level')}")
    flags = payload.get("regulatory_flags") or []
    print(f"  flags: {', '.join(str(flag) for flag in flags) or 'none'}")
    print(f"  summary: {payload.get('summary')}")
    answer = (await asyncio.to_thread(input, "Approve persistence? [y/N]: ")).strip().lower()
    return answer in {"y", "yes"}


def _collect(paths: list[str]) -> list[Path]:
    selected: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        path = path.resolve()
        if path.is_dir():
            selected.extend(
                sorted(
                    child
                    for child in path.iterdir()
                    if child.is_file() and child.suffix.lower() in {".txt", ".json"}
                )
            )
        elif path.is_file():
            selected.append(path)
        else:
            raise FileNotFoundError(str(path))
    return selected


async def _main(paths: list[str], *, auto_approve: bool, offline: bool, output: str | None) -> int:
    settings = get_settings()
    configure_logging("run-audit", settings)
    if offline:
        settings = settings.model_copy(update={"agent_llm_mode": "deterministic"})

    selected = _collect(paths)
    if not selected:
        LOGGER.error("no_transcripts_selected", paths=paths)
        return 2

    analyzer = build_analyzer(settings)
    outcomes: list[dict[str, Any]] = []
    async with McpToolBridge(settings, max_retries=1) as bridge:
        for path in selected:
            result = await run_audit(
                str(path),
                settings=settings,
                auto_approve=auto_approve,
                bridge=bridge,
                analyzer=analyzer,
                approval_resolver=None if auto_approve else _operator_approval,
            )
            analysis = result.get("risk_analysis")
            db_status = result.get("db_status") or {}
            outcome = {
                "file": path.name,
                "risk_level": getattr(analysis, "risk_level", None),
                "regulatory_flags": list(getattr(analysis, "regulatory_flags", [])),
                "summary": getattr(analysis, "summary", None),
                "llm_mode": result.get("llm_mode"),
                "db_status": db_status.get("status"),
                "run_id": result.get("run_id"),
                "transcript_id": result.get("transcript_id"),
                "errors": list(result.get("error_log") or []),
            }
            outcomes.append(outcome)
            print(json.dumps(outcome, default=str))

    if output:
        output_path = Path(output)
        if not output_path.is_absolute():
            output_path = PROJECT_ROOT / output_path
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps({"results": outcomes}, indent=2, default=str) + "\n",
            encoding="utf-8",
        )

    failed = [item for item in outcomes if item["db_status"] == "FAILED"]
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit transcript files with the Phase 3 agent.")
    parser.add_argument("paths", nargs="+", help="transcript file(s) or directory(ies)")
    parser.add_argument(
        "--auto-approve",
        action="store_true",
        help="skip the human review gate for HIGH/CRITICAL findings",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="force the deterministic analyzer (no Gemini/network LLM call)",
    )
    parser.add_argument("--output", help="optional JSON path for the audit summary")
    args = parser.parse_args()

    return asyncio.run(
        _main(
            args.paths,
            auto_approve=args.auto_approve,
            offline=args.offline,
            output=args.output,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
