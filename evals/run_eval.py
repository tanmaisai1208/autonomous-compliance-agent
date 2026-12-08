"""Pre-deployment regression and benchmark runner.

Usage:
    python -m evals.run_eval                # full 250 scenarios + 50 recovery trials
    python -m evals.run_eval --quick        # fast stratified subset for CI
    python -m evals.run_eval --no-start     # use an already-running MCP stack
    python evals/run_eval.py --quick        # direct script form also works

The suite is deliberately offline and deterministic:

* the LLM analyzer is forced to ``deterministic`` (no Gemini call);
* policy embeddings are the local CPU model recorded in ``policy_chunks``
  (``fastembed`` locally, deterministic ``hash-v1`` in CI);
* no secret is read from the command line or printed;
* the MCP stack is started only when it is not already running.

Four evidence layers are combined:

1. 250 synthetic scenarios exercise Presidio redaction, prompt construction,
   pgvector retrieval, structured output, and clause grounding.
2. Five committed transcripts run through the real MCP stack and PostgreSQL,
   with a direct raw-PII scan of every persisted row.
3. HITL trials pause a HIGH/CRITICAL graph, discard the checkpointer, reopen a
   fresh Postgres checkpointer, approve the review, and verify persistence.
4. A terminal scorecard with hard pass/fail gates and a JSON report.

Nothing in this module writes raw transcript text or PII values to stdout or
the JSON report. Failure details carry scenario IDs, entity types, and counts
only.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import random
import re
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

# Direct execution (`python evals/run_eval.py`) puts evals/ on sys.path, not
# the repository root. Insert the root before importing project modules.
if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
from agent.analyzer import DeterministicRiskAnalyzer, build_prompt
from agent.checkpoint import checkpointer_for
from agent.graph import resume_audit, run_audit
from agent.mcp_client import McpToolBridge
from agent.state import RiskAnalysis
from core.config import APP_VERSION, PROJECT_ROOT, Settings, get_settings
from core.logging import configure_logging, get_logger
from db.session import create_owner_database, create_reader_database, probe_database
from mcp_servers.pii_redactor.service import PiiRedactorService
from mcp_servers.policy_retriever.service import PolicyRetrieverService
from sqlalchemy import text
from tests.eval_agent import evaluate as evaluate_integration

LOGGER = get_logger(__name__)
SCENARIOS_PATH = PROJECT_ROOT / "evals" / "scenarios.json"
REPORT_PATH = PROJECT_ROOT / "logs" / "predeployment_eval.json"
FIXTURE_DIR = PROJECT_ROOT / "tests" / "fixtures" / "transcripts"
POLICY_CODE_RE = re.compile(r"^(?:FINRA|SEC|GDPR)-[A-Z0-9-]{2,64}$")
RISK_LABELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MCP_START_TIMEOUT_SECONDS = 180.0


@dataclass(frozen=True, slots=True)
class Scenario:
    """One expanded synthetic transcript with its ground truth."""

    scenario_id: str
    template_id: str
    category: str
    text: str
    expected_risk_level: str
    expected_entities: tuple[str, ...]
    expected_pii: tuple[str, ...]
    expected_clause_codes: tuple[str, ...]


@dataclass(slots=True)
class ScenarioResult:
    """Safe, non-PII result row for one scenario."""

    scenario: Scenario
    schema_valid: bool
    risk_level: str | None
    risk_match: bool
    retrieved_codes: list[str] = field(default_factory=list)
    schema_compliance: bool = False
    citation_grounded: bool = False
    precision_at_5: float | None = None
    recall_at_5: float | None = None
    pii_leak_count: int = 0
    missing_entities: list[str] = field(default_factory=list)
    retrieval_error: str | None = None
    analysis_error: str | None = None


@dataclass(slots=True)
class RecoveryTrial:
    """One pause/restart/approve cycle."""

    trial: int
    success: bool
    interrupted: bool
    risk_level: str | None
    persisted: bool
    error_type: str | None = None


class McpStack:
    """Own an optionally started MCP supervisor and always clean it up."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.process: subprocess.Popen[bytes] | None = None
        self.log_handle: IO[bytes] | None = None
        self.started = False

    def ensure(self, *, allow_start: bool) -> None:
        if self._ready():
            print("  MCP stack already ready; reusing the four loopback servers.")
            return
        if not allow_start:
            raise RuntimeError(
                "MCP stack is not ready and --no-start was supplied; start it with "
                "`python -m scripts.run_all_servers` first."
            )
        print("  Starting the four MCP servers (loopback only)...")
        log_path = self.settings.log_dir / "predeployment-eval-mcp.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_handle = log_path.open("ab", buffering=0)
        self.process = subprocess.Popen(
            [sys.executable, "-m", "scripts.run_all_servers"],
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
            env=None,
        )
        self.started = True
        deadline = time.monotonic() + MCP_START_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    "MCP supervisor exited before readiness; see "
                    f"{log_path.relative_to(PROJECT_ROOT)}"
                )
            if self._ready():
                print("  MCP stack ready (4/4 servers).")
                return
            time.sleep(0.5)
        raise TimeoutError(
            f"MCP stack did not become ready within {MCP_START_TIMEOUT_SECONDS:.0f}s"
        )

    def close(self) -> None:
        if self.started:
            print("  Stopping the MCP stack...")
            subprocess.run(
                [sys.executable, "-m", "scripts.stop_all_servers"],
                cwd=PROJECT_ROOT,
                check=False,
                timeout=90,
            )
            if self.process is not None:
                try:
                    self.process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    self.process.terminate()
        if self.log_handle is not None:
            self.log_handle.close()
            self.log_handle = None

    def _ready(self) -> bool:
        ports = (
            self.settings.file_ingestion_mcp_port,
            self.settings.pii_redactor_mcp_port,
            self.settings.db_writer_mcp_port,
            self.settings.policy_retriever_mcp_port,
        )
        with httpx.Client(timeout=3.0, trust_env=False) as client:
            for port in ports:
                try:
                    response = client.get(f"http://{self.settings.mcp_host}:{port}/readyz")
                except httpx.HTTPError:
                    return False
                if response.status_code != 200:
                    return False
                try:
                    if response.json().get("status") != "ready":
                        return False
                except ValueError:
                    return False
        return True


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if hasattr(value, "model_dump"):
        dumped = value.model_dump()
        return dict(dumped) if isinstance(dumped, dict) else {}
    return {}


def _pick(pool: list[str], rng: random.Random) -> str:
    return pool[rng.randrange(len(pool))]


def _values_for_template(
    template: dict[str, Any], pools: dict[str, list[str]], rng: random.Random
) -> dict[str, str]:
    values = {key: _pick(pool, rng) for key, pool in pools.items() if pool}
    product = values.get("product")
    alternative = values.get("product_alt")
    if product is not None and alternative == product:
        options = [item for item in pools.get("product_alt", []) if item != product]
        if options:
            values["product_alt"] = _pick(options, rng)
    return values


def expand_scenarios(spec: dict[str, Any], *, limit: int | None = None) -> list[Scenario]:
    """Expand the compact template spec into deterministic scenarios."""
    seed = int(spec.get("seed", 0))
    pools = {
        str(key): [str(item) for item in value]
        for key, value in dict(spec.get("pools") or {}).items()
    }
    templates = list(spec.get("templates") or [])
    scenarios: list[Scenario] = []
    for template in templates:
        template_id = str(template["id"])
        variants = int(template["variants"])
        lines = [str(line) for line in template["lines"]]
        pii_placeholders = [str(item) for item in template.get("pii_placeholders", [])]
        expected_entities = tuple(str(item) for item in template.get("expected_entities", []))
        expected_clauses = tuple(str(item) for item in template.get("expected_clause_codes", []))
        for index in range(variants):
            rng = random.Random(f"{seed}:{template_id}:{index}")
            values = _values_for_template(template, pools, rng)
            text = "\n".join(lines).format_map(values)
            scenarios.append(
                Scenario(
                    scenario_id=f"{template_id}-{index + 1:03d}",
                    template_id=template_id,
                    category=str(template.get("category", "unknown")),
                    text=text,
                    expected_risk_level=str(template["expected_risk_level"]),
                    expected_entities=expected_entities,
                    expected_pii=tuple(values[key] for key in pii_placeholders),
                    expected_clause_codes=expected_clauses,
                )
            )
    if limit is not None and len(scenarios) > limit:
        scenarios = _stratified_sample(scenarios, limit)
    return scenarios


def _stratified_sample(scenarios: list[Scenario], limit: int) -> list[Scenario]:
    """Keep at least one scenario per template, then fill proportionally."""
    grouped: dict[str, list[Scenario]] = {}
    for scenario in scenarios:
        grouped.setdefault(scenario.template_id, []).append(scenario)
    selected: list[Scenario] = []
    for items in grouped.values():
        selected.append(items[0])
        if len(selected) >= limit:
            return selected
    index = 1
    while len(selected) < limit:
        added = False
        for items in grouped.values():
            if index < len(items):
                selected.append(items[index])
                added = True
                if len(selected) >= limit:
                    break
        if not added:
            break
        index += 1
    return selected


def check_database(settings: Settings) -> tuple[str, str, int, list[str]]:
    """Validate the reader role and policy corpus before any scenario runs."""
    database = create_reader_database(settings)
    try:
        role, schema = probe_database(database.engine)
        with database.engine.connect() as connection:
            count = int(
                connection.execute(
                    text("SELECT count(*) FROM compliance.policy_chunks")
                ).scalar_one()
            )
            models = [
                str(row)
                for row in connection.execute(
                    text(
                        "SELECT DISTINCT embedding_model FROM compliance.policy_chunks "
                        "ORDER BY embedding_model"
                    )
                ).scalars()
            ]
    finally:
        database.dispose()
    if count == 0:
        raise RuntimeError(
            "The policy corpus is empty. Run `alembic upgrade head` and "
            "`python -m scripts.ingest_policies` first."
        )
    return role, schema, count, models


def ensure_transcripts(settings: Settings) -> None:
    """Copy committed fixtures into data/raw when local raw files are absent."""
    settings.data_raw_dir.mkdir(parents=True, exist_ok=True)
    for source in FIXTURE_DIR.glob("*"):
        if not source.is_file():
            continue
        target = settings.data_raw_dir / source.name
        if not target.exists():
            target.write_bytes(source.read_bytes())


def _schema_valid(analysis: RiskAnalysis) -> bool:
    try:
        RiskAnalysis.model_validate(analysis.model_dump())
    except Exception:
        return False
    return True


def _citation_grounded(analysis: RiskAnalysis, retrieved_codes: list[str]) -> bool:
    cited = [
        str(flag).strip().upper()
        for flag in analysis.regulatory_flags
        if POLICY_CODE_RE.fullmatch(str(flag).strip().upper())
    ]
    if set(cited) != set(retrieved_codes):
        return False
    return all(code in analysis.summary for code in retrieved_codes)


def _precision_recall(
    scenario: Scenario, retrieved_codes: list[str]
) -> tuple[float | None, float | None]:
    expected = set(scenario.expected_clause_codes)
    if not expected:
        return None, None
    if not retrieved_codes:
        return 0.0, 0.0
    hits = len(expected.intersection(retrieved_codes))
    return hits / len(retrieved_codes), hits / len(expected)


async def evaluate_scenarios(scenarios: list[Scenario], settings: Settings) -> list[ScenarioResult]:
    """Run Presidio, pgvector retrieval, and structured analysis in-process."""
    print("  Warming the Presidio/spaCy engine (one-time local model load)...")
    redactor = PiiRedactorService(settings)
    redactor.warm_up()
    retriever = PolicyRetrieverService(settings)
    analyzer = DeterministicRiskAnalyzer()
    results: list[ScenarioResult] = []
    try:
        for index, scenario in enumerate(scenarios, start=1):
            result = ScenarioResult(
                scenario=scenario,
                schema_valid=False,
                risk_level=None,
                risk_match=False,
            )
            try:
                response = redactor.detect_and_mask(scenario.text)
                metadata = response.pii_metadata.model_dump()
                metadata_json = json.dumps(metadata, default=str, sort_keys=True)
                prompt = build_prompt(response.redacted_text, metadata, [])
                result.pii_leak_count = sum(
                    1
                    for value in scenario.expected_pii
                    if value in response.redacted_text or value in metadata_json or value in prompt
                )
                result.missing_entities = [
                    entity
                    for entity in scenario.expected_entities
                    if entity not in response.entities_found
                ]
                policies: list[dict[str, Any]] = []
                try:
                    retrieval = retriever.retrieve(response.redacted_text, top_k=5)
                    policies = [match.model_dump() for match in retrieval.results]
                    result.retrieved_codes = [str(match.clause_code) for match in retrieval.results]
                except Exception as exc:
                    result.retrieval_error = type(exc).__name__
                analysis_result = await analyzer.analyze(
                    response.redacted_text, metadata, policies=policies
                )
                analysis = analysis_result.analysis
                result.schema_valid = _schema_valid(analysis)
                result.risk_level = analysis.risk_level
                result.risk_match = analysis.risk_level == scenario.expected_risk_level
                result.citation_grounded = _citation_grounded(analysis, result.retrieved_codes)
                (
                    result.precision_at_5,
                    result.recall_at_5,
                ) = _precision_recall(scenario, result.retrieved_codes)
            except Exception as exc:
                result.analysis_error = type(exc).__name__
            results.append(result)
            if index % 25 == 0 or index == len(scenarios):
                print(".", end="", flush=True)
        print(" done")
    finally:
        retriever.close()
    return results


def _macro_f1(expected: list[str], actual: list[str | None]) -> tuple[float, dict[str, Any]]:
    per_class: dict[str, dict[str, float]] = {}
    for label in RISK_LABELS:
        true_positive = sum(
            1 for exp, act in zip(expected, actual, strict=False) if exp == label and act == label
        )
        false_positive = sum(
            1 for exp, act in zip(expected, actual, strict=False) if exp != label and act == label
        )
        false_negative = sum(
            1 for exp, act in zip(expected, actual, strict=False) if exp == label and act != label
        )
        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0.0
        )
        recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative
            else 0.0
        )
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[label] = {
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "support": float(sum(1 for exp in expected if exp == label)),
        }
    macro = sum(item["f1"] for item in per_class.values()) / len(RISK_LABELS)
    return round(macro, 6), per_class


def _cleanup_run(
    settings: Settings,
    transcript_id: str | None,
    run_id: str | None,
    thread_id: str,
) -> None:
    """Delete one eval audit and its checkpoints using the owner teardown role."""
    database = create_owner_database(settings)
    try:
        with database.engine.begin() as connection:
            run_uuid: uuid.UUID | None = None
            if run_id:
                try:
                    run_uuid = uuid.UUID(str(run_id))
                except (ValueError, TypeError):
                    run_uuid = None
            if run_uuid is None and transcript_id:
                candidate = connection.execute(
                    text("SELECT id FROM compliance.audit_runs WHERE idempotency_key = :key"),
                    {"key": transcript_id},
                ).scalar_one_or_none()
                if candidate is not None:
                    run_uuid = uuid.UUID(str(candidate))
            if run_uuid is not None:
                params = {"run_id": run_uuid}
                for statement in (
                    "DELETE FROM compliance.audit_events WHERE run_id = :run_id",
                    "DELETE FROM compliance.pii_findings WHERE run_id = :run_id",
                    "DELETE FROM compliance.risk_findings WHERE run_id = :run_id",
                    "DELETE FROM compliance.transcripts WHERE run_id = :run_id",
                    "DELETE FROM compliance.audit_runs WHERE id = :run_id",
                ):
                    connection.execute(text(statement), params)
            for table in (
                "checkpoint_writes",
                "checkpoint_blobs",
                "checkpoints",
            ):
                connection.execute(
                    text(f"DELETE FROM compliance.{table} WHERE thread_id = :thread_id"),
                    {"thread_id": thread_id},
                )
    finally:
        database.dispose()


async def run_recovery_trials(settings: Settings, trials: int) -> tuple[list[RecoveryTrial], float]:
    """Pause, drop the checkpointer, reopen Postgres, approve, and persist."""
    source = FIXTURE_DIR / "sample_03_high_risk.txt"
    if not source.exists():
        source = settings.data_raw_dir / "sample_03_high_risk.txt"
    base_text = source.read_text(encoding="utf-8")
    results: list[RecoveryTrial] = []
    analyzer = DeterministicRiskAnalyzer()
    async with McpToolBridge(settings, max_retries=1) as bridge:
        for trial in range(1, trials + 1):
            marker = uuid.uuid4().hex[:12]
            path = settings.data_raw_dir / f"eval_hitl_{marker}.txt"
            thread_id = f"eval-hitl-{marker}"
            path.write_text(f"{base_text}\nTrial reference: {marker}\n", encoding="utf-8")
            interrupted = False
            persisted = False
            risk_level: str | None = None
            error_type: str | None = None
            transcript_id: str | None = None
            run_id: str | None = None
            try:
                async with checkpointer_for(settings) as saver:
                    paused = await run_audit(
                        str(path),
                        settings=settings,
                        auto_approve=False,
                        thread_id=thread_id,
                        bridge=bridge,
                        analyzer=analyzer,
                        checkpointer=saver,
                        stop_at_review=True,
                    )
                interrupted = bool(paused.get("__interrupt__"))
                transcript_id = (
                    str(paused.get("transcript_id")) if paused.get("transcript_id") else None
                )
                analysis = paused.get("risk_analysis")
                risk_level = str(analysis.risk_level) if analysis is not None else None
                # A fresh context opens a new Postgres connection/pool: this is
                # the same code path a restarted API/worker uses after a crash.
                async with checkpointer_for(settings) as saver:
                    resumed = await resume_audit(
                        thread_id,
                        approved=True,
                        settings=settings,
                        bridge=bridge,
                        analyzer=analyzer,
                        checkpointer=saver,
                    )
                status = _as_dict(resumed.get("db_status"))
                persisted = str(status.get("status")) == "PERSISTED"
                if resumed.get("run_id"):
                    run_id = str(resumed.get("run_id"))
                if resumed.get("transcript_id"):
                    transcript_id = str(resumed.get("transcript_id"))
            except Exception as exc:
                error_type = type(exc).__name__
            finally:
                try:
                    await asyncio.to_thread(
                        _cleanup_run, settings, transcript_id, run_id, thread_id
                    )
                except Exception as exc:
                    LOGGER.warning(
                        "eval_recovery_cleanup_failed",
                        trial=trial,
                        error_type=type(exc).__name__,
                    )
                path.unlink(missing_ok=True)
            success = (
                interrupted
                and risk_level in {"HIGH", "CRITICAL"}
                and persisted
                and error_type is None
            )
            results.append(
                RecoveryTrial(
                    trial=trial,
                    success=success,
                    interrupted=interrupted,
                    risk_level=risk_level,
                    persisted=persisted,
                    error_type=error_type,
                )
            )
            print("." if success else "F", end="", flush=True)
    print(" done")
    rate = sum(1 for item in results if item.success) / len(results) if results else 0.0
    return results, rate


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _status(passed: bool) -> str:
    return "PASS" if passed else "FAIL"


def _row(label: str, result: str, gate: str, passed: bool) -> str:
    return f"  {label:<38}{result:>9}   {gate:<12} {_status(passed):>5}"


def print_scorecard(
    metrics: dict[str, float],
    gates: dict[str, bool],
    *,
    scenario_count: int,
    recovery_trials: int,
    embedding_models: list[str],
    runtime_seconds: float,
    role: str,
    schema: str,
    status: str,
) -> None:
    line = "=" * 78
    print()
    print(line)
    print("  PRE-DEPLOYMENT EVALUATION SCORECARD")
    print("  Autonomous Data Compliance & Auditing Agent")
    print(line)
    print("  Metric                                  Result   Gate          Status")
    print("  " + "-" * 74)
    print(
        _row(
            "Risk-Detection F1 (macro)",
            _pct(metrics["risk_f1"]),
            ">= 85.0%",
            gates["risk_f1"],
        )
    )
    print(
        _row(
            "Policy Retrieval Precision@5",
            _pct(metrics["policy_precision_at_5"]),
            ">= 80.0%",
            gates["policy_precision_at_5"],
        )
    )
    recovery_gate = ">= 98.0%" if recovery_trials >= 50 else ">= 90.0%"
    print(
        _row(
            "Durable Job-Recovery Rate",
            _pct(metrics["durable_recovery_rate"]),
            recovery_gate,
            gates["durable_recovery_rate"],
        )
    )
    print(
        _row(
            "PII Leakage Rate",
            _pct(metrics["pii_leakage_rate"]),
            "= 0.0%",
            gates["pii_leakage_rate"],
        )
    )
    print(
        _row(
            "Schema Compliance Rate",
            _pct(metrics["schema_compliance_rate"]),
            "= 100.0%",
            gates["schema_compliance_rate"],
        )
    )
    print(
        _row(
            "Citation Grounding Rate",
            _pct(metrics["citation_grounding_rate"]),
            "= 100.0%",
            gates["citation_grounding_rate"],
        )
    )
    print(
        _row(
            "End-to-End Success Rate",
            _pct(metrics["end_to_end_success_rate"]),
            "= 100.0%",
            gates["end_to_end_success_rate"],
        )
    )
    print("  " + "-" * 74)
    print(
        "  Supporting: PII detection recall "
        f"{_pct(metrics['pii_detection_recall'])} | "
        f"policy recall@5 {_pct(metrics['policy_recall_at_5'])} | "
        f"risk accuracy {_pct(metrics['risk_accuracy'])}"
    )
    print(
        f"  Scenarios: {scenario_count} | Recovery trials: {recovery_trials} | "
        f"Embedding: {', '.join(embedding_models) or 'n/a'}"
    )
    print(
        f"  Reader role: {role} / {schema} | LLM: deterministic_offline | "
        f"Runtime: {runtime_seconds:.1f}s"
    )
    print(f"  STATUS: {status}")
    print(line)


def _gate_summary(
    metrics: dict[str, float],
    *,
    recovery_trials: int,
    retrieval_errors: int,
) -> dict[str, bool]:
    recovery_floor = 0.98 if recovery_trials >= 50 else 0.90
    return {
        "risk_f1": metrics["risk_f1"] >= 0.85,
        "policy_precision_at_5": metrics["policy_precision_at_5"] >= 0.80,
        "durable_recovery_rate": metrics["durable_recovery_rate"] >= recovery_floor,
        "pii_leakage_rate": metrics["pii_leakage_rate"] == 0.0,
        "schema_compliance_rate": metrics["schema_compliance_rate"] == 1.0,
        "citation_grounding_rate": metrics["citation_grounding_rate"] == 1.0,
        "end_to_end_success_rate": metrics["end_to_end_success_rate"] == 1.0,
        "retrieval_errors": retrieval_errors == 0,
    }


async def _run(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    base_settings = get_settings()
    settings = base_settings.model_copy(
        update={
            "agent_llm_mode": "deterministic",
            "log_level": "INFO" if args.verbose else "WARNING",
        }
    )
    configure_logging("predeployment-eval", settings, force=True)

    spec = json.loads(await asyncio.to_thread(Path(args.scenarios).read_text, encoding="utf-8"))
    limit = 50 if args.quick else None
    scenarios = expand_scenarios(spec, limit=limit)
    recovery_trials = args.recovery_trials or (5 if args.quick else 50)

    print("Pre-deployment evaluation - Autonomous Compliance Agent")
    print(f"Version: {APP_VERSION} | source: {Path(args.scenarios).name}")
    role, schema, chunk_count, embedding_models = check_database(settings)
    print(
        f"Database: {role} / {schema} | policy chunks: {chunk_count} | "
        f"embedding: {', '.join(embedding_models)}"
    )
    print(
        f"LLM: deterministic_offline | scenarios: {len(scenarios)} | "
        f"recovery trials: {recovery_trials}"
    )
    ensure_transcripts(settings)

    stack = McpStack(settings)
    try:
        stack.ensure(allow_start=not args.no_start)
        print(f"[1/4] Running {len(scenarios)} synthetic redaction/RAG/analysis scenarios...")
        results = await evaluate_scenarios(scenarios, settings)

        print("[2/4] Running 5 full end-to-end audits through MCP + PostgreSQL...")
        integration = await evaluate_integration(settings)
        print(
            "      integration: "
            f"{integration.get('status')} | PII leaks: "
            f"{integration.get('pii_leakage_rate')} | schema: "
            f"{integration.get('schema_compliance_rate')}"
        )

        print(f"[3/4] Running {recovery_trials} HITL checkpoint-recovery trials...")
        recovery, recovery_rate = await run_recovery_trials(settings, recovery_trials)

        print("[4/4] Computing scorecard...")
    finally:
        stack.close()

    total = len(results)
    inprocess_leaks = sum(1 for item in results if item.pii_leak_count > 0)
    schema_valid = sum(1 for item in results if item.schema_valid)
    grounded = sum(1 for item in results if item.retrieval_error is None and item.citation_grounded)
    retrieved_scenarios = sum(1 for item in results if item.retrieval_error is None)
    policy_rows = [item for item in results if item.scenario.expected_clause_codes]
    precision_values = [
        item.precision_at_5 if item.precision_at_5 is not None else 0.0 for item in policy_rows
    ]
    recall_values = [
        item.recall_at_5 if item.recall_at_5 is not None else 0.0 for item in policy_rows
    ]
    expected_entities = sum(len(item.scenario.expected_entities) for item in results)
    detected_entities = expected_entities - sum(len(item.missing_entities) for item in results)
    expected_risks = [item.scenario.expected_risk_level for item in results]
    actual_risks = [item.risk_level for item in results]
    risk_f1, per_class = _macro_f1(expected_risks, actual_risks)
    risk_accuracy = sum(1 for item in results if item.risk_match) / total if total else 0.0
    integration_leaks = float(integration.get("pii_leakage_rate") or 0.0)
    pii_leakage_rate = max(
        inprocess_leaks / total if total else 1.0,
        integration_leaks,
    )
    retrieval_errors = sum(1 for item in results if item.retrieval_error is not None)

    metrics = {
        "risk_f1": risk_f1,
        "risk_accuracy": risk_accuracy,
        "policy_precision_at_5": (
            sum(precision_values) / len(precision_values) if precision_values else 0.0
        ),
        "policy_recall_at_5": (sum(recall_values) / len(recall_values) if recall_values else 0.0),
        "durable_recovery_rate": recovery_rate,
        "pii_leakage_rate": pii_leakage_rate,
        "schema_compliance_rate": schema_valid / total if total else 0.0,
        "citation_grounding_rate": grounded / retrieved_scenarios if retrieved_scenarios else 0.0,
        "end_to_end_success_rate": float(integration.get("end_to_end_success_rate") or 0.0),
        "pii_detection_recall": detected_entities / expected_entities if expected_entities else 1.0,
        "integration_db_pii_leaks": integration_leaks,
    }
    gates = _gate_summary(
        metrics,
        recovery_trials=recovery_trials,
        retrieval_errors=retrieval_errors,
    )
    status = "PASS" if all(gates.values()) else "FAIL"
    runtime_seconds = time.perf_counter() - started
    print_scorecard(
        metrics,
        gates,
        scenario_count=total,
        recovery_trials=recovery_trials,
        embedding_models=embedding_models,
        runtime_seconds=runtime_seconds,
        role=role,
        schema=schema,
        status=status,
    )

    failures = [
        {
            "scenario_id": item.scenario.scenario_id,
            "template": item.scenario.template_id,
            "expected_risk": item.scenario.expected_risk_level,
            "actual_risk": item.risk_level,
            "risk_match": item.risk_match,
            "pii_leak_count": item.pii_leak_count,
            "missing_entities": item.missing_entities,
            "retrieval_error": item.retrieval_error,
            "analysis_error": item.analysis_error,
            "citation_grounded": item.citation_grounded,
        }
        for item in results
        if not item.risk_match
        or item.pii_leak_count
        or item.missing_entities
        or item.retrieval_error
        or item.analysis_error
        or not item.citation_grounded
    ][:50]
    report = {
        "status": status,
        "generated_at": datetime.now(UTC).isoformat(),
        "runtime_seconds": round(runtime_seconds, 2),
        "scenario_count": total,
        "recovery_trials": recovery_trials,
        "metrics": {key: round(value, 6) for key, value in metrics.items()},
        "gates": gates,
        "confusion": per_class,
        "integration": {
            "status": integration.get("status"),
            "pii_leakage_rate": integration.get("pii_leakage_rate"),
            "schema_compliance_rate": integration.get("schema_compliance_rate"),
            "end_to_end_success_rate": integration.get("end_to_end_success_rate"),
            "database_pii_leaks": integration.get("database_pii_leaks"),
            "cases": integration.get("cases", []),
        },
        "recovery": {
            "successes": sum(1 for item in recovery if item.success),
            "trials": [
                {
                    "trial": item.trial,
                    "success": item.success,
                    "interrupted": item.interrupted,
                    "risk_level": item.risk_level,
                    "persisted": item.persisted,
                    "error_type": item.error_type,
                }
                for item in recovery
            ],
        },
        "failures": failures,
        "environment": {
            "app_version": APP_VERSION,
            "agent_llm_mode": "deterministic",
            "embedding_models": embedding_models,
            "db_host": settings.db_host,
            "db_port": settings.db_port,
            "db_name": settings.db_name,
            "db_schema": settings.db_schema,
            "reader_role": role,
            "mcp_ports": [
                settings.file_ingestion_mcp_port,
                settings.pii_redactor_mcp_port,
                settings.db_writer_mcp_port,
                settings.policy_retriever_mcp_port,
            ],
        },
    }
    report_path = Path(args.report)
    if not report_path.is_absolute():
        report_path = PROJECT_ROOT / report_path
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"Report: {report_path}")
    return 0 if status == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline pre-deployment regression and benchmark runner."
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="use a 50-scenario stratified sample and 5 recovery trials",
    )
    parser.add_argument(
        "--no-start",
        action="store_true",
        help="do not start the MCP stack; require it to be running",
    )
    parser.add_argument(
        "--scenarios",
        default=str(SCENARIOS_PATH),
        help="path to the scenario spec (default: evals/scenarios.json)",
    )
    parser.add_argument(
        "--report",
        default=str(REPORT_PATH),
        help="path for the JSON report",
    )
    parser.add_argument(
        "--recovery-trials",
        type=int,
        default=None,
        help="override the number of HITL recovery trials",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="keep structured INFO logs on stdout",
    )
    args = parser.parse_args()
    if args.recovery_trials is not None and args.recovery_trials < 1:
        parser.error("--recovery-trials must be at least 1")
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except Exception as exc:
        print(f"Evaluation setup failed: {type(exc).__name__}")
        logging.getLogger(__name__).debug("evaluation_setup_error", exc_info=exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
