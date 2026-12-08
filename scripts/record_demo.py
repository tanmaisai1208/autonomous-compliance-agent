"""Generate the README demo video from a real local workflow run.

The recorder:

1. reuses or starts the four MCP servers and starts the FastAPI service with
   ``AGENT_LLM_MODE=deterministic``;
2. enqueues ``demo/fixtures/demo_call.txt``, waits for the HITL gate, kills and
   restarts the API, approves the paused job, and verifies the reader-role rows;
3. runs ``python -m evals.run_eval --quick --no-start`` and captures the real
   scorecard;
4. renders those live outputs as a 1280x720 terminal-style MP4 plus a 960px GIF.

No bearer token, database password, or raw PII value is ever printed. The
fixture is synthetic and the redacted transcript is checked before rendering.

Usage:
    python -m scripts.record_demo
    python -m scripts.record_demo --no-eval      # skip the scorecard step
    python -m scripts.record_demo --keep-data    # keep the demo audit rows
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

import httpx
from core.config import PROJECT_ROOT, Settings, get_settings
from db.session import create_owner_database, create_reader_database, probe_database
from evals.run_eval import McpStack
from PIL import Image, ImageDraw, ImageFont
from sqlalchemy import text

try:
    from imageio_ffmpeg import get_ffmpeg_exe  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - developer-only dependency
    get_ffmpeg_exe = None

DEMO_SOURCE = PROJECT_ROOT / "demo" / "fixtures" / "demo_call.txt"
DEMO_RAW_PATH = PROJECT_ROOT / "data" / "raw" / "demo_call.txt"
DEMO_REPORT = PROJECT_ROOT / "logs" / "demo_eval.json"
MP4_PATH = PROJECT_ROOT / "demo" / "compliance_agent_demo.mp4"
GIF_PATH = PROJECT_ROOT / "demo" / "demo.gif"
POLICY_CODE_RE = re.compile(r"^(?:FINRA|SEC|GDPR)-[A-Z0-9-]{2,64}$")
PLACEHOLDER_RE = re.compile(r"<([A-Z][A-Z0-9_]*)_\d+>")
SENTINELS = ("Morgan Ellis", "(415) 555-0132")


# ---------------------------------------------------------------------------
# Terminal scene model
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TerminalLine:
    text: str
    kind: str = "out"


@dataclass(slots=True)
class Scene:
    lines: list[TerminalLine] = field(default_factory=list)
    duration: float = 5.0


@dataclass(frozen=True, slots=True)
class JobSnapshot:
    job_id: str
    thread_id: str
    status: str
    risk_level: str | None
    flags: tuple[str, ...]
    redacted_text: str
    run_id: str | None


# ---------------------------------------------------------------------------
# Local process lifecycle
# ---------------------------------------------------------------------------


class ApiServer:
    """Own one API child process and stop only what this recorder started."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.process: subprocess.Popen[bytes] | None = None
        self.log_handle: IO[bytes] | None = None
        self.pid_file = PROJECT_ROOT / "logs" / "api.pid.json"

    def ensure_stopped(self) -> None:
        if _api_ready(self.settings):
            raise RuntimeError(
                "The API is already running. Run `python -m scripts.stop_all_servers` "
                "before recording, so the crash/restart scene is deterministic."
            )
        if _port_open(self.settings.api_host, self.settings.api_port):
            raise RuntimeError(f"Port {self.settings.api_port} is occupied by a non-ready process.")

    def start(self) -> float:
        started = time.perf_counter()
        log_path = self.settings.log_dir / "demo-api.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_handle = log_path.open("ab", buffering=0)
        env = os.environ.copy()
        env["AGENT_LLM_MODE"] = "deterministic"
        env["PYTHONIOENCODING"] = "utf-8"
        self.process = subprocess.Popen(
            [sys.executable, "-m", "scripts.run_api"],
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
            env=env,
        )
        deadline = time.monotonic() + 150.0
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("The API exited before readiness; see logs/demo-api.log.")
            if _api_ready(self.settings):
                return time.perf_counter() - started
            time.sleep(0.4)
        raise TimeoutError("The API did not become ready within 150 seconds.")

    def stop(self, *, graceful: bool) -> float:
        started = time.perf_counter()
        if self.process is not None and self.process.poll() is None:
            if graceful:
                self.process.terminate()
            else:
                self.process.kill()
            try:
                self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        if self.log_handle is not None:
            self.log_handle.close()
            self.log_handle = None
        if self.process is not None:
            self._remove_pid_file(self.process.pid)
        self.process = None
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if not _port_open(self.settings.api_host, self.settings.api_port):
                return time.perf_counter() - started
            time.sleep(0.2)
        return time.perf_counter() - started

    def _remove_pid_file(self, pid: int) -> None:
        try:
            payload = json.loads(self.pid_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if int(payload.get("pid") or 0) == pid:
            self.pid_file.unlink(missing_ok=True)


def _port_open(host: str, port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.4)
        try:
            sock.connect((host, port))
        except OSError:
            return False
    return True


def _api_ready(settings: Settings) -> bool:
    try:
        with httpx.Client(timeout=2.0, trust_env=False) as client:
            response = client.get(_api_url(settings, "/readyz"))
    except httpx.HTTPError:
        return False
    if response.status_code != 200:
        return False
    try:
        payload = response.json()
    except ValueError:
        return False
    return isinstance(payload, dict) and payload.get("status") == "ready"


def _api_url(settings: Settings, path: str) -> str:
    return f"http://{settings.api_host}:{settings.api_port}{path}"


# ---------------------------------------------------------------------------
# Live workflow collection
# ---------------------------------------------------------------------------


def _headers(settings: Settings) -> dict[str, str]:
    return {"Authorization": f"Bearer {settings.mcp_shared_secret.get_secret_value()}"}


def _client() -> httpx.Client:
    return httpx.Client(timeout=60.0, trust_env=False)


def _get_job(client: httpx.Client, settings: Settings, job_id: str) -> JobSnapshot:
    response = client.get(
        _api_url(settings, f"/api/v1/audits/{job_id}"), headers=_headers(settings)
    )
    response.raise_for_status()
    payload = response.json()
    return JobSnapshot(
        job_id=str(payload["job_id"]),
        thread_id=str(payload["thread_id"]),
        status=str(payload["status"]),
        risk_level=payload.get("risk_level"),
        flags=tuple(str(flag) for flag in payload.get("regulatory_flags") or []),
        redacted_text=str(payload.get("redacted_text") or ""),
        run_id=payload.get("run_id"),
    )


def _wait_for_job(
    client: httpx.Client,
    settings: Settings,
    job_id: str,
    desired: set[str],
    *,
    timeout: float = 180.0,
) -> JobSnapshot:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snapshot = _get_job(client, settings, job_id)
        if snapshot.status in desired:
            return snapshot
        if snapshot.status in {"FAILED", "REJECTED"}:
            raise RuntimeError(f"Demo job reached terminal status {snapshot.status}.")
        time.sleep(0.5)
    raise TimeoutError(f"Demo job did not reach {sorted(desired)} in {timeout:.0f}s.")


def _clause_titles(settings: Settings) -> dict[str, str]:
    database = create_reader_database(settings)
    try:
        with database.engine.connect() as connection:
            rows = connection.execute(
                text("SELECT clause_code, title FROM compliance.policy_chunks")
            ).all()
    finally:
        database.dispose()
    return {str(row[0]): str(row[1]) for row in rows}


def _checkpoint_rows(settings: Settings, thread_id: str) -> int:
    database = create_reader_database(settings)
    try:
        with database.engine.connect() as connection:
            return int(
                connection.execute(
                    text(
                        "SELECT count(*) FROM compliance.checkpoints WHERE thread_id = :thread_id"
                    ),
                    {"thread_id": thread_id},
                ).scalar_one()
            )
    finally:
        database.dispose()


def _pii_counts(redacted_text: str) -> Counter[str]:
    return Counter(match.group(1) for match in PLACEHOLDER_RE.finditer(redacted_text))


def _assert_no_sentinels(text: str, label: str) -> None:
    for sentinel in SENTINELS:
        if sentinel in text:
            raise RuntimeError(f"Raw PII escaped into the rendered {label}.")


def _clip(value: str, width: int) -> str:
    value = " ".join(value.split())
    return value if len(value) <= width else value[: width - 1].rstrip() + "…"


def _redacted_excerpt(redacted_text: str) -> list[str]:
    lines = [line.strip() for line in redacted_text.splitlines() if line.strip()]
    if not lines:
        return ["(redacted transcript unavailable)"]
    excerpt = lines[:4]
    return [_clip(line, 86) for line in excerpt]


def _scan_persisted_pii(settings: Settings, run_id: str, job_id: str) -> int:
    """Return the number of persisted text rows that contain a fixture sentinel."""
    run_uuid = uuid.UUID(run_id)
    database = create_reader_database(settings)
    hits = 0
    try:
        with database.engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT coalesce(redacted_text, '') FROM compliance.transcripts "
                    "WHERE run_id = :run_id"
                ),
                {"run_id": run_uuid},
            ).scalars()
            hits += sum(1 for value in rows if any(item in str(value) for item in SENTINELS))
            rows = connection.execute(
                text(
                    "SELECT coalesce(summary, '') || ' ' || "
                    "coalesce(evidence_excerpt, '') || ' ' || "
                    "coalesce(regulation_refs::text, '') "
                    "FROM compliance.risk_findings WHERE run_id = :run_id"
                ),
                {"run_id": run_uuid},
            ).scalars()
            hits += sum(1 for value in rows if any(item in str(value) for item in SENTINELS))
            rows = connection.execute(
                text(
                    "SELECT coalesce(payload::text, '') FROM compliance.audit_events "
                    "WHERE run_id = :run_id"
                ),
                {"run_id": run_uuid},
            ).scalars()
            hits += sum(1 for value in rows if any(item in str(value) for item in SENTINELS))
            rows = connection.execute(
                text(
                    "SELECT coalesce(reviewer_note, '') || ' ' || "
                    "coalesce(error_message, '') FROM compliance.audit_jobs "
                    "WHERE job_id = :job_id"
                ),
                {"job_id": uuid.UUID(job_id)},
            ).scalars()
            hits += sum(1 for value in rows if any(item in str(value) for item in SENTINELS))
    finally:
        database.dispose()
    return hits


def _run_counts(settings: Settings, run_id: str) -> dict[str, int]:
    run_uuid = uuid.UUID(run_id)
    database = create_reader_database(settings)
    keyed_by_run = (
        "transcripts",
        "pii_findings",
        "risk_findings",
        "audit_events",
    )
    try:
        with database.engine.connect() as connection:
            counts: dict[str, int] = {}
            counts["audit_runs"] = int(
                connection.execute(
                    text("SELECT count(*) FROM compliance.audit_runs WHERE id = :run_id"),
                    {"run_id": run_uuid},
                ).scalar_one()
            )
            for table in keyed_by_run:
                counts[table] = int(
                    connection.execute(
                        text(f"SELECT count(*) FROM compliance.{table} WHERE run_id = :run_id"),
                        {"run_id": run_uuid},
                    ).scalar_one()
                )
    finally:
        database.dispose()
    return counts


def _metrics_line(settings: Settings, client: httpx.Client) -> str:
    response = client.get(_api_url(settings, "/api/v1/metrics/summary"), headers=_headers(settings))
    response.raise_for_status()
    payload = response.json()
    runs = payload.get("audit_runs_by_risk_level") or {}
    entities = payload.get("pii_entities_by_type") or {}
    clauses = payload.get("top_cited_clauses") or []
    run_text = " ".join(f"{key}={value}" for key, value in runs.items() if value) or "none"
    entity_text = ", ".join(f"{key} {value}" for key, value in entities.items() if value) or "none"
    top_clause = f"{clauses[0]['clause_code']} ({clauses[0]['count']})" if clauses else "none"
    return f"runs {run_text} | PII entities {entity_text} | top clause {top_clause}"


# ---------------------------------------------------------------------------
# Evaluation scorecard capture
# ---------------------------------------------------------------------------


def _run_quick_eval(settings: Settings) -> tuple[list[str], bool]:
    env = os.environ.copy()
    env["AGENT_LLM_MODE"] = "deterministic"
    env["PYTHONIOENCODING"] = "utf-8"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "evals.run_eval",
            "--quick",
            "--no-start",
            "--report",
            str(DEMO_REPORT),
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        env=env,
        check=False,
    )
    output = completed.stdout.splitlines()
    start = next(
        (index for index, line in enumerate(output) if "PRE-DEPLOYMENT EVALUATION" in line),
        None,
    )
    if start is None:
        return ["scorecard unavailable (evaluation setup failed)"], False
    collected: list[str] = []
    for line in output[start:]:
        if line.startswith("Report:"):
            break
        stripped = line.strip()
        if not stripped or set(stripped) <= {"=", "-"}:
            continue
        collected.append(line.rstrip())
    passed = completed.returncode == 0 and any("STATUS: PASS" in line for line in collected)
    return collected, passed


# ---------------------------------------------------------------------------
# Scene assembly
# ---------------------------------------------------------------------------


def collect_scenes(settings: Settings, *, include_eval: bool) -> list[Scene]:
    scenes: list[Scene] = [
        Scene(
            [
                TerminalLine("Autonomous Data Compliance & Auditing Agent", "title"),
                TerminalLine("pre-deployment demo · 100% local · $0 paid API cost", "accent"),
                TerminalLine(
                    "Presidio redaction → pgvector policy RAG → HITL → Postgres checkpoints",
                    "out",
                ),
                TerminalLine("generated from a real API + MCP + PostgreSQL run", "muted"),
            ],
            duration=4.0,
        )
    ]

    role, schema = probe_database(create_reader_database(settings).engine)
    fixture_text = DEMO_SOURCE.read_text(encoding="utf-8")
    if not all(sentinel in fixture_text for sentinel in SENTINELS):
        raise RuntimeError("The synthetic fixture no longer exercises every PII sentinel.")

    stack = McpStack(settings)
    stack.ensure(allow_start=True)
    api = ApiServer(settings)
    api.ensure_stopped()
    api_start_seconds = api.start()

    client = _client()
    try:
        scenes.append(
            Scene(
                [
                    TerminalLine("$ docker compose ps", "cmd"),
                    TerminalLine(
                        f"postgres   Up (healthy)   {settings.db_host}:{settings.db_port}",
                        "ok",
                    ),
                    TerminalLine("$ python -m scripts.run_all_servers", "cmd"),
                    TerminalLine(
                        "MCP ready: file_ingestion, pii_redactor, db_writer, policy_retriever",
                        "ok",
                    ),
                    TerminalLine("$ python -m scripts.run_api", "cmd"),
                    TerminalLine(
                        f"API ready in {api_start_seconds:.1f}s | role {role} / {schema}",
                        "ok",
                    ),
                ],
                duration=5.0,
            )
        )

        DEMO_RAW_PATH.parent.mkdir(parents=True, exist_ok=True)
        DEMO_RAW_PATH.write_bytes(DEMO_SOURCE.read_bytes())
        enqueue = client.post(
            _api_url(settings, "/api/v1/audits"),
            headers=_headers(settings),
            json={"paths": ["data/raw/demo_call.txt"], "auto_approve": False},
        )
        enqueue.raise_for_status()
        job_id = str(enqueue.json()["job_ids"][0])
        paused = _wait_for_job(client, settings, job_id, {"AWAITING_REVIEW"})
        redacted = paused.redacted_text.replace("\r\n", "\n")
        _assert_no_sentinels(redacted, "redacted transcript")
        counts = _pii_counts(redacted)
        count_text = ", ".join(f"{name}={value}" for name, value in sorted(counts.items()))
        excerpt = _redacted_excerpt(redacted)
        scenes.append(
            Scene(
                [
                    TerminalLine("$ curl -s -X POST $API/api/v1/audits \\", "cmd"),
                    TerminalLine('    -H "Authorization: Bearer $COMPLIANCE_TOKEN" \\', "cmd"),
                    TerminalLine('    -d \'{"paths":["data/raw/demo_call.txt"]}\'', "cmd"),
                    TerminalLine("HTTP 202 ACCEPTED", "ok"),
                    TerminalLine(
                        f'{{"accepted": 1, "job_ids": ["{job_id[:8]}…"], "status": "ACCEPTED"}}',
                        "out",
                    ),
                    TerminalLine("", "out"),
                    TerminalLine("redacted transcript (the only LLM-visible form):", "accent"),
                    *[TerminalLine(f"  {line}", "out") for line in excerpt],
                    TerminalLine(f"PII entities: {count_text or 'none'}", "ok"),
                    TerminalLine("raw PII in redacted text/prompt: 0", "ok"),
                ],
                duration=8.0,
            )
        )

        codes = [flag for flag in paused.flags if POLICY_CODE_RE.fullmatch(flag)]
        semantic = [
            flag
            for flag in paused.flags
            if not POLICY_CODE_RE.fullmatch(flag) and not flag.startswith("<")
        ]
        titles = _clause_titles(settings)
        clause_lines = [
            TerminalLine(f"  {code:<16} {_clip(titles.get(code, 'policy basis'), 58)}", "out")
            for code in codes[:4]
        ] or [TerminalLine("  no policy clauses retrieved", "warn")]
        checkpoint_count = _checkpoint_rows(settings, paused.thread_id)
        scenes.append(
            Scene(
                [
                    TerminalLine("policy retrieval (pgvector, reader role):", "accent"),
                    *clause_lines,
                    TerminalLine(
                        "deterministic analyzer: "
                        + (", ".join(semantic) if semantic else "no risk flags"),
                        "out",
                    ),
                    TerminalLine(
                        f"risk_level: {paused.risk_level} → human review required", "warn"
                    ),
                    TerminalLine(
                        f"checkpoint rows: {checkpoint_count} | status: {paused.status}", "out"
                    ),
                    TerminalLine("LLM mode: deterministic_offline (no paid API)", "ok"),
                ],
                duration=7.0,
            )
        )

        crash_seconds = api.stop(graceful=False)
        restarted_seconds = api.start()
        after_restart = _wait_for_job(client, settings, job_id, {"AWAITING_REVIEW"})
        checkpoint_after = _checkpoint_rows(settings, after_restart.thread_id)
        _assert_no_sentinels(after_restart.redacted_text, "post-restart transcript")
        scenes.append(
            Scene(
                [
                    TerminalLine("$ kill $API_PID   # simulated crash", "cmd"),
                    TerminalLine(
                        f"API exited in {crash_seconds:.1f}s; MCP stack stayed up", "warn"
                    ),
                    TerminalLine("$ python -m scripts.run_api", "cmd"),
                    TerminalLine(f"API ready again in {restarted_seconds:.1f}s", "ok"),
                    TerminalLine(
                        f"status: {after_restart.status} | risk_level: {after_restart.risk_level}",
                        "ok",
                    ),
                    TerminalLine(f"checkpoint rows: {checkpoint_after}", "out"),
                    TerminalLine("durable state survived the restart", "ok"),
                ],
                duration=8.0,
            )
        )

        review = client.post(
            _api_url(settings, f"/api/v1/audits/{job_id}/review"),
            headers=_headers(settings),
            json={
                "approved": True,
                "reviewer_note": "demo approval after simulated crash recovery",
            },
        )
        review.raise_for_status()
        completed = _wait_for_job(client, settings, job_id, {"COMPLETED"})
        run_id = completed.run_id or review.json().get("run_id")
        if not run_id:
            raise RuntimeError("The approved demo run has no run_id.")
        run_counts = _run_counts(settings, str(run_id))
        raw_pii_rows = _scan_persisted_pii(settings, str(run_id), job_id)
        metrics = _metrics_line(settings, client)
        scenes.append(
            Scene(
                [
                    TerminalLine("$ curl -s -X POST $API/api/v1/audits/$JOB_ID/review \\", "cmd"),
                    TerminalLine(
                        '    -d \'{"approved": true, "reviewer_note": "demo approval"}\'', "cmd"
                    ),
                    TerminalLine(f"status: {completed.status} | run_id: {str(run_id)[:8]}…", "ok"),
                    TerminalLine("$ psql -U compliance_reader -c 'SELECT …'", "cmd"),
                    TerminalLine(
                        "audit_runs {audit_runs} | transcripts {transcripts} | "
                        "pii_findings {pii_findings} | risk_findings {risk_findings}".format(
                            **run_counts
                        ),
                        "out",
                    ),
                    TerminalLine(f"raw PII rows: {raw_pii_rows}", "ok"),
                    TerminalLine(f"metrics summary: {metrics}", "muted"),
                ],
                duration=7.5,
            )
        )

        if include_eval:
            scorecard, passed = _run_quick_eval(settings)
            score_lines: list[TerminalLine] = []
            for line in scorecard:
                kind = "out"
                if "PASS" in line:
                    kind = "ok"
                elif "FAIL" in line:
                    kind = "err"
                elif "SCORECARD" in line or "Metric" in line:
                    kind = "accent"
                elif "STATUS:" in line:
                    kind = "ok" if passed else "err"
                score_lines.append(TerminalLine(line, kind))
            scenes.append(
                Scene(
                    [
                        TerminalLine("$ python -m evals.run_eval --quick --no-start", "cmd"),
                        *score_lines,
                    ],
                    duration=9.5,
                )
            )
        else:
            scenes.append(
                Scene(
                    [
                        TerminalLine("$ python -m evals.run_eval --quick --no-start", "cmd"),
                        TerminalLine("(skipped in this recording run)", "muted"),
                    ],
                    duration=4.0,
                )
            )

        scenes.append(
            Scene(
                [
                    TerminalLine("github.com/tanmaisai1208/autonomous-compliance-agent", "title"),
                    TerminalLine("python -m evals.run_eval", "cmd"),
                    TerminalLine("live API + MCP + Postgres output · no paid APIs", "ok"),
                    TerminalLine("no secrets, tokens, or raw PII in this output", "muted"),
                ],
                duration=4.0,
            )
        )
    finally:
        client.close()
        api.stop(graceful=True)
        stack.close()
        if not _keep_data:
            _cleanup_demo(settings, job_id if "job_id" in locals() else None)
            DEMO_RAW_PATH.unlink(missing_ok=True)
            DEMO_REPORT.unlink(missing_ok=True)

    total = sum(scene.duration for scene in scenes)
    if not 45.0 <= total <= 60.0:
        raise RuntimeError(f"Scene duration {total:.1f}s is outside the 45-60s window.")
    return scenes


_keep_data = False


def _cleanup_demo(settings: Settings, job_id: str | None) -> None:
    database = create_owner_database(settings)
    try:
        with database.engine.begin() as connection:
            if job_id:
                try:
                    job_uuid = uuid.UUID(job_id)
                except ValueError:
                    job_uuid = None
                if job_uuid is not None:
                    row = connection.execute(
                        text(
                            "SELECT run_id, thread_id FROM compliance.audit_jobs "
                            "WHERE job_id = :job_id"
                        ),
                        {"job_id": job_uuid},
                    ).first()
                    if row is not None:
                        run_id = row[0]
                        thread_id = str(row[1])
                        if run_id is not None:
                            for statement in (
                                "DELETE FROM compliance.audit_events WHERE run_id = :run_id",
                                "DELETE FROM compliance.pii_findings WHERE run_id = :run_id",
                                "DELETE FROM compliance.risk_findings WHERE run_id = :run_id",
                                "DELETE FROM compliance.transcripts WHERE run_id = :run_id",
                            ):
                                connection.execute(text(statement), {"run_id": run_id})
                        for table in ("checkpoint_writes", "checkpoint_blobs", "checkpoints"):
                            connection.execute(
                                text(
                                    f"DELETE FROM compliance.{table} WHERE thread_id = :thread_id"
                                ),
                                {"thread_id": thread_id},
                            )
                        # audit_jobs references audit_runs, so the job must go first.
                        connection.execute(
                            text("DELETE FROM compliance.audit_jobs WHERE job_id = :job_id"),
                            {"job_id": job_uuid},
                        )
                        if run_id is not None:
                            connection.execute(
                                text("DELETE FROM compliance.audit_runs WHERE id = :run_id"),
                                {"run_id": run_id},
                            )
    finally:
        database.dispose()


# ---------------------------------------------------------------------------
# Terminal rendering
# ---------------------------------------------------------------------------


BG = (11, 15, 20)
PANEL = (16, 23, 31)
BORDER = (38, 50, 64)
TEXT = (214, 225, 240)
MUTED = (128, 144, 164)
GREEN = (72, 213, 151)
CYAN = (92, 205, 242)
YELLOW = (245, 194, 92)
RED = (255, 112, 112)
MAGENTA = (202, 151, 255)
WHITE = (241, 246, 255)

_COLORS = {
    "out": TEXT,
    "cmd": GREEN,
    "ok": GREEN,
    "warn": YELLOW,
    "err": RED,
    "muted": MUTED,
    "accent": CYAN,
    "title": WHITE,
    "magenta": MAGENTA,
}


class TerminalRenderer:
    def __init__(self, width: int = 1280, height: int = 720) -> None:
        self.width = width
        self.height = height
        self.scale = width / 1280.0
        self.font = _load_font(round(22 * self.scale))
        self.bold = _load_font(round(22 * self.scale), bold=True)
        self.small = _load_font(round(14 * self.scale))
        self.tiny = _load_font(round(12 * self.scale))
        self.body = (
            round(20 * self.scale),
            round(78 * self.scale),
            width - round(20 * self.scale),
            height - round(38 * self.scale),
        )
        self.text_x = round(44 * self.scale)
        self.text_y = round(102 * self.scale)
        self.line_height = round(29 * self.scale)
        self.max_text_width = self.body[2] - self.text_x - round(24 * self.scale)

    def render(
        self,
        scenes: list[Scene],
        elapsed: float,
        *,
        blink: bool = True,
        animate_footer: bool = True,
    ) -> Image.Image:
        image = Image.new("RGB", (self.width, self.height), BG)
        draw = ImageDraw.Draw(image)
        self._chrome(draw)
        self._panel(draw)
        starts = []
        cursor = 0.0
        for scene in scenes:
            starts.append(cursor)
            cursor += scene.duration
        index = len(scenes) - 1
        for position, start in enumerate(starts):
            if elapsed < start + scenes[position].duration:
                index = position
                break
        scene = scenes[index]
        local = max(0.0, elapsed - starts[index])
        lines = self._layout(scene.lines)
        reveal = min(scene.duration * 0.65, 0.9 + 0.20 * len(lines))
        visible = len(lines)
        if reveal > 0 and local < reveal:
            visible = max(1, int(1 + (local / reveal) * max(0, len(lines) - 1)))
        y = self.text_y
        last_x = self.text_x
        for line in lines[:visible]:
            color = _COLORS.get(line.kind, TEXT)
            font = self.bold if line.kind in {"cmd", "title"} else self.font
            draw.text((self.text_x, y), line.text, font=font, fill=color)
            last_x = self.text_x + int(font.getlength(line.text))
            y += self.line_height
        if visible < len(lines) or not blink or int(local * 2) % 2 == 0:
            cursor_y = y if visible < len(lines) else y - self.line_height
            draw.rectangle(
                (
                    last_x + 2,
                    cursor_y + 2,
                    last_x + 2 + round(10 * self.scale),
                    cursor_y + self.line_height - 6,
                ),
                fill=GREEN,
            )
        self._footer(draw, index, len(scenes), elapsed, cursor, animate_footer)
        return image

    def _chrome(self, draw: ImageDraw.ImageDraw) -> None:
        scale = self.scale
        draw.rounded_rectangle(
            (
                round(20 * scale),
                round(14 * scale),
                self.width - round(20 * scale),
                round(62 * scale),
            ),
            radius=round(11 * scale),
            fill=PANEL,
            outline=BORDER,
        )
        for offset, color in ((40, RED), (64, YELLOW), (88, GREEN)):
            x = round(offset * scale)
            y = round(38 * scale)
            radius = round(6 * scale)
            draw.ellipse((x - radius, y - radius, x + radius, y + radius), fill=color)
        draw.text(
            (round(112 * scale), round(30 * scale)),
            "compliance-agent · local demo",
            font=self.small,
            fill=TEXT,
        )
        label = "deterministic · local · $0"
        width = int(self.small.getlength(label))
        draw.text(
            (self.width - round(36 * scale) - width, round(30 * scale)),
            label,
            font=self.small,
            fill=MUTED,
        )

    def _panel(self, draw: ImageDraw.ImageDraw) -> None:
        draw.rounded_rectangle(
            self.body,
            radius=round(13 * self.scale),
            fill=(9, 13, 18),
            outline=BORDER,
        )

    def _footer(
        self,
        draw: ImageDraw.ImageDraw,
        index: int,
        total: int,
        elapsed: float,
        duration: float,
        animate: bool,
    ) -> None:
        scale = self.scale
        y = self.height - round(28 * scale)
        draw.text(
            (round(30 * scale), y),
            "github.com/tanmaisai1208/autonomous-compliance-agent",
            font=self.tiny,
            fill=MUTED,
        )
        if animate:
            label = f"scene {index + 1}/{total} · {elapsed:04.1f}s / {duration:04.1f}s"
        else:
            label = f"scene {index + 1}/{total}"
        width = int(self.tiny.getlength(label))
        draw.text((self.width - round(30 * scale) - width, y), label, font=self.tiny, fill=MUTED)
        bar_y = self.height - round(10 * scale)
        draw.rectangle(
            (
                round(30 * scale),
                bar_y,
                self.width - round(30 * scale),
                bar_y + max(1, round(3 * scale)),
            ),
            fill=(32, 43, 56),
        )
        progress = 0.0 if duration <= 0 else min(1.0, elapsed / duration)
        if not animate:
            progress = (index + 1) / max(1, total)
        draw.rectangle(
            (
                round(30 * scale),
                bar_y,
                round(30 * scale) + round((self.width - round(60 * scale)) * progress),
                bar_y + max(1, round(3 * scale)),
            ),
            fill=GREEN,
        )

    def _layout(self, lines: list[TerminalLine]) -> list[TerminalLine]:
        laid: list[TerminalLine] = []
        for line in lines:
            font = self.bold if line.kind in {"cmd", "title"} else self.font
            chunks = _wrap_text(line.text, font, self.max_text_width)
            for chunk_index, chunk in enumerate(chunks):
                prefix = "    " if chunk_index else ""
                laid.append(TerminalLine(prefix + chunk, line.kind))
        return laid


def _load_font(size: int, *, bold: bool = False) -> ImageFont.FreeTypeFont:
    names = ["consolab.ttf", "consola.ttf"] if bold else ["consola.ttf", "consolab.ttf"]
    for name in names:
        path = Path("C:/Windows/Fonts") / name
        if path.exists():
            return ImageFont.truetype(str(path), size)
    return ImageFont.truetype("DejaVuSansMono.ttf", size)


def _wrap_text(text: str, font: ImageFont.FreeTypeFont, max_width: int) -> list[str]:
    if not text:
        return [""]
    words = text.split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = word if not current else f"{current} {word}"
        if font.getlength(candidate) <= max_width:
            current = candidate
        else:
            if current:
                lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


# ---------------------------------------------------------------------------
# Video/GIF encoding
# ---------------------------------------------------------------------------


def write_mp4(scenes: list[Scene], path: Path, *, fps: int = 24) -> float:
    if get_ffmpeg_exe is None:
        raise RuntimeError("imageio-ffmpeg is not installed; install requirements-dev.txt.")
    ffmpeg = get_ffmpeg_exe()
    renderer = TerminalRenderer()
    duration = sum(scene.duration for scene in scenes)
    frame_count = max(1, int(duration * fps))
    path.parent.mkdir(parents=True, exist_ok=True)
    command = [
        ffmpeg,
        "-y",
        "-loglevel",
        "error",
        "-f",
        "rawvideo",
        "-vcodec",
        "rawvideo",
        "-pix_fmt",
        "rgb24",
        "-s",
        f"{renderer.width}x{renderer.height}",
        "-r",
        str(fps),
        "-i",
        "-",
        "-an",
        "-c:v",
        "libx264",
        "-preset",
        "medium",
        "-crf",
        "20",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        str(path),
    ]
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    if process.stdin is None:
        raise RuntimeError("Could not open the ffmpeg stdin pipe.")
    try:
        for frame_index in range(frame_count):
            elapsed = frame_index / fps
            frame = renderer.render(scenes, elapsed)
            process.stdin.write(frame.tobytes())
        process.stdin.close()
        stderr = process.stderr.read() if process.stderr is not None else b""
        code = process.wait(timeout=300)
    except Exception:
        process.kill()
        raise
    if code != 0:
        raise RuntimeError(f"ffmpeg failed: {stderr.decode('utf-8', 'replace')[-800:]}")
    return duration


def write_gif(scenes: list[Scene], path: Path, *, fps: int = 10, colors: int = 24) -> float:
    renderer = TerminalRenderer(width=960, height=540)
    duration = sum(scene.duration for scene in scenes)
    frame_count = max(1, int(duration * fps))
    sheet = Image.new("RGB", (renderer.width, renderer.height * len(scenes)))
    start = 0.0
    for index, scene in enumerate(scenes):
        frame = renderer.render(
            scenes, start + scene.duration / 2, blink=False, animate_footer=False
        )
        sheet.paste(frame, (0, index * renderer.height))
        start += scene.duration
    palette_frame = sheet.quantize(colors=colors)
    frames: list[Image.Image] = []
    for frame_index in range(frame_count):
        elapsed = frame_index / fps
        frame = renderer.render(scenes, elapsed, blink=False)
        frames.append(frame.quantize(palette=palette_frame, dither=Image.Dither.NONE))
    path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        path,
        save_all=True,
        append_images=frames[1:],
        duration=round(1000 / fps),
        loop=0,
        optimize=True,
        disposal=2,
    )
    return duration


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> int:
    global _keep_data
    parser = argparse.ArgumentParser(description="Record the compliance-agent demo.")
    parser.add_argument("--no-eval", action="store_true", help="skip the eval scorecard")
    parser.add_argument("--keep-data", action="store_true", help="keep the demo audit rows")
    parser.add_argument("--mp4", default=str(MP4_PATH), help="MP4 output path")
    parser.add_argument("--gif", default=str(GIF_PATH), help="GIF output path")
    args = parser.parse_args()
    _keep_data = bool(args.keep_data)

    settings = get_settings()
    print("Collecting live demo output...")
    scenes = collect_scenes(settings, include_eval=not args.no_eval)
    print(f"Rendering {sum(scene.duration for scene in scenes):.1f}s of video...")
    mp4_duration = write_mp4(scenes, Path(args.mp4))
    print(f"  MP4: {args.mp4} ({mp4_duration:.1f}s)")
    gif_duration = write_gif(scenes, Path(args.gif))
    print(f"  GIF: {args.gif} ({gif_duration:.1f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
