"""Start all four MCP servers as independent processes.

Usage:
    python -m scripts.run_all_servers

The parent writes a PID manifest to logs/mcp_servers.pid.json, supervises
children, and shuts all of them down on Ctrl+C/SIGTERM. Each child also writes
its own JSON log file under logs/.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import IO

import httpx
from core.config import APP_VERSION, PROJECT_ROOT, Settings, get_settings
from core.logging import configure_logging, get_logger
from core.paths import ensure_runtime_directories

LOGGER = get_logger(__name__)
PID_FILE = PROJECT_ROOT / "logs" / "mcp_servers.pid.json"
STARTUP_TIMEOUT_SECONDS = 180.0
POLL_INTERVAL_SECONDS = 0.5


@dataclass(slots=True)
class ServiceSpec:
    name: str
    module: str
    port: int


@dataclass(slots=True)
class RunningService:
    spec: ServiceSpec
    process: subprocess.Popen[bytes]
    log_handle: IO[bytes]


def _services(settings: Settings) -> list[ServiceSpec]:
    return [
        ServiceSpec(
            name="file-ingestion-mcp",
            module="mcp_servers.file_ingestion.server",
            port=settings.file_ingestion_mcp_port,
        ),
        ServiceSpec(
            name="pii-redactor-mcp",
            module="mcp_servers.pii_redactor.server",
            port=settings.pii_redactor_mcp_port,
        ),
        ServiceSpec(
            name="db-writer-mcp",
            module="mcp_servers.db_writer.server",
            port=settings.db_writer_mcp_port,
        ),
        ServiceSpec(
            name="policy-retriever-mcp",
            module="mcp_servers.policy_retriever.server",
            port=settings.policy_retriever_mcp_port,
        ),
    ]


def _start(settings: Settings, spec: ServiceSpec) -> RunningService:
    log_path = settings.log_dir / f"{spec.name}.process.log"
    handle = log_path.open("ab", buffering=0)
    creationflags = 0
    if os.name == "nt":  # pragma: no cover - platform specific
        # CREATE_NEW_PROCESS_GROUP (0x00000200) exists only on Windows; the
        # literal keeps this module importable and type-checkable on POSIX.
        creationflags = 0x00000200
    process = subprocess.Popen(
        [sys.executable, "-m", spec.module],
        cwd=PROJECT_ROOT,
        stdin=subprocess.DEVNULL,
        stdout=handle,
        stderr=subprocess.STDOUT,
        env=os.environ.copy(),
        creationflags=creationflags,
    )
    LOGGER.info(
        "mcp_child_started",
        service=spec.name,
        pid=process.pid,
        port=spec.port,
        log_path=str(log_path),
    )
    return RunningService(spec=spec, process=process, log_handle=handle)


def _health_url(settings: Settings, spec: ServiceSpec, path: str) -> str:
    return f"http://{settings.mcp_host}:{spec.port}{path}"


def _wait_for_ready(settings: Settings, running: list[RunningService]) -> list[dict[str, object]]:
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    pending = {item.spec.name: item for item in running}
    results: dict[str, dict[str, object]] = {}
    with httpx.Client(timeout=5.0) as client:
        while pending and time.monotonic() < deadline:
            for name, item in list(pending.items()):
                if item.process.poll() is not None:
                    raise RuntimeError(
                        f"{name} exited with code {item.process.returncode}; "
                        f"see {settings.log_dir / (name + '.process.log')}"
                    )
                try:
                    response = client.get(_health_url(settings, item.spec, "/readyz"))
                except httpx.HTTPError:
                    continue
                if response.status_code == 200:
                    results[name] = response.json()
                    del pending[name]
                    LOGGER.info("mcp_child_ready", service=name, port=item.spec.port)
            if pending:
                time.sleep(POLL_INTERVAL_SECONDS)
    if pending:
        raise TimeoutError(f"services not ready: {sorted(pending)}")
    return [results[item.spec.name] for item in running]


def _write_pid_manifest(settings: Settings, running: list[RunningService]) -> None:
    manifest = {
        "generated_at": datetime.now(UTC).isoformat(),
        "version": APP_VERSION,
        "parent_pid": os.getpid(),
        "services": [
            {
                "name": item.spec.name,
                "module": item.spec.module,
                "port": item.spec.port,
                "pid": item.process.pid,
            }
            for item in running
        ],
    }
    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )


def _stop_all(running: list[RunningService], *, grace_seconds: float = 10.0) -> None:
    for item in running:
        if item.process.poll() is None:
            item.process.terminate()
    deadline = time.monotonic() + grace_seconds
    for item in running:
        while item.process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        if item.process.poll() is None:
            item.process.kill()
    for item in running:
        with suppress(subprocess.TimeoutExpired):
            item.process.wait(timeout=5)
        item.log_handle.close()
    PID_FILE.unlink(missing_ok=True)
    LOGGER.info("mcp_children_stopped")


def main() -> int:
    settings = get_settings()
    configure_logging("run-all-servers", settings)
    ensure_runtime_directories(settings)

    stop_event = threading.Event()

    def request_stop(signum: int, _frame: object) -> None:
        LOGGER.info("shutdown_requested", signal=signum)
        stop_event.set()

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            with suppress(ValueError, OSError):
                signal.signal(sig, request_stop)

    running: list[RunningService] = []
    exit_code = 0
    try:
        for spec in _services(settings):
            running.append(_start(settings, spec))
        _wait_for_ready(settings, running)
        _write_pid_manifest(settings, running)
        LOGGER.info(
            "mcp_stack_ready",
            services={item.spec.name: item.spec.port for item in running},
            pid_manifest=str(PID_FILE),
        )
        while not stop_event.wait(1.0):
            failed = [item.spec.name for item in running if item.process.poll() is not None]
            if failed:
                LOGGER.error(
                    "mcp_child_exited",
                    services=failed,
                    exit_codes={
                        item.spec.name: item.process.returncode
                        for item in running
                        if item.process.poll() is not None
                    },
                )
                exit_code = 1
                break
    except Exception as exc:
        LOGGER.error(
            "mcp_stack_failed",
            error_type=type(exc).__name__,
            message=str(exc),
        )
        exit_code = 1
    finally:
        _stop_all(running)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
