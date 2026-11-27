"""Run the FastAPI service (with embedded worker) or a standalone worker.

Usage:
    python -m scripts.run_api
    python -m scripts.run_api --worker-only
"""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
import sys
from contextlib import suppress
from datetime import UTC, datetime

# uvicorn creates its event loop before importing api.app, so the psycopg 3
# Windows event-loop fix must be applied in this launcher as well.
if sys.platform == "win32" and hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

import uvicorn
from agent.checkpoint import checkpointer_for
from core.config import APP_VERSION, PROJECT_ROOT, get_settings
from core.logging import configure_logging
from core.paths import ensure_runtime_directories
from worker.runner import worker_loop

PID_FILE = PROJECT_ROOT / "logs" / "api.pid.json"


def _write_pid(mode: str) -> None:
    import os

    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(
        json.dumps(
            {
                "generated_at": datetime.now(UTC).isoformat(),
                "version": APP_VERSION,
                "mode": mode,
                "pid": os.getpid(),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


async def _worker_only() -> int:
    settings = get_settings()
    configure_logging("compliance-worker", settings)
    ensure_runtime_directories(settings)
    stop = asyncio.Event()

    def request_stop() -> None:
        stop.set()

    loop = asyncio.get_running_loop()
    for name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, name, None)
        if sig is not None:
            with suppress(ValueError, OSError):
                loop.add_signal_handler(sig, request_stop)
    async with checkpointer_for(settings) as saver:
        await worker_loop(settings, saver, stop)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the compliance API and worker.")
    parser.add_argument("--worker-only", action="store_true", help="run only the durable worker")
    parser.add_argument("--host", help="override API bind host")
    parser.add_argument("--port", type=int, help="override API bind port")
    args = parser.parse_args()

    settings = get_settings()
    if args.worker_only:
        _write_pid("worker")
        return asyncio.run(_worker_only())

    configure_logging("compliance-api-bootstrap", settings)
    ensure_runtime_directories(settings)
    _write_pid("api")
    try:
        uvicorn.run(
            "api.app:app",
            host=args.host or settings.api_host,
            port=args.port or settings.api_port,
            log_config=None,
            access_log=False,
            proxy_headers=False,
            # "none" makes uvicorn honour the WindowsSelector policy set above.
            loop="none",
        )
    finally:
        PID_FILE.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
