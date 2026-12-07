"""Stop children recorded in logs/mcp_servers.pid.json.

Usage:
    python -m scripts.stop_all_servers
"""

from __future__ import annotations

import json
import os
import signal
import time

from core.config import PROJECT_ROOT
from core.logging import configure_logging, get_logger

LOGGER = get_logger(__name__)
PID_FILE = PROJECT_ROOT / "logs" / "mcp_servers.pid.json"
API_PID_FILE = PROJECT_ROOT / "logs" / "api.pid.json"


def _terminate(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        LOGGER.info("mcp_child_already_stopped", pid=pid)
    except OSError as exc:
        LOGGER.warning("mcp_child_stop_failed", pid=pid, error_type=type(exc).__name__)


def main() -> int:
    configure_logging("stop-all-servers")
    pids: list[int] = []
    parent_pid = 0
    if PID_FILE.exists():
        payload = json.loads(PID_FILE.read_text(encoding="utf-8"))
        parent_pid = int(payload.get("parent_pid") or 0)
        pids.extend(int(item["pid"]) for item in payload.get("services", []))
        PID_FILE.unlink(missing_ok=True)
    else:
        LOGGER.info("pid_manifest_missing", path=str(PID_FILE))

    if API_PID_FILE.exists():
        api_payload = json.loads(API_PID_FILE.read_text(encoding="utf-8"))
        pids.append(int(api_payload["pid"]))
        API_PID_FILE.unlink(missing_ok=True)

    # Ask the supervisor first: its SIGTERM handler stops every child and
    # removes the manifest through the normal shutdown path. Direct child
    # termination is only a fallback for an orphaned stack.
    if parent_pid:
        _terminate(parent_pid)
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and _alive(parent_pid):
            time.sleep(0.25)

    for pid in dict.fromkeys(pids):
        if _alive(pid):
            _terminate(pid)

    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        remaining = [pid for pid in pids if _alive(pid)]
        if not remaining:
            break
        time.sleep(0.25)

    LOGGER.info("servers_stop_requested", parent_pid=parent_pid, pids=pids)
    return 0


def _alive(pid: int) -> bool:
    if os.name == "nt":
        try:
            import ctypes

            # CDLL.__getattr__ is typed on every platform, unlike ctypes.windll
            # which typeshed defines only for win32 (this branch never runs on
            # POSIX, but mypy checks it there too).
            kernel32 = ctypes.CDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(
                0x1000,  # PROCESS_QUERY_LIMITED_INFORMATION
                False,
                pid,
            )
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                return exit_code.value == 259  # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except (OSError, ValueError):
            return False
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    return True


if __name__ == "__main__":
    raise SystemExit(main())
