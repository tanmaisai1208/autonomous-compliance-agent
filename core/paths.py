"""Runtime directory bootstrap."""

from __future__ import annotations

from core.config import Settings


def ensure_runtime_directories(settings: Settings) -> None:
    """Create local directories needed by logs and the ingestion service."""
    for path in (
        settings.log_dir,
        settings.data_raw_dir,
        settings.data_processed_dir,
        settings.data_quarantine_dir,
    ):
        path.mkdir(parents=True, exist_ok=True)
