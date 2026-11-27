"""Shared fixtures for fast, dependency-free unit tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from core.config import Settings


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Isolated settings that never read the developer's real ``.env``."""
    raw = tmp_path / "raw"
    raw.mkdir()
    return Settings(
        _env_file=None,
        app_env="test",
        db_owner_password="test-owner-password",
        db_app_password="test-app-password",
        db_reader_password="test-reader-password",
        mcp_shared_secret="test-shared-secret-1234",
        data_raw_dir=raw,
        data_processed_dir=tmp_path / "processed",
        data_quarantine_dir=tmp_path / "quarantine",
        log_dir=tmp_path / "logs",
    )
