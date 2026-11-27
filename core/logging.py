"""Structured JSON logging for every process in the system.

Both structlog events and third-party stdlib logs (uvicorn, SQLAlchemy) are
rendered through the same JSON formatter. Tool logs intentionally never include
transcript text, entity values, tokens, or credentials.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, cast

import structlog

from core.config import Settings, get_settings

_CONFIGURED = False
_CONFIG_LOCK = threading.Lock()


def _build_shared_processors() -> list[Any]:
    return [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
    ]


def configure_logging(
    service_name: str,
    settings: Settings | None = None,
    *,
    force: bool = False,
) -> None:
    """Configure JSON logs to stdout and a rotating per-service file.

    Safe to call more than once; subsequent calls only refresh the bound
    service context unless ``force`` is requested (used by tests).
    """
    global _CONFIGURED
    settings = settings or get_settings()

    with _CONFIG_LOCK:
        if _CONFIGURED and not force:
            structlog.contextvars.bind_contextvars(service=service_name)
            return

        level = getattr(logging, settings.log_level)
        settings.log_dir.mkdir(parents=True, exist_ok=True)
        shared = _build_shared_processors()
        formatter = structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=shared,
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                structlog.processors.JSONRenderer(ensure_ascii=True),
            ],
        )

        stdout_handler = logging.StreamHandler(sys.stdout)
        stdout_handler.setFormatter(formatter)

        file_handler = RotatingFileHandler(
            Path(settings.log_dir) / f"{service_name}.log",
            maxBytes=10_000_000,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)

        root = logging.getLogger()
        root.handlers.clear()
        root.setLevel(level)
        root.addHandler(stdout_handler)
        root.addHandler(file_handler)

        structlog.configure(
            processors=[
                *shared,
                structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
            ],
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.make_filtering_bound_logger(level),
            cache_logger_on_first_use=True,
        )

        for noisy in ("httpx", "httpcore", "httpx2", "httpcore2"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
        logging.getLogger("uvicorn.access").disabled = True

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            service=service_name,
            environment=settings.app_env,
            pid=os.getpid(),
        )
        _CONFIGURED = True

    structlog.get_logger(__name__).info(
        "logging_configured",
        log_file=str(Path(settings.log_dir) / f"{service_name}.log"),
        level=settings.log_level,
    )


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    return cast(structlog.stdlib.BoundLogger, structlog.get_logger(name))
