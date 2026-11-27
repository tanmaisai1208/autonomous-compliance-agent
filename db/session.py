"""Engine/session construction with least-privilege URLs and pool resilience."""

from __future__ import annotations

from dataclasses import dataclass

from core.config import Settings
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker


@dataclass(frozen=True, slots=True)
class Database:
    """A configured engine plus a session factory bound to it."""

    engine: Engine
    session_factory: sessionmaker[Session]

    def dispose(self) -> None:
        self.engine.dispose()


def _connect_args(settings: Settings, application_name: str) -> dict[str, object]:
    # DB_SCHEMA is validated as a lowercase identifier in core.config, so it is
    # safe to embed in libpq's options string. search_path is also set on the
    # roles themselves; repeating it here keeps behaviour explicit for tests.
    options = (
        f"-c search_path={settings.db_schema},public "
        f"-c statement_timeout={settings.db_statement_timeout_ms}"
    )
    return {
        "connect_timeout": settings.db_connect_timeout_seconds,
        "application_name": application_name,
        "options": options,
    }


def build_engine(settings: Settings, *, url: str, application_name: str) -> Engine:
    """Create a pooled engine for a specific (already scoped) database role."""
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_recycle=settings.db_pool_recycle_seconds,
        connect_args=_connect_args(settings, application_name),
    )


def _database(settings: Settings, *, url: str, application_name: str) -> Database:
    engine = build_engine(settings, url=url, application_name=application_name)
    factory: sessionmaker[Session] = sessionmaker(
        bind=engine,
        class_=Session,
        expire_on_commit=False,
        autoflush=False,
    )
    return Database(engine=engine, session_factory=factory)


def create_app_database(settings: Settings) -> Database:
    """DML-only writer used by the DB Writer MCP server."""
    return _database(
        settings,
        url=settings.app_database_url(),
        application_name="compliance-db-writer-mcp",
    )


def create_owner_database(settings: Settings) -> Database:
    """DDL/cleanup role. Only migrations and explicit operator tooling use this."""
    return _database(
        settings,
        url=settings.owner_database_url(),
        application_name="compliance-owner-tooling",
    )


def create_reader_database(settings: Settings) -> Database:
    """Read-only role for verification/reporting."""
    return _database(
        settings,
        url=settings.reader_database_url(),
        application_name="compliance-reader",
    )


def probe_database(engine: Engine) -> tuple[str, str]:
    """Return ``(current_user, current_schema)`` or raise on an unusable pool."""
    with engine.connect() as connection:
        row = connection.execute(
            text("SELECT current_user AS role, current_schema() AS schema")
        ).one()
    return str(row.role), str(row.schema)
