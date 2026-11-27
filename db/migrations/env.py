"""Alembic environment, scoped to the DDL owner role."""

from __future__ import annotations

from logging.config import fileConfig
from typing import Any

import db.models  # noqa: F401  (registers every table on Base.metadata)
from alembic import context
from core.config import get_settings
from core.logging import configure_logging
from db.base import Base
from sqlalchemy import create_engine, pool

config = context.config
settings = get_settings()
configure_logging("alembic", settings)

# Keep alembic.ini's console formatter for CLI readability; our JSON logger is
# still active for any application code imported by migrations.
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _include_object(
    obj: object,
    name: str | None,
    type_: str,
    reflected: bool,
    compare_to: object,
) -> bool:
    """Only manage the configured compliance schema, never alembic's table."""
    if type_ == "table":
        if name == "alembic_version" or (name or "").startswith("checkpoint"):
            return False
        schema = getattr(obj, "schema", None)
        return schema in (None, settings.db_schema)
    return True


def _configure_context(**kwargs: Any) -> None:
    context.configure(
        target_metadata=target_metadata,
        include_schemas=True,
        version_table_schema=settings.db_schema,
        compare_type=True,
        compare_server_default=False,
        include_object=_include_object,
        **kwargs,
    )


def run_migrations_offline() -> None:
    """Render SQL without a live connection."""
    _configure_context(
        url=settings.owner_database_url(),
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations as the owner role, with an explicit search_path."""
    connectable = create_engine(
        settings.owner_database_url(),
        poolclass=pool.NullPool,
        connect_args={
            "connect_timeout": settings.db_connect_timeout_seconds,
            "application_name": "compliance-alembic",
            "options": (
                f"-c search_path={settings.db_schema},public "
                f"-c statement_timeout={settings.db_statement_timeout_ms}"
            ),
        },
    )
    with connectable.connect() as connection:
        _configure_context(connection=connection)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
