"""Typed, validated application settings loaded from the environment."""

from __future__ import annotations

import asyncio
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

# psycopg 3's asyncio implementation is incompatible with Windows' default
# ProactorEventLoop. Selecting the loop here (config is imported by every
# process) keeps checkpoints, the API, and the worker on a supported loop.
if sys.platform == "win32" and hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

PROJECT_ROOT = Path(__file__).resolve().parents[1]
APP_VERSION = "2.0.0"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
SCHEMA_PATTERN = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _resolve_path(value: str | Path) -> Path:
    """Resolve relative paths against the repository root, not the CWD."""
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path.resolve()


class Settings(BaseSettings):
    """Single source of truth for runtime configuration.

    Phase 2 uses only the local-development sections. Gemini is intentionally
    optional until Phase 3, so the three MCP servers do not fail to start
    merely because an LLM key has not been provisioned yet.
    """

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Application ---------------------------------------------------------
    app_env: Literal["local", "test", "production"] = "local"
    app_name: str = "autonomous-compliance-agent"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["json", "console"] = "json"
    log_dir: Path = Path("./logs")

    # --- Gemini (Phase 3) ----------------------------------------------------
    gemini_api_key: SecretStr | None = None
    # Flash Lite 3.1 is the verified working free-tier model; the 3.5-3.8 Flash
    # family returned 503 and 2.5 Flash is retired for new clients (404).
    gemini_model: str = "gemini-3.1-flash-lite"
    # Gemini 3+ uses thinking_level instead of thinking_budget; "low" keeps the
    # structured-output classification fast while preserving useful reasoning.
    gemini_thinking_level: Literal["low", "medium", "high"] = "low"
    gemini_temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    gemini_max_output_tokens: int = Field(default=4096, ge=1, le=65536)
    gemini_timeout_seconds: float = Field(default=60.0, gt=0, le=300)

    # --- PostgreSQL ----------------------------------------------------------
    db_host: str = "127.0.0.1"
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = "compliance_db"
    db_schema: str = "compliance"
    db_owner_user: str = "compliance_owner"
    db_owner_password: SecretStr
    db_app_user: str = "compliance_user"
    db_app_password: SecretStr
    db_reader_user: str = "compliance_reader"
    db_reader_password: SecretStr

    # Optional explicit application DSN; owner/reader DSNs are always derived
    # from their own credentials so a writer override cannot gain DDL rights.
    database_url: str | None = None

    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=5, ge=0, le=50)
    db_pool_recycle_seconds: int = Field(default=1800, ge=30)
    db_statement_timeout_ms: int = Field(default=30_000, ge=1_000, le=300_000)
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=30)
    db_max_retries: int = Field(default=3, ge=1, le=10)
    db_retry_backoff_seconds: float = Field(default=1.5, ge=0.1, le=30)

    # --- MCP -----------------------------------------------------------------
    mcp_transport: Literal["streamable-http", "sse"] = "streamable-http"
    mcp_host: str = "127.0.0.1"
    file_ingestion_mcp_port: int = Field(default=8765, ge=1, le=65535)
    pii_redactor_mcp_port: int = Field(default=8766, ge=1, le=65535)
    db_writer_mcp_port: int = Field(default=8767, ge=1, le=65535)
    mcp_request_timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    mcp_max_retries: int = Field(default=3, ge=1, le=10)
    mcp_shared_secret: SecretStr
    mcp_required_scope: str = "compliance.tools"
    mcp_client_id: str = "local-compliance-agent"

    # --- File ingestion ------------------------------------------------------
    data_raw_dir: Path = Path("./data/raw")
    data_processed_dir: Path = Path("./data/processed")
    data_quarantine_dir: Path = Path("./data/quarantine")
    max_transcript_bytes: int = Field(default=5_242_880, ge=1024, le=52_428_800)
    allowed_transcript_extensions: str = ".txt,.json"

    # --- PII redaction -------------------------------------------------------
    pii_language: str = "en"
    pii_score_threshold: float = Field(default=0.6, ge=0.0, le=1.0)
    pii_entities: str = "PERSON,PHONE_NUMBER,EMAIL_ADDRESS,CREDIT_CARD,US_SSN,IBAN_CODE"
    pii_redaction_style: Literal["placeholder", "mask"] = "placeholder"
    spacy_model: str = "en_core_web_lg"

    # --- Policy RAG (Phase 6) ------------------------------------------------
    data_policies_dir: Path = Path("./data/policies")
    policy_retriever_mcp_port: int = Field(default=8768, ge=1, le=65535)
    policy_embedding_backend: Literal["auto", "fastembed", "hash"] = "auto"
    policy_embedding_model: str = "BAAI/bge-small-en-v1.5"
    policy_embedding_cache_dir: Path = Path("./.cache/fastembed")
    policy_chunk_max_chars: int = Field(default=1200, ge=200, le=4000)
    policy_top_k: int = Field(default=4, ge=1, le=10)
    policy_min_similarity: float = Field(default=0.0, ge=-1.0, le=1.0)

    # --- Agent (Phase 3) -----------------------------------------------------
    agent_max_attempts: int = Field(default=3, ge=1, le=10)
    agent_recursion_limit: int = Field(default=25, ge=5, le=100)
    # "auto" uses Gemini when a real key is present, otherwise the deterministic
    # offline analyzer. "gemini"/"deterministic" force one path explicitly.
    agent_llm_mode: Literal["auto", "gemini", "deterministic"] = "auto"

    # --- Phase 5: durable checkpoints, job queue, and REST API -----------------
    agent_checkpoint_backend: Literal["postgres", "memory"] = "postgres"
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8080, ge=1, le=65535)
    job_lease_seconds: int = Field(default=120, ge=10, le=3600)
    worker_poll_interval_seconds: float = Field(default=1.0, ge=0.1, le=30.0)

    @field_validator(
        "log_dir",
        "data_raw_dir",
        "data_processed_dir",
        "data_quarantine_dir",
        "data_policies_dir",
        "policy_embedding_cache_dir",
        mode="before",
    )
    @classmethod
    def _resolve_paths(cls, value: str | Path) -> Path:
        return _resolve_path(value)

    @field_validator("db_schema")
    @classmethod
    def _validate_schema(cls, value: str) -> str:
        if not SCHEMA_PATTERN.fullmatch(value):
            raise ValueError(
                "DB_SCHEMA must be a lowercase PostgreSQL identifier "
                "(letters, digits, underscores; max 63 chars)"
            )
        return value

    @field_validator("mcp_host")
    @classmethod
    def _validate_loopback(cls, value: str) -> str:
        if value not in LOOPBACK_HOSTS:
            raise ValueError(
                "MCP_HOST must be a loopback address; MCP servers must never "
                "be exposed on the network"
            )
        return value

    @field_validator("mcp_shared_secret")
    @classmethod
    def _validate_secret_length(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 16:
            raise ValueError("MCP_SHARED_SECRET must be at least 16 characters")
        return value

    @model_validator(mode="after")
    def _validate_roles(self) -> Settings:
        app = self.db_app_user.lower()
        reader = self.db_reader_user.lower()
        owner = self.db_owner_user.lower()
        if app in {"postgres", owner}:
            raise ValueError("DB_APP_USER must not be a superuser or the DDL owner")
        if reader in {"postgres", owner, app}:
            raise ValueError("DB_READER_USER must be distinct from admin/owner/app")
        if self.app_env == "production" and self.log_format != "json":
            raise ValueError("LOG_FORMAT must be json in production")
        return self

    @property
    def allowed_extensions(self) -> frozenset[str]:
        values = {
            part.strip().lower()
            for part in self.allowed_transcript_extensions.split(",")
            if part.strip()
        }
        normalized = {value if value.startswith(".") else f".{value}" for value in values}
        if not normalized:
            raise ValueError("ALLOWED_TRANSCRIPT_EXTENSIONS must not be empty")
        return frozenset(normalized)

    @property
    def pii_entity_list(self) -> list[str]:
        entities = [item.strip().upper() for item in self.pii_entities.split(",") if item.strip()]
        if not entities:
            raise ValueError("PII_ENTITIES must not be empty")
        return entities

    @property
    def mcp_max_request_body_bytes(self) -> int:
        # Redacted text + risk summary + JSON envelope.
        return self.max_transcript_bytes + 1_048_576

    def app_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return self._database_url(self.db_app_user, self.db_app_password)

    def owner_database_url(self) -> str:
        return self._database_url(self.db_owner_user, self.db_owner_password)

    def reader_database_url(self) -> str:
        return self._database_url(self.db_reader_user, self.db_reader_password)

    def _database_url(self, user: str, password: SecretStr) -> str:
        return URL.create(
            drivername="postgresql+psycopg2",
            username=user,
            password=password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        ).render_as_string(hide_password=False)

    def _psql_dsn(self, user: str, password: SecretStr) -> str:
        """libpq keyword DSN for psycopg 3 (LangGraph checkpointer / async pool)."""
        # URL query encoding turns spaces into '+', which libpq does not decode
        # in an options value. make_conninfo quotes keyword values correctly.
        from psycopg.conninfo import make_conninfo

        return make_conninfo(
            host=self.db_host,
            port=self.db_port,
            dbname=self.db_name,
            user=user,
            password=password.get_secret_value(),
            options=(
                f"-c search_path={self.db_schema},public "
                f"-c statement_timeout={self.db_statement_timeout_ms}"
            ),
        )

    def owner_psql_dsn(self) -> str:
        return self._psql_dsn(self.db_owner_user, self.db_owner_password)

    def app_psql_dsn(self) -> str:
        return self._psql_dsn(self.db_app_user, self.db_app_password)

    def mcp_url(self, port: int) -> str:
        return f"http://{self.mcp_host}:{port}/mcp"

    def mcp_health_url(self, port: int) -> str:
        return f"http://{self.mcp_host}:{port}"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load and cache validated settings for the current process."""
    return Settings()


def reset_settings_cache() -> None:
    """Test helper: force the next get_settings() call to re-read the env."""
    get_settings.cache_clear()
