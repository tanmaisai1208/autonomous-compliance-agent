"""Domain-level persistence errors with PII-free public messages."""

from __future__ import annotations


class PersistenceError(Exception):
    """Base class for expected DB Writer failures."""

    public_message = "Persistence operation failed."


class AuditConflictError(PersistenceError):
    """The idempotency key exists but the supplied content does not match."""

    public_message = (
        "An audit run with this transcript_id already exists with different "
        "content; refusing to overwrite compliance evidence."
    )


class DatabaseUnavailableError(PersistenceError):
    """Transient connectivity failure that survived the configured retries."""

    public_message = (
        "The compliance database is temporarily unavailable after retries; retry the write later."
    )
