"""Bearer authentication for the REST API, shared with the MCP trust boundary."""

from __future__ import annotations

import secrets

from core.config import get_settings
from fastapi import HTTPException, Request

_UNAUTHORIZED = HTTPException(
    status_code=401,
    detail="Missing or malformed bearer token",
    headers={"WWW-Authenticate": "Bearer"},
)


async def require_bearer(request: Request) -> None:
    """Constant-time comparison against the configured loopback shared secret."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer ") or len(header) <= 7:
        raise _UNAUTHORIZED
    expected = get_settings().mcp_shared_secret.get_secret_value()
    if not secrets.compare_digest(header[7:], expected):
        raise HTTPException(status_code=403, detail="Bearer token rejected")
