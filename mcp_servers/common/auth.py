"""Constant-time shared-secret bearer authentication for loopback MCP calls."""

from __future__ import annotations

import secrets

from core.config import Settings
from core.logging import get_logger
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl, SecretStr

LOGGER = get_logger(__name__)


class SharedSecretVerifier(TokenVerifier):
    """Validate a locally provisioned bearer token without an OAuth server.

    This is deliberately a *local development* trust model: one process-wide
    secret, compared in constant time, with the scope required by every MCP
    endpoint. It is not a replacement for workload identity in production.
    """

    def __init__(
        self,
        secret: SecretStr,
        *,
        resource_server_url: str,
        required_scope: str,
        client_id: str,
    ) -> None:
        self._secret = secret.get_secret_value().encode("utf-8")
        self._resource_server_url = resource_server_url
        self._required_scope = required_scope
        self._client_id = client_id

    async def verify_token(self, token: str) -> AccessToken | None:
        presented = token.encode("utf-8")
        if not secrets.compare_digest(presented, self._secret):
            LOGGER.warning("mcp_bearer_token_rejected")
            return None
        return AccessToken(
            token=token,
            client_id=self._client_id,
            scopes=[self._required_scope],
            expires_at=None,
            resource=self._resource_server_url,
        )


def build_auth(settings: Settings, port: int) -> tuple[AuthSettings, SharedSecretVerifier]:
    """Build per-server auth settings bound to that server's resource URL."""
    base_url = f"http://{settings.mcp_host}:{port}"
    auth_settings = AuthSettings(
        issuer_url=AnyHttpUrl(base_url),
        resource_server_url=AnyHttpUrl(base_url),
        required_scopes=[settings.mcp_required_scope],
        validate_token_resource=True,
    )
    verifier = SharedSecretVerifier(
        settings.mcp_shared_secret,
        resource_server_url=base_url,
        required_scope=settings.mcp_required_scope,
        client_id=settings.mcp_client_id,
    )
    return auth_settings, verifier
