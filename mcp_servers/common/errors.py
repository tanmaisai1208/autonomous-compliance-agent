"""Safe, typed errors for MCP tool boundaries.

Public messages never interpolate file contents, entity values, SQL, or
credentials. Internal logs use error types/codes rather than exception strings
unless a message is known to be PII-free.
"""

from __future__ import annotations


class ToolServiceError(Exception):
    """Expected service failure with a safe message for the MCP client."""

    code = "tool_error"
    public_message = "The tool could not complete the request."

    def __init__(self, public_message: str | None = None) -> None:
        self.public_message = public_message or type(self).public_message
        super().__init__(self.public_message)


class InvalidPathError(ToolServiceError):
    code = "invalid_path"
    public_message = "The requested path is outside the allowed transcript directory."


class UnsupportedFormatError(ToolServiceError):
    code = "unsupported_format"
    public_message = "Only .txt and .json transcript files are supported."


class TranscriptNotFoundError(ToolServiceError):
    code = "not_found"
    public_message = "The requested transcript file does not exist."


class TranscriptAccessError(ToolServiceError):
    code = "access_denied"
    public_message = "The transcript file could not be read due to access restrictions."


class TranscriptTooLargeError(ToolServiceError):
    code = "too_large"
    public_message = "The transcript exceeds the configured size limit."


class TranscriptParseError(ToolServiceError):
    code = "parse_error"
    public_message = "The transcript is empty or malformed for its declared format."


class InvalidToolInputError(ToolServiceError):
    code = "invalid_input"
    public_message = "The tool input failed schema validation."


def describe_validation_error(error: object) -> str:
    """Summarize Pydantic errors without echoing input values.

    ``ValidationError.__str__`` can include the offending input in some cases,
    which is unacceptable when the input may contain raw PII.
    """
    errors = getattr(error, "errors", None)
    if not callable(errors):
        return "invalid input"
    try:
        details = errors(include_input=False, include_url=False)
    except TypeError:  # pragma: no cover - older pydantic compatibility
        details = errors()
    parts: list[str] = []
    for item in details:
        location = ".".join(str(part) for part in item.get("loc", ())) or "<root>"
        error_type = str(item.get("type", "invalid"))
        parts.append(f"{location}: {error_type}")
    return "; ".join(parts) if parts else "invalid input"
