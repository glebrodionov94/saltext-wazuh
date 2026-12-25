"""Redacted API exceptions; never include response bodies or credentials."""


class WazuhError(Exception):
    """Base exception for the extension."""


class ConfigError(WazuhError):
    """Invalid or missing configuration."""


class APIError(WazuhError):
    """HTTP or API-level failure."""

    def __init__(self, message, status=None, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


class ProtocolError(WazuhError):
    """Unexpected or unsafe response."""


class NotSupported(WazuhError):
    """The selected API version does not support this operation."""
