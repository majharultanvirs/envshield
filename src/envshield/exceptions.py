"""Domain-specific exception hierarchy for EnvShield."""

from __future__ import annotations


class EnvShieldError(Exception):
    """Base exception for all EnvShield errors."""


class ParseError(EnvShieldError):
    """Raised when a .env file cannot be parsed."""


class SchemaError(EnvShieldError):
    """Raised when a schema file is invalid or cannot be loaded."""


class SecurityPathError(EnvShieldError):
    """Raised when a file path fails security validation."""
