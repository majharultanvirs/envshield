"""Safe redaction and .env.example template generation."""

from __future__ import annotations

from envshield.models import EnvDocument, EnvSchema
from envshield.secrets import is_sensitive_key


def redact_env(
    document: EnvDocument,
    schema: EnvSchema | None = None,
    *,
    placeholder: str = "<REDACTED>",
    redact_all: bool = False,
) -> str:
    """Render a .env document with sensitive values redacted."""
    lines: list[str] = []

    for entry in document.entries:
        value = (
            placeholder
            if redact_all or is_sensitive_key(entry.key, schema)
            else entry.value
        )
        lines.append(f"{entry.key}={value}")

    return "\n".join(lines) + ("\n" if lines else "")
