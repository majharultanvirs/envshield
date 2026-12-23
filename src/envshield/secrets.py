"""Secret detection and strength checks without exposing secret values."""

from __future__ import annotations

import math
import re
from collections import Counter

from envshield.models import EnvDocument, EnvSchema, Finding, Report, Severity

_SECRET_KEY_HINT_RE = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|AUTH)",
    re.IGNORECASE,
)

_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "password",
        "secret",
        "your_secret_here",
        "your-api-key",
        "replace_me",
        "replace-me",
        "todo",
        "fixme",
        "example",
        "dummy",
        "test",
        "placeholder",
        "none",
        "null",
    }
)

_KNOWN_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_sensitive_key(key: str, schema: EnvSchema | None = None) -> bool:
    """Determine whether a key likely holds sensitive data."""
    if schema and key in schema.rules and schema.rules[key].secret:
        return True
    return bool(_SECRET_KEY_HINT_RE.search(key))


def scan_secrets(
    document: EnvDocument,
    schema: EnvSchema | None = None,
    *,
    min_secret_length: int = 16,
    min_entropy: float = 3.0,
) -> Report:
    """Scan an EnvDocument for exposed token patterns and weak/placeholder secrets."""
    findings: list[Finding] = []

    for entry in document.entries:
        val = entry.value
        if not val:
            continue

        # Known high-confidence credential patterns
        for label, pattern in _KNOWN_TOKEN_PATTERNS:
            if pattern.search(val):
                findings.append(
                    Finding(
                        code="S001",
                        message=(
                            f"Potential {label} detected in '{entry.key}'. "
                            "Ensure this file is never committed."
                        ),
                        severity=Severity.WARNING,
                        category="secret",
                        source=document.source,
                        line_number=entry.line_number,
                        key=entry.key,
                    )
                )

        if not is_sensitive_key(entry.key, schema):
            continue

        if val.strip().lower() in _PLACEHOLDER_VALUES:
            findings.append(
                Finding(
                    code="S002",
                    message=f"Secret variable '{entry.key}' appears to use a placeholder value.",
                    severity=Severity.ERROR,
                    category="secret",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )
            continue

        if len(val) < min_secret_length:
            findings.append(
                Finding(
                    code="S003",
                    message=(
                        f"Secret variable '{entry.key}' is shorter than "
                        f"recommended minimum ({min_secret_length} characters)."
                    ),
                    severity=Severity.WARNING,
                    category="secret",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )

        entropy = shannon_entropy(val)
        if entropy < min_entropy:
            findings.append(
                Finding(
                    code="S004",
                    message=(
                        f"Secret variable '{entry.key}' has low entropy "
                        f"({entropy:.2f} < {min_entropy:.2f})."
                    ),
                    severity=Severity.WARNING,
                    category="secret",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )

    return Report(source=document.source, findings=findings)
