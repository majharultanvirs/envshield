"""Style and syntax linter for .env files."""

from __future__ import annotations

import re

from envshield.models import EnvDocument, Finding, Report, Severity

_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def lint_env(document: EnvDocument) -> Report:
    """Run style and structural lint rules on a parsed EnvDocument."""
    findings: list[Finding] = []

    duplicates = document.duplicate_keys()
    for key, lines in duplicates.items():
        line_list = ", ".join(str(ln) for ln in lines)
        findings.append(
            Finding(
                code="L001",
                message=f"Duplicate key '{key}' defined on lines: {line_list}.",
                severity=Severity.ERROR,
                category="lint",
                source=document.source,
                line_number=lines[-1],
                key=key,
            )
        )

    for entry in document.entries:
        if not _UPPER_SNAKE_RE.match(entry.key):
            findings.append(
                Finding(
                    code="L002",
                    message=f"Key '{entry.key}' should use UPPER_SNAKE_CASE.",
                    severity=Severity.WARNING,
                    category="lint",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )

        if entry.spacing_around_equals:
            findings.append(
                Finding(
                    code="L003",
                    message=f"Remove extra whitespace around '=' for key '{entry.key}'.",
                    severity=Severity.WARNING,
                    category="lint",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )

        if entry.has_trailing_whitespace:
            findings.append(
                Finding(
                    code="L004",
                    message=f"Trailing whitespace on line {entry.line_number}.",
                    severity=Severity.WARNING,
                    category="lint",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )

        if entry.quoted is None and any(ch.isspace() for ch in entry.value):
            findings.append(
                Finding(
                    code="L005",
                    message=(
                        f"Unquoted value for '{entry.key}' contains whitespace; "
                        "wrap it in quotes."
                    ),
                    severity=Severity.WARNING,
                    category="lint",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )

        if entry.value == "":
            findings.append(
                Finding(
                    code="L006",
                    message=f"Key '{entry.key}' has an empty value.",
                    severity=Severity.INFO,
                    category="lint",
                    source=document.source,
                    line_number=entry.line_number,
                    key=entry.key,
                )
            )

    return Report(source=document.source, findings=findings)
