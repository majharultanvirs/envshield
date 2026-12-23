
"""Core data models for EnvShield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class Severity(StrEnum):
    """Severity level for a diagnostic finding."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True)
class EnvEntry:
    """A single parsed key-value entry from a .env file."""

    key: str
    value: str
    line_number: int
    raw_line: str
    quoted: str | None = None
    has_export_prefix: bool = False
    spacing_around_equals: bool = False
    has_trailing_whitespace: bool = False


@dataclass
class EnvDocument:
    """Parsed representation of a .env file."""

    source: str
    entries: list[EnvEntry] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, str]:
        """Return mapping of keys to their last defined value."""
        return {entry.key: entry.value for entry in self.entries}

    def duplicate_keys(self) -> dict[str, list[int]]:
        """Return keys that appear more than once with their line numbers."""
        seen: dict[str, list[int]] = {}

        for entry in self.entries:
            seen.setdefault(entry.key, []).append(entry.line_number)

        return {
            key: lines
            for key, lines in seen.items()
            if len(lines) > 1
        }


@dataclass(frozen=True)
class FieldRule:
    """Validation rule for a single environment variable."""

    key: str
    value_type: str = "str"
    required: bool = False
    default: str | None = None
    description: str | None = None
    secret: bool = False
    allow_empty: bool = False
    min_length: int | None = None
    max_length: int | None = None
    min_value: float | None = None
    max_value: float | None = None
    choices: tuple[str, ...] | None = None
    pattern: str | None = None
    schemes: tuple[str, ...] | None = None


@dataclass
class EnvSchema:
    """Collection of field rules loaded from a TOML or JSON schema."""

    source: str
    rules: dict[str, FieldRule] = field(default_factory=dict)
    allow_unknown: bool = True


@dataclass(frozen=True)
class Finding:
    """A single lint, validation, or security diagnostic."""

    code: str
    message: str
    severity: Severity
    category: str
    source: str = ""
    line_number: int | None = None
    key: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        return {
            "code": self.code,
            "message": self.message,
            "severity": self.severity.value,
            "category": self.category,
            "source": self.source,
            "line_number": self.line_number,
            "key": self.key,
        }


@dataclass
class Report:
    """Aggregated findings for one or more checks."""

    source: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        return [
            finding
            for finding in self.findings
            if finding.severity == Severity.ERROR
        ]

    @property
    def warnings(self) -> list[Finding]:
        return [
            finding
            for finding in self.findings
            if finding.severity == Severity.WARNING
        ]

    @property
    def is_valid(self) -> bool:
        return not self.errors

    def merge(self, other: Report) -> Report:
        """Return a new Report combining findings from self and other."""
        return Report(
            source=self.source,
            findings=[*self.findings, *other.findings],
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize report to a JSON-compatible dictionary."""
        return {
            "source": self.source,
            "valid": self.is_valid,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "findings": [
                finding.to_dict()
                for finding in self.findings
            ],
        }


@dataclass(frozen=True)
class DiffResult:
    """Comparison result between two .env files."""

    left_source: str
    right_source: str
    missing_in_right: list[str]
    extra_in_right: list[str]
    changed_keys: list[str]
    unchanged_keys: list[str]

    @property
    def has_drift(self) -> bool:
        return bool(
            self.missing_in_right
            or self.extra_in_right
            or self.changed_keys
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize diff result to a dictionary."""
        return {
            "left": self.left_source,
            "right": self.right_source,
            "has_drift": self.has_drift,
            "missing_in_right": self.missing_in_right,
            "extra_in_right": self.extra_in_right,
            "changed_keys": self.changed_keys,
            "unchanged_count": len(self.unchanged_keys),
        }


def resolve_safe_path(
    path: str | Path,
    base_dir: Path | None = None,
) -> Path:
    """Validate and resolve a file path against optional base directory confinement."""

    raw = Path(path)

    if "\x00" in str(path):
        raise ValueError("Path contains null byte.")

    resolved = raw.resolve(strict=False)

    if base_dir is not None:
        base_resolved = base_dir.resolve(strict=False)

        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            from envshield.exceptions import SecurityPathError

            raise SecurityPathError(
                f"Path '{path}' escapes allowed base directory "
                f"'{base_resolved}'."
            ) from exc

    return resolved
