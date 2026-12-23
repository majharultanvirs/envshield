"""Typed schema validator for .env documents."""

from __future__ import annotations

import json
import re
import uuid
from urllib.parse import urlparse

from envshield.models import EnvDocument, EnvSchema, FieldRule, Finding, Report, Severity

_BOOL_VALUES = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _validate_type(value: str, rule: FieldRule) -> str | None:
    """Return an error message if value does not match rule.value_type, else None."""
    t = rule.value_type
    if t == "str":
        return None
    if t == "int":
        try:
            int(value)
        except ValueError:
            return f"Expected integer for '{rule.key}'."
        return None
    if t == "float":
        try:
            float(value)
        except ValueError:
            return f"Expected float for '{rule.key}'."
        return None
    if t == "bool":
        if value.lower() not in _BOOL_VALUES:
            return f"Expected boolean for '{rule.key}' (true/false/1/0/yes/no/on/off)."
        return None
    if t == "url":
        parsed = urlparse(value)
        if not parsed.scheme or not parsed.netloc:
            return f"Expected valid URL with scheme and host for '{rule.key}'."
        if rule.schemes and parsed.scheme.lower() not in rule.schemes:
            allowed = ", ".join(rule.schemes)
            return f"URL scheme '{parsed.scheme}' for '{rule.key}' not in allowed: {allowed}."
        return None
    if t == "email":
        if not _EMAIL_RE.match(value):
            return f"Expected valid email address for '{rule.key}'."
        return None
    if t == "json":
        try:
            json.loads(value)
        except json.JSONDecodeError as exc:
            return f"Expected valid JSON for '{rule.key}': {exc.msg}."
        return None
    if t == "uuid":
        try:
            uuid.UUID(value)
        except ValueError:
            return f"Expected valid UUID for '{rule.key}'."
        return None
    if t == "list":
        items = [item.strip() for item in value.split(",") if item.strip()]
        if not items and not rule.allow_empty:
            return f"Expected non-empty comma-separated list for '{rule.key}'."
        return None
    if t == "path":
        if "\x00" in value:
            return f"Path value for '{rule.key}' contains null byte."
        return None
    return f"Unsupported type '{t}' for '{rule.key}'."


def validate_env(
    document: EnvDocument,
    schema: EnvSchema,
    *,
    strict: bool = False,
) -> Report:
    """Validate an EnvDocument against an EnvSchema."""
    findings: list[Finding] = []
    values = document.as_dict()
    line_map = {entry.key: entry.line_number for entry in document.entries}

    for key, rule in schema.rules.items():
        if key not in values:
            if rule.required:
                findings.append(
                    Finding(
                        code="V001",
                        message=f"Required variable '{key}' is missing.",
                        severity=Severity.ERROR,
                        category="validation",
                        source=document.source,
                        key=key,
                    )
                )
            continue

        value = values[key]
        line_number = line_map.get(key)

        if value == "":
            if rule.required and not rule.allow_empty:
                findings.append(
                    Finding(
                        code="V002",
                        message=f"Required variable '{key}' must not be empty.",
                        severity=Severity.ERROR,
                        category="validation",
                        source=document.source,
                        line_number=line_number,
                        key=key,
                    )
                )
            continue

        type_err = _validate_type(value, rule)
        if type_err:
            findings.append(
                Finding(
                    code="V003",
                    message=type_err,
                    severity=Severity.ERROR,
                    category="validation",
                    source=document.source,
                    line_number=line_number,
                    key=key,
                )
            )
            continue

        if rule.min_length is not None and len(value) < rule.min_length:
            findings.append(
                Finding(
                    code="V004",
                    message=(
                        f"'{key}' length ({len(value)}) is less than "
                        f"minimum ({rule.min_length})."
                    ),
                    severity=Severity.ERROR,
                    category="validation",
                    source=document.source,
                    line_number=line_number,
                    key=key,
                )
            )

        if rule.max_length is not None and len(value) > rule.max_length:
            findings.append(
                Finding(
                    code="V005",
                    message=(
                        f"'{key}' length ({len(value)}) exceeds "
                        f"maximum ({rule.max_length})."
                    ),
                    severity=Severity.ERROR,
                    category="validation",
                    source=document.source,
                    line_number=line_number,
                    key=key,
                )
            )

        if rule.value_type in ("int", "float") and (
            rule.min_value is not None or rule.max_value is not None
        ):
            num = float(value)
            if rule.min_value is not None and num < rule.min_value:
                findings.append(
                    Finding(
                        code="V006",
                        message=f"'{key}' value ({value}) is below minimum ({rule.min_value}).",
                        severity=Severity.ERROR,
                        category="validation",
                        source=document.source,
                        line_number=line_number,
                        key=key,
                    )
                )
            if rule.max_value is not None and num > rule.max_value:
                findings.append(
                    Finding(
                        code="V007",
                        message=f"'{key}' value ({value}) exceeds maximum ({rule.max_value}).",
                        severity=Severity.ERROR,
                        category="validation",
                        source=document.source,
                        line_number=line_number,
                        key=key,
                    )
                )

        if rule.choices is not None and value not in rule.choices:
            allowed = ", ".join(rule.choices)
            findings.append(
                Finding(
                    code="V008",
                    message=f"'{key}' must be one of: {allowed}.",
                    severity=Severity.ERROR,
                    category="validation",
                    source=document.source,
                    line_number=line_number,
                    key=key,
                )
            )

        if rule.pattern is not None and not re.search(rule.pattern, value):
            findings.append(
                Finding(
                    code="V009",
                    message=f"'{key}' does not match required pattern '{rule.pattern}'.",
                    severity=Severity.ERROR,
                    category="validation",
                    source=document.source,
                    line_number=line_number,
                    key=key,
                )
            )

    if strict or not schema.allow_unknown:
        for entry in document.entries:
            if entry.key not in schema.rules:
                findings.append(
                    Finding(
                        code="V010",
                        message=f"Unknown variable '{entry.key}' is not declared in schema.",
                        severity=Severity.ERROR if not schema.allow_unknown else Severity.WARNING,
                        category="validation",
                        source=document.source,
                        line_number=entry.line_number,
                        key=entry.key,
                    )
                )

    return Report(source=document.source, findings=findings)
