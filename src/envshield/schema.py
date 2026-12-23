"""TOML and JSON schema loader using Python's standard library (tomllib & json)."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from envshield.exceptions import SchemaError, SecurityPathError
from envshield.models import EnvSchema, FieldRule, resolve_safe_path

SUPPORTED_TYPES: frozenset[str] = frozenset(
    {"str", "int", "float", "bool", "url", "email", "json", "list", "uuid", "path"}
)

_ALLOWED_RULE_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "required",
        "default",
        "description",
        "secret",
        "allow_empty",
        "min_length",
        "max_length",
        "min_value",
        "max_value",
        "choices",
        "pattern",
        "schemes",
    }
)


def _parse_rule(key: str, raw: Any, source: str) -> FieldRule:
    if not isinstance(raw, dict):
        raise SchemaError(f"{source}: rule for '{key}' must be a table/object.")

    unknown = set(raw.keys()) - _ALLOWED_RULE_KEYS
    if unknown:
        unknown_list = ", ".join(sorted(unknown))
        raise SchemaError(f"{source}: unknown option(s) in rule '{key}': {unknown_list}")

    value_type = raw.get("type", "str")
    if not isinstance(value_type, str) or value_type not in SUPPORTED_TYPES:
        allowed = ", ".join(sorted(SUPPORTED_TYPES))
        raise SchemaError(
            f"{source}: unsupported type '{value_type}' for '{key}'. Choose from: {allowed}"
        )

    pattern = raw.get("pattern")
    if pattern is not None:
        if not isinstance(pattern, str):
            raise SchemaError(f"{source}: 'pattern' for '{key}' must be a string.")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise SchemaError(f"{source}: invalid regex pattern for '{key}': {exc}") from exc

    choices_raw = raw.get("choices")
    choices: tuple[str, ...] | None = None
    if choices_raw is not None:
        if not isinstance(choices_raw, list) or not all(isinstance(c, str) for c in choices_raw):
            raise SchemaError(f"{source}: 'choices' for '{key}' must be a list of strings.")
        choices = tuple(choices_raw)

    schemes_raw = raw.get("schemes")
    schemes: tuple[str, ...] | None = None
    if schemes_raw is not None:
        if not isinstance(schemes_raw, list) or not all(isinstance(s, str) for s in schemes_raw):
            raise SchemaError(f"{source}: 'schemes' for '{key}' must be a list of strings.")
        schemes = tuple(s.lower() for s in schemes_raw)

    min_length = raw.get("min_length")
    max_length = raw.get("max_length")
    if min_length is not None and (not isinstance(min_length, int) or isinstance(min_length, bool)):
        raise SchemaError(f"{source}: 'min_length' for '{key}' must be an integer.")
    if max_length is not None and (not isinstance(max_length, int) or isinstance(max_length, bool)):
        raise SchemaError(f"{source}: 'max_length' for '{key}' must be an integer.")
    if min_length is not None and max_length is not None and min_length > max_length:
        raise SchemaError(f"{source}: 'min_length' cannot exceed 'max_length' for '{key}'.")

    min_value = raw.get("min_value")
    max_value = raw.get("max_value")
    if min_value is not None and isinstance(min_value, bool):
        raise SchemaError(f"{source}: 'min_value' for '{key}' must be a number.")
    if max_value is not None and isinstance(max_value, bool):
        raise SchemaError(f"{source}: 'max_value' for '{key}' must be a number.")
    if min_value is not None and max_value is not None and min_value > max_value:
        raise SchemaError(f"{source}: 'min_value' cannot exceed 'max_value' for '{key}'.")

    default_val = raw.get("default")
    if default_val is not None:
        default_val = str(default_val)

    return FieldRule(
        key=key,
        value_type=value_type,
        required=bool(raw.get("required", False)),
        default=default_val,
        description=raw.get("description"),
        secret=bool(raw.get("secret", False)),
        allow_empty=bool(raw.get("allow_empty", False)),
        min_length=min_length,
        max_length=max_length,
        min_value=float(min_value) if min_value is not None else None,
        max_value=float(max_value) if max_value is not None else None,
        choices=choices,
        pattern=pattern,
        schemes=schemes,
    )


def parse_schema_dict(data: dict[str, Any], source: str = "<dict>") -> EnvSchema:
    """Build an EnvSchema from a decoded dictionary."""
    if not isinstance(data, dict):
        raise SchemaError(f"{source}: schema root must be a table/object.")

    allow_unknown = True
    meta = data.get("_meta")
    if isinstance(meta, dict):
        allow_unknown = bool(meta.get("allow_unknown", True))

    rules: dict[str, FieldRule] = {}
    for key, raw_rule in data.items():
        if key == "_meta":
            continue
        rules[key] = _parse_rule(key, raw_rule, source)

    return EnvSchema(source=source, rules=rules, allow_unknown=allow_unknown)


def load_schema(path: str | Path, *, base_dir: Path | None = None) -> EnvSchema:
    """Load an EnvSchema from a .toml or .json file."""
    try:
        resolved = resolve_safe_path(path, base_dir=base_dir)
    except ValueError as exc:
        raise SecurityPathError(str(exc)) from exc

    if not resolved.exists():
        raise SchemaError(f"Schema file not found: {resolved}")
    if not resolved.is_file():
        raise SchemaError(f"Schema path is not a regular file: {resolved}")

    suffix = resolved.suffix.lower()
    try:
        if suffix == ".toml":
            with resolved.open("rb") as fh:
                data = tomllib.load(fh)
        elif suffix == ".json":
            data = json.loads(resolved.read_text(encoding="utf-8"))
        else:
            raise SchemaError(
                f"Unsupported schema format '{suffix}'. Use '.toml' or '.json'."
            )
    except (OSError, tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        raise SchemaError(f"Failed to parse schema '{resolved}': {exc}") from exc

    return parse_schema_dict(data, source=str(resolved))
