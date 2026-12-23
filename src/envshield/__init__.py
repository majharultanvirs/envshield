"""EnvShield: zero-dependency .env linter, validator, secret scanner, diff, and redactor."""

from envshield.diff import diff_env
from envshield.exceptions import EnvShieldError, ParseError, SchemaError, SecurityPathError
from envshield.linter import lint_env
from envshield.models import (
    DiffResult,
    EnvDocument,
    EnvEntry,
    EnvSchema,
    FieldRule,
    Finding,
    Report,
    Severity,
)
from envshield.parser import load_env_file, parse_env_text
from envshield.redact import redact_env
from envshield.schema import load_schema, parse_schema_dict
from envshield.secrets import is_sensitive_key, scan_secrets, shannon_entropy
from envshield.validator import validate_env

__version__ = "0.1.0"

__all__ = [
    "DiffResult",
    "EnvDocument",
    "EnvEntry",
    "EnvSchema",
    "EnvShieldError",
    "FieldRule",
    "Finding",
    "ParseError",
    "Report",
    "SchemaError",
    "SecurityPathError",
    "Severity",
    "__version__",
    "diff_env",
    "is_sensitive_key",
    "lint_env",
    "load_env_file",
    "load_schema",
    "parse_env_text",
    "parse_schema_dict",
    "redact_env",
    "scan_secrets",
    "shannon_entropy",
    "validate_env",
]
