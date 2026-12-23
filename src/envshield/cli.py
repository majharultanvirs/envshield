
"""Command-line interface for EnvShield."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from envshield import __version__
from envshield.diff import diff_env
from envshield.exceptions import EnvShieldError
from envshield.linter import lint_env
from envshield.models import Report
from envshield.parser import load_env_file
from envshield.redact import redact_env
from envshield.reporting import (
    format_diff_text,
    format_report_github,
    format_report_json,
    format_report_text,
)
from envshield.schema import load_schema
from envshield.secrets import is_sensitive_key, scan_secrets


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default

    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default

    try:
        return float(raw)
    except ValueError:
        return default


def _emit_report(
    report: Report,
    fmt: str,
    fail_on_warning: bool = False,
) -> int:
    if fmt == "json":
        print(format_report_json(report))
    elif fmt == "github":
        output = format_report_github(report)
        if output:
            print(output)
    else:
        print(format_report_text(report))

    if report.errors:
        return 1

    if fail_on_warning and report.warnings:
        return 1

    return 0


def _build_parser() -> argparse.ArgumentParser:
    default_fmt = os.environ.get("ENVSHIELD_DEFAULT_FORMAT", "text")

    if default_fmt not in {"text", "json", "github"}:
        default_fmt = "text"

    parser = argparse.ArgumentParser(
        prog="envshield",
        description=(
            "Zero-dependency .env linter, schema validator, "
            "secret scanner, and redactor."
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"envshield {__version__}",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # lint
    p_lint = sub.add_parser(
        "lint",
        help="Lint a .env file for syntax and style issues.",
    )
    p_lint.add_argument("env_file", help="Path to the .env file.")
    p_lint.add_argument(
        "--format",
        choices=["text", "json", "github"],
        default=default_fmt,
    )
    p_lint.add_argument("--fail-on-warning", action="store_true")

    # validate
    p_val = sub.add_parser(
        "validate",
        help="Validate a .env file against a TOML/JSON schema.",
    )
    p_val.add_argument("env_file", help="Path to the .env file.")
    p_val.add_argument(
        "--schema",
        required=True,
        help="Path to .toml or .json schema file.",
    )
    p_val.add_argument(
        "--strict",
        action="store_true",
        help="Warn on undeclared variables.",
    )
    p_val.add_argument(
        "--format",
        choices=["text", "json", "github"],
        default=default_fmt,
    )
    p_val.add_argument("--fail-on-warning", action="store_true")

    # secrets
    p_sec = sub.add_parser(
        "secrets",
        help="Scan a .env file for weak or exposed secrets.",
    )
    p_sec.add_argument("env_file", help="Path to the .env file.")
    p_sec.add_argument(
        "--schema",
        help="Optional schema to mark secret fields.",
    )
    p_sec.add_argument(
        "--min-length",
        type=int,
        default=_env_int("ENVSHIELD_MIN_SECRET_LENGTH", 16),
    )
    p_sec.add_argument(
        "--min-entropy",
        type=float,
        default=_env_float("ENVSHIELD_MIN_ENTROPY", 3.0),
    )
    p_sec.add_argument(
        "--format",
        choices=["text", "json", "github"],
        default=default_fmt,
    )
    p_sec.add_argument("--fail-on-warning", action="store_true")

    # check (lint + validate + secrets)
    p_chk = sub.add_parser(
        "check",
        help="Run lint, optional schema validation, and secret scan.",
    )
    p_chk.add_argument("env_file", help="Path to the .env file.")
    p_chk.add_argument(
        "--schema",
        help="Optional .toml or .json schema file.",
    )
    p_chk.add_argument(
        "--strict",
        action="store_true",
        help="Warn on undeclared variables.",
    )
    p_chk.add_argument(
        "--min-length",
        type=int,
        default=_env_int("ENVSHIELD_MIN_SECRET_LENGTH", 16),
    )
    p_chk.add_argument(
        "--min-entropy",
        type=float,
        default=_env_float("ENVSHIELD_MIN_ENTROPY", 3.0),
    )
    p_chk.add_argument(
        "--format",
        choices=["text", "json", "github"],
        default=default_fmt,
    )
    p_chk.add_argument("--fail-on-warning", action="store_true")

    # diff
    p_diff = sub.add_parser(
        "diff",
        help="Detect key/value drift between two .env files.",
    )
    p_diff.add_argument("left_file", help="Baseline .env file.")
    p_diff.add_argument("right_file", help="Comparison .env file.")
    p_diff.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
    )

    # redact
    p_red = sub.add_parser(
        "redact",
        help="Print a redacted copy of a .env file.",
    )
    p_red.add_argument("env_file", help="Path to the .env file.")
    p_red.add_argument(
        "--schema",
        help="Optional schema to mark secret fields.",
    )
    p_red.add_argument(
        "--placeholder",
        default="<REDACTED>",
    )
    p_red.add_argument(
        "--all",
        action="store_true",
        dest="redact_all",
        help="Redact all values.",
    )

    # init
    p_init = sub.add_parser(
        "init",
        help="Generate a starter TOML schema from a .env file.",
    )
    p_init.add_argument("env_file", help="Path to the .env file.")

    return parser


def _generate_toml_schema(env_file: str) -> str:
    doc = load_env_file(env_file)

    lines: list[str] = ["# Generated by envshield init"]
    seen: set[str] = set()

    for entry in doc.entries:
        if entry.key in seen:
            continue

        seen.add(entry.key)

        lines.append(f"\n[{entry.key}]")
        lines.append('type = "str"')
        lines.append("required = true")

        if is_sensitive_key(entry.key):
            lines.append("secret = true")

    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "lint":
            doc = load_env_file(args.env_file)

            return _emit_report(
                lint_env(doc),
                args.format,
                args.fail_on_warning,
            )

        if args.command == "validate":
            doc = load_env_file(args.env_file)
            validation_schema = load_schema(args.schema)

            from envshield.validator import validate_env

            return _emit_report(
                validate_env(
                    doc,
                    validation_schema,
                    strict=args.strict,
                ),
                args.format,
                args.fail_on_warning,
            )

        if args.command == "secrets":
            doc = load_env_file(args.env_file)
            schema = load_schema(args.schema) if args.schema else None

            return _emit_report(
                scan_secrets(
                    doc,
                    schema,
                    min_secret_length=args.min_length,
                    min_entropy=args.min_entropy,
                ),
                args.format,
                args.fail_on_warning,
            )

        if args.command == "check":
            doc = load_env_file(args.env_file)
            report = lint_env(doc)

            schema = load_schema(args.schema) if args.schema else None

            if schema is not None:
                from envshield.validator import validate_env

                report = report.merge(
                    validate_env(doc, schema, strict=args.strict)
                )

            report = report.merge(
                scan_secrets(
                    doc,
                    schema,
                    min_secret_length=args.min_length,
                    min_entropy=args.min_entropy,
                )
            )

            return _emit_report(
                report,
                args.format,
                args.fail_on_warning,
            )

        if args.command == "diff":
            left = load_env_file(args.left_file)
            right = load_env_file(args.right_file)

            result = diff_env(left, right)

            if args.format == "json":
                print(json.dumps(result.to_dict(), indent=2))
            else:
                print(format_diff_text(result))

            return 1 if result.has_drift else 0

        if args.command == "redact":
            doc = load_env_file(args.env_file)
            schema = load_schema(args.schema) if args.schema else None

            sys.stdout.write(
                redact_env(
                    doc,
                    schema,
                    placeholder=args.placeholder,
                    redact_all=args.redact_all,
                )
            )

            return 0

        if args.command == "init":
            sys.stdout.write(_generate_toml_schema(args.env_file))
            return 0

    except EnvShieldError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
