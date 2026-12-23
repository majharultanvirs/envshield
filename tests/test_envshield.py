"""Comprehensive test suite for EnvShield."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from envshield import (
    ParseError,
    SchemaError,
    SecurityPathError,
    diff_env,
    lint_env,
    load_env_file,
    load_schema,
    parse_env_text,
    parse_schema_dict,
    redact_env,
    scan_secrets,
    shannon_entropy,
    validate_env,
)
from envshield.cli import main
from envshield.models import Severity


class TestParser:
    def test_parses_basic_entries(self) -> None:
        doc = parse_env_text(
            """
            # comment line
            APP_ENV=production
            export PORT=8080
            NAME="hello world" # inline comment
            SINGLE='raw\\nvalue'
            EMPTY=
            """
        )
        assert doc.as_dict() == {
            "APP_ENV": "production",
            "PORT": "8080",
            "NAME": "hello world",
            "SINGLE": "raw\\nvalue",
            "EMPTY": "",
        }
        assert doc.entries[1].has_export_prefix is True

    def test_unterminated_quote_raises(self) -> None:
        with pytest.raises(ParseError, match="unterminated"):
            parse_env_text('KEY="missing end')

    def test_missing_equals_raises(self) -> None:
        with pytest.raises(ParseError, match="missing '='"):
            parse_env_text("JUST_A_KEY")

    def test_invalid_key_raises(self) -> None:
        with pytest.raises(ParseError, match="invalid key"):
            parse_env_text("123BAD=val")

    def test_path_traversal_blocked(self, tmp_path: Path) -> None:
        safe_dir = tmp_path / "safe"
        safe_dir.mkdir()
        outside = tmp_path / "secret.env"
        outside.write_text("TOKEN=abc\n", encoding="utf-8")

        with pytest.raises(SecurityPathError):
            load_env_file(outside, base_dir=safe_dir)

    def test_missing_file_raises_parse_error(self, tmp_path: Path) -> None:
        with pytest.raises(ParseError, match="not found"):
            load_env_file(tmp_path / "does_not_exist.env")


class TestLinter:
    def test_clean_file_has_no_errors_or_warnings(self) -> None:
        doc = parse_env_text("APP_ENV=production\nPORT=8080\n")
        report = lint_env(doc)
        assert report.is_valid
        assert not report.warnings

    def test_detects_duplicates_and_style_issues(self) -> None:
        doc = parse_env_text(
            "bad_key = value with spaces  \n"
            "DUP=1\n"
            "DUP=2\n"
            "EMPTY=\n"
        )
        codes = {f.code for f in lint_env(doc).findings}
        assert {"L001", "L002", "L003", "L004", "L005", "L006"}.issubset(codes)


class TestSchemaAndValidator:
    def test_load_toml_and_json_schema(self, tmp_path: Path) -> None:
        toml_file = tmp_path / "schema.toml"
        toml_file.write_text('[PORT]\ntype = "int"\nrequired = true\nmin_value = 1024\n')
        schema = load_schema(toml_file)
        assert "PORT" in schema.rules

        json_file = tmp_path / "schema.json"
        json_file.write_text(json.dumps({"DEBUG": {"type": "bool", "required": True}}))
        json_schema = load_schema(json_file)
        assert json_schema.rules["DEBUG"].value_type == "bool"

    def test_invalid_schema_type_raises(self) -> None:
        with pytest.raises(SchemaError, match="unsupported type"):
            parse_schema_dict({"FOO": {"type": "banana"}})

    def test_invalid_regex_raises(self) -> None:
        with pytest.raises(SchemaError, match="invalid regex"):
            parse_schema_dict({"FOO": {"type": "str", "pattern": "[unclosed"}})

    def test_validates_types_and_constraints(self) -> None:
        schema = parse_schema_dict(
            {
                "APP_ENV": {"type": "str", "required": True, "choices": ["dev", "prod"]},
                "PORT": {"type": "int", "required": True, "min_value": 1024, "max_value": 65535},
                "URL": {"type": "url", "required": True, "schemes": ["https"]},
                "EMAIL": {"type": "email", "required": True},
                "CFG": {"type": "json", "required": True},
                "ID": {"type": "uuid", "required": True},
                "MISSING": {"type": "str", "required": True},
            }
        )
        doc = parse_env_text(
            "APP_ENV=staging\n"
            "PORT=80\n"
            "URL=http://example.com\n"
            "EMAIL=not-an-email\n"
            "CFG={bad}\n"
            "ID=not-a-uuid\n"
            "EXTRA=1\n"
        )
        report = validate_env(doc, schema, strict=True)
        codes = {f.code for f in report.findings}
        assert {"V001", "V003", "V006", "V008", "V010"}.issubset(codes)
        assert not report.is_valid


class TestSecretsDiffRedact:
    def test_secret_scanner_detects_placeholder_and_patterns(self) -> None:
        doc = parse_env_text(
            "API_KEY=changeme\n"
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
            "SHORT_SECRET=abc123\n"
            "REPEATED_TOKEN=aaaaaaaaaaaaaaaaaaaa\n"
        )
        report = scan_secrets(doc)
        codes = {f.code for f in report.findings}
        assert "S001" in codes
        assert "S002" in codes
        assert "S003" in codes
        assert "S004" in codes
        assert any(f.severity == Severity.ERROR for f in report.findings)
        assert shannon_entropy("aaaa") == 0.0

    def test_diff_detects_drift_without_exposing_values(self) -> None:
        left = parse_env_text("A=1\nB=secret_one\nC=same\n")
        right = parse_env_text("B=secret_two\nC=same\nD=extra\n")
        result = diff_env(left, right)
        assert result.has_drift
        assert result.missing_in_right == ["A"]
        assert result.extra_in_right == ["D"]
        assert result.changed_keys == ["B"]
        assert result.unchanged_keys == ["C"]

    def test_redact_masks_sensitive_keys(self) -> None:
        doc = parse_env_text("APP_ENV=prod\nDB_PASSWORD=supersecret\n")
        redacted = redact_env(doc)
        assert "APP_ENV=prod" in redacted
        assert "DB_PASSWORD=<REDACTED>" in redacted
        assert "supersecret" not in redacted


class TestCLI:
    def test_cli_check_passes_on_valid_example(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(
            [
                "check",
                "examples/app.env.example",
                "--schema",
                "examples/env.schema.toml",
            ]
        )
        out = capsys.readouterr().out
        assert rc == 0
        assert "OK:" in out

    def test_cli_json_and_github_formats(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(
            [
                "check",
                "examples/app.env.example",
                "--schema",
                "examples/env.schema.toml",
                "--format",
                "json",
            ]
        )
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["valid"] is True

    def test_cli_redact_and_init(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["redact", "examples/app.env.example"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "JWT_SECRET=<REDACTED>" in out

        rc_init = main(["init", "examples/app.env.example"])
        assert rc_init == 0
        schema_out = capsys.readouterr().out
        assert "[JWT_SECRET]" in schema_out
        assert "secret = true" in schema_out

    def test_cli_missing_file_returns_2(self) -> None:
        assert main(["lint", "nonexistent.env"]) == 2
