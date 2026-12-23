# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-21

### Added

- Safe `.env` parser (`parser.py`) with line tracking, quote handling, inline comments, `export` prefix support, and path confinement checks.
- Native `tomllib` and JSON schema loader (`schema.py`).
- Syntax and style linter (`linter.py`) with rules `L001`–`L006`.
- Typed schema validator (`validator.py`) supporting `str`, `int`, `float`, `bool`, `url`, `email`, `json`, `list`, `uuid`, and `path`.
- Secret scanner (`secrets.py`) with known token patterns, placeholder checks, minimum length, and Shannon entropy checks.
- Environment drift detector (`diff.py`) and safe value redactor (`redact.py`).
- Text, JSON, and GitHub Actions annotation formatters (`reporting.py`).
- Command-line interface (`cli.py`) with `check`, `lint`, `validate`, `secrets`, `diff`, `redact`, and `init` commands.
- Automated `pytest` suite, documentation, and GitHub Actions CI workflow.
