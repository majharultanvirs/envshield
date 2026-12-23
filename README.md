# EnvShield

Zero-dependency Python library and CLI to **lint**, **validate**, **scan for secrets**, **detect drift**, and **redact** `.env` files before deployment or CI.

## Problem Statement

Modern applications rely on `.env` files for configuration and secrets, yet they are rarely checked until production fails:

- Typos, missing variables, or wrong types (e.g., `PORT=abc`) crash services at startup.
- Duplicate keys silently override earlier values.
- Placeholder or low-entropy secrets (e.g., `API_KEY=changeme`) slip into staging or production.
- Comparing `.env.development` and `.env.production` often risks exposing raw secret values.

Existing tools address fragments of this problem (such as style-only linters like `dotenv-linter` or schema validators with constrained custom TOML parsers). **EnvShield** unifies syntax linting, full standard-library `tomllib`/JSON schema validation, secret-pattern & entropy scanning, redacted drift detection, and safe redaction in one zero-dependency Python 3.11+ package.

## Key Features

- **Zero runtime dependencies** — pure Python 3.11+ standard library (`tomllib`, `json`, `re`, `argparse`, `urllib.parse`, `uuid`).
- **Syntax & Style Linting (`lint`)** — detects duplicate keys (`L001`), non-`UPPER_SNAKE_CASE` keys (`L002`), spacing around `=` (`L003`), trailing whitespace (`L004`), unquoted values with spaces (`L005`), and empty values (`L006`).
- **Typed Schema Validation (`validate`)** — supports `str`, `int`, `float`, `bool`, `url` (with scheme allowlists), `email`, `json`, `list`, `uuid`, and `path`, plus `required`, `allow_empty`, `min_length`, `max_length`, `min_value`, `max_value`, `choices`, `pattern`, and `strict` mode.
- **Secret Scanning (`secrets`)** — flags known token patterns (AWS, GitHub, Slack, private key headers), placeholder values, short secrets, and low Shannon entropy without ever printing the secret value.
- **Drift Detection (`diff`)** — reports missing, extra, and changed keys between two `.env` files without leaking values.
- **Safe Redaction (`redact`) & Starter Schema (`init`)** — masks sensitive values for safe sharing or `.env.example` generation, and scaffolds a `.toml` schema from an existing file.
- **CI-Ready Outputs** — `text`, `json`, and `github` (GitHub Actions workflow annotations) formats with deterministic exit codes (`0` clean, `1` errors/drift, `2` usage/IO error).

## Architecture Overview

```text
src/envshield/
  __init__.py     Public API exports and package version
  exceptions.py   Domain exceptions (EnvShieldError, ParseError, SchemaError, SecurityPathError)
  models.py       Typed dataclasses (EnvDocument, EnvSchema, FieldRule, Finding, Report, DiffResult)
  parser.py       Safe .env parser with line tracking and base-dir path validation
  schema.py       Native tomllib & json schema loader
  linter.py       Style and structural lint rules (L001-L006)
  validator.py    Typed value and constraint validator (V001-V010)
  secrets.py      Token pattern, placeholder, length, and entropy scanner (S001-S004)
  diff.py         Environment drift comparator
  redact.py       Sensitive-value redactor
  reporting.py    Text, JSON, and GitHub Actions formatters
  cli.py          argparse CLI entrypoint
```

## Technology Stack

- **Language:** Python 3.11+
- **Runtime Dependencies:** None (standard library only)
- **Testing & Quality:** `pytest`, `ruff`, `mypy` (strict mode)
- **CI/CD:** GitHub Actions

## Installation

```bash
pip install -e .
```

For development (testing, linting, type checking):

```bash
pip install -e ".[dev]"
```

## Quick Start

Run all checks (lint + schema validation + secret scan) against the bundled example:

```bash
envshield check examples/app.env.example --schema examples/env.schema.toml
```

## Usage Examples

```bash
# Lint only
envshield lint .env

# Validate against a TOML or JSON schema in strict mode
envshield validate .env --schema env.schema.toml --strict

# Scan for weak or exposed secrets
envshield secrets .env --min-length 20 --min-entropy 3.5

# Emit GitHub Actions annotations
envshield check .env --schema env.schema.toml --format github

# Compare two environments without leaking secret values
envshield diff .env.development .env.production

# Print a redacted copy suitable for sharing or .env.example
envshield redact .env > .env.example

# Generate a starter TOML schema from an existing .env file
envshield init .env > env.schema.toml
```

### Python API

```python
from envshield import lint_env, load_env_file, load_schema, scan_secrets, validate_env

doc = load_env_file("examples/app.env.example")
schema = load_schema("examples/env.schema.toml")

report = lint_env(doc).merge(validate_env(doc, schema)).merge(scan_secrets(doc, schema))
if not report.is_valid:
    for err in report.errors:
        print(f"{err.code}: {err.message}")
    raise SystemExit(1)
```

## Configuration

Optional environment variables for CLI defaults (see `.env.example`):

| Variable | Default | Description |
| --- | --- | --- |
| `ENVSHIELD_DEFAULT_FORMAT` | `text` | Default output format (`text`, `json`, `github`). |
| `ENVSHIELD_MIN_SECRET_LENGTH` | `16` | Minimum recommended length for secret values. |
| `ENVSHIELD_MIN_ENTROPY` | `3.0` | Minimum Shannon entropy (bits/char) for secret values. |

## Testing

```bash
pytest -v
ruff check src tests
mypy src
```

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.

## Roadmap

- [ ] SARIF 2.1.0 output format for native GitHub Code Scanning uploads
- [ ] Pre-commit hook definition (`.pre-commit-hooks.yaml`)
- [ ] Custom rule plugin interface for organization-specific secret patterns
- [ ] Multi-file recursive directory scanning

## Security

Please report security vulnerabilities responsibly as described in [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

Design guided by [Twelve-Factor App](https://12factor.net/), [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org/), [PEP 8 / PEP 257 / PEP 484](https://peps.python.org/), and [Semantic Versioning](https://semver.org/).
