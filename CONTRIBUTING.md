# Contributing to EnvShield

Thank you for your interest in contributing to EnvShield!

## Getting Started

1. Fork the repository and clone it locally.
2. Create a virtual environment with Python 3.11+:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   ```
3. Create a feature branch:
   ```bash
   git checkout -b feat/your-feature-name
   ```

## Development Checks

Before submitting a pull request, run:

```bash
pytest -v
ruff check src tests
mypy src
```

## Pull Request Guidelines

- Keep changes focused and minimal.
- Add or update tests for every behavior change.
- Follow PEP 8, PEP 257, and strict type annotations (PEP 484).
- Never commit real `.env` files, credentials, or secrets.
- Use clear commit messages and describe your change in the PR template.

## Reporting Bugs & Requesting Features

Use the GitHub Issue templates in `.github/ISSUE_TEMPLATE/` and include reproducible steps whenever possible.
