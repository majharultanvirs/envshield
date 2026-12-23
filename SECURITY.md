# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (under the repository's **Security** tab). Include:

- A clear description of the issue.
- Steps to reproduce or a minimal proof of concept.
- Potential impact and suggested remediation, if known.

We will acknowledge receipt within 72 hours and provide a remediation timeline after triage.

## Security Design Principles

- Zero runtime dependencies to minimize supply-chain risk.
- Path confinement helper (`resolve_safe_path`) to guard against directory traversal.
- File size limit in `load_env_file` (default 10 MB) to prevent excessive memory use.
- Diagnostic reports, diffs, and annotations never print raw secret values.
