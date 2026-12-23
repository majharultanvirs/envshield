"""Output formatters for text, JSON, and GitHub Actions annotations."""

from __future__ import annotations

import json

from envshield.models import DiffResult, Report, Severity


def format_report_text(report: Report) -> str:
    """Format a Report as human-readable terminal text."""
    if not report.findings:
        return f"OK: {report.source} (0 errors, 0 warnings)"

    lines: list[str] = []
    for finding in report.findings:
        loc = f"{finding.source}:{finding.line_number}" if finding.line_number else finding.source
        level = finding.severity.value.upper()
        lines.append(f"[{level}] {finding.code} ({loc}): {finding.message}")

    summary = (
        f"Summary for {report.source}: "
        f"{len(report.errors)} error(s), {len(report.warnings)} warning(s)"
    )
    lines.append(summary)
    return "\n".join(lines)


def format_report_json(report: Report) -> str:
    """Format a Report as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_report_github(report: Report) -> str:
    """Format a Report as GitHub Actions workflow annotation commands."""
    lines: list[str] = []
    for finding in report.findings:
        cmd = "error" if finding.severity == Severity.ERROR else "warning"
        if finding.severity == Severity.INFO:
            cmd = "notice"
        loc = f"file={finding.source}"
        if finding.line_number:
            loc += f",line={finding.line_number}"
        lines.append(f"::{cmd} {loc}::{finding.code}: {finding.message}")
    return "\n".join(lines)


def format_diff_text(diff: DiffResult) -> str:
    """Format a DiffResult without exposing raw secret values."""
    lines = [f"Comparing {diff.left_source} -> {diff.right_source}"]
    if not diff.has_drift:
        lines.append(f"No drift detected ({len(diff.unchanged_keys)} matching key(s)).")
        return "\n".join(lines)
    if diff.missing_in_right:
        lines.append(f"Missing in {diff.right_source}: {', '.join(diff.missing_in_right)}")
    if diff.extra_in_right:
        lines.append(f"Extra in {diff.right_source}: {', '.join(diff.extra_in_right)}")
    if diff.changed_keys:
        lines.append(f"Changed values (redacted): {', '.join(diff.changed_keys)}")
    return "\n".join(lines)
