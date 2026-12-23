"""Safe .env file parser with line tracking and formatting metadata."""

from __future__ import annotations

import re
from pathlib import Path

from envshield.exceptions import ParseError, SecurityPathError
from envshield.models import EnvDocument, EnvEntry, resolve_safe_path

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")


def _strip_inline_comment(value: str) -> str:
    """Remove an unquoted inline comment starting with whitespace + '#'."""
    match = re.search(r"\s+#.*$", value)
    if match:
        return value[: match.start()].rstrip()
    return value


def _parse_value(raw_value: str, line_number: int) -> tuple[str, str | None]:
    """Parse a raw .env value, handling single/double quotes and inline comments."""
    stripped = raw_value.lstrip()
    if not stripped:
        return "", None

    if stripped[0] in ('"', "'"):
        quote = stripped[0]
        escaped = False
        chars: list[str] = []
        end_index = -1
        for idx in range(1, len(stripped)):
            ch = stripped[idx]
            if quote == '"' and escaped:
                escape_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                chars.append(escape_map.get(ch, ch))
                escaped = False
                continue
            if quote == '"' and ch == "\\":
                escaped = True
                continue
            if ch == quote:
                end_index = idx
                break
            chars.append(ch)

        if end_index == -1:
            raise ParseError(f"Line {line_number}: unterminated {quote} quote.")

        trailing = stripped[end_index + 1 :].strip()
        if trailing and not trailing.startswith("#"):
            raise ParseError(
                f"Line {line_number}: unexpected trailing characters after closing quote."
            )
        return "".join(chars), quote

    unquoted = _strip_inline_comment(stripped).rstrip()
    return unquoted, None


def parse_env_text(text: str, source: str = "<string>") -> EnvDocument:
    """Parse .env content from a string into an EnvDocument."""
    raw_lines = text.splitlines()
    entries: list[EnvEntry] = []

    for line_number, raw_line in enumerate(raw_lines, start=1):
        has_trailing_ws = raw_line != raw_line.rstrip(" \t")
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        has_export = False
        work = stripped
        if work.startswith("export ") or work.startswith("export\t"):
            has_export = True
            work = work[len("export") :].lstrip()

        if "=" not in work:
            raise ParseError(f"{source}:{line_number}: missing '=' delimiter.")

        raw_key, raw_value = work.split("=", 1)
        spacing_around_equals = raw_key.endswith((" ", "\t")) or raw_value.startswith((" ", "\t"))
        key = raw_key.strip()

        if not key:
            raise ParseError(f"{source}:{line_number}: empty key before '='.")
        if not _KEY_RE.match(key):
            raise ParseError(f"{source}:{line_number}: invalid key name '{key}'.")

        value, quoted = _parse_value(raw_value, line_number)
        entries.append(
            EnvEntry(
                key=key,
                value=value,
                line_number=line_number,
                raw_line=raw_line,
                quoted=quoted,
                has_export_prefix=has_export,
                spacing_around_equals=spacing_around_equals,
                has_trailing_whitespace=has_trailing_ws,
            )
        )

    return EnvDocument(source=source, entries=entries, raw_lines=raw_lines)


def load_env_file(
    path: str | Path,
    *,
    base_dir: Path | None = None,
    encoding: str = "utf-8",
    max_bytes: int = 10 * 1024 * 1024,
) -> EnvDocument:
    """Safely read and parse a .env file from disk."""
    try:
        resolved = resolve_safe_path(path, base_dir=base_dir)
    except ValueError as exc:
        raise SecurityPathError(str(exc)) from exc

    if not resolved.exists():
        raise ParseError(f"Environment file not found: {resolved}")
    if not resolved.is_file():
        raise ParseError(f"Path is not a regular file: {resolved}")
    if resolved.stat().st_size > max_bytes:
        raise ParseError(f"Environment file exceeds maximum size ({max_bytes} bytes): {resolved}")

    try:
        content = resolved.read_text(encoding=encoding)
    except OSError as exc:
        raise ParseError(f"Could not read '{resolved}': {exc}") from exc

    return parse_env_text(content, source=str(resolved))
