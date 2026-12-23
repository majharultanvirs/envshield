"""Environment drift detection between two .env documents."""

from __future__ import annotations

from envshield.models import DiffResult, EnvDocument


def diff_env(left: EnvDocument, right: EnvDocument) -> DiffResult:
    """Compare two EnvDocuments and report missing, extra, and changed keys."""
    left_map = left.as_dict()
    right_map = right.as_dict()

    left_keys = set(left_map.keys())
    right_keys = set(right_map.keys())

    missing_in_right = sorted(left_keys - right_keys)
    extra_in_right = sorted(right_keys - left_keys)
    common = sorted(left_keys & right_keys)

    changed_keys = [k for k in common if left_map[k] != right_map[k]]
    unchanged_keys = [k for k in common if left_map[k] == right_map[k]]

    return DiffResult(
        left_source=left.source,
        right_source=right.source,
        missing_in_right=missing_in_right,
        extra_in_right=extra_in_right,
        changed_keys=changed_keys,
        unchanged_keys=unchanged_keys,
    )
