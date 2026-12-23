"""Case-insensitive HTTP header utilities shared across transport and processing layers."""

from __future__ import annotations

from collections.abc import Mapping

# Headers any browser sends to every host. Everything else a caller supplies is meant for the target.
GENERAL_HEADERS: frozenset[str] = frozenset(
    {"accept", "accept-language", "user-agent", "referer", "dnt", "sec-gpc", "cache-control", "pragma"}
)


def header_value(
    headers: Mapping[str, str] | None,
    name: str,
    default: str = "",
) -> str:
    """Return the value for header *name* case-insensitively, or *default*."""
    if not headers:
        return default
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return default if value is None else str(value)
    return default


def merge_headers(*mappings: Mapping[str, str] | None) -> dict[str, str]:
    """Merge header mappings case-insensitively (later mappings override earlier keys)."""
    merged: dict[str, str] = {}
    canonical_keys: dict[str, str] = {}
    for mapping in mappings:
        if not mapping:
            continue
        for key, value in mapping.items():
            key_str = str(key)
            lower_key = key_str.lower()
            prev = canonical_keys.get(lower_key)
            if prev is not None and prev != key_str:
                del merged[prev]
            canonical_keys[lower_key] = key_str
            merged[key_str] = str(value)
    return merged
