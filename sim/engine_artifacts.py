"""Version-pinned engine artifact identity helpers."""

from __future__ import annotations

from typing import Any


def accepted_engine_hashes(pin: dict[str, Any], key: str) -> frozenset[str]:
    """Return the primary artifact hash and any explicitly pinned portable variants."""
    values: list[Any] = [pin.get(key)]
    additional = pin.get(f"{key}Alternates", [])
    if isinstance(additional, list):
        values.extend(additional)
    return frozenset(
        value for value in values
        if isinstance(value, str) and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def engine_hash_is_pinned(pin: dict[str, Any], key: str, actual: str) -> bool:
    return actual in accepted_engine_hashes(pin, key)
