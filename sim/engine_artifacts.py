"""Version-pinned engine artifact identity helpers."""

from __future__ import annotations

from typing import Any


PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION = 2
PRODUCT_EXTENSION_ENGINE_FIELDS = frozenset({
    "omnetpp", "omnetppBuild", "inet", "inetLibrarySha256",
    "oppRunSha256", "oppEnvSha256", "activateScriptSha256",
})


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


def product_extension_engine_matches(
    build_identity: Any, runtime_identity: Any,
) -> bool:
    """Require a product extension to bind to the complete pinned toolchain.

    Version labels and the INET shared library alone do not identify the
    environment that compiled a C++ extension. Every engine artifact used by
    the build must match the runtime artifact hashes exactly.
    """
    if (type(build_identity) is not dict or type(runtime_identity) is not dict
            or set(build_identity) != PRODUCT_EXTENSION_ENGINE_FIELDS
            or set(runtime_identity) != PRODUCT_EXTENSION_ENGINE_FIELDS):
        return False
    return all(
        type(build_identity[field]) is str
        and type(runtime_identity[field]) is str
        and build_identity[field] == runtime_identity[field]
        for field in PRODUCT_EXTENSION_ENGINE_FIELDS
    )
