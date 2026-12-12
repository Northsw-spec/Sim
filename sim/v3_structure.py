"""Structural checks shared by graph resources and versioned facts."""
from __future__ import annotations

from typing import Any

from .domain import DocumentError, ID_RE
from .fact_schema import KIND_RE
from .v3_migration import MIGRATION_COLLECTIONS

Records = dict[str, dict[str, Any]]


def _error(code: str, message: str, path: str = "$") -> None:
    raise DocumentError(code, message, path)


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _error("INVALID_GRAPH", "expected object", path)
    return value


def _shape(value: dict[str, Any], required: set[str], optional: set[str], path: str) -> None:
    unknown = set(value) - required - optional
    missing = required - set(value)
    if unknown or missing:
        _error("INVALID_GRAPH_FIELDS", f"missing {sorted(missing)}; unexpected {sorted(unknown)}", path)


def _id(value: Any, path: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        _error("INVALID_IDENTIFIER", "identifier must be stable ASCII", path)
    return value


def _reference_id(value: Any, path: str) -> str:
    # Preserve missing-reference diagnostics for unknown strings. Reject
    # structured JSON before attempting to hash it in a resource index.
    if not isinstance(value, str):
        _error("INVALID_IDENTIFIER", "reference ID must be a string", path)
    return value


def _kind(value: Any, path: str) -> str:
    if not isinstance(value, str) or not KIND_RE.fullmatch(value) or len(value) > 160:
        _error("INVALID_KIND", "type must be a namespaced lower-case identifier", path)
    return value


def _unique(items: Any, path: str, ids: set[str]) -> dict[str, dict[str, Any]]:
    if not isinstance(items, list):
        _error("INVALID_GRAPH", "expected array", path)
    result: dict[str, dict[str, Any]] = {}
    for index, value in enumerate(items):
        item = _mapping(value, f"{path}[{index}]")
        identity = _id(item.get("id"), f"{path}[{index}].id")
        if identity in ids:
            _error("DUPLICATE_ID", "graph IDs are globally unique across elements, relations and facts", path)
        ids.add(identity)
        source = item.get("sourceIdentity")
        if source is not None:
            source = _mapping(source, f"{path}[{index}].sourceIdentity")
            _shape(source, {"collection", "id"}, set(), f"{path}[{index}].sourceIdentity")
            if source["collection"] not in MIGRATION_COLLECTIONS:
                _error("INVALID_SOURCE_IDENTITY", "unknown migration source collection", path)
            _id(source["id"], f"{path}[{index}].sourceIdentity.id")
        result[identity] = item
    return result
