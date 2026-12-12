"""Canonical JSON and native NED/INI literal serialization.

Shared by independent renderers; never parses a protocol or runs a motor.
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping

from .domain import DocumentError


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _ned_identifier(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


def _literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, Mapping):
        kind = value["type"]
        payload = value["value"]
        if kind in {"duration", "quantity"}:
            return payload
        if kind == "xml":
            return f"xml({json.dumps(payload, ensure_ascii=False)})"
        if kind == "map":
            return _map_literal(payload)
        if kind == "list":
            return _list_literal(payload)
    raise DocumentError("UNSUPPORTED_VALUE_TYPE", "value cannot be emitted as an INI literal")


def _data_literal(value: Any) -> str:
    if isinstance(value, Mapping):
        return _map_literal(value)
    if isinstance(value, list):
        return _list_literal(value)
    return _literal(value)


def _map_literal(value: Mapping[str, Any]) -> str:
    if not value:
        return "{}"
    pairs = (f"{json.dumps(key, ensure_ascii=False)} : {_data_literal(child)}" for key, child in sorted(value.items()))
    return "{" + ", ".join(pairs) + "}"


def _list_literal(value: list[Any]) -> str:
    return "[" + ", ".join(_data_literal(child) for child in value) + "]"


