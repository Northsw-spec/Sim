"""Versioned declarative fact schema reader and protocol-neutral value grammar.

The v3 graph validator owns graph identity and references; this layer alone
validates field schema definitions and typed data value constraints. It does
not import the compiler, run INET or activate protocol adapters.
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from .domain import DocumentError, TIME_RE

KIND_RE = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")


def _error(code: str, message: str, path: str = "$") -> None:
    raise DocumentError(code, message, path)


def load_fact_catalogue(path: Path) -> dict[str, Any]:
    catalogue = json.loads(path.read_text(encoding="utf-8"))
    if catalogue.get("schemaVersion") != 1 or not isinstance(catalogue.get("kinds"), dict):
        _error("INVALID_FACT_CATALOGUE", "unsupported fact catalogue format")
    for key, definition in catalogue["kinds"].items():
        kind, sep, version = key.rpartition("@")
        if not sep or not KIND_RE.fullmatch(kind) or not version.isdecimal() or int(version) < 1 or not isinstance(definition, dict):
            _error("INVALID_FACT_CATALOGUE", "facts require namespaced kind@positive-integer-version")
        fields = definition.get("fields", {})
        if not isinstance(fields, dict) or len(fields) > 256:
            _error("INVALID_FACT_CATALOGUE", "fact field definitions must be bounded")
        for field_name, field_schema in fields.items():
            if not isinstance(field_name, str) or not field_name or len(field_name) > 128:
                _error("INVALID_FACT_CATALOGUE", "invalid field name")
            _check_field_schema(field_schema, key + "." + field_name)
    return catalogue["kinds"]


MAX_FIELD_SCHEMA_DEPTH = 12
SUPPORTED_FIELD_TYPES = frozenset({
    "string", "integer", "ipv4", "cidr4", "duration", "boolean", "object", "array",
})


def _check_field_schema(definition: Any, path: str, depth: int = 0) -> None:
    """Fail closed on ill-formed declarative constraints, including nested ones."""
    if depth > MAX_FIELD_SCHEMA_DEPTH or not isinstance(definition, dict):
        _error("INVALID_FACT_CATALOGUE", "field schema exceeds bounded depth or is not an object", path)
    kind = definition.get("type")
    allowed = {
        "string": {"type", "enum"},
        "integer": {"type", "minimum", "maximum", "enum"},
        "ipv4": {"type", "enum"}, "cidr4": {"type", "enum"},
        "duration": {"type", "enum"}, "boolean": {"type", "enum"},
        "object": {"type", "minProperties", "maxProperties", "values"},
        "array": {"type", "minItems", "maxItems", "items"},
    }
    if kind not in SUPPORTED_FIELD_TYPES or set(definition) - allowed[kind]:
        _error("INVALID_FACT_CATALOGUE", "unsupported field schema type or option", path)
    if "enum" in definition and (not isinstance(definition["enum"], list)
                                  or not 1 <= len(definition["enum"]) <= 256):
        _error("INVALID_FACT_CATALOGUE", "enum must be a nonempty bounded list", path)
    for lower, upper in (("minimum", "maximum"), ("minItems", "maxItems"),
                         ("minProperties", "maxProperties")):
        if lower in definition or upper in definition:
            low, high = definition.get(lower, 0), definition.get(upper, 2**31 - 1)
            if type(low) is not int or type(high) is not int or low < 0 or high < low:
                _error("INVALID_FACT_CATALOGUE", "invalid schema numeric bound", path)
    if kind == "array" and "items" in definition:
        _check_field_schema(definition["items"], path + ".items", depth + 1)
    if kind == "object" and "values" in definition:
        _check_field_schema(definition["values"], path + ".values", depth + 1)


def _field(value: Any, definition: dict[str, Any], path: str, depth: int = 0) -> None:
    """Recursive protocol-neutral value validator with explicit schema budgets."""
    if depth > MAX_FIELD_SCHEMA_DEPTH:
        _error("INVALID_FACT_VALUE", "nested fact schema exceeds depth budget", path)
    kind = definition["type"]
    if kind == "string":
        if not isinstance(value, str) or not value or len(value) > 8192:
            _error("INVALID_FACT_VALUE", "expected non-empty bounded string", path)
    elif kind == "integer":
        if type(value) is not int or value < definition.get("minimum", 0) or value > definition.get("maximum", 2**31 - 1):
            _error("INVALID_FACT_VALUE", "invalid integer range", path)
    elif kind in {"ipv4", "cidr4"}:
        try:
            if not isinstance(value, str):
                raise ValueError("not a string")
            if kind == "ipv4":
                ipaddress.IPv4Address(value)
            else:
                ipaddress.IPv4Network(value, strict=True)
        except ValueError as error:
            _error("INVALID_FACT_VALUE", str(error), path)
    elif kind == "duration":
        if not isinstance(value, str) or not TIME_RE.fullmatch(value):
            _error("INVALID_FACT_VALUE", "expected an explicit bounded duration", path)
    elif kind == "boolean":
        if type(value) is not bool:
            _error("INVALID_FACT_VALUE", "expected boolean", path)
    elif kind == "object":
        if not isinstance(value, dict):
            _error("INVALID_FACT_VALUE", "expected object", path)
        if not definition.get("minProperties", 0) <= len(value) <= definition.get("maxProperties", 2**31 - 1):
            _error("INVALID_FACT_VALUE", "object cardinality out of bounds", path)
        if "values" in definition:
            for name, child in value.items():
                _field(child, definition["values"], path + "." + name, depth + 1)
    elif kind == "array":
        if not isinstance(value, list):
            _error("INVALID_FACT_VALUE", "expected array", path)
        if not definition.get("minItems", 0) <= len(value) <= definition.get("maxItems", 2**31 - 1):
            _error("INVALID_FACT_VALUE", "array cardinality out of bounds", path)
        if "items" in definition:
            for index, child in enumerate(value):
                _field(child, definition["items"], f"{path}[{index}]", depth + 1)
    else:
        _error("INVALID_FACT_CATALOGUE", "unknown catalogue field type", path)
    if "enum" in definition and not any(
        type(item) is type(value) and item == value for item in definition["enum"]
    ):
        _error("INVALID_FACT_VALUE", "value outside schema enumeration", path)


