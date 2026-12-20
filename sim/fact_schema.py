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
ROLE_RE = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*$")


def _error(code: str, message: str, path: str = "$") -> None:
    raise DocumentError(code, message, path)


def load_fact_catalogue(path: Path) -> dict[str, Any]:
    try:
        catalogue = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        _error("INVALID_FACT_CATALOGUE", "cannot read fact catalogue: " + type(error).__name__)
    if (not isinstance(catalogue, dict) or type(catalogue.get("schemaVersion")) is not int
            or catalogue["schemaVersion"] != 1 or not isinstance(catalogue.get("kinds"), dict)):
        _error("INVALID_FACT_CATALOGUE", "unsupported fact catalogue format")
    for key, definition in catalogue["kinds"].items():
        kind, sep, version = key.rpartition("@")
        if (not sep or not KIND_RE.fullmatch(kind) or not version.isascii()
                or not version.isdecimal() or len(version) > 5
                or not 1 <= int(version) <= 65535 or not isinstance(definition, dict)):
            _error("INVALID_FACT_CATALOGUE", "facts require namespaced kind@positive-integer-version")
        fields = definition.get("fields", {})
        if not isinstance(fields, dict) or len(fields) > 256:
            _error("INVALID_FACT_CATALOGUE", "fact field definitions must be bounded")
        for field_name, field_schema in fields.items():
            if not isinstance(field_name, str) or not field_name or len(field_name) > 128:
                _error("INVALID_FACT_CATALOGUE", "invalid field name")
            _check_field_schema(field_schema, key + "." + field_name)
        _check_fact_schema(definition, key, fields)
    return catalogue["kinds"]


def _check_fact_schema(schema: dict[str, Any], key: str, fields: dict[str, Any]) -> None:
    """Validate graph constraints before any document uses the catalogue."""
    def fail() -> None:
        _error("INVALID_FACT_CATALOGUE", "invalid fact ownership or reference schema", key)

    def names(value: Any, pattern: re.Pattern[str], *, nonempty: bool = False) -> bool:
        return (type(value) is list and (bool(value) or not nonempty)
                and all(type(item) is str and pattern.fullmatch(item) for item in value)
                and len(value) == len(set(value)))

    if set(schema) - {"ownerKinds", "fields", "required", "roles", "uniqueFields",
                      "exclusiveRoles", "arbitraryData"}:
        fail()
    if (not names(schema.get("ownerKinds", []), KIND_RE)
            or type(schema.get("arbitraryData", False)) is not bool
            or type(schema.get("required", [])) is not list
            or any(type(name) is not str or name not in fields
                   for name in schema.get("required", []))
            or len(set(schema.get("required", []))) != len(schema.get("required", []))):
        fail()
    roles = schema.get("roles", {})
    if type(roles) is not dict:
        fail()
    for role, rule in roles.items():
        if (type(role) is not str or not ROLE_RE.fullmatch(role) or type(rule) is not dict
                or set(rule) - {"targetKinds", "minimum", "maximum", "sameOwner"}
                or not names(rule.get("targetKinds"), KIND_RE, nonempty=True)
                or type(rule.get("sameOwner", False)) is not bool):
            fail()
        low, high = rule.get("minimum", 0), rule.get("maximum", 100_000)
        if type(low) is not int or type(high) is not int or not 0 <= low <= high <= 100_000:
            fail()
    unique = schema.get("uniqueFields", [])
    if type(unique) is not list or any(
        type(group) is not list or not group
        or any(type(name) is not str or name not in fields for name in group)
        or len(set(group)) != len(group) for group in unique
    ):
        fail()
    exclusive = schema.get("exclusiveRoles", [])
    if type(exclusive) is not list or any(
        type(rule) is not dict or set(rule) != {"role", "conflictsWith"}
        or type(rule["role"]) is not str or type(rule["conflictsWith"]) is not str
        or rule["role"] not in roles or rule["conflictsWith"] not in roles
        for rule in exclusive
    ):
        fail()


MAX_FIELD_SCHEMA_DEPTH = 12
SUPPORTED_FIELD_TYPES = frozenset({
    "string", "integer", "ipv4", "cidr4", "ipv6", "cidr6",
    "duration", "boolean", "object", "array",
})


def _check_field_schema(definition: Any, path: str, depth: int = 0) -> None:
    """Fail closed on ill-formed declarative constraints, including nested ones."""
    if depth > MAX_FIELD_SCHEMA_DEPTH or not isinstance(definition, dict):
        _error("INVALID_FACT_CATALOGUE", "field schema exceeds bounded depth or is not an object", path)
    kind = definition.get("type")
    allowed = {
        "string": {"type", "minLength", "maxLength", "asciiOnly", "printableOnly", "enum"},
        "integer": {"type", "minimum", "maximum", "enum"},
        "ipv4": {"type", "enum"}, "cidr4": {"type", "enum"},
        "ipv6": {"type", "enum"}, "cidr6": {"type", "enum"},
        "duration": {"type", "enum"}, "boolean": {"type", "enum"},
        "object": {"type", "minProperties", "maxProperties", "values"},
        "array": {"type", "minItems", "maxItems", "items"},
    }
    if type(kind) is not str or kind not in SUPPORTED_FIELD_TYPES or set(definition) - allowed[kind]:
        _error("INVALID_FACT_CATALOGUE", "unsupported field schema type or option", path)
    if "enum" in definition and (not isinstance(definition["enum"], list)
                                  or not 1 <= len(definition["enum"]) <= 256):
        _error("INVALID_FACT_CATALOGUE", "enum must be a nonempty bounded list", path)
    if "enum" in definition:
        scalar = {name: value for name, value in definition.items() if name != "enum"}
        try:
            for value in definition["enum"]:
                _field(value, scalar, path, depth)
            identities = [field_identity(value, scalar) for value in definition["enum"]]
        except DocumentError:
            _error("INVALID_FACT_CATALOGUE", "enum contains an invalid typed value", path)
        if len(identities) != len(set(identities)):
            _error("INVALID_FACT_CATALOGUE", "enum contains duplicate values", path)
    for lower, upper in (("minimum", "maximum"), ("minLength", "maxLength"),
                         ("minItems", "maxItems"),
                         ("minProperties", "maxProperties")):
        if lower in definition or upper in definition:
            low, high = definition.get(lower, 0), definition.get(upper, 2**31 - 1)
            if (type(low) is not int or type(high) is not int
                    or (lower != "minimum" and low < 0) or high < low):
                _error("INVALID_FACT_CATALOGUE", "invalid schema numeric bound", path)
    if kind == "string":
        if (definition.get("minLength", 1) < 1
                or definition.get("maxLength", 8192) > 8192):
            _error("INVALID_FACT_CATALOGUE", "string length must fit the non-empty 8192-character budget", path)
        for option in ("asciiOnly", "printableOnly"):
            if option in definition and type(definition[option]) is not bool:
                _error("INVALID_FACT_CATALOGUE", option + " must be boolean", path)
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
        if (not isinstance(value, str) or not value
                or not definition.get("minLength", 1) <= len(value) <= definition.get("maxLength", 8192)):
            _error("INVALID_FACT_VALUE", "string length is outside the declared bounds", path)
        if definition.get("asciiOnly") and not value.isascii():
            _error("INVALID_FACT_VALUE", "expected ASCII string", path)
        if definition.get("printableOnly") and any(not 32 <= ord(ch) <= 126 for ch in value):
            _error("INVALID_FACT_VALUE", "expected printable ASCII string", path)
    elif kind == "integer":
        if type(value) is not int or value < definition.get("minimum", 0) or value > definition.get("maximum", 2**31 - 1):
            _error("INVALID_FACT_VALUE", "invalid integer range", path)
    elif kind in {"ipv4", "cidr4", "ipv6", "cidr6"}:
        try:
            if not isinstance(value, str) or "%" in value:
                raise ValueError("expected an unscoped address or network")
            if kind == "ipv4":
                ipaddress.IPv4Address(value)
            elif kind == "cidr4":
                ipaddress.IPv4Network(value, strict=True)
            elif kind == "ipv6":
                ipaddress.IPv6Address(value)
            else:
                if "/" not in value:
                    raise ValueError("IPv6 network requires an explicit prefix length")
                ipaddress.IPv6Network(value, strict=True)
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
        type(item) is type(value) and field_identity(item, definition) == field_identity(value, definition)
        for item in definition["enum"]
    ):
        _error("INVALID_FACT_VALUE", "value outside schema enumeration", path)


def field_identity(value: Any, definition: dict[str, Any] | None) -> str:
    """Canonical identity for uniqueness checks without rewriting source text."""
    return json.dumps(_identity_value(value, definition or {}), sort_keys=True,
                      ensure_ascii=False, separators=(",", ":"))


def _identity_value(value: Any, definition: dict[str, Any]) -> Any:
    kind = definition.get("type")
    if value is not None and kind == "ipv6":
        return str(ipaddress.IPv6Address(value))
    elif value is not None and kind == "cidr6":
        return str(ipaddress.IPv6Network(value, strict=True))
    elif kind == "array" and isinstance(value, list) and "items" in definition:
        return [_identity_value(item, definition["items"]) for item in value]
    elif kind == "object" and isinstance(value, dict) and "values" in definition:
        return {key: _identity_value(item, definition["values"]) for key, item in value.items()}
    return value


