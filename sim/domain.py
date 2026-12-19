"""Versioned, coordinate-free network document validation.

This module validates explicit network facts. It deliberately does not infer a
link, address, route, or protocol state from layout or from a model name.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Sequence

if TYPE_CHECKING:
    from .protocol_contracts import GraphBindingContract

from .json_contract import check_json_complexity


SCHEMA_VERSION = 3
# Large, explicit topologies must fail quickly rather than allocate unbounded
# graph records from a malformed upload.
MAX_DOCUMENT_DEVICES = 4096
MAX_DOCUMENT_INTERFACES = 8192
MAX_DOCUMENT_LINKS = 8192
MAX_DOCUMENT_SETTINGS = 50_000
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
NED_TYPE_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
PARAMETER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
NED_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
GATE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PARAMETER_PATH_RE = re.compile(
    r"^[A-Za-z_*][A-Za-z0-9_*-]*(?:\[(?:\d+|\*)\])?"
    r"(?:\.[A-Za-z_*][A-Za-z0-9_*-]*(?:\[(?:\d+|\*)\])?)*$"
)
PATTERN_RE = re.compile(r"^(?:\*{1,2}|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:\*{1,2}|[A-Za-z_*][A-Za-z0-9_]*))*$")
TIME_RE = re.compile(r"^(?:0|[1-9]\d*)(?:\.\d+)?(?:ns|us|ms|s|min|h)$")
QUANTITY_RE = re.compile(r"^(?:0|[1-9]\d*)(?:\.\d+)?(?:bps|Kbps|Mbps|Gbps|Tbps|B|kB|MB|GB)$")
MODULE_REF_RE = re.compile(r"\{\{module:([A-Za-z0-9_-]{1,128})\}\}")
UNSAFE_INI_PATH_PARTS = {
    # These options can redirect the simulator's loader, generated topology,
    # execution profile, or result files away from the application-owned run.
    "config", "extends", "include", "load-libs", "ned-path", "network",
    "output-dir", "output-scalar-file", "output-vector-file",
    "output-eventlog-file", "cmdenv-output-file", "cmdenv-log-file",
    "result-dir", "seed-set", "sim-time-limit",
}


class DocumentError(ValueError):
    """A fail-closed validation error with a stable machine-readable code."""

    def __init__(self, code: str, message: str, path: str = "$") -> None:
        super().__init__(f"{code} at {path}: {message}")
        self.code = code
        self.path = path
        self.message = message


def document_seed(document: Mapping[str, Any]) -> int:
    """Return the canonical seed from a validated v3 document."""
    if type(document.get("schemaVersion")) is not int or document["schemaVersion"] != SCHEMA_VERSION:
        raise DocumentError("UNSUPPORTED_SCHEMA", "expected NetworkDocument schemaVersion 3")
    simulation = document.get("simulation")
    if not isinstance(simulation, Mapping):
        raise DocumentError("INVALID_SEED", "simulation settings are missing", "$.simulation")
    seed = simulation.get("seed")
    if type(seed) is not int or seed < 0:
        raise DocumentError("INVALID_SEED", "simulation seed must be a nonnegative integer")
    return seed


def _object(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DocumentError("INVALID_TYPE", "expected an object", path)
    return value


def _fields(value: Mapping[str, Any], allowed: set[str], path: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise DocumentError("UNKNOWN_FIELD", f"unsupported fields: {', '.join(unknown)}", path)


def _scalar(value: Any, path: str) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float) and math.isfinite(value):
        return
    raise DocumentError("INVALID_VALUE", "expected a finite JSON scalar", path)


def _structured_value(value: Any, path: str) -> None:
    """Validate recursively representable INI data after explicit map/list typing."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise DocumentError("INVALID_VALUE", "INI map keys must be strings", path)
            _structured_value(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _structured_value(child, f"{path}[{index}]")
    else:
        _scalar(value, path)


def validate_ini_value(value: Any, path: str) -> None:
    """Accept only typed literals that can be emitted without executing text."""
    if isinstance(value, (str, bool, int, float)):
        _scalar(value, path)
        return
    item = _object(value, path)
    _fields(item, {"type", "value"}, path)
    kind = item.get("type")
    payload = item.get("value")
    if kind == "duration":
        if not isinstance(payload, str) or not TIME_RE.fullmatch(payload):
            raise DocumentError("INVALID_DURATION", "expected a finite duration with a supported unit", f"{path}.value")
    elif kind == "quantity":
        if not isinstance(payload, str) or not QUANTITY_RE.fullmatch(payload):
            raise DocumentError("INVALID_QUANTITY", "expected a finite rate or byte quantity", f"{path}.value")
    elif kind == "xml":
        if not isinstance(payload, str) or not payload.strip():
            raise DocumentError("INVALID_XML_VALUE", "expected non-empty XML text", f"{path}.value")
        upper = payload.upper()
        if any(token in upper for token in ("<!DOCTYPE", "<!ENTITY", "SYSTEM ", "PUBLIC ", "FILE://", "HTTP://", "HTTPS://")):
            raise DocumentError("UNSAFE_XML_VALUE", "external entities and references are not accepted", f"{path}.value")
    elif kind == "map":
        if not isinstance(payload, Mapping):
            raise DocumentError("INVALID_MAP", "expected a string-keyed map", f"{path}.value")
        _structured_value(payload, f"{path}.value")
    elif kind == "list":
        if not isinstance(payload, list):
            raise DocumentError("INVALID_LIST", "expected a list", f"{path}.value")
        _structured_value(payload, f"{path}.value")
    else:
        raise DocumentError("UNSUPPORTED_VALUE_TYPE", "only scalar, duration, quantity, XML, map, and list literals are supported", f"{path}.type")


def validate_document(
    document: Any,
    inventory: Mapping[str, Any] | None = None,
    *,
    bindings: "Sequence[GraphBindingContract] | None" = None,
) -> dict[str, Any]:
    """Validate the single supported NetworkDocument format: canonical v3."""
    doc = _object(document, "$")
    if type(doc.get("schemaVersion")) is not int or doc["schemaVersion"] != SCHEMA_VERSION:
        try:
            check_json_complexity(doc)
        except ValueError as error:
            raise DocumentError("RESOURCE_LIMIT", str(error)) from error
        raise DocumentError(
            "UNSUPPORTED_SCHEMA",
            "expected canonical NetworkDocument schemaVersion 3",
            "$.schemaVersion",
        )
    from .binding_registry import normalize_legacy_v3_source
    doc = normalize_legacy_v3_source(doc, inventory, bindings=bindings)
    from .semantic_v3 import validate_v3
    return validate_v3(doc, inventory)
