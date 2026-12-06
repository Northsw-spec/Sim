"""Versioned, coordinate-free network document validation.

This module validates explicit network facts. It deliberately does not infer a
link, address, route, or protocol state from layout or from a model name.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

from .json_contract import check_json_complexity


SCHEMA_VERSION = 1
# Shared v1/v2 resource budget: large, explicit topologies must fail quickly
# rather than allocate unbounded gate arrays from a malformed upload.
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
COORDINATE_KEYS = {
    "x", "y", "posx", "posy", "coordinatex", "coordinatey",
    "positionx", "positiony", "screenx", "screeny",
}


class DocumentError(ValueError):
    """A fail-closed validation error with a stable machine-readable code."""

    def __init__(self, code: str, message: str, path: str = "$") -> None:
        super().__init__(f"{code} at {path}: {message}")
        self.code = code
        self.path = path
        self.message = message


def document_seed(document: Mapping[str, Any]) -> int:
    """Return the canonical seed from either NetworkDocument version."""
    if document.get("schemaVersion") in {2, 3}:
        simulation = document.get("simulation")
        if not isinstance(simulation, Mapping):
            raise DocumentError("INVALID_SEED", "v2 simulation settings are missing", "$.simulation")
        seed = simulation.get("seed")
    else:
        seed = document.get("seed")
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


def _string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise DocumentError("INVALID_TYPE", "expected a non-empty string", path)
    return value


def _identifier(value: Any, path: str) -> str:
    text = _string(value, path)
    if not ID_RE.fullmatch(text):
        raise DocumentError("INVALID_IDENTIFIER", "use 1-128 ASCII letters, digits, '_' or '-'", path)
    return text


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


def _coordinate_scan(value: Any, path: str) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if str(key).replace("_", "").lower() in COORDINATE_KEYS:
                raise DocumentError("LAYOUT_IN_NETWORK_FACTS", "coordinates belong in a separate ViewLayout", f"{path}.{key}")
            _coordinate_scan(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _coordinate_scan(child, f"{path}[{index}]")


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


def validate_document(document: Any, inventory: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate and return a shallow copy of a NetworkDocument.

    ``inventory`` is the parsed version-bound NED declaration inventory. When
    provided, undeclared module/channel types fail before code generation.
    """
    try:
        check_json_complexity(document)
    except ValueError as error:
        raise DocumentError("RESOURCE_LIMIT", str(error)) from error
    doc = _object(document, "$")
    if doc.get("schemaVersion") == 2:
        from .semantic import validate_v2
        return validate_v2(doc, inventory)
    if doc.get("schemaVersion") == 3:
        from .semantic_v3 import validate_v3
        return validate_v3(doc, inventory)
    _fields(doc, {"schemaVersion", "id", "revision", "modules", "links", "settings", "simTimeLimit", "seed", "provenance"}, "$")
    if doc.get("schemaVersion") != SCHEMA_VERSION:
        raise DocumentError("UNSUPPORTED_SCHEMA", f"expected schemaVersion {SCHEMA_VERSION}", "$.schemaVersion")
    _identifier(doc.get("id"), "$.id")
    revision = doc.get("revision")
    if not isinstance(revision, int) or isinstance(revision, bool) or revision < 0:
        raise DocumentError("INVALID_REVISION", "revision must be a non-negative integer", "$.revision")
    if not isinstance(doc.get("modules"), list) or not isinstance(doc.get("links"), list) or not isinstance(doc.get("settings"), list):
        raise DocumentError("INVALID_TYPE", "modules, links, and settings must be arrays", "$")
    limit = doc.get("simTimeLimit")
    if not isinstance(limit, str) or not TIME_RE.fullmatch(limit):
        raise DocumentError("INVALID_DURATION", "simTimeLimit must be an explicit supported duration", "$.simTimeLimit")
    seed = doc.get("seed")
    if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
        raise DocumentError("INVALID_SEED", "seed must be a non-negative integer", "$.seed")
    if "provenance" in doc and not isinstance(doc["provenance"], (Mapping, list)):
        raise DocumentError("INVALID_TYPE", "provenance must be an object or array", "$.provenance")

    _coordinate_scan({"modules": doc["modules"], "links": doc["links"], "settings": doc["settings"]}, "$")
    known_types: dict[str, str] = {}
    if inventory is not None:
        try:
            for record in inventory["declarations"]:
                known_types[record["type"]] = record["kind"]
            for record in inventory.get("productModules", []):
                known_types[record["type"]] = record["kind"]
        except (KeyError, TypeError) as error:
            raise DocumentError("INVALID_INVENTORY", "NED inventory does not have the expected declaration structure") from error

    if len(doc["modules"]) > MAX_DOCUMENT_DEVICES or len(doc["links"]) > MAX_DOCUMENT_LINKS or len(doc["settings"]) > MAX_DOCUMENT_SETTINGS:
        raise DocumentError("RESOURCE_LIMIT", "document exceeds the configured module, link or setting limits", "$")
    modules: dict[str, Mapping[str, Any]] = {}
    total_gates = 0
    for index, raw in enumerate(doc["modules"]):
        path = f"$.modules[{index}]"
        module = _object(raw, path)
        _fields(module, {"id", "nedType", "nedName", "gateSizes", "parameters"}, path)
        module_id = _identifier(module.get("id"), f"{path}.id")
        if module_id in modules:
            raise DocumentError("DUPLICATE_ID", f"module id {module_id!r} is duplicated", f"{path}.id")
        ned_type = _string(module.get("nedType"), f"{path}.nedType")
        if not NED_TYPE_RE.fullmatch(ned_type):
            raise DocumentError("INVALID_NED_TYPE", "expected a fully qualified NED type", f"{path}.nedType")
        if "nedName" in module:
            ned_name = _string(module["nedName"], f"{path}.nedName")
            if not NED_NAME_RE.fullmatch(ned_name):
                raise DocumentError("INVALID_NED_NAME", "NED projection names must be safe identifiers of at most 63 characters", f"{path}.nedName")
        if inventory is not None and ned_type not in known_types:
            raise DocumentError("UNSUPPORTED_MODEL", f"NED type {ned_type!r} is not in this INET inventory", f"{path}.nedType")
        if inventory is not None and known_types[ned_type] not in {"module", "network", "simple"}:
            raise DocumentError("INVALID_MODULE_TYPE", f"{ned_type!r} is declared as {known_types[ned_type]}, not as a module", f"{path}.nedType")
        gate_sizes = _object(module.get("gateSizes", {}), f"{path}.gateSizes")
        for gate, count in gate_sizes.items():
            if not isinstance(gate, str) or not GATE_RE.fullmatch(gate):
                raise DocumentError("INVALID_GATE", f"invalid NED gate name {gate!r}", f"{path}.gateSizes")
            if not isinstance(count, int) or isinstance(count, bool) or count < 1:
                raise DocumentError("INVALID_GATE_SIZE", "gate size must be a positive integer", f"{path}.gateSizes.{gate}")
            total_gates += count
            if total_gates > MAX_DOCUMENT_INTERFACES:
                raise DocumentError("RESOURCE_LIMIT", "total NED gates exceed the supported interface budget", f"{path}.gateSizes.{gate}")
        parameters = _object(module.get("parameters", {}), f"{path}.parameters")
        for name, value in parameters.items():
            if not isinstance(name, str) or not PARAMETER_RE.fullmatch(name):
                raise DocumentError("INVALID_PARAMETER", f"invalid NED parameter name {name!r}", f"{path}.parameters")
            _scalar(value, f"{path}.parameters.{name}")
        modules[module_id] = module

    ned_names = [module["nedName"] for module in modules.values() if "nedName" in module]
    if len(set(ned_names)) != len(ned_names):
        raise DocumentError("DUPLICATE_NED_NAME", "NED projection names must be unique", "$.modules")

    links: dict[str, Mapping[str, Any]] = {}
    occupied_gates: set[tuple[str, str, int]] = set()
    for index, raw in enumerate(doc["links"]):
        path = f"$.links[{index}]"
        link = _object(raw, path)
        _fields(link, {"id", "source", "destination", "channelType", "channelParameters"}, path)
        link_id = _identifier(link.get("id"), f"{path}.id")
        if link_id in links:
            raise DocumentError("DUPLICATE_ID", f"link id {link_id!r} is duplicated", f"{path}.id")
        endpoints: list[tuple[str, str, int]] = []
        for endpoint_name in ("source", "destination"):
            endpoint_path = f"{path}.{endpoint_name}"
            endpoint = _object(link.get(endpoint_name), endpoint_path)
            _fields(endpoint, {"moduleId", "gate", "index"}, endpoint_path)
            module_id = _identifier(endpoint.get("moduleId"), f"{endpoint_path}.moduleId")
            gate = _string(endpoint.get("gate"), f"{endpoint_path}.gate")
            gate_index = endpoint.get("index")
            if module_id not in modules:
                raise DocumentError("MISSING_REFERENCE", f"module {module_id!r} does not exist", f"{endpoint_path}.moduleId")
            if not GATE_RE.fullmatch(gate):
                raise DocumentError("INVALID_GATE", "expected a NED gate identifier", f"{endpoint_path}.gate")
            if not isinstance(gate_index, int) or isinstance(gate_index, bool) or gate_index < 0:
                raise DocumentError("INVALID_GATE_INDEX", "gate index must be a non-negative integer", f"{endpoint_path}.index")
            if gate not in modules[module_id].get("gateSizes", {}) or gate_index >= modules[module_id]["gateSizes"][gate]:
                raise DocumentError("GATE_OUT_OF_RANGE", f"{gate}[{gate_index}] is not declared for module {module_id!r}", endpoint_path)
            key = (module_id, gate, gate_index)
            if key in occupied_gates:
                raise DocumentError("GATE_ALREADY_CONNECTED", f"{module_id}.{gate}[{gate_index}] is already connected", endpoint_path)
            occupied_gates.add(key)
            endpoints.append(key)
        if endpoints[0] == endpoints[1]:
            raise DocumentError("SELF_LINK", "a link must connect two different endpoints", path)
        channel_type = link.get("channelType")
        if channel_type is not None:
            if not isinstance(channel_type, str) or not NED_TYPE_RE.fullmatch(channel_type):
                raise DocumentError("INVALID_CHANNEL_TYPE", "expected a fully qualified NED channel type", f"{path}.channelType")
            if inventory is not None and channel_type not in known_types:
                raise DocumentError("UNSUPPORTED_CHANNEL", f"channel type {channel_type!r} is not in this INET inventory", f"{path}.channelType")
            if inventory is not None and known_types[channel_type] != "channel":
                raise DocumentError("INVALID_CHANNEL_TYPE", f"{channel_type!r} is declared as {known_types[channel_type]}, not a channel", f"{path}.channelType")
        channel_parameters = _object(link.get("channelParameters", {}), f"{path}.channelParameters")
        for name, value in channel_parameters.items():
            if not isinstance(name, str) or not PARAMETER_RE.fullmatch(name):
                raise DocumentError("INVALID_PARAMETER", f"invalid channel parameter name {name!r}", f"{path}.channelParameters")
            _scalar(value, f"{path}.channelParameters.{name}")
        if channel_parameters and channel_type is None:
            raise DocumentError("MISSING_CHANNEL_TYPE", "channel parameters require an explicit channel type", f"{path}.channelType")
        links[link_id] = link

    setting_keys: set[tuple[str, str, str]] = set()
    for index, raw in enumerate(doc["settings"]):
        path = f"$.settings[{index}]"
        setting = _object(raw, path)
        scope = setting.get("scope")
        if scope == "module":
            _fields(setting, {"scope", "moduleId", "path", "value"}, path)
            module_id = _identifier(setting.get("moduleId"), f"{path}.moduleId")
            if module_id not in modules:
                raise DocumentError("MISSING_REFERENCE", f"module {module_id!r} does not exist", f"{path}.moduleId")
            target = module_id
        elif scope == "pattern":
            _fields(setting, {"scope", "pattern", "path", "value"}, path)
            target = _string(setting.get("pattern"), f"{path}.pattern")
            if not PATTERN_RE.fullmatch(target):
                raise DocumentError("INVALID_PATTERN", "pattern contains unsupported characters", f"{path}.pattern")
        elif scope == "global":
            _fields(setting, {"scope", "path", "value"}, path)
            target = ""
        else:
            raise DocumentError("UNSUPPORTED_SCOPE", "setting scope must be 'module', 'pattern', or 'global'", f"{path}.scope")
        parameter_path = _string(setting.get("path"), f"{path}.path")
        if not PARAMETER_PATH_RE.fullmatch(parameter_path):
            raise DocumentError("INVALID_PARAMETER_PATH", "parameter path contains unsupported syntax", f"{path}.path")
        path_parts = {part.casefold() for part in re.split(r"[.\[\]]", parameter_path) if part}
        blocked_parts = sorted(path_parts & UNSAFE_INI_PATH_PARTS) if scope == "global" else []
        if blocked_parts:
            raise DocumentError(
                "UNSAFE_INI_SETTING",
                f"application-owned INI option {blocked_parts[0]!r} cannot be set in a project",
                f"{path}.path",
            )
        key = (scope, target, parameter_path)
        if key in setting_keys:
            raise DocumentError("DUPLICATE_SETTING", f"duplicate setting for {target!r}.{parameter_path}", path)
        setting_keys.add(key)
        validate_ini_value(setting.get("value"), f"{path}.value")
        if isinstance(setting.get("value"), Mapping) and setting["value"].get("type") == "xml":
            for ref in MODULE_REF_RE.findall(setting["value"]["value"]):
                if ref not in modules:
                    raise DocumentError("MISSING_REFERENCE", f"XML module reference {ref!r} does not exist", f"{path}.value")

    return dict(doc)
