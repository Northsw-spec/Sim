"""Deterministic, fail-closed NED/INI composition for discovered INET models."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from .domain import DocumentError, MODULE_REF_RE, validate_document

OUTPUT_VECTOR_BUFFER_BYTES = 4 * 1024
OUTPUT_VECTOR_MEMORY_LIMIT_BYTES = 16 * 1024 * 1024
RUNNER_OWNED_RESULT_PATHS = {"vector-buffer", "output-vectors-memory-limit"}


@dataclass(frozen=True)
class GeneratedModel:
    network_type: str
    ned_path: str
    ned_source: str
    ini_source: str
    module_names: Mapping[str, str]
    status: str = "GENERATED_NOT_RUN"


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


def _validate_runner_owned_result_options(document: Mapping[str, Any]) -> None:
    """Keep archived expert settings readable but refuse them at execution."""
    for index, setting in enumerate(document["settings"]):
        parts = {part.casefold() for part in re.split(r"[.\[\]]", setting["path"]) if part}
        if parts & RUNNER_OWNED_RESULT_PATHS:
            raise DocumentError(
                "UNSAFE_INI_SETTING",
                "per-vector and total output-vector memory budgets are owned by the application runner",
                f"$.settings[{index}].path",
            )


def compile_document(document: Any, inventory: Mapping[str, Any]) -> GeneratedModel:
    """Compile a neutral document to NED and INI without simulating behavior."""
    if isinstance(document, Mapping) and document.get("schemaVersion") == 3:
        from .semantic_v3 import project_v3_for_engine
        doc = project_v3_for_engine(document, inventory)
    elif isinstance(document, Mapping) and document.get("schemaVersion") == 2:
        from .semantic import project_v2_for_engine
        doc = project_v2_for_engine(document, inventory)
    else:
        doc = validate_document(document, inventory)
    _validate_runner_owned_result_options(doc)
    type_kinds = {entry["type"]: entry["kind"] for entry in inventory["declarations"]}
    type_kinds.update({entry["type"]: entry["kind"] for entry in inventory.get("productModules", [])})
    modules = sorted(doc["modules"], key=lambda item: item["id"])
    links = sorted(doc["links"], key=lambda item: item["id"])
    module_names = {
        module["id"]: module.get("nedName", "m_" + hashlib.sha256(module["id"].encode("utf-8")).hexdigest()[:12])
        for module in modules
    }
    if len(set(module_names.values())) != len(module_names):
        raise DocumentError("IDENTITY_COLLISION", "stable NED name collision detected")

    used_types = {module["nedType"] for module in modules}
    used_types.update(link["channelType"] for link in links if link.get("channelType"))
    basenames: dict[str, str] = {}
    for full_name in sorted(used_types):
        short = full_name.rsplit(".", 1)[-1]
        previous = basenames.get(short)
        if previous is not None and previous != full_name:
            raise DocumentError("AMBIGUOUS_TYPE_NAME", f"NED types {previous!r} and {full_name!r} share the name {short!r}")
        basenames[short] = full_name

    canonical = _canonical_json(doc)
    network_name = "SimNetwork_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    imports = "\n".join(f"import {name};" for name in sorted(used_types))
    lines = ["package sim.generated;", "", imports, "", f"network {network_name}", "{"]
    if modules:
        lines.append("    submodules:")
        for index, module in enumerate(modules):
            if index:
                lines.append("")
            local_name = module_names[module["id"]]
            short_type = module["nedType"].rsplit(".", 1)[-1]
            lines.append(f"        {local_name}: {short_type} {{")
            parameters = module.get("parameters", {})
            if parameters:
                lines.append("            parameters:")
                for param_name, param_value in sorted(parameters.items()):
                    lines.append(f"                {param_name} = {_literal(param_value)};")
            gates = module.get("gateSizes", {})
            if gates:
                lines.append("            gates:")
                for gate_name, size in sorted(gates.items()):
                    lines.append(f"                {gate_name}[{size}];")
            lines.append("        }")
    if links:
        lines.append("    connections:")
        for link in links:
            source = link["source"]
            destination = link["destination"]
            left = f"{module_names[source['moduleId']]}.{source['gate']}[{source['index']}]"
            right = f"{module_names[destination['moduleId']]}.{destination['gate']}[{destination['index']}]"
            channel_type = link.get("channelType")
            if channel_type:
                channel = channel_type.rsplit(".", 1)[-1]
                parameters = link.get("channelParameters", {})
                if parameters:
                    channel += " { " + "; ".join(f"{name} = {_literal(value)}" for name, value in sorted(parameters.items())) + "; }"
                lines.append(f"        {left} <--> {channel} <--> {right};")
            else:
                lines.append(f"        {left} <--> {right};")
    lines.append("}")
    ned_source = "\n".join(lines) + "\n"

    settings: list[tuple[str, str, Any]] = []
    for setting in doc["settings"]:
        if setting["scope"] == "module":
            target = "*." + module_names[setting["moduleId"]] + "."
        elif setting["scope"] == "pattern":
            target = setting["pattern"] + "."
        else:
            target = ""
        settings.append((target + setting["path"], _canonical_json(setting["value"]), setting["value"]))
    settings.sort(key=lambda item: (item[0], item[1]))
    ini = ["[General]", f"network = sim.generated.{network_name}", f"sim-time-limit = {doc['simTimeLimit']}", f"seed-set = {doc['seed']}"]
    for path, _canonical_value, value in settings:
        if isinstance(value, Mapping) and value.get("type") == "xml":
            text = value["value"]
            text = MODULE_REF_RE.sub(lambda match: module_names[match.group(1)], text)
            emitted = f"xml({json.dumps(text, ensure_ascii=False)})"
        else:
            emitted = _literal(value)
        ini.append(f"{path} = {emitted}")
    # OMNeT++ reserves each vector's full per-vector buffer on registration.
    # Its total output-vectors-memory-limit caps samples later, not these
    # up-front reservations; 1 MiB per vector exhausts virtual memory on
    # ordinary host topologies with thousands of registered result vectors.
    ini.extend([
        f"output-vectors-memory-limit = {OUTPUT_VECTOR_MEMORY_LIMIT_BYTES // (1024 * 1024)}MiB",
        f"**.vector-buffer = {OUTPUT_VECTOR_BUFFER_BYTES // 1024}KiB",
    ])
    ini_source = "\n".join(ini) + "\n"

    # Keep a last check next to code generation so invalid module/channel kinds
    # can never be silently downgraded into strings in the generated model.
    for module in modules:
        if type_kinds.get(module["nedType"]) not in {"module", "network", "simple"}:
            raise DocumentError("INVALID_MODULE_TYPE", f"{module['nedType']!r} is not instantiable as a NED module")
    for link in links:
        channel = link.get("channelType")
        if channel and type_kinds.get(channel) != "channel":
            raise DocumentError("INVALID_CHANNEL_TYPE", f"{channel!r} is not a NED channel")

    return GeneratedModel(
        network_type=f"sim.generated.{network_name}",
        ned_path=f"sim/generated/{network_name}.ned",
        ned_source=ned_source,
        ini_source=ini_source,
        module_names=module_names,
    )
