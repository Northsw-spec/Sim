"""Deterministic, fail-closed NED/INI composition for discovered INET models."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from .domain import DocumentError, MODULE_REF_RE, validate_document
from .engine_ir import EngineIR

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


def _validate_runner_owned_result_options(plan: EngineIR) -> None:
    """Keep archived expert settings readable but refuse them at execution."""
    for index, setting in enumerate(plan.settings):
        parts = {part.casefold() for part in re.split(r"[.\[\]]", setting.path) if part}
        if parts & RUNNER_OWNED_RESULT_PATHS:
            raise DocumentError(
                "UNSAFE_INI_SETTING",
                "per-vector and total output-vector memory budgets are owned by the application runner",
                f"$.settings[{index}].path",
            )


def compile_document(document: Any, inventory: Mapping[str, Any]) -> GeneratedModel:
    """Compile the validated, typed engine IR to NED/INI; no simulator here."""
    if isinstance(document, Mapping) and document.get("schemaVersion") == 3:
        from .semantic_v3 import project_v3_for_engine
        plan = project_v3_for_engine(document, inventory)
    elif isinstance(document, Mapping) and document.get("schemaVersion") == 2:
        from .semantic import project_v2_for_engine
        plan = EngineIR.from_legacy(project_v2_for_engine(document, inventory))
    else:
        plan = EngineIR.from_legacy(validate_document(document, inventory))
    _validate_runner_owned_result_options(plan)
    type_kinds = {entry["type"]: entry["kind"] for entry in inventory["declarations"]}
    type_kinds.update({entry["type"]: entry["kind"] for entry in inventory.get("productModules", [])})
    modules = sorted(plan.nodes, key=lambda item: item.identity)
    links = sorted(plan.connections, key=lambda item: item.identity)
    module_names = {
        module.identity: module.ned_name or ("m_" + hashlib.sha256(module.identity.encode("utf-8")).hexdigest()[:12])
        for module in modules
    }
    if len(set(module_names.values())) != len(module_names):
        raise DocumentError("IDENTITY_COLLISION", "stable NED name collision detected")

    used_types = {module.ned_type for module in modules}
    used_types.update(link.channel_type for link in links if link.channel_type)
    # NED accepts fully qualified module and channel type references. INET
    # contains distinct packages with identical short names (e.g. two
    # TokenBucketMeter types). Refusing them would arbitrarily restrict the
    # common model compiler; importing both would also make a short reference
    # ambiguous. Use qualified references only for colliding short names.
    # Unambiguous types retain the legacy NED text/hash unchanged.
    by_short_name: dict[str, set[str]] = {}
    for full_name in used_types:
        by_short_name.setdefault(full_name.rsplit(".", 1)[-1], set()).add(full_name)
    colliding_names = {
        short for short, qualified in by_short_name.items() if len(qualified) > 1
    }

    def type_reference(full_name: str) -> str:
        short = full_name.rsplit(".", 1)[-1]
        return full_name if short in colliding_names else short

    canonical = _canonical_json(plan.stable_fingerprint())
    network_name = "SimNetwork_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    imports = "\n".join(
        f"import {name};" for name in sorted(used_types)
        if name.rsplit(".", 1)[-1] not in colliding_names
    )
    lines = ["package sim.generated;", "", imports, "", f"network {network_name}", "{"]
    if modules:
        lines.append("    submodules:")
        for index, module in enumerate(modules):
            if index:
                lines.append("")
            local_name = module_names[module.identity]
            ned_type = type_reference(module.ned_type)
            lines.append(f"        {local_name}: {ned_type} {{")
            parameters = module.parameters
            if parameters:
                lines.append("            parameters:")
                for param_name, param_value in sorted(parameters.items()):
                    lines.append(f"                {param_name} = {_literal(param_value)};")
            gates = module.gate_sizes
            if gates:
                lines.append("            gates:")
                for gate_name, size in sorted(gates.items()):
                    lines.append(f"                {gate_name}[{size}];")
            lines.append("        }")
    if links:
        lines.append("    connections:")
        for link in links:
            source = link.source
            destination = link.target
            left = (f"{module_names[source.node_id]}.{source.gate}"
                    + (f"[{source.index}]" if source.index is not None else ""))
            right = (f"{module_names[destination.node_id]}.{destination.gate}"
                     + (f"[{destination.index}]" if destination.index is not None else ""))
            arrow = " --> " if link.direction == "directed" else " <--> "
            channel_type = link.channel_type
            if channel_type:
                channel = type_reference(channel_type)
                parameters = link.channel_parameters
                if parameters:
                    channel += " { " + "; ".join(f"{name} = {_literal(value)}" for name, value in sorted(parameters.items())) + "; }"
                lines.append(f"        {left}{arrow}{channel}{arrow}{right};")
            else:
                lines.append(f"        {left}{arrow}{right};")
    lines.append("}")
    ned_source = "\n".join(lines) + "\n"

    settings: list[tuple[str, str, Any]] = []
    for setting in plan.settings:
        if setting.scope == "module":
            target = "*." + module_names[setting.module_id] + "."
        elif setting.scope == "pattern":
            target = setting.pattern + "."
        else:
            target = ""
        settings.append((target + setting.path, _canonical_json(setting.value), setting.value))
    settings.sort(key=lambda item: (item[0], item[1]))
    ini = ["[General]", f"network = sim.generated.{network_name}", f"sim-time-limit = {plan.time_limit}", f"seed-set = {plan.seed}"]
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
        if type_kinds.get(module.ned_type) not in {"module", "network", "simple"}:
            raise DocumentError("INVALID_MODULE_TYPE", f"{module.ned_type!r} is not instantiable as a NED module")
    for link in links:
        channel = link.channel_type
        if channel and type_kinds.get(channel) != "channel":
            raise DocumentError("INVALID_CHANNEL_TYPE", f"{channel!r} is not a NED channel")

    return GeneratedModel(
        network_type=f"sim.generated.{network_name}",
        ned_path=f"sim/generated/{network_name}.ned",
        ned_source=ned_source,
        ini_source=ini_source,
        module_names=module_names,
    )
