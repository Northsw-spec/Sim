"""Conservative, pinned NED source contracts for the general v3 model path.

This indexes native NEDXML syntax; it does not evaluate NED expressions or
assert C++ availability, network behavior, or a successful engine run.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from .domain import DocumentError

ROOT = Path(__file__).resolve().parents[1]
CLASSIFICATION_PATH = ROOT / "capabilities" / "inet-4.7.0-model-classification.json"
CONTRACT_ID = "inet-ast-4.7.0"
MAX_MODEL_PARAMETERS = 256

_GENERIC_SCHEMA_BLOCKERS = frozenset({
    "CYCLIC_INHERITANCE", "INVALID_PARAMETER_DECLARATION",
    "INVALID_GATE_DECLARATION", "UNRESOLVED_BASE_TYPE",
    "UNRESOLVED_INTERFACE", "UNRESOLVED_PARAMETER_TYPE",
    "UNSUPPORTED_REQUIRED_PARAMETER_TYPE",
})
_GENERIC_PARAMETER_VALUE_TYPES = frozenset({"bool", "int", "double", "string", "xml"})


def classify_index(index: Mapping[str, Any], inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Classify every AST declaration with explicit unresolved dependencies."""
    if (index.get("inetVersion") != "4.7.0"
            or inventory.get("inet", {}).get("version") != "4.7.0"
            or index.get("inventoryMismatches")
            or index.get("inventoryOnlyDeclarations")):
        raise ValueError("classification requires matching pinned INET 4.7.0 AST and inventory")
    rows = index["declarations"]
    by_type = {row["type"]: row for row in rows}
    if len(by_type) != len(rows) or len(rows) != len(inventory["declarations"]):
        raise ValueError("classification requires one unique AST row per inventory declaration")
    pinned = {row["type"]: row for row in inventory["declarations"]}
    if len(pinned) != len(rows) or pinned.keys() != by_type.keys():
        raise ValueError("classification requires exact pinned declaration identities")
    for row in rows:
        source = pinned[row["type"]]
        if (row.get("inventoryMatched") is not True
                or any(row[key] != source[key]
                       for key in ("kind", "source", "sourceSha256"))):
            raise ValueError("classification refuses unmatched AST source: " + row["type"])
    from .physical_bindings import DIRECTED_GATES
    reviewed_gates = {
        (contract.module_type, contract.gate, contract.direction, contract.vector)
        for contract in DIRECTED_GATES if contract.inet_version == "4.7.0"
    }
    from tools.ned_reference_resolution import resolve_ned_reference

    resolution_cache: dict[tuple[str, str], str | None] = {}

    def resolve_name(name: str, owner: Mapping[str, Any]) -> str | None:
        key = (owner["type"], name)
        if key in resolution_cache:
            return resolution_cache[key]
        scoped_owner = owner if "innerTypes" in owner else {**owner, "innerTypes": []}
        try:
            result = resolve_ned_reference(scoped_owner, name, by_type)
        except ValueError:
            result = None
        resolution_cache[key] = result
        return result

    memo: dict[str, tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], list[str], list[dict[str, str]]]] = {}
    active: set[str] = set()

    def effective(name: str) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], list[str], list[dict[str, str]]]:
        if name in memo:
            return memo[name]
        if name in active:
            return {}, {}, [], [{"code": "CYCLIC_INHERITANCE", "reference": name}]
        active.add(name)
        row = by_type[name]
        params: dict[str, dict[str, Any]] = {}
        gates: dict[str, dict[str, Any]] = {}
        ancestry: list[str] = []
        issues: list[dict[str, str]] = []
        for base_name in row["extends"]:
            base = resolve_name(base_name, row)
            if base is None:
                issues.append({"code": "UNRESOLVED_BASE_TYPE", "reference": base_name})
                continue
            bp, bg, ba, bi = effective(base)
            params.update(bp)
            gates.update(bg)
            ancestry.extend([*ba, base])
            issues.extend(bi)
        for param in row["parameters"]:
            key = param["name"]
            if not isinstance(key, str) or not key:
                issues.append({"code": "INVALID_PARAMETER_DECLARATION", "reference": str(key)})
                continue
            inherited = params.get(key, {})
            # A NED override may omit its type; retain the inherited type.
            params[key] = {
                "type": param["type"] or inherited.get("type"),
                "declaredValue": param["declaredValue"],
                "isDefault": param["isDefault"],
                "isPattern": param["isPattern"],
                "unit": next((literal for prop in param.get("properties", [])
                              if prop["name"] == "unit"
                              for part in prop["keys"]
                              for literal in part["literals"]), inherited.get("unit")),
                "declaredIn": name,
            }
        for gate in row["gates"]:
            key = gate["name"]
            if not isinstance(key, str) or not key:
                issues.append({"code": "INVALID_GATE_DECLARATION", "reference": str(key)})
                continue
            inherited = gates.get(key, {})
            effective_gate = {
                "direction": gate["direction"] or inherited.get("direction"),
                "isVector": gate["isVector"] if gate["direction"] else inherited.get("isVector", gate["isVector"]),
                "sizeExpression": gate["sizeExpression"] if gate["sizeExpression"] is not None
                                  else inherited.get("sizeExpression"),
                "declaredIn": name,
            }
            if (effective_gate["direction"] not in {"input", "output", "inout"}
                    or type(effective_gate["isVector"]) is not bool):
                issues.append({"code": "INVALID_GATE_DECLARATION", "reference": key})
            gates[key] = effective_gate
        for sub in row["submodules"]:
            issues.append({"code": "COMPOUND_SUBMODULES_REQUIRE_NATIVE_REVIEW",
                           "reference": sub["name"]})
            target = sub["type"] or sub["likeType"]
            if not target or resolve_name(target, row) is None:
                issues.append({"code": "UNRESOLVED_SUBMODULE_TYPE",
                               "reference": target or sub["name"]})
            if sub["likeType"] or sub["likeExpression"]:
                issues.append({"code": "DYNAMIC_SUBMODULE_TYPE", "reference": sub["name"]})
            if sub["condition"]:
                issues.append({"code": "CONDITIONAL_SUBMODULE", "reference": sub["name"]})
        if row["connections"] is not None and row["connections"]["entries"]:
            issues.append({"code": "COMPOUND_CONNECTIONS_REQUIRE_NATIVE_REVIEW",
                           "reference": name})
        active.remove(name)
        result = params, gates, list(dict.fromkeys(ancestry)), issues
        memo[name] = result
        return result

    classified = []
    for row in rows:
        params, gates, ancestry, inherited_issues = effective(row["type"])
        issues = list(inherited_issues)
        abstract = row["kind"] in {"moduleinterface", "channelinterface"}
        for interface_name in row["implements"]:
            if resolve_name(interface_name, row) is None:
                issues.append({"code": "UNRESOLVED_INTERFACE", "reference": interface_name})
        dependencies = []
        for sub in row["submodules"]:
            target = sub["type"] or sub["likeType"]
            if target:
                resolved = resolve_name(target, row)
                dependencies.append({"slot": sub["name"], "reference": target,
                                     "resolvedType": resolved, "condition": sub["condition"],
                                     "dynamic": bool(sub["likeType"] or sub["likeExpression"])})
        required = sorted(name for name, param in params.items()
                          if not param["isPattern"] and param["declaredValue"] is None)
        for key, param in params.items():
            if not param["isPattern"] and param["type"] is None:
                issues.append({"code": "UNRESOLVED_PARAMETER_TYPE", "reference": key})
        unsupported_required = [
            key for key in required
            if params[key]["type"] not in _GENERIC_PARAMETER_VALUE_TYPES
        ]
        for key in unsupported_required:
            issues.append({"code": "UNSUPPORTED_REQUIRED_PARAMETER_TYPE",
                           "reference": key})
        source_complete = not issues
        if abstract:
            issues.append({"code": "ABSTRACT_INTERFACE", "reference": row["type"]})
        if row["kind"] == "channel":
            issues.append({"code": "CHANNEL_NOT_MODULE", "reference": row["type"]})
        if row["kind"] == "network":
            issues.append({"code": "NETWORK_NOT_SUBMODULE", "reference": row["type"]})
        if row["kind"] in {"simple", "module"}:
            for gate_name, gate in gates.items():
                if (row["type"], gate_name, gate["direction"], gate["isVector"]) not in reviewed_gates:
                    # Preserve the older adapter-ready status as a separate
                    # product dimension. Generic instantiation below uses the
                    # exact AST schema and does not depend on this registry.
                    issues.append({"code": "UNBOUND_GATE_CONTRACT", "reference": gate_name})
        # Source completeness and product gate readiness are separate claims.
        # Native execution remains a separate proof from both.
        eligible = row["kind"] in {"simple", "module"} and not issues
        schema_issues = [item for item in issues
                         if item["code"] in _GENERIC_SCHEMA_BLOCKERS]
        generic_instantiation_eligible = (
            row["kind"] in {"simple", "module"} and not schema_issues
        )
        if row["kind"] in {"simple", "module"}:
            context_blockers = schema_issues
            context_status = ("SOURCE_SCHEMA_READY" if generic_instantiation_eligible
                              else "BLOCKED")
        elif row["kind"] == "network":
            context_blockers = [{"code": "ROOT_NETWORK_COMPILATION_NOT_IMPLEMENTED",
                                 "reference": row["type"]}]
            context_status = "NOT_IMPLEMENTED"
        elif row["kind"] == "channel":
            context_blockers = [{"code": "GENERIC_CHANNEL_CONFIGURATION_NOT_IMPLEMENTED",
                                 "reference": row["type"]}]
            context_status = "NOT_IMPLEMENTED"
        elif row["kind"] in {"moduleinterface", "channelinterface"}:
            context_blockers = [{"code": "TYPE_CONSTRAINT_ONLY",
                                 "reference": row["type"]}]
            context_status = "TYPE_CONSTRAINT_ONLY"
        else:
            context_blockers = [{"code": "UNKNOWN_NED_DECLARATION_CONTEXT",
                                 "reference": row["type"]}]
            context_status = "NOT_IMPLEMENTED"
        native_owned_internals = any(
            item["code"] in {
                "COMPOUND_SUBMODULES_REQUIRE_NATIVE_REVIEW",
                "COMPOUND_CONNECTIONS_REQUIRE_NATIVE_REVIEW",
                "DYNAMIC_SUBMODULE_TYPE", "CONDITIONAL_SUBMODULE",
            }
            for item in issues
        )
        classified.append({
            "type": row["type"], "kind": row["kind"],
            "source": row["source"], "sourceSha256": row["sourceSha256"],
            "trustedSource": True, "abstract": abstract,
            "direct": {"parameters": row["parameters"], "gates": row["gates"],
                       "extends": row["extends"], "implements": row["implements"],
                       "submodules": row["submodules"], "connections": row["connections"]},
            "effective": {"parameters": params, "gates": gates,
                          "ancestry": ancestry, "complete": source_complete},
            "requiredParameters": required,
            "unsupportedParameterTypes": sorted({
                param["type"] for param in params.values()
                if not param["isPattern"]
                and param["type"] not in _GENERIC_PARAMETER_VALUE_TYPES
            }),
            "submoduleDependencies": dependencies,
            "genericInstantiationEligible": generic_instantiation_eligible,
            "contextCoverage": [{
                "context": ("module_instance" if row["kind"] in {"simple", "module"}
                            else "simulation_root" if row["kind"] == "network"
                            else "connection_channel" if row["kind"] == "channel"
                            else "type_constraint" if row["kind"] in {"moduleinterface", "channelinterface"}
                            else "unknown"),
                "status": context_status,
                "nativeValidation": "REQUIRED" if generic_instantiation_eligible else "NOT_REACHED",
                "nativeOwnedInternals": native_owned_internals,
                "blockers": sorted({(x["code"], x["reference"])
                                     for x in context_blockers}),
            }],
            "engineIrCompatible": eligible,
            "status": "STRUCTURALLY_CLASSIFIED" if eligible else "BLOCKED",
            "generalConfigurationEligible": eligible,
            "discoveryStatus": "DISCOVERED",
            "sourceStatus": "STRUCTURALLY_CLASSIFIED" if source_complete else "DISCOVERED",
            "configurationStatus": "CONFIGURABLE" if eligible else "BLOCKED",
            "compileStatus": "NOT_TESTED", "engineStatus": "NOT_TESTED",
            "behaviorStatus": "NOT_VERIFIED",
            "blockers": sorted({(x["code"], x["reference"]) for x in issues}),
        })
    # Stable codes and references are serialized as objects for API consumers.
    for row in classified:
        row["blockers"] = [{"code": code, "reference": ref}
                           for code, ref in row["blockers"]]
        for context in row["contextCoverage"]:
            context["blockers"] = [
                {"code": code, "reference": ref}
                for code, ref in context["blockers"]
            ]
    by_kind: dict[str, dict[str, int]] = {}
    by_context: dict[str, dict[str, int]] = {}
    for row in classified:
        by_kind.setdefault(row["kind"], {})[row["contextCoverage"][0]["status"]] = (
            by_kind.setdefault(row["kind"], {}).get(row["contextCoverage"][0]["status"], 0) + 1
        )
        context = row["contextCoverage"][0]
        by_context.setdefault(context["context"], {})[context["status"]] = (
            by_context.setdefault(context["context"], {}).get(context["status"], 0) + 1
        )
    return {"schemaVersion": 2, "inetVersion": "4.7.0",
            "contractId": CONTRACT_ID,
            "coverageSummary": {
                "declarationCount": len(rows),
                "genericModuleInstanceReady": sum(
                    row["genericInstantiationEligible"] for row in classified
                ),
                "nativeCompileStatus": "NOT_TESTED_BY_SOURCE_CLASSIFICATION",
                "nativeExecutionStatus": "NOT_TESTED_BY_SOURCE_CLASSIFICATION",
                "behaviorStatus": "NOT_VERIFIED_BY_SOURCE_CLASSIFICATION",
                "byKindAndContextStatus": by_kind,
                "byContextAndStatus": by_context,
            },
            "statusLevels": ["DISCOVERED", "STRUCTURALLY_CLASSIFIED",
                             "CONFIGURABLE", "COMPILABLE", "ENGINE_EXECUTED",
                             "BEHAVIOR_VERIFIED", "BLOCKED"],
            "sourceInventoryDeclarationCount": len(rows),
            "models": classified}


@lru_cache(maxsize=1)
def load_classification() -> dict[str, Any]:
    return json.loads(CLASSIFICATION_PATH.read_text(encoding="utf-8"))


def validate_general_model_bindings(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
) -> None:
    """Opt-in source contract gate before the existing IR and adapter pipeline."""
    opted = [item for item in document["elements"]
             if item["kind"] in {"network.device", "network.module"}
             and item["properties"].get("binding", {}).get("modelContract") == CONTRACT_ID]
    if not opted:
        return
    if document["inetOverrides"]["settings"]:
        raise DocumentError("UNOWNED_MODEL_OVERRIDE",
                            "general model path requires typed NED parameters, not authored INI overrides")
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "general model path requires INET 4.7.0")
    for item in opted:
        binding = item["properties"]["binding"]
        name = binding["nedType"]
        model = get_generic_model_contract(name, inventory)
        authored = binding.get("parameters", {})
        if len(authored) > MAX_MODEL_PARAMETERS:
            raise DocumentError("RESOURCE_LIMIT", "too many authored model parameters")
        declared = model["effective"]["parameters"]
        for key in model["requiredParameters"]:
            if key not in authored:
                raise DocumentError("MISSING_NED_PARAMETER", "required NED parameter: " + key)
        for key, value in authored.items():
            contract = declared.get(key)
            if contract is None or contract["isPattern"] or contract["type"] is None:
                raise DocumentError("UNKNOWN_NED_PARAMETER", "unavailable NED parameter: " + key)
            kind = contract["type"]
            if kind not in _GENERIC_PARAMETER_VALUE_TYPES:
                raise DocumentError("UNSUPPORTED_NED_PARAMETER_VALUE_TYPE",
                                    "native value contract is not implemented for NED parameter: "
                                    + key + " (" + kind + ")")
            if kind == "bool":
                valid = type(value) is bool
            elif kind == "string":
                valid = type(value) is str
            elif kind in {"int", "double"}:
                valid = (type(value) is int if kind == "int"
                         else type(value) in {int, float})
                if contract["unit"] is not None:
                    # Preserve the typed literal and defer unit conversion to
                    # native NED. A missing unit cannot silently mean bytes.
                    valid = (type(value) is dict
                             and set(value) == {"type", "value"}
                             and value["type"] == (
                                 "duration" if contract["unit"] in {"s", "ms", "us", "ns"}
                                 else "quantity"))
            elif kind == "xml":
                valid = (type(value) is dict
                         and set(value) == {"type", "value"}
                         and value["type"] == "xml")
            else:
                valid = False
            if not valid:
                raise DocumentError("INVALID_NED_PARAMETER",
                                    "incorrect " + kind + " NED parameter: " + key)
        gates = model["effective"]["gates"]
        for key in binding.get("gateSizes", {}):
            if key not in gates or not gates[key]["isVector"]:
                raise DocumentError("INVALID_NED_GATE", "unknown NED vector gate: " + key)
        for gate in document["elements"]:
            if gate["kind"] != "network.gate" or gate.get("parentId") != item["id"]:
                continue
            authored_gate = gate["properties"]["binding"]["gate"]
            contract = gates.get(authored_gate)
            if (contract is None
                    or contract["direction"] != gate["properties"]["direction"]
                    or contract["isVector"] != ("index" in gate["properties"]["binding"])):
                raise DocumentError("INVALID_NED_GATE", "gate contradicts pinned NEDXML contract")


def validate_generic_model_gate(
    module_type: str, gate: str, direction: str, *, indexed: bool,
    inventory: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Validate a generic module gate against its exact pinned NEDXML schema.

    This proves declaration shape only. It grants no media, adapter, or
    protocol-behavior contract.
    """
    model = get_generic_model_contract(module_type, inventory)
    declared = model.get("effective", {}).get("gates", {}).get(gate)
    if (declared is None or declared.get("direction") != direction
            or declared.get("isVector") is not indexed):
        raise DocumentError("INVALID_NED_GATE",
                            "gate contradicts pinned NEDXML contract: "
                            + module_type + "." + gate)
    return declared


def get_generic_model_contract(
    module_type: str, inventory: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Return a generic module schema only when source and inventory hashes agree."""
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "generic model contract requires INET 4.7.0")
    source = next((row for row in inventory.get("declarations", [])
                   if row.get("type") == module_type), None)
    model = next((row for row in load_classification().get("models", [])
                  if row.get("type") == module_type), None)
    if model is None or source is None:
        raise DocumentError("UNKNOWN_INET_MODEL", "model is absent from pinned source contracts")
    if source.get("sourceSha256") != model.get("sourceSha256"):
        raise DocumentError("MODEL_SOURCE_DRIFT", "model source differs from pinned NEDXML contract")
    if model.get("kind") not in {"module", "simple"} or not model.get(
            "genericInstantiationEligible", False):
        blockers = model.get("contextCoverage", [{}])[0].get("blockers", [])
        raise DocumentError(
            "MODEL_NOT_CONFIGURABLE",
            "model lacks a complete pinned source parameter/gate contract: "
            + ", ".join(x["code"] for x in blockers),
        )
    return model


def validate_generic_model_node_schema(
    node: Any, inventory: Mapping[str, Any], path: str,
) -> Mapping[str, Any]:
    """Check EngineIR provenance and every authored gate against its NED AST."""
    if node.model_contract != CONTRACT_ID:
        raise DocumentError("INVALID_MODEL_CONTRACT",
                            "generic NED model contract is unsupported", path)
    model = get_generic_model_contract(node.ned_type, inventory)
    if node.model_source_sha256 != model.get("sourceSha256"):
        raise DocumentError("MODEL_SOURCE_DRIFT",
                            "EngineIR model source fingerprint differs from pinned NEDXML",
                            path)
    declared_gates = model["effective"]["gates"]
    for gate in node.gate_sizes:
        declared = declared_gates.get(gate)
        if declared is None or not declared["isVector"]:
            raise DocumentError("INVALID_NED_GATE",
                                "generic model gate is not a declared NED vector: " + gate,
                                path)
        direction = (node.scalar_gates or {}).get(gate)
        if direction is not None and direction != declared["direction"]:
            raise DocumentError("INVALID_NED_GATE",
                                "generic model gate direction contradicts NEDXML: " + gate,
                                path)
    for gate, direction in (node.scalar_gates or {}).items():
        declared = declared_gates.get(gate)
        if (declared is None or declared["direction"] != direction
                or declared["isVector"] is not (gate in node.gate_sizes)):
            raise DocumentError("INVALID_NED_GATE",
                                "generic model gate contradicts pinned NEDXML: " + gate,
                                path)
    return model
