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


def _resolve_name(name: str, owner: Mapping[str, Any], by_type: Mapping[str, Any]) -> str | None:
    if name in by_type:
        return name
    if "." in name:
        return None
    package = owner["type"].rpartition(".")[0]
    candidates = set()
    local = package + "." + name
    if local in by_type:
        candidates.add(local)
    candidates.update(spec for spec in owner["imports"]
                      if spec == name or spec.endswith("." + name)
                      if spec in by_type)
    # Wildcard imports and owner-scoped inner types are deliberately unresolved.
    return next(iter(candidates)) if len(candidates) == 1 else None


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
            base = _resolve_name(base_name, row, by_type)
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
            gates[key] = {
                "direction": gate["direction"] or inherited.get("direction"),
                "isVector": gate["isVector"] if gate["direction"] else inherited.get("isVector", gate["isVector"]),
                "sizeExpression": gate["sizeExpression"] if gate["sizeExpression"] is not None
                                  else inherited.get("sizeExpression"),
                "declaredIn": name,
            }
        for sub in row["submodules"]:
            issues.append({"code": "COMPOUND_SUBMODULES_REQUIRE_NATIVE_REVIEW",
                           "reference": sub["name"]})
            target = sub["type"] or sub["likeType"]
            if not target or _resolve_name(target, row, by_type) is None:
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
            if _resolve_name(interface_name, row, by_type) is None:
                issues.append({"code": "UNRESOLVED_INTERFACE", "reference": interface_name})
        dependencies = []
        for sub in row["submodules"]:
            target = sub["type"] or sub["likeType"]
            if target:
                resolved = _resolve_name(target, row, by_type)
                dependencies.append({"slot": sub["name"], "reference": target,
                                     "resolvedType": resolved, "condition": sub["condition"],
                                     "dynamic": bool(sub["likeType"] or sub["likeExpression"])})
        required = sorted(name for name, param in params.items()
                          if not param["isPattern"] and param["declaredValue"] is None)
        for key, param in params.items():
            if not param["isPattern"] and param["type"] is None:
                issues.append({"code": "UNRESOLVED_PARAMETER_TYPE", "reference": key})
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
                    issues.append({"code": "UNBOUND_GATE_CONTRACT", "reference": gate_name})
        # Source completeness and product gate readiness are separate claims.
        # Native execution remains a separate proof from both.
        eligible = row["kind"] in {"simple", "module"} and not issues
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
            "submoduleDependencies": dependencies,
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
    return {"schemaVersion": 1, "inetVersion": "4.7.0",
            "contractId": CONTRACT_ID,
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
             if item["kind"] == "network.module"
             and item["properties"].get("binding", {}).get("modelContract") == CONTRACT_ID]
    if not opted:
        return
    if document["inetOverrides"]["settings"]:
        raise DocumentError("UNOWNED_MODEL_OVERRIDE",
                            "general model path requires typed NED parameters, not authored INI overrides")
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "general model path requires INET 4.7.0")
    catalogue = load_classification()
    models = {row["type"]: row for row in catalogue["models"]}
    source = {row["type"]: row for row in inventory["declarations"]}
    for item in opted:
        binding = item["properties"]["binding"]
        name = binding["nedType"]
        model = models.get(name)
        if model is None or name not in source:
            raise DocumentError("UNKNOWN_INET_MODEL", "model is absent from pinned source contracts")
        if source[name]["sourceSha256"] != model["sourceSha256"]:
            raise DocumentError("MODEL_SOURCE_DRIFT", "model source differs from pinned NEDXML contract")
        if not model["engineIrCompatible"]:
            raise DocumentError("MODEL_NOT_CONFIGURABLE",
                                "model has unresolved structural dependencies: "
                                + ", ".join(x["code"] for x in model["blockers"]))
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
