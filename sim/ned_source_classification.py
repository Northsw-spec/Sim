"""Conservative, pinned NED source contracts for the general v3 model path.

This indexes native NEDXML syntax; it does not evaluate NED expressions or
assert C++ availability, network behavior, or a successful engine run.
"""
from __future__ import annotations

import json
import hashlib
import re
from decimal import Decimal
from fractions import Fraction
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
# These OMNeT++ 6.4.0 unit families are backed by unitconversion.cc.
# Other pinned NED units may use an explicit literal in their declared unit;
# unreviewed conversions fail closed.
_GENERIC_UNIT_SCALES = {
    "ns": ("time", Decimal("0.000000001")),
    "us": ("time", Decimal("0.000001")),
    "ms": ("time", Decimal("0.001")),
    "s": ("time", Decimal("1")),
    "min": ("time", Decimal("60")),
    "h": ("time", Decimal("3600")),
    "bps": ("rate", Decimal("1")),
    "kbps": ("rate", Decimal("1000")),
    "Mbps": ("rate", Decimal("1000000")),
    "Gbps": ("rate", Decimal("1000000000")),
    "Tbps": ("rate", Decimal("1000000000000")),
    "b": ("data", Decimal("1")),
    "kb": ("data", Decimal("1000")),
    "Mb": ("data", Decimal("1000000")),
    "Gb": ("data", Decimal("1000000000")),
    "Tb": ("data", Decimal("1000000000000")),
    "Kib": ("data", Decimal("1024")),
    "Mib": ("data", Decimal("1048576")),
    "Gib": ("data", Decimal("1073741824")),
    "Tib": ("data", Decimal("1099511627776")),
    "B": ("data", Decimal("8")),
    "kB": ("data", Decimal("8000")),
    "MB": ("data", Decimal("8000000")),
    "GB": ("data", Decimal("8000000000")),
    "TB": ("data", Decimal("8000000000000")),
    "KiB": ("data", Decimal("8192")),
    "MiB": ("data", Decimal("8388608")),
    "GiB": ("data", Decimal("8589934592")),
    "TiB": ("data", Decimal("8796093022208")),
}
_GENERIC_NUMBER = r"(?P<number>[+-]?(?:(?:0|[1-9]\d*)(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)"
_GENERIC_UNIT_LITERAL = re.compile(
    r"^" + _GENERIC_NUMBER + r"(?P<unit>"
    r"Tbps|Gbps|Mbps|kbps|bps|TiB|GiB|MiB|KiB|Tib|Gib|Mib|Kib|TB|GB|MB|kB|Tb|Gb|Mb|kb|B|b|min|ns|us|ms|h|s)$"
)


def _generic_decimal(text: str) -> Decimal | None:
    if len(text) > 64:
        return None
    try:
        number = Decimal(text)
    except ArithmeticError:
        return None
    if not number.is_finite() or abs(number.as_tuple().exponent) > 128:
        return None
    return number


def _generic_value_matches_unit(kind: str, value: Any, declared_unit: Any) -> bool:
    if (kind not in {"int", "double"} or not isinstance(declared_unit, str)
            or not declared_unit or len(declared_unit) > 32 or type(value) is not dict
            or set(value) != {"type", "value"} or not isinstance(value.get("value"), str)):
        return False
    declared = _GENERIC_UNIT_SCALES.get(declared_unit)
    literal_type = "duration" if declared is not None and declared[0] == "time" else "quantity"
    if value.get("type") != literal_type:
        return False

    text = value["value"]
    match = _GENERIC_UNIT_LITERAL.fullmatch(text)
    if declared is not None:
        if match is None:
            return False
        actual = _GENERIC_UNIT_SCALES.get(match.group("unit"))
        if actual is None or actual[0] != declared[0]:
            return False
        number = _generic_decimal(match.group("number"))
        if number is None:
            return False
        if kind == "int":
            integer = Fraction(number)
            factor = Fraction(actual[1]) / Fraction(declared[1])
            # OMNeT++ cValue::intValueInUnit accepts only the same unit or
            # an integer conversion factor greater than one. A mathematically
            # integral result from a sub-unit factor (1000ms -> 1s) still
            # throws in the pinned native engine.
            if (integer.denominator != 1 or factor < 1
                    or factor.denominator != 1):
                return False
            converted = integer * factor
            return -(1 << 63) <= converted.numerator < (1 << 63)
        return kind == "double"

    # Unknown but explicitly version-pinned native units remain usable when
    # their authored literal carries that exact unit. Conversions are refused
    # until a dimensional equivalence has been reviewed.
    exact_unit = re.fullmatch(_GENERIC_NUMBER + re.escape(declared_unit), text)
    if exact_unit is None or len(text) > 128:
        return False
    number = _generic_decimal(exact_unit.group("number"))
    if number is None:
        return False
    if kind == "int":
        exact = Fraction(number)
        return (exact.denominator == 1
                and -(1 << 63) <= exact.numerator < (1 << 63))
    return kind == "double"


def _builtin_ned_channels(inventory: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Pinned OMNeT++ built-in channel declarations from its 6.4.0 NED docs."""
    version = inventory.get("engineArtifacts", {}).get("omnetppVersion")
    if version != "6.4.0":
        return {}

    def parameter(name: str, kind: str, default: str,
                  unit: str | None = None) -> dict[str, Any]:
        properties = [{"name": "mutable", "keys": []}]
        if unit:
            properties.append({"name": "unit", "keys": [{"name": "", "literals": [unit]}]})
        return {"name": name, "type": kind, "declaredValue": default,
                "isDefault": True, "isPattern": False, "isVolatile": False,
                "properties": properties}

    declarations = {
        "ned.IdealChannel": [],
        "ned.DelayChannel": [
            parameter("disabled", "bool", "false"),
            parameter("delay", "double", "0s", "s"),
        ],
        "ned.DatarateChannel": [
            parameter("disabled", "bool", "false"),
            parameter("delay", "double", "0s", "s"),
            parameter("datarate", "double", "0bps", "bps"),
            parameter("ber", "double", "0"),
            parameter("per", "double", "0"),
        ],
    }
    result = {}
    for name, parameters in declarations.items():
        canonical = json.dumps({"omnetppVersion": version, "type": name,
                                "parameters": parameters},
                               sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        result[name] = {
            "type": name, "kind": "channel", "sourceKind": "OMNETPP_BUILTIN_NED",
            "omnetppVersion": version, "contractSha256": digest,
            "parameters": parameters,
        }
    return result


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
    builtin_contracts = _builtin_ned_channels(inventory)
    if set(by_type) & set(builtin_contracts):
        raise ValueError("INET index collides with an OMNeT++ built-in NED declaration")
    by_type.update({name: {
        "type": name, "kind": "channel", "source": "OMNeT++ 6.4.0 built-in NED",
        "sourceSha256": item["contractSha256"], "extends": [], "implements": [],
        "imports": [], "innerTypes": [], "parameters": item["parameters"],
        "gates": [], "submodules": [], "connections": None,
    } for name, item in builtin_contracts.items()})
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
            properties = param.get("properties", []) or inherited.get("properties", [])
            params[key] = {
                "type": param["type"] or inherited.get("type"),
                "declaredValue": param["declaredValue"],
                "isDefault": param["isDefault"],
                "isPattern": param["isPattern"],
                "isVolatile": param.get("isVolatile", inherited.get("isVolatile", False)),
                "isMutable": any(prop["name"] == "mutable" for prop in properties),
                "properties": properties,
                "unit": next((literal for prop in properties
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
            row["kind"] in {"simple", "module", "network"} and not schema_issues
        )
        channel_issues = [
            item for item in issues
            if item["code"] != "CHANNEL_NOT_MODULE"
            and (item["code"] != "UNRESOLVED_PARAMETER_TYPE"
                 or item["reference"] in required)
        ]
        generic_channel_eligible = row["kind"] == "channel" and not channel_issues
        if row["kind"] in {"simple", "module"}:
            context_blockers = schema_issues
            context_status = ("SOURCE_SCHEMA_READY" if generic_instantiation_eligible
                              else "BLOCKED")
        elif row["kind"] == "network":
            # A NED `network` declaration is a compound module type and can be
            # instantiated as an opaque child of the generated network. Its
            # own submodules, connections and dynamic slots remain INET-owned.
            context_blockers = schema_issues
            context_status = ("SOURCE_SCHEMA_READY" if generic_instantiation_eligible
                              else "BLOCKED")
        elif row["kind"] == "channel":
            context_blockers = channel_issues
            context_status = ("SOURCE_SCHEMA_READY" if generic_channel_eligible
                              else "BLOCKED")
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
        context_coverage = [{
            "context": ("module_instance" if row["kind"] in {"simple", "module", "network"}
                        else "connection_channel" if row["kind"] == "channel"
                        else "type_constraint" if row["kind"] in {"moduleinterface", "channelinterface"}
                        else "unknown"),
            "status": context_status,
            "nativeValidation": "REQUIRED"
            if generic_instantiation_eligible or generic_channel_eligible else "NOT_REACHED",
            "nativeOwnedInternals": native_owned_internals,
            "blockers": sorted({(x["code"], x["reference"])
                                 for x in context_blockers}),
        }]
        if row["kind"] == "network":
            context_coverage.append({
                "context": "simulation_root", "status": "NOT_IMPLEMENTED",
                "nativeValidation": "NOT_REACHED",
                "nativeOwnedInternals": native_owned_internals,
                "blockers": [("ROOT_NETWORK_SELECTION_NOT_IMPLEMENTED", row["type"])],
            })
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
            "genericChannelEligible": generic_channel_eligible,
            "contextCoverage": context_coverage,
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
        eligible = row["genericInstantiationEligible"] or row["genericChannelEligible"]
        if eligible:
            lineage = [{"type": row["type"], "sourceKind": "INET_NED",
                        "sha256": row["sourceSha256"]}]
            for ancestor in row["effective"]["ancestry"]:
                if ancestor in builtin_contracts:
                    lineage.append({"type": ancestor,
                                    "sourceKind": "OMNETPP_BUILTIN_NED",
                                    "sha256": builtin_contracts[ancestor]["contractSha256"]})
                else:
                    lineage.append({"type": ancestor, "sourceKind": "INET_NED",
                                    "sha256": by_type[ancestor]["sourceSha256"]})
            row["sourceLineage"] = lineage
            canonical = json.dumps({
                "contractId": CONTRACT_ID,
                "inetVersion": "4.7.0",
                "omnetppVersion": inventory.get("engineArtifacts", {}).get("omnetppVersion"),
                "type": row["type"], "sourceLineage": lineage,
                "effective": row["effective"],
                "requiredParameters": row["requiredParameters"],
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            row["genericSourceContractSha256"] = hashlib.sha256(
                canonical.encode("utf-8")).hexdigest()
    by_kind: dict[str, dict[str, int]] = {}
    by_context: dict[str, dict[str, int]] = {}
    for row in classified:
        for context in row["contextCoverage"]:
            by_kind.setdefault(row["kind"], {})[context["status"]] = (
                by_kind.setdefault(row["kind"], {}).get(context["status"], 0) + 1
            )
            by_context.setdefault(context["context"], {})[context["status"]] = (
                by_context.setdefault(context["context"], {}).get(context["status"], 0) + 1
            )
    return {"schemaVersion": 3, "inetVersion": "4.7.0",
            "omnetppVersion": inventory.get("engineArtifacts", {}).get("omnetppVersion"),
            "contractId": CONTRACT_ID,
            "externalNedContracts": [builtin_contracts[key]
                                     for key in sorted(builtin_contracts)],
            "coverageSummary": {
                "declarationCount": len(rows),
                "externalNedContractCount": len(builtin_contracts),
                "genericModuleInstanceReady": sum(
                    row["genericInstantiationEligible"] for row in classified
                ),
                "genericConnectionChannelReady": sum(
                    row["genericChannelEligible"] for row in classified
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
    catalogue = json.loads(CLASSIFICATION_PATH.read_text(encoding="utf-8"))
    # Product execution capabilities are not claims of native behavior or
    # source AST properties. Keep the pinned source-only catalogue byte-identical
    # while projecting the explicitly implemented runtime root-selection context.
    # This projection can be removed when the complete generated catalogue is
    # regenerated and shipped with the root feature in a reviewed build.
    ready = blocked = 0
    for model in catalogue["models"]:
        if model["kind"] != "network":
            continue
        root = next(context for context in model["contextCoverage"]
                    if context["context"] == "simulation_root")
        source = next(context for context in model["contextCoverage"]
                      if context["context"] == "module_instance")
        if root["status"] != "NOT_IMPLEMENTED":
            raise ValueError("unexpected pinned root capability context")
        root["status"] = source["status"]
        root["nativeValidation"] = source["nativeValidation"]
        root["blockers"] = list(source["blockers"])
        if source["status"] == "SOURCE_SCHEMA_READY":
            ready += 1
        else:
            blocked += 1
    catalogue["coverageSummary"]["byContextAndStatus"]["simulation_root"] = {
        status: amount for status, amount in
        (("SOURCE_SCHEMA_READY", ready), ("BLOCKED", blocked)) if amount
    }
    kinds = catalogue["coverageSummary"]["byKindAndContextStatus"]["network"]
    kinds["SOURCE_SCHEMA_READY"] = kinds.get("SOURCE_SCHEMA_READY", 0) + ready
    if blocked:
        kinds["BLOCKED"] = kinds.get("BLOCKED", 0) + blocked
    kinds.pop("NOT_IMPLEMENTED", None)
    return catalogue


def validate_general_model_bindings(
    document: Mapping[str, Any], inventory: Mapping[str, Any],
) -> None:
    """Validate opt-in source schemas before the existing IR and adapter pipeline."""
    opted = [item for item in document["elements"]
             if item["kind"] in {"network.device", "network.module"}
             and item["properties"].get("binding", {}).get("modelContract") == CONTRACT_ID]
    opted_channels = [item for item in document["relations"]
                      if item["kind"] == "network.directed-connection"
                      and item["properties"].get("channelModelContract") == CONTRACT_ID]
    if not opted and not opted_channels:
        return
    if document["inetOverrides"]["settings"]:
        raise DocumentError("UNOWNED_MODEL_OVERRIDE",
                            "generic NED contracts require typed source parameters, not authored INI overrides")
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "generic NED contracts require INET 4.7.0")
    # Build the indexed gate ownership map once. The previous nested scan
    # visited the entire document for every opted-in NED module: O(N*E).
    # Preserve source order and validate only the gates owned by each module.
    gates_by_parent: dict[str, list[Mapping[str, Any]]] = {}
    for element in document["elements"]:
        if element["kind"] == "network.gate":
            gates_by_parent.setdefault(element.get("parentId"), []).append(element)
    # The inventory is invocation-scoped and mutable in regression tests.
    # Construct one local source index, never cache a potentially stale
    # inventory across compilations. Every model still checks ALL base hashes.
    source_index = {row["type"]: row for row in inventory["declarations"]}
    if len(source_index) != len(inventory["declarations"]):
        raise DocumentError("INVALID_INVENTORY", "duplicate INET declaration types")
    # A model's pinned source lineage is stable during one synchronous
    # validation; repeated instances share its verified schema. The cache
    # must never escape this invocation or ignore inventory changes later.
    verified_models: dict[str, Mapping[str, Any]] = {}
    verified_channels: dict[str, Mapping[str, Any]] = {}
    for item in opted:
        binding = item["properties"]["binding"]
        name = binding["nedType"]
        model = verified_models.get(name)
        if model is None:
            model = get_generic_model_contract(
                name, inventory, source_index=source_index)
            verified_models[name] = model
        _validate_generic_parameters(model, binding.get("parameters", {}))
        gates = model["effective"]["gates"]
        for key in binding.get("gateSizes", {}):
            if key not in gates or not gates[key]["isVector"]:
                raise DocumentError("INVALID_NED_GATE", "unknown NED vector gate: " + key)
        for gate in gates_by_parent.get(item["id"], ()):
            authored_gate = gate["properties"]["binding"]["gate"]
            contract = gates.get(authored_gate)
            if (contract is None
                    or contract["direction"] != gate["properties"]["direction"]
                    or contract["isVector"] != ("index" in gate["properties"]["binding"])):
                raise DocumentError("INVALID_NED_GATE", "gate contradicts pinned NEDXML contract")
    for relation in opted_channels:
        props = relation["properties"]
        if "channelType" not in props:
            raise DocumentError("MISSING_CHANNEL_TYPE", "generic channel contract requires channelType")
        channel_type = props["channelType"]
        channel = verified_channels.get(channel_type)
        if channel is None:
            channel = get_generic_channel_contract(
                channel_type, inventory, source_index=source_index)
            verified_channels[channel_type] = channel
        _validate_generic_parameters(channel, props.get("channelParameters", {}))


def _validate_generic_parameters(model: Mapping[str, Any], authored: Any) -> None:
    if not isinstance(authored, Mapping):
        raise DocumentError("INVALID_PARAMETER", "generic NED parameters must be an object")
    if len(authored) > MAX_MODEL_PARAMETERS:
        raise DocumentError("RESOURCE_LIMIT", "too many authored generic NED parameters")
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
                valid = _generic_value_matches_unit(kind, value, contract["unit"])
        elif kind == "xml":
            valid = (type(value) is dict
                     and set(value) == {"type", "value"}
                     and value["type"] == "xml")
        else:
            valid = False
        if not valid:
            raise DocumentError("INVALID_NED_PARAMETER",
                                "incorrect " + kind + " NED parameter: " + key)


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


@lru_cache(maxsize=1)
def _classification_models_by_type() -> dict[str, Mapping[str, Any]]:
    """One type index for the immutable-by-contract pinned source catalogue."""
    return {row["type"]: row for row in load_classification()["models"]}


@lru_cache(maxsize=1)
def _external_ned_contracts_by_type() -> dict[str, Mapping[str, Any]]:
    """Pinned built-in declarations cannot depend on the caller's inventory."""
    return {row["type"]: row for row in
            load_classification().get("externalNedContracts", ())}


def get_generic_model_contract(
    module_type: str, inventory: Mapping[str, Any], *,
    source_index: Mapping[str, Mapping[str, Any]] | None = None,
) -> Mapping[str, Any]:
    """Return a generic module schema only when source and inventory hashes agree."""
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "generic model contract requires INET 4.7.0")
    source = (source_index.get(module_type) if source_index is not None else
              next((row for row in inventory.get("declarations", [])
                    if row.get("type") == module_type), None))
    model = _classification_models_by_type().get(module_type)
    if model is None or source is None:
        raise DocumentError("UNKNOWN_INET_MODEL", "model is absent from pinned source contracts")
    if source.get("sourceSha256") != model.get("sourceSha256"):
        raise DocumentError("MODEL_SOURCE_DRIFT", "model source differs from pinned NEDXML contract")
    _validate_generic_source_lineage(model, inventory, source_index=source_index)
    if model.get("kind") not in {"module", "simple", "network"} or not model.get(
            "genericInstantiationEligible", False):
        blockers = model.get("contextCoverage", [{}])[0].get("blockers", [])
        raise DocumentError(
            "MODEL_NOT_CONFIGURABLE",
            "model lacks a complete pinned source parameter/gate contract: "
            + ", ".join(x["code"] for x in blockers),
        )
    return model


def get_generic_channel_contract(
    channel_type: str, inventory: Mapping[str, Any], *,
    source_index: Mapping[str, Mapping[str, Any]] | None = None,
) -> Mapping[str, Any]:
    """Return a pinned channel schema with no unknown required parameters."""
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "generic channel contract requires INET 4.7.0")
    source = (source_index.get(channel_type) if source_index is not None else
              next((row for row in inventory.get("declarations", [])
                    if row.get("type") == channel_type), None))
    model = _classification_models_by_type().get(channel_type)
    if model is None or source is None or model.get("kind") != "channel":
        raise DocumentError("UNKNOWN_INET_CHANNEL", "channel is absent from pinned source contracts")
    if source.get("sourceSha256") != model.get("sourceSha256"):
        raise DocumentError("MODEL_SOURCE_DRIFT", "channel source differs from pinned NEDXML contract")
    _validate_generic_source_lineage(model, inventory, source_index=source_index)
    if not model.get("genericChannelEligible", False):
        blockers = model.get("contextCoverage", [{}])[0].get("blockers", [])
        raise DocumentError(
            "CHANNEL_NOT_CONFIGURABLE",
            "channel lacks a source schema for required parameters: "
            + ", ".join(x["code"] for x in blockers),
        )
    return model


def _validate_generic_source_lineage(
    model: Mapping[str, Any], inventory: Mapping[str, Any], *,
    source_index: Mapping[str, Mapping[str, Any]] | None = None,
) -> None:
    """Reject base-type drift, including version-pinned engine built-ins."""
    lineage = model.get("sourceLineage")
    if not isinstance(lineage, list) or not lineage:
        raise DocumentError("MODEL_SOURCE_DRIFT", "generic model contract has no source lineage")
    source_by_type = (source_index if source_index is not None else
                      {row.get("type"): row
                       for row in inventory.get("declarations", [])})
    external = _external_ned_contracts_by_type()
    for item in lineage:
        name, digest = item.get("type"), item.get("sha256")
        if item.get("sourceKind") == "INET_NED":
            source = source_by_type.get(name)
            if source is None or source.get("sourceSha256") != digest:
                raise DocumentError("MODEL_SOURCE_DRIFT",
                                    "generic model base source differs from pinned NEDXML: "
                                    + str(name))
        elif item.get("sourceKind") == "OMNETPP_BUILTIN_NED":
            contract = external.get(name)
            version = inventory.get("engineArtifacts", {}).get("omnetppVersion")
            if (contract is None or contract.get("contractSha256") != digest
                    or contract.get("omnetppVersion") != version):
                raise DocumentError("MODEL_SOURCE_DRIFT",
                                    "generic model uses an unknown pinned OMNeT++ built-in: "
                                    + str(name))
        else:
            raise DocumentError("MODEL_SOURCE_DRIFT", "generic model has an unrecognized source lineage")
    canonical = json.dumps({
        "contractId": CONTRACT_ID,
        "inetVersion": "4.7.0",
        "omnetppVersion": inventory.get("engineArtifacts", {}).get("omnetppVersion"),
        "type": model.get("type"), "sourceLineage": lineage,
        "effective": model.get("effective"),
        "requiredParameters": model.get("requiredParameters"),
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if hashlib.sha256(canonical.encode("utf-8")).hexdigest() != model.get(
            "genericSourceContractSha256"):
        raise DocumentError("MODEL_SOURCE_DRIFT", "generic model schema fingerprint is inconsistent")


def validate_generic_channel_values(
    channel_type: str, parameters: Any, inventory: Mapping[str, Any], *,
    source_index: Mapping[str, Mapping[str, Any]] | None = None,
) -> Mapping[str, Any]:
    model = get_generic_channel_contract(
        channel_type, inventory, source_index=source_index)
    _validate_generic_parameters(model, parameters)
    return model


def validate_generic_model_node_schema(
    node: Any, inventory: Mapping[str, Any], path: str, *,
    source_index: Mapping[str, Mapping[str, Any]] | None = None,
    _source_verified_model: Mapping[str, Any] | None = None,
) -> Mapping[str, Any]:
    """Check EngineIR provenance and every authored gate against its NED AST."""
    if node.model_contract != CONTRACT_ID:
        raise DocumentError("INVALID_MODEL_CONTRACT",
                            "generic NED model contract is unsupported", path)
    model = (_source_verified_model if _source_verified_model is not None else
             get_generic_model_contract(
                 node.ned_type, inventory, source_index=source_index))
    if node.model_source_contract_sha256 != model.get("genericSourceContractSha256"):
        raise DocumentError("MODEL_SOURCE_DRIFT",
                            "EngineIR model schema fingerprint differs from pinned NEDXML lineage",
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


def validate_generic_channel_connection(
    connection: Any, inventory: Mapping[str, Any], path: str, *,
    source_index: Mapping[str, Mapping[str, Any]] | None = None,
    _source_verified_model: Mapping[str, Any] | None = None,
) -> Mapping[str, Any]:
    """Validate opt-in channel parameters and hash on one directed EngineIR arc."""
    if connection.channel_model_contract != CONTRACT_ID:
        raise DocumentError("INVALID_CHANNEL_CONTRACT",
                            "generic NED channel contract is unsupported", path)
    if connection.direction != "directed" or connection.channel_type is None:
        raise DocumentError("INVALID_CHANNEL_CONTRACT",
                            "generic channel contracts require a directed typed connection", path)
    model = (_source_verified_model if _source_verified_model is not None else
             get_generic_channel_contract(
                 connection.channel_type, inventory, source_index=source_index))
    if connection.channel_source_contract_sha256 != model.get("genericSourceContractSha256"):
        raise DocumentError("MODEL_SOURCE_DRIFT",
                            "EngineIR channel schema fingerprint differs from pinned NEDXML lineage",
                            path)
    _validate_generic_parameters(model, connection.channel_parameters)
    return model
