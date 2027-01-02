#!/usr/bin/env python3
"""Fail-closed comparison of reviewed INET NED contracts with native NEDXML.

The index is discovery evidence, not proof of executable bindings or packet
semantics. This auditor checks only assertions already reviewed in
sim.ned_model_contracts; unknown INET declarations remain discovery-only.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.ned_reference_resolution import resolve_ned_reference
from tools.ned_parametric_types import verify_reviewed_like_candidate
from tools.audit_ned_gates import audit_direct_gate_contracts, audit_product_direct_gate_contracts
from tools.audit_ned_effective_gates import audit_effective_gate_contracts
from tools.audit_ned_gate_vector_sizes import audit_ned_gate_vector_size_sources
from tools.audit_ned_channels import audit_ned_channel_source_contracts
from sim.ned_gate_contracts import NED_GATE_CONTRACTS, NedGateContract
from sim.ned_channel_source_contracts import (
    NED_CHANNEL_SOURCE_CONTRACTS, NedChannelSourceContract,
)
from sim.ned_effective_gate_contracts import (
    NED_EFFECTIVE_GATE_CONTRACTS, NedEffectiveGateContract,
)
from sim.ned_gate_vector_size_contracts import (
    NED_GATE_VECTOR_SIZE_CONTRACTS, NedGateVectorSizeSource,
)
from sim.ned_model_contracts import (
    NED_CONTRACTS, NED_INTERFACE_CONTRACTS, NED_VECTOR_CONTRACTS,
    NedInterfaceContract, NedTypeContract, NedVectorSlotContract,
)

STATUS = "REVIEWED_NED_SOURCE_CONTRACTS_ONLY"


def _matches_parametric_literal(actual: Any, qualified: str) -> bool:
    # The *string value* of a parametric "like" typename resolves by
    # interface compatibility, NOT using the containing source's imports.
    # This function compares only the explicitly reviewed literal spelling.
    return isinstance(actual, str) and (
        actual == qualified or actual == qualified.rsplit(".", 1)[-1]
    )


def _string_literal(expression: Any) -> str | None:
    if not isinstance(expression, str):
        return None
    try:
        value = json.loads(expression)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, str) else None


def audit_reviewed_contracts(
    index: Mapping[str, Any],
    *,
    model_contracts: Sequence[NedTypeContract] = NED_CONTRACTS,
    interface_contracts: Sequence[NedInterfaceContract] = NED_INTERFACE_CONTRACTS,
    vector_contracts: Sequence[NedVectorSlotContract] = NED_VECTOR_CONTRACTS,
    gate_contracts: Sequence[NedGateContract] = NED_GATE_CONTRACTS,
    effective_gate_contracts: Sequence[NedEffectiveGateContract] = NED_EFFECTIVE_GATE_CONTRACTS,
    gate_vector_size_contracts: Sequence[NedGateVectorSizeSource] = NED_GATE_VECTOR_SIZE_CONTRACTS,
    channel_contracts: Sequence[NedChannelSourceContract] = NED_CHANNEL_SOURCE_CONTRACTS,
) -> dict[str, Any]:
    """Report source-shape discrepancies without granting executable status."""
    if (index.get("schemaVersion") != 1
            or index.get("kind") != "inet-ned-ast-source-shapes"
            or index.get("inetVersion") != "4.7.0"
            or index.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE"):
        raise ValueError("wrong pinned native NEDXML index schema or provenance")
    rows = index.get("declarations")
    if not isinstance(rows, list) or not rows or any(
        not isinstance(row, dict) or not isinstance(row.get("type"), str)
        for row in rows
    ):
        raise ValueError("NEDXML index has missing or malformed declarations")
    by_name = {row["type"]: row for row in rows}
    if len(by_name) != len(rows):
        raise ValueError("NEDXML index contains duplicate declarations")
    if index.get("topLevelDeclarationsParsed") != len(rows):
        raise ValueError("NEDXML index declaration count is inconsistent")
    if (any(not isinstance(row.get("innerTypes"), list)
            or any(not isinstance(inner, dict)
                   or not isinstance(inner.get("name"), str)
                   or inner.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE"
                   for inner in row["innerTypes"])
            for row in rows)
            or index.get("innerTypeDeclarationsParsed") != sum(
                len(row["innerTypes"]) for row in rows
            )):
        raise ValueError("NEDXML index lacks consistent native inner-type scopes")
    if any(not isinstance(row.get("imports"), list)
           or any(not isinstance(spec, str) for spec in row["imports"])
           for row in rows):
        raise ValueError("NEDXML index has missing or malformed source imports")

    findings: list[str] = []
    checked: set[str] = set()
    verified_like_selections: list[dict[str, str]] = []

    def fail(name: str, message: str) -> None:
        findings.append(name + ": " + message)

    def require(name: str, sha: str, kind: str | None = None) -> dict | None:
        checked.add(name)
        row = by_name.get(name)
        if row is None:
            fail(name, "absent from native NEDXML")
            return None
        if row.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE":
            fail(name, "untrusted AST evidence status")
        if row.get("inventoryMatched") is not True:
            fail(name, "not bound to pinned source inventory")
        if row.get("sourceSha256") != sha:
            fail(name, "reviewed source SHA-256 differs")
        if kind and row.get("kind") != kind:
            fail(name, "reviewed declaration kind differs")
        return row

    def scoped_reference(
        row: Mapping[str, Any], actual: Any, expected: str, context: str,
    ) -> bool:
        try:
            resolved = resolve_ned_reference(row, actual, by_name)
        except ValueError as error:
            fail(row["type"], context + " cannot be resolved: " + str(error))
            return False
        return resolved == expected

    def parent_of(name: str, row: Mapping[str, Any], expected: str) -> None:
        parents = row.get("extends", [])
        if len(parents) != 1 or not scoped_reference(
            row, parents[0], expected, "extends"
        ):
            fail(name, "extends changed; expected " + expected)

    def direct_children(row: Mapping[str, Any], owner: str) -> dict[str, dict]:
        children = row.get("submodules", [])
        names = [child.get("name") for child in children]
        if len(names) != len(set(names)) or not all(
            isinstance(child, dict) and isinstance(child.get("name"), str)
            for child in children
        ):
            fail(owner, "duplicate or invalid direct submodule names")
            return {}
        return {child["name"]: child for child in children}

    def params_of(row: Mapping[str, Any], owner: str) -> dict[str, dict]:
        # Assignment patterns (*.param = ...) are not declarations.
        params = [x for x in row.get("parameters", []) if not x.get("isPattern")]
        names = [x.get("name") for x in params]
        if len(names) != len(set(names)):
            fail(owner, "duplicate direct parameter names")
        return {x["name"]: x for x in params}

    for contract in model_contracts:
        row = require(contract.ned_type, contract.source_sha256)
        if row is None:
            continue
        if row.get("kind") not in {"simple", "module"}:
            fail(contract.ned_type, "reviewed model is not a module")
        if contract.parent:
            parent_of(contract.ned_type, row, contract.parent)
        actual_implements = row.get("implements", [])
        for interface in sorted(contract.implements):
            if not any(scoped_reference(row, x, interface, "like interface")
                       for x in actual_implements):
                fail(contract.ned_type, "missing direct like interface " + interface)
        parameters = params_of(row, contract.ned_type)
        for name, expected in contract.own_parameters.items():
            value = parameters.get(name)
            # NED duration is a double with @unit(s); the source SHA pins
            # that unit annotation until a full unit AST is audited.
            dtype = "double" if expected == "duration" else expected
            if value is None or value.get("type") != dtype:
                fail(contract.ned_type, "direct parameter changed: " + name)
        children = direct_children(row, contract.ned_type)
        known = set(contract.parametric_slots) | set(contract.static_submodules)
        if contract.complete_direct_submodules and set(children) != known:
            fail(contract.ned_type, "complete direct submodule set changed")
        for slot, selected in contract.parametric_slots.items():
            child = children.get(slot)
            if child is None:
                fail(contract.ned_type, "missing parametric slot " + slot)
                continue
            if (child.get("type") is not None
                    or not scoped_reference(row, child.get("likeType"),
                                            selected.required_interface, "parametric like interface")
                    or child.get("vectorSizeExpression") is not None
                    or child.get("typenameHasDefault") is not True):
                fail(contract.ned_type, "parametric slot signature changed: " + slot)
            default = _string_literal(child.get("likeExpression"))
            if default is None or not _matches_parametric_literal(default, selected.default_type):
                fail(contract.ned_type, "parametric default changed: " + slot)
            elif default:
                try:
                    proof = verify_reviewed_like_candidate(
                        default, selected.default_type, selected.required_interface,
                        by_name, model_contracts,
                    )
                except ValueError as error:
                    fail(contract.ned_type, "parametric source candidate "
                         + slot + ": " + str(error))
                else:
                    verified_like_selections.append({
                        "owner": contract.ned_type, "slot": slot, **proof,
                    })
            elif selected.presence == "always":
                # Empty typename requires a reviewed interface fallback.
                reviewed_interface = next(
                    (item for item in interface_contracts
                     if item.ned_type == selected.required_interface), None,
                )
                if reviewed_interface is None or not reviewed_interface.omitted_type:
                    fail(contract.ned_type, "empty unconditional parametric slot "
                         + slot + " has no reviewed @omittedTypename")
                else:
                    try:
                        proof = verify_reviewed_like_candidate(
                            reviewed_interface.omitted_type.rsplit(".", 1)[-1],
                            reviewed_interface.omitted_type,
                            reviewed_interface.ned_type, by_name, model_contracts,
                        )
                    except ValueError as error:
                        fail(contract.ned_type, "omitted typename fallback "
                             + slot + ": " + str(error))
                    else:
                        verified_like_selections.append({
                            "owner": contract.ned_type, "slot": slot, **proof,
                        })
            expected_guard = 'typename != ""' if selected.presence == "typename-nonempty" else None
            if child.get("condition") != expected_guard:
                fail(contract.ned_type, "parametric presence guard changed: " + slot)
        for slot, fixed in contract.static_submodules.items():
            child = children.get(slot)
            if child is None or not scoped_reference(row, child.get("type"),
                                                     fixed, "fixed submodule"):
                fail(contract.ned_type, "fixed submodule changed: " + slot)
            elif (child.get("likeType") is not None
                    or child.get("vectorSizeExpression") is not None
                    or child.get("condition") is not None):
                fail(contract.ned_type, "fixed submodule shape changed: " + slot)

    for contract in interface_contracts:
        row = require(contract.ned_type, contract.source_sha256, "moduleinterface")
        if contract.omitted_type:
            require(contract.omitted_type, contract.omitted_type_sha256)
        if row is None:
            continue
        props = [p for p in row.get("properties", [])
                 if p.get("name") == "omittedTypename"]
        literals = [
            literal
            for prop in props for key in prop.get("keys", [])
            for literal in key.get("literals", [])
        ]
        expected = (contract.omitted_type.rsplit(".", 1)[-1]
                    if contract.omitted_type else None)
        if (len(props) != (1 if expected else 0)
                or (expected is not None and literals != [expected])):
            fail(contract.ned_type, "@omittedTypename fallback changed")

    for contract in vector_contracts:
        chain = [
            (contract.owner_type, contract.owner_source_sha256),
            *contract.inherited_through,
            (contract.declaring_type, contract.declaring_source_sha256),
        ]
        seen = set()
        for name, sha in chain:
            if name in seen:
                fail(contract.owner_type, "cyclic or repeated reviewed ancestor")
            seen.add(name)
            require(name, sha, "module")
        require(contract.required_interface, contract.required_interface_sha256,
                "moduleinterface")
        for (name, _), (parent, _) in zip(chain, chain[1:]):
            row = by_name.get(name)
            if row:
                parent_of(name, row, parent)
        declaring = by_name.get(contract.declaring_type)
        if declaring:
            children = direct_children(declaring, contract.declaring_type)
            child = children.get(contract.slot)
            if (child is None
                    or child.get("type") is not None
                    or not scoped_reference(declaring, child.get("likeType"),
                                            contract.required_interface, "vector like interface")
                    or child.get("vectorSizeExpression") != contract.size_parameter
                    or child.get("likeExpression") is not None
                    or child.get("typenameHasDefault") is not False
                    or child.get("condition") is not None):
                fail(contract.declaring_type, "reviewed vector signature changed: " + contract.slot)
            param = params_of(declaring, contract.declaring_type).get(
                contract.size_parameter
            )
            if param is None or param.get("type") != "int":
                fail(contract.declaring_type, "reviewed vector size parameter changed")

    # Only for *complete, explicitly reviewed* inheritance chains, project
    # declared parameter TYPES. This does not evaluate defaults, @units,
    # patterns, effective assignment precedence, or runtime parameter values.
    reviewed_types = {item.ned_type: item for item in model_contracts}
    if len(reviewed_types) != len(model_contracts):
        raise ValueError("duplicate reviewed source model contracts")
    reviewed_effective: dict[str, dict[str, str]] = {}

    def effective_parameter_types(name: str, ancestry: frozenset[str]) -> dict[str, str] | None:
        contract = reviewed_types.get(name)
        if contract is None or not contract.complete_parameter_inheritance:
            fail(name, "cannot claim complete parameter inheritance: unreviewed ancestor")
            return None
        row = by_name.get(name)
        if row is None:
            fail(name, "cannot compute parameter inheritance without native declaration")
            return None
        if name in ancestry:
            fail(name, "cycle in reviewed NED parameter inheritance")
            return None
        actual_parent = row.get("extends", [])
        if contract.parent is None:
            if actual_parent:
                fail(name, "complete parameter contract omits upstream parent")
                return None
            inherited: dict[str, str] = {}
        else:
            if (len(actual_parent) != 1
                    or not scoped_reference(row, actual_parent[0],
                                            contract.parent, "parameter parent")):
                fail(name, "complete parameter inheritance parent changed")
                return None
            parent_result = effective_parameter_types(
                contract.parent, ancestry | frozenset({name})
            )
            if parent_result is None:
                return None
            inherited = dict(parent_result)
        parameters = params_of(row, name)
        for param_name, param in parameters.items():
            raw_type = param.get("type")
            if raw_type is None:
                if param_name not in inherited:
                    fail(name, "untyped assignment has no reviewed inherited parameter: "
                         + str(param_name))
                continue
            if (param_name not in contract.own_parameters
                    or raw_type != ("double" if contract.own_parameters[param_name]
                                    == "duration" else contract.own_parameters[param_name])):
                fail(name, "unreviewed typed parameter in supposedly complete contract: "
                     + str(param_name))
                continue
            if param_name in inherited and inherited[param_name] != raw_type:
                fail(name, "inherited parameter type conflict: " + param_name)
                continue
            inherited[param_name] = raw_type
        reviewed_effective[name] = dict(sorted(inherited.items()))
        return inherited

    for contract in model_contracts:
        if contract.complete_parameter_inheritance:
            effective_parameter_types(contract.ned_type, frozenset())

    gates = audit_direct_gate_contracts(by_name, gate_contracts)
    findings.extend(gates["findings"])
    inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
    product_gates = audit_product_direct_gate_contracts(inventory, ROOT)
    findings.extend(product_gates["findings"])
    inherited_gates = audit_effective_gate_contracts(
        by_name, gates["verifiedDirectGateShapes"], effective_gate_contracts,
    )
    findings.extend(inherited_gates["findings"])
    gate_vector_sources = audit_ned_gate_vector_size_sources(
        by_name, gates["verifiedDirectGateShapes"],
        inherited_gates["verifiedInheritedGateShapes"],
        gate_vector_size_contracts,
    )
    findings.extend(gate_vector_sources["findings"])
    channel_sources = audit_ned_channel_source_contracts(
        by_name, channel_contracts,
    )
    findings.extend(channel_sources["findings"])

    return {
        "schemaVersion": 1,
        "kind": "reviewed-ned-source-contract-audit",
        "status": STATUS,
        "inetVersion": "4.7.0",
        "passed": not findings,
        "sourceContractsChecked": len(checked),
        "modelContractsChecked": len(model_contracts),
        "interfaceContractsChecked": len(interface_contracts),
        "vectorContractsChecked": len(vector_contracts),
        "directGateContractsChecked": gates["contractsChecked"],
        "verifiedDirectGateShapes": gates["verifiedDirectGateShapes"],
        "productDirectGateContractsChecked": product_gates["contractsChecked"],
        "verifiedProductDirectGates": product_gates["verifiedProductDirectGates"],
        "inheritedGateContractsChecked": inherited_gates["contractsChecked"],
        "verifiedInheritedGateShapes": inherited_gates["verifiedInheritedGateShapes"],
        "gateVectorSizeSourceContractsChecked": gate_vector_sources["contractsChecked"],
        "verifiedVectorSizeSourceExpressions": gate_vector_sources["verifiedVectorSizeSourceExpressions"],
        "channelSourceContractsChecked": channel_sources["contractsChecked"],
        "verifiedDirectChannelParameters": channel_sources["verifiedDirectChannelParameters"],
        "verifiedReviewedLikeSelections": sorted(
            verified_like_selections, key=lambda x: (x["owner"], x["slot"])
        ),
        "reviewedEffectiveParameterTypes": dict(sorted(reviewed_effective.items())),
        "completeReviewedParameterModels": len(reviewed_effective),
        "discoveryOnlyDeclarations": len(rows),
        "innerTypeDiscoveryDeclarations": index["innerTypeDeclarationsParsed"],
        "unreviewedInventoryMismatches": index.get("inventoryMismatches", []),
        "findings": sorted(findings),
        "limitations": [
            "Only explicit hand-reviewed declarations are audited.",
            "Native inner NED types are indexed as discovery-only; top-level reference checks reject local and inherited inner-type shadowing instead of granting inner-type bindings.",
            "Only explicit, source-reviewed parametric typename literals and @omittedTypename fallbacks are checked for unique names and required interfaces.",
            "Dynamic parametric typename expressions, unrestricted upstream interface candidate sets and runtime selections are not certified.",
            "Only type declarations in wholly reviewed inheritance chains are projected; defaults, overrides, units and runtime assignments are not evaluated.",
            "Pinned direct gate names, directions, scalar/vector flags and declared vector sizes are source-audited.",
            "Only explicitly complete, reviewed ancestor chains support inherited gate projections; runtime gate sizes and wiring are not proven.",
            "Reviewed gate vector size parameter default expressions are source text only; no evaluated numeric gate counts are claimed.",
            "Pinned direct Ethernet/Cable channel source declarations are checked without treating built-in DatarateChannel inheritance or units as native INET AST proof.",
            "No runtime construction, protocol or vendor behavior is proven.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = audit_reviewed_contracts(json.loads(args.index.read_text(encoding="utf-8")))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        print(json.dumps({key: result[key] for key in (
            "passed", "sourceContractsChecked", "modelContractsChecked",
            "interfaceContractsChecked", "vectorContractsChecked")}, sort_keys=True))
        if not result["passed"]:
            for finding in result["findings"][:30]:
                print("reviewed NED contract drift: " + finding, file=sys.stderr)
            return 2
    except (ValueError, OSError, TypeError, KeyError) as error:
        print("reviewed NED source audit failed: " + str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
