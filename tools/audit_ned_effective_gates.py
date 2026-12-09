"""Full reviewed ancestor paths for *declared* NED gate sets.

Inputs are existing native source SHA-verified direct-gate audit proofs.
The output remains a source-structure claim, never a runtime gate count,
physical link, event or packet-delivery claim.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from sim.ned_effective_gate_contracts import (
    NED_EFFECTIVE_GATE_CONTRACTS, NedEffectiveGateContract,
)
from tools.ned_reference_resolution import resolve_ned_reference


def audit_effective_gate_contracts(
    declarations: Mapping[str, Mapping[str, Any]],
    reviewed_direct_gates: Sequence[Mapping[str, Any]],
    contracts: Sequence[NedEffectiveGateContract] = NED_EFFECTIVE_GATE_CONTRACTS,
) -> dict[str, Any]:
    """Project gates only across fully reviewed root-to-leaf NED ancestors."""
    direct = {item["nedType"]: item for item in reviewed_direct_gates}
    if len(direct) != len(reviewed_direct_gates):
        raise ValueError("duplicate verified NED gate owner")
    owners = [item.owner_type for item in contracts]
    if len(owners) != len(set(owners)):
        raise ValueError("duplicate curated effective NED gate owner")
    findings: list[str] = []
    verified: list[dict[str, Any]] = []

    for contract in contracts:
        owner = contract.owner_type
        chain = contract.reviewed_ancestry_root_first
        if not chain or chain[-1] != owner or len(set(chain)) != len(chain):
            findings.append(owner + ": invalid complete NED gate ancestry path")
            continue

        expected = {shape.name: shape for shape in contract.expected_effective_gates}
        if len(expected) != len(contract.expected_effective_gates):
            raise ValueError("duplicate expected inherited NED gate for " + owner)
        all_gates: dict[str, dict[str, Any]] = {}
        ancestors: list[dict[str, str]] = []
        valid = True

        for index, name in enumerate(chain):
            row = declarations.get(name)
            proof = direct.get(name)
            if (row is None or proof is None
                    or proof.get("nedType") != name
                    or proof.get("status") != "SOURCE_REVIEWED_DIRECT_GATES_ONLY"
                    or row.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE"
                    or row.get("inventoryMatched") is not True
                    or proof.get("sourceSha256") != row.get("sourceSha256")
                    or proof.get("kind") != row.get("kind")
                    or row.get("kind") not in {"simple", "module"}):
                findings.append(owner + ": missing hash-reviewed direct gates on " + name)
                valid = False
                break

            parents = row.get("extends")
            if not isinstance(parents, list):
                findings.append(owner + ": malformed native NED extends on " + name)
                valid = False
                break
            if index == 0:
                if parents:
                    findings.append(owner + ": unreviewed ancestor above " + name)
                    valid = False
                    break
            else:
                if len(parents) != 1:
                    findings.append(owner + ": missing or ambiguous parent of " + name)
                    valid = False
                    break
                try:
                    parent = resolve_ned_reference(row, parents[0], declarations)
                except ValueError as error:
                    findings.append(owner + ": unresolved parent of " + name
                                    + ": " + str(error))
                    valid = False
                    break
                if parent != chain[index - 1]:
                    findings.append(owner + ": NED ancestor path differs at " + name
                                    + ": " + parent)
                    valid = False
                    break

            gates = proof.get("directGates")
            if not isinstance(gates, list):
                findings.append(owner + ": reviewed direct gate proof malformed: " + name)
                valid = False
                break
            for gate in gates:
                gate_name = gate.get("name")
                if not isinstance(gate_name, str):
                    findings.append(owner + ": malformed gate name on " + name)
                    valid = False
                    break
                if gate_name in all_gates:
                    # NED may allow a descendant to redeclare a gate to add
                    # metadata, but such an override requires a separate
                    # reviewed semantic contract. No silent replacement.
                    findings.append(owner + ": inherited gate redeclared without"
                                    " reviewed override semantics: " + gate_name)
                    valid = False
                    break
                all_gates[gate_name] = {
                    "name": gate_name,
                    "direction": gate.get("direction"),
                    "isVector": gate.get("isVector"),
                    "sizeExpression": gate.get("sizeExpression"),
                    "declaredBy": name,
                }
            if not valid:
                break
            ancestors.append({"nedType": name, "sourceSha256": proof["sourceSha256"]})

        if not valid:
            continue
        if set(all_gates) != set(expected) or any(
            (actual["direction"] != expected[name].direction
             or actual["isVector"] != expected[name].is_vector
             or actual["sizeExpression"] != expected[name].size_expression)
            for name, actual in all_gates.items()
        ):
            findings.append(owner + ": full reviewed effective NED gate shape differs")
            continue
        verified.append({
            "nedType": owner,
            "status": "SOURCE_REVIEWED_INHERITED_GATES_ONLY",
            "rootToOwner": ancestors,
            "declaredGateShapes": [all_gates[n] for n in sorted(all_gates)],
        })

    return {
        "contractsChecked": len(contracts),
        "verifiedInheritedGateShapes": sorted(verified, key=lambda x: x["nedType"]),
        "findings": sorted(findings),
        "limitations": [
            "Inheritance is proven only through explicitly reviewed top-level NED parents and their complete pinned direct-gate declarations.",
            "A redeclared gate requires separate override-semantics proof and is currently rejected.",
            "Gate vector size expressions are not evaluated and instance gate counts are not proven.",
            "NED interface contracts, submodule gate expansion, runtime wiring and packet execution are outside this source proof.",
        ],
    }
