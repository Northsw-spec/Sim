"""Native NEDXML comparison of explicitly reviewed *direct* gate declarations.

This does not compute effective inherited gates, module instance wiring,
submodule gate++ expansion, or run the INET packet/event engine.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from sim.ned_gate_contracts import NED_GATE_CONTRACTS, NedGateContract


def audit_direct_gate_contracts(
    declarations: Mapping[str, Mapping[str, Any]],
    contracts: Sequence[NedGateContract] = NED_GATE_CONTRACTS,
) -> dict[str, Any]:
    """Fail closed on reviewed NED gate directions, vector flags, and sizes."""
    names = [item.ned_type for item in contracts]
    if len(set(names)) != len(names):
        raise ValueError("duplicate source-reviewed direct NED gate contracts")
    findings: list[str] = []
    verified: list[dict[str, Any]] = []
    for contract in contracts:
        name = contract.ned_type
        row = declarations.get(name)
        if (row is None or row.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE"
                or row.get("inventoryMatched") is not True
                or row.get("sourceSha256") != contract.source_sha256
                or row.get("kind") != contract.kind):
            findings.append(name + ": direct NED gate owner is not source-bound")
            continue
        direct = row.get("gates")
        if not isinstance(direct, list) or not all(isinstance(g, dict) for g in direct):
            findings.append(name + ": native direct NED gates missing or malformed")
            continue
        if not all(
            isinstance(g.get("name"), str)
            and g.get("direction") in {"input", "output", "inout"}
            and type(g.get("isVector")) is bool
            and (g.get("sizeExpression") is None
                 or isinstance(g.get("sizeExpression"), str))
            for g in direct
        ):
            findings.append(name + ": invalid native direct NED gate shape")
            continue
        actual_names = [g["name"] for g in direct]
        expected_names = [g.name for g in contract.direct_gates]
        if len(set(actual_names)) != len(actual_names):
            findings.append(name + ": duplicate native direct NED gate name")
            continue
        if len(set(expected_names)) != len(expected_names):
            raise ValueError("duplicate reviewed direct NED gate signature for " + name)
        if set(actual_names) != set(expected_names):
            findings.append(name + ": complete direct NED gate name set drifted")
            continue
        expected = {g.name: g for g in contract.direct_gates}
        changed = [
            actual["name"] for actual in direct
            if (actual["direction"] != expected[actual["name"]].direction
                or actual["isVector"] != expected[actual["name"]].is_vector
                or actual["sizeExpression"] != expected[actual["name"]].size_expression)
        ]
        if changed:
            findings.append(name + ": direct NED gate direction/vector/size changed: "
                            + ", ".join(sorted(changed)))
            continue
        verified.append({
            "nedType": name,
            "sourceSha256": contract.source_sha256,
            "kind": contract.kind,
            "directGates": [
                {
                    "name": g.name,
                    "direction": g.direction,
                    "isVector": g.is_vector,
                    "sizeExpression": g.size_expression,
                } for g in contract.direct_gates
            ],
            "status": "SOURCE_REVIEWED_DIRECT_GATES_ONLY",
        })
    return {
        "contractsChecked": len(contracts),
        "verifiedDirectGateShapes": sorted(verified, key=lambda x: x["nedType"]),
        "findings": sorted(findings),
        "limitations": [
            "Only direct NED declarations are checked; inherited effective gates and submodule assignments are not computed.",
            "A gate vector with absent size expression may expand at runtime; this audit does not calculate its instance size.",
            "Gate source agreement alone cannot verify connectivity, scheduling, packet delivery or runnable adapters.",
        ],
    }
