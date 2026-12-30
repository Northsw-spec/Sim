"""Native NEDXML comparison of explicitly reviewed *direct* gate declarations.

This does not compute effective inherited gates, module instance wiring,
submodule gate++ expansion, or run the INET packet/event engine.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from sim.ned_gate_contracts import (
    NED_GATE_CONTRACTS, PRODUCT_NED_GATE_CONTRACTS, NedGateContract, NedGateShape,
)


def audit_product_direct_gate_contracts(
    inventory: Mapping[str, Any], root: Path,
    contracts: Sequence[NedGateContract] = PRODUCT_NED_GATE_CONTRACTS,
) -> dict[str, Any]:
    """Audit the limited product-owned simple-module gate syntax separately.

    Product files are absent from the upstream NEDXML index. Unknown syntax,
    paths or hashes fail closed. Native compilation remains a separate proof.
    """
    findings, verified = [], []
    products = inventory.get("productModules", [])
    for contract in contracts:
        name = contract.ned_type
        rows = [p for p in products if p.get("type") == name]
        relative = name.replace(".", "/") + ".ned"
        path = root / relative
        if (len(rows) != 1 or rows[0].get("nedSource") != relative
                or rows[0].get("nedSourceSha256") != contract.source_sha256
                or rows[0].get("kind") != contract.kind or contract.kind != "simple"
                or path.is_symlink() or not path.is_file()
                or hashlib.sha256(path.read_bytes()).hexdigest() != contract.source_sha256):
            findings.append(name + ": product NED source is not hash-bound")
            continue
        source = re.sub(r"//[^\n]*", "", path.read_text(encoding="utf-8"))
        package, _, short = name.rpartition(".")
        header = r"\bpackage\s+" + re.escape(package) + r"\s*;\s*simple\s+" + re.escape(short) + r"\s*\{"
        gates = re.findall(r"\bgates\s*:\s*([^{}]*)\}\s*\Z", source)
        if not re.search(header, source) or len(gates) != 1:
            findings.append(name + ": unsupported product NED declaration")
            continue
        actual = []
        remainder = gates[0]
        while remainder.strip():
            match = re.match(r"\s*(input|output|inout)\s+([A-Za-z_][A-Za-z_0-9]*)(\[\])?\s*;", remainder)
            if not match:
                break
            actual.append(NedGateShape(match[2], match[1], bool(match[3])))
            remainder = remainder[match.end():]
        if remainder.strip() or tuple(actual) != contract.direct_gates:
            findings.append(name + ": product NED direct gate signature changed")
            continue
        verified.append({"nedType": name, "sourceSha256": contract.source_sha256,
                         "status": "SOURCE_REVIEWED_PRODUCT_DIRECT_GATES_ONLY"})
    return {"contractsChecked": len(contracts), "verifiedProductDirectGates": verified,
            "findings": sorted(findings)}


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
