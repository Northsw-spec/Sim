"""Review NED vector-size SOURCE expressions without evaluating gate counts.

Input evidence is the pinned native AST plus already audited complete direct
and inherited gates. This component rejects unknown ancestry, unexpected
parameter overrides, ambiguous names, or unreviewed changes. It never evaluates
NED expressions, configuration overrides, or gate++ runtime allocation.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from sim.ned_gate_vector_size_contracts import (
    NED_GATE_VECTOR_SIZE_CONTRACTS, NedGateVectorSizeSource,
)

STATUS = "SOURCE_REVIEWED_NED_VECTOR_EXPRESSION_ONLY"


def audit_ned_gate_vector_size_sources(
    declarations: Mapping[str, Mapping[str, Any]],
    reviewed_direct_gates: Sequence[Mapping[str, Any]],
    reviewed_inherited_gates: Sequence[Mapping[str, Any]],
    contracts: Sequence[NedGateVectorSizeSource] = NED_GATE_VECTOR_SIZE_CONTRACTS,
) -> dict[str, Any]:
    """Check symbol origins and override text in fully hash-reviewed scopes."""
    direct = {row["nedType"]: row for row in reviewed_direct_gates}
    inherited = {row["nedType"]: row for row in reviewed_inherited_gates}
    if (len(direct) != len(reviewed_direct_gates)
            or len(inherited) != len(reviewed_inherited_gates)):
        raise ValueError("duplicate proven NED gate owner")
    keys = [(contract.owner_type, contract.gate) for contract in contracts]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate reviewed NED gate vector source contract")
    findings: list[str] = []
    verified: list[dict[str, Any]] = []

    for contract in contracts:
        owner = contract.owner_type
        reference = owner + "." + contract.gate
        inherited_proof = inherited.get(owner)
        direct_proof = direct.get(owner)
        ancestry: list[str] = []
        gate: Mapping[str, Any] | None = None

        if inherited_proof is not None:
            if inherited_proof.get("status") != "SOURCE_REVIEWED_INHERITED_GATES_ONLY":
                findings.append(reference + ": untrusted inherited gate evidence")
                continue
            ancestors = inherited_proof.get("rootToOwner")
            if (not isinstance(ancestors, list) or not ancestors
                    or ancestors[-1].get("nedType") != owner):
                findings.append(reference + ": invalid complete NED gate ancestry")
                continue
            ancestry = [record["nedType"] for record in ancestors]
            if len(set(ancestry)) != len(ancestry):
                findings.append(reference + ": repeated NED ancestor")
                continue
            for record in ancestors:
                name = record["nedType"]
                src = declarations.get(name)
                direct_ancestor = direct.get(name)
                if (src is None or direct_ancestor is None
                        or record.get("sourceSha256") != src.get("sourceSha256")
                        or direct_ancestor.get("sourceSha256") != src.get("sourceSha256")
                        or direct_ancestor.get("status") !=
                           "SOURCE_REVIEWED_DIRECT_GATES_ONLY"
                        or src.get("inventoryMatched") is not True):
                    findings.append(reference + ": unreviewed NED ancestor source " + name)
                    break
            else:
                found = [
                    entry for entry in inherited_proof.get("declaredGateShapes", [])
                    if entry.get("name") == contract.gate
                ]
                if len(found) == 1:
                    gate = found[0]
        elif direct_proof is not None:
            src = declarations.get(owner)
            if (src is None or src.get("extends") != []
                    or src.get("sourceSha256") != direct_proof.get("sourceSha256")
                    or src.get("inventoryMatched") is not True
                    or direct_proof.get("status") !=
                       "SOURCE_REVIEWED_DIRECT_GATES_ONLY"):
                findings.append(reference + ": unreviewed direct-only NED gate ancestry")
                continue
            ancestry = [owner]
            found = [
                entry for entry in direct_proof.get("directGates", [])
                if entry.get("name") == contract.gate
            ]
            if len(found) == 1:
                gate = found[0]
        else:
            findings.append(reference + ": no reviewed NED gate owner")
            continue

        if not ancestry or gate is None:
            findings.append(reference + ": source-reviewed vector gate is absent")
            continue
        if gate.get("isVector") is not True:
            findings.append(reference + ": reviewed NED gate is not a vector")
            continue
        symbol = contract.parameter
        actual_expression = gate.get("sizeExpression")
        if symbol is None:
            if actual_expression is not None or contract.reviewed_source_expressions:
                findings.append(reference + ": unsized NED gate vector signature differs")
                continue
            source_expressions: list[tuple[str, str, bool]] = []
        else:
            if (not isinstance(symbol, str) or not symbol.isidentifier()
                    or actual_expression != symbol):
                findings.append(reference + ": NED vector size is not a reviewed symbol")
                continue
            source_expressions = []
            declared = False
            invalid = False
            for ancestor in ancestry:
                row = declarations[ancestor]
                params = row.get("parameters")
                if not isinstance(params, list) or any(
                    not isinstance(param, dict) for param in params
                ):
                    findings.append(reference + ": malformed native NED parameters on "
                                    + ancestor)
                    invalid = True
                    break
                matching = [
                    param for param in params
                    if param.get("name") == symbol and param.get("isPattern") is False
                ]
                if len(matching) > 1:
                    findings.append(reference + ": duplicate NED size symbol on "
                                    + ancestor)
                    invalid = True
                    break
                if not matching:
                    continue
                param = matching[0]
                value = param.get("declaredValue")
                is_default = param.get("isDefault")
                declared_type = param.get("type")
                if (not isinstance(value, str) or type(is_default) is not bool):
                    findings.append(reference + ": size symbol is not a reviewed "
                                    "source expression on " + ancestor)
                    invalid = True
                    break
                if not declared:
                    if declared_type != "int":
                        findings.append(reference + ": size symbol lacks initial "
                                        "typed int declaration on " + ancestor)
                        invalid = True
                        break
                    declared = True
                elif declared_type is not None:
                    findings.append(reference + ": unexpected second typed size "
                                    "declaration on " + ancestor)
                    invalid = True
                    break
                source_expressions.append((ancestor, value, is_default))
            if invalid:
                continue
            if not declared:
                findings.append(reference + ": no reviewed int size symbol in ancestry")
                continue

        if tuple(source_expressions) != contract.reviewed_source_expressions:
            findings.append(reference + ": NED source size defaults/overrides drifted")
            continue
        latest = source_expressions[-1] if source_expressions else None
        verified.append({
            "nedType": owner,
            "gate": contract.gate,
            "status": STATUS,
            "sizeMode": ("UNSIZED_VECTOR_DECLARATION" if symbol is None
                         else "SYMBOLIC_SOURCE_PARAMETER"),
            "sourceSizeSymbol": symbol,
            "sourceExpressionHistory": [
                {"sourceType": name, "expressionText": value,
                 "isDefault": is_default}
                for name, value, is_default in source_expressions
            ],
            "latestSourceExpression": (
                {"sourceType": latest[0], "expressionText": latest[1],
                 "isDefault": latest[2]} if latest else None
            ),
            "evaluatedInstanceGateCount": None,
        })
    return {
        "contractsChecked": len(contracts),
        "verifiedVectorSizeSourceExpressions": sorted(
            verified, key=lambda x: (x["nedType"], x["gate"])
        ),
        "findings": sorted(findings),
        "limitations": [
            "The exact NED source expression text is compared, not evaluated as an integer.",
            "INI and instance-specific overrides, gate++ auto-expansion, and actual instantiated gate sizes are not resolved.",
            "Only completely source-reviewed direct owners and inherited gate chains are accepted.",
            "Source defaults are not evidence of live port counts or connectivity.",
        ],
    }
