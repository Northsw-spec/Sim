"""Native NEDXML audit of the explicitly reviewed INET channel chain.

Uses raw source rows and SHA-256, never infers runtime parameters from the
built-in ned.DatarateChannel (not part of the INET source declaration index).
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from sim.ned_channel_source_contracts import (
    NED_CHANNEL_SOURCE_CONTRACTS, NedChannelSourceContract,
)


def _property_rows(parameter: Any) -> list[dict[str, Any]]:
    return [
        {
            "name": prop.name,
            "keys": [
                {"name": key.name, "literals": list(key.literals)}
                for key in prop.keys
            ],
        }
        for prop in parameter.properties
    ]


def audit_ned_channel_source_contracts(
    declarations: Mapping[str, Any],
    contracts: Sequence[NedChannelSourceContract] = NED_CHANNEL_SOURCE_CONTRACTS,
) -> dict[str, Any]:
    findings: list[str] = []
    verified: list[dict[str, Any]] = []
    if len({c.channel_type for c in contracts}) != len(contracts):
        return {
            "contractsChecked": len(contracts),
            "verifiedDirectChannelParameters": [],
            "findings": ["duplicate reviewed channel source contract"],
        }
    for contract in contracts:
        name = contract.channel_type
        row = declarations.get(name)
        problems: list[str] = []
        if not isinstance(row, Mapping):
            problems.append("missing native NED channel source declaration")
        else:
            for field, expected in (
                ("type", name),
                ("kind", "channel"),
                ("source", contract.source_path),
                ("sourceSha256", contract.source_sha256),
                ("status", "DISCOVERED_AST_NOT_EXECUTABLE"),
                ("inventoryMatched", True),
                ("extends", [contract.direct_parent_name]),
                ("imports", list(contract.source_imports)),
                ("gates", []),
                ("submodules", []),
                ("implements", []),
            ):
                if type(row.get(field)) is not type(expected) or row.get(field) != expected:
                    problems.append("pinned source field drift: " + field)
            expected_params = [
                {
                    "name": item.name,
                    "type": item.type_name,
                    "declaredValue": item.source_expression,
                    "isDefault": item.default,
                    "isPattern": item.is_pattern,
                    "isVolatile": item.is_volatile,
                    "properties": _property_rows(item),
                }
                for item in contract.direct_parameters
            ]
            if len({p.name for p in contract.direct_parameters}) != len(contract.direct_parameters):
                problems.append("duplicate source contract parameter")
            if row.get("parameters") != expected_params:
                problems.append("pinned direct parameter metadata drifted")
        if problems:
            findings.extend(name + ": " + problem for problem in problems)
        else:
            verified.append({
                "channelType": name,
                "sourceSha256": contract.source_sha256,
                "directParentSourceName": contract.direct_parent_name,
                "directParameters": [
                    {
                        "name": p.name,
                        "type": p.type_name,
                        "sourceExpression": p.source_expression,
                        "isDefault": p.default,
                        "isPattern": p.is_pattern,
                        "isVolatile": p.is_volatile,
                        "properties": _property_rows(p),
                    }
                    for p in contract.direct_parameters
                ],
                "runtimeParameterValues": None,
                "inheritedNedDatarateChannelUnitsVerified": False,
            })
    return {
        "contractsChecked": len(contracts),
        "verifiedDirectChannelParameters": verified if not findings else [],
        "findings": sorted(findings),
        "limitations": [
            "Only direct channel NED declarations and exact reviewed upstream source SHA are verified.",
            "Built-in ned.DatarateChannel inherited parameter units and runtime evaluation are outside the INET NED index.",
            "No new executable channel profiles are enabled by discovery or this source audit.",
        ],
    }
