"""Narrow, hash-bound verification of reviewed parametric NED typename literals.

A parametric NED typename string is NOT resolved through the containing NED
file's import declarations. The indexed NED declarations are discovery-only;
only a source-reviewed candidate and an audited interface match may be accepted
here. This is not a general OMNeT++ dynamic type resolver.
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from sim.ned_model_contracts import NedTypeContract
from tools.ned_reference_resolution import resolve_ned_reference

_NAME = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")


def verify_reviewed_like_candidate(
    literal: str,
    expected_type: str,
    interface_type: str,
    declarations: Mapping[str, Mapping[str, Any]],
    reviewed_models: Sequence[NedTypeContract],
) -> dict[str, str]:
    """Fail closed for one explicit, nonempty source-reviewed typename choice.

    A short typename must select exactly one *module candidate* by that
    spelling in the pinned indexed upstream declarations; otherwise we cannot
    claim unique selection. The chosen candidate and any inherited module
    implementing the required interface must be in the reviewed SHA catalog.
    """
    for label, value in (
        ("literal", literal), ("expected type", expected_type),
        ("interface type", interface_type),
    ):
        if not isinstance(value, str) or not _NAME.fullmatch(value):
            raise ValueError("invalid parametric NED " + label)
    interface = declarations.get(interface_type)
    if (interface is None or interface.get("kind") != "moduleinterface"
            or interface.get("inventoryMatched") is not True
            or interface.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE"):
        raise ValueError("required parametric NED interface is not source-bound: "
                         + interface_type)
    if "." in literal:
        matches = [declarations[literal]] if literal in declarations else []
    else:
        matches = [
            row for name, row in declarations.items()
            if name.rsplit(".", 1)[-1] == literal
            and row.get("kind") in {"module", "simple"}
        ]
    if len(matches) != 1 or matches[0].get("type") != expected_type:
        raise ValueError("parametric typename is missing, ambiguous or changed: "
                         + literal)
    contracts = {x.ned_type: x for x in reviewed_models}
    if len(contracts) != len(reviewed_models):
        raise ValueError("duplicate curated parametric NED model contracts")

    def reviewed(name: str) -> Mapping[str, Any]:
        row = declarations.get(name)
        contract = contracts.get(name)
        if (row is None or contract is None
                or row.get("kind") not in {"module", "simple"}
                or row.get("sourceSha256") != contract.source_sha256
                or row.get("inventoryMatched") is not True
                or row.get("status") != "DISCOVERED_AST_NOT_EXECUTABLE"):
            raise ValueError("parametric candidate ancestry is not source-reviewed: "
                             + name)
        return row

    def implements(name: str, seen: frozenset[str]) -> bool:
        if name in seen:
            raise ValueError("cycle in reviewed parametric NED ancestry")
        row = reviewed(name)
        direct = row.get("implements")
        if not isinstance(direct, list):
            raise ValueError("missing NED interface declarations for " + name)
        for reference in direct:
            target = resolve_ned_reference(row, reference, declarations)
            if target == interface_type:
                return True
        contract = contracts[name]
        if contract.parent is None:
            return False
        parents = row.get("extends", [])
        if len(parents) != 1:
            raise ValueError("reviewed NED parametric ancestry changed: " + name)
        upstream = resolve_ned_reference(row, parents[0], declarations)
        if upstream != contract.parent:
            raise ValueError("reviewed NED parametric parent changed: " + name)
        return implements(upstream, seen | frozenset({name}))

    if not implements(expected_type, frozenset()):
        raise ValueError(
            "reviewed NED candidate does not implement required interface: "
            + expected_type + " like " + interface_type
        )
    candidate = reviewed(expected_type)
    return {
        "selectedType": expected_type,
        "requiredInterface": interface_type,
        "sourceSha256": candidate["sourceSha256"],
        "verification": "SOURCE_REVIEWED_NED_LIKE_CANDIDATE_ONLY",
    }
