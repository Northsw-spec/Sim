"""Optional positive source-review cross-check for executable NED gate adapters.

Only a complete reviewed ancestor chain proves the *entire* effective gate
name set. A direct-only review proves the shapes of explicitly declared
gates, but NOT the absence of other inherited gates. Unsupported/unreviewed
owners remain governed by their separate native-tested adapter contract;
this code must never advertise universal NED gate introspection.
"""
from __future__ import annotations

from collections.abc import Sequence

from .domain import DocumentError
from .ned_effective_gate_contracts import (
    NED_EFFECTIVE_GATE_CONTRACTS, NedEffectiveGateContract,
)
from .ned_gate_contracts import (
    NED_GATE_CONTRACTS, PRODUCT_NED_GATE_CONTRACTS, NedGateContract, NedGateShape,
)

REVIEWED = "REVIEWED_DECLARED_NED_GATE"
NOT_REVIEWED = "NO_COMPLETE_NED_SOURCE_GATE_CLAIM"


def require_reviewed_ned_gate_shape(
    module_type: str, gate: str, direction: str, *, indexed: bool,
    effective: Sequence[NedEffectiveGateContract] = NED_EFFECTIVE_GATE_CONTRACTS,
    direct: Sequence[NedGateContract] = NED_GATE_CONTRACTS + PRODUCT_NED_GATE_CONTRACTS,
) -> str:
    """Reject contradictions to reviewed gate shapes without guessing ancestry.

    Returns a review *scope*, never a runtime gate count. NOT_REVIEWED is not
    a positive gate existence claim: the caller MUST still enforce a separate
    versioned native-tested physical/directed binding.
    """
    full: dict[str, dict[str, NedGateShape]] = {}
    for entry in effective:
        if entry.owner_type in full:
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                "duplicate complete source-reviewed NED type")
        by_name = {item.name: item for item in entry.expected_effective_gates}
        if len(by_name) != len(entry.expected_effective_gates):
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                "duplicate source-reviewed effective NED gate")
        full[entry.owner_type] = by_name

    specific: dict[str, dict[str, NedGateShape]] = {}
    for entry in direct:
        if entry.ned_type in specific:
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                "duplicate direct source-reviewed NED type")
        by_name = {item.name: item for item in entry.direct_gates}
        if len(by_name) != len(entry.direct_gates):
            raise DocumentError("AMBIGUOUS_PHYSICAL_BINDING",
                                "duplicate source-reviewed direct NED gate")
        specific[entry.ned_type] = by_name

    if module_type in full:
        # The complete root-to-leaf, pinned source review proves absence as
        # well as presence. An unlisted gate cannot be fabricated by an adapter.
        reviewed = full[module_type].get(gate)
        if reviewed is None:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "gate absent from complete source-reviewed NED ancestry: "
                + module_type + "." + gate,
            )
    else:
        # An empty direct gate set or an unlisted direct gate is not proof
        # that a descendant/inherited gate does not exist.
        reviewed = specific.get(module_type, {}).get(gate)
        if reviewed is None:
            return NOT_REVIEWED

    if (reviewed.direction != direction or reviewed.is_vector is not indexed):
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "NED gate direction or scalar/vector shape contradicts "
            "the pinned source-reviewed declaration: "
            + module_type + "." + gate,
        )
    return REVIEWED
