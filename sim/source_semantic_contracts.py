"""Non-executable registry for source-only cross-fact semantic contracts.

This stays distinct from GraphBindingContract: saving a valid fact must not
register a working INET protocol or invent network state.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import json
from typing import Any, Callable, Mapping, Sequence

from .domain import DocumentError
from .dhcp_source_contracts import SOURCE_KINDS, plan_dhcp_source


@dataclass(frozen=True)
class SourceSemanticContract:
    identity: str
    kinds: frozenset[str]
    validator: Callable[[Mapping[str, Any]], None]


def _validate_dhcp(document: Mapping[str, Any]) -> None:
    plan = plan_dhcp_source(document)
    if plan.runtime_status != "NOT_SEMANTICALLY_BOUND":
        raise DocumentError("INVALID_SOURCE_SEMANTIC_CONTRACT",
                            "DHCP source planner attempted engine admission")


SOURCE_SEMANTIC_CONTRACTS = (
    SourceSemanticContract(
        identity="dhcp-v2-source-address-authority",
        kinds=SOURCE_KINDS,
        validator=_validate_dhcp,
    ),
)


def validate_source_semantic_contracts(
    document: Mapping[str, Any],
    *, contracts: Sequence[SourceSemanticContract] = SOURCE_SEMANTIC_CONTRACTS,
) -> None:
    """Only active, isolated source validators run; never produce engine IR."""
    registrations = tuple(contracts)
    ids = [contract.identity for contract in registrations]
    kinds = [key for contract in registrations for key in contract.kinds]
    if (len(ids) != len(set(ids)) or len(kinds) != len(set(kinds))
            or any(type(c.identity) is not str or not c.identity
                   or not isinstance(c.kinds, frozenset) or not c.kinds
                   or not callable(c.validator)
                   or any(type(k) is not str or "@" not in k for k in c.kinds)
                   for c in registrations)):
        raise DocumentError("INVALID_SOURCE_SEMANTIC_REGISTRY",
                            "overlapping or malformed source fact validator registrations")
    active = {fact["kind"] + "@" + str(fact["kindVersion"])
              for fact in document["facts"]}
    for contract in sorted(registrations, key=lambda item: item.identity):
        if not active.intersection(contract.kinds):
            continue
        isolated = deepcopy(document)
        try:
            baseline = json.dumps(isolated, sort_keys=True, allow_nan=False)
            result = contract.validator(isolated)
            revised = json.dumps(isolated, sort_keys=True, allow_nan=False)
        except DocumentError:
            raise
        except (ValueError, TypeError, RecursionError, KeyError, AttributeError) as error:
            raise DocumentError("INVALID_SOURCE_SEMANTIC_CONTRACT",
                                contract.identity + " failed: " + type(error).__name__) from error
        if result is not None or baseline != revised:
            raise DocumentError("INVALID_SOURCE_SEMANTIC_CONTRACT",
                                contract.identity + " mutated input or returned an effect")
