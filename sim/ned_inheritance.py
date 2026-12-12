"""Verify source contracts and resolve inherited fields for one validation pass."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .ned_declarations import (
    EFFECTIVE_NED_CONTRACTS, INET_VERSION, NED_INTERFACE_CONTRACTS,
    NedInterfaceContract, NedSubmoduleSlot, NedTypeContract,
)


def _interface_profiles(
    declared: Mapping[str, Mapping[str, Any]],
    contracts: Sequence[NedInterfaceContract] = NED_INTERFACE_CONTRACTS,
) -> dict[str, NedInterfaceContract]:
    reviewed: dict[str, NedInterfaceContract] = {}
    for contract in contracts:
        if contract.ned_type in reviewed:
            raise DocumentError("INVALID_NED_CONTRACT",
                                "duplicate reviewed NED interface")
        declaration = declared.get(contract.ned_type)
        if declaration is None or declaration["kind"] != "moduleinterface":
            raise DocumentError("INVALID_NED_CONTRACT",
                                "missing reviewed NED moduleinterface")
        if declaration.get("sourceSha256") != contract.source_sha256:
            raise DocumentError("UNSUPPORTED_BINDING",
                                "reviewed NED interface hash changed: " + contract.ned_type)
        if bool(contract.omitted_type) != bool(contract.omitted_type_sha256):
            raise DocumentError("INVALID_NED_CONTRACT",
                                "incomplete @omittedTypename fallback metadata")
        if contract.omitted_type is not None:
            fallback = declared.get(contract.omitted_type)
            if fallback is None or fallback.get("kind") not in {"module", "simple"}:
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "reviewed omitted NED type is not a module")
            if fallback.get("sourceSha256") != contract.omitted_type_sha256:
                raise DocumentError("UNSUPPORTED_BINDING",
                                    "omitted NED fallback source hash changed")
        reviewed[contract.ned_type] = contract
    return reviewed


@dataclass(frozen=True)
class ReviewedTypes:
    modules: Mapping[str, NedTypeContract]
    interfaces: Mapping[str, NedInterfaceContract]


def verify_types(
    inventory: Mapping[str, Any],
    contracts: Sequence[NedTypeContract],
    *, upstream: Mapping[str, Mapping[str, Any]] | None = None,
) -> ReviewedTypes:
    ids = [c.ned_type for c in contracts]
    if len(ids) != len(set(ids)) or any(not name for name in ids):
        raise DocumentError("INVALID_NED_CONTRACT", "duplicate or empty NED contract")
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "NED contract requires pinned INET 4.7.0")
    if upstream is None:
        upstream = {x["type"]: x for x in inventory["declarations"]}
    declared = dict(upstream)
    for product in inventory.get("productModules", []):
        name = product["type"]
        if name in declared:
            raise DocumentError("INVALID_NED_CONTRACT", "product NED shadows upstream declaration")
        declared[name] = {
            "type": name,
            "kind": product["kind"],
            "sourceSha256": product["nedSourceSha256"],
        }
    interfaces_reviewed = _interface_profiles(upstream)
    resolved: dict[str, NedTypeContract] = {}
    for c in contracts:
        item = declared.get(c.ned_type)
        if item is None or item.get("kind") not in {"simple", "module"}:
            raise DocumentError("INVALID_NED_CONTRACT",
                                "reviewed NED model is absent or not a module: " + c.ned_type)
        if item.get("sourceSha256") != c.source_sha256:
            raise DocumentError("UNSUPPORTED_BINDING",
                                "reviewed NED source hash changed: " + c.ned_type)
        interfaces = set(c.implements)
        for slot_name, slot in c.parametric_slots.items():
            if (not isinstance(slot_name, str) or not slot_name
                    or not isinstance(slot, NedSubmoduleSlot)
                    or slot.presence not in {"always", "typename-nonempty"}
                    or not isinstance(slot.default_type, str)
                    or not isinstance(slot.required_interface, str)):
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "unreviewed or malformed NED submodule descriptor")
            if slot.default_type:
                candidate = declared.get(slot.default_type)
                if not candidate or candidate.get("kind") not in {"module", "simple"}:
                    raise DocumentError("INVALID_NED_CONTRACT",
                                        "submodule default is absent from pinned INET inventory")
            elif slot.presence == "always":
                contract = interfaces_reviewed.get(slot.required_interface)
                if contract is None or contract.omitted_type is None:
                    raise DocumentError(
                        "INVALID_NED_CONTRACT",
                        "unconditional empty NED default has no reviewed @omittedTypename",
                    )
            interfaces.add(slot.required_interface)
        for slot_name, fixed_type in c.static_submodules.items():
            if (not isinstance(slot_name, str) or not slot_name
                    or slot_name in c.parametric_slots
                    or not isinstance(fixed_type, str)):
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "invalid or overlapping fixed NED submodule")
            instance = declared.get(fixed_type)
            if instance is None or instance.get("kind") not in {"module", "simple"}:
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "fixed NED child is absent from pinned engine inventory")
        for interface in interfaces:
            declaration = declared.get(interface)
            if declaration is None or declaration["kind"] != "moduleinterface":
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "NED model claims an absent moduleinterface: " + interface)
        resolved[c.ned_type] = c
    return ReviewedTypes(resolved, interfaces_reviewed)


def effective_parameters(
    ned_type: str,
    inventory: Mapping[str, Any],
    *,
    contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> dict[str, str]:
    """Resolve reviewed NED inheritance; no heuristic parent-name matching."""
    table = verify_types(inventory, contracts).modules
    visited: set[str] = set()

    def walk(name: str) -> dict[str, str]:
        if name in visited:
            raise DocumentError("INVALID_NED_CONTRACT",
                                "cyclic NED parameter inheritance: " + name)
        profile = table.get(name)
        if profile is None or not profile.complete_parameter_inheritance:
            raise DocumentError("INCOMPLETE_NED_CONTRACT",
                                "unreviewed ancestor NED parameters: " + name)
        visited.add(name)
        parent_params = walk(profile.parent) if profile.parent else {}
        for param, kind in profile.own_parameters.items():
            if param in parent_params and parent_params[param] != kind:
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "NED subclass changes inherited parameter type: " + param)
            if kind not in {"bool", "double", "int", "string", "xml"}:
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "unrecognized NED parameter data type")
        return {**parent_params, **profile.own_parameters}

    return walk(ned_type)


def implements_interface(
    ned_type: str, interface_type: str, inventory: Mapping[str, Any],
    *, contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> bool:
    return implements(verify_types(inventory, contracts), ned_type, interface_type)


def implements(types: ReviewedTypes, ned_type: str, interface_type: str) -> bool:
    table = types.modules
    seen: set[str] = set()
    current = ned_type
    while current is not None:
        if current in seen:
            raise DocumentError("INVALID_NED_CONTRACT", "cyclic NED interface inheritance")
        seen.add(current)
        profile = table.get(current)
        if profile is None:
            # Unknown inheritance never proves interface implementation.
            return False
        if interface_type in profile.implements:
            return True
        current = profile.parent
    return False


def reviewed_parameter(
    ned_type: str, name: str, inventory: Mapping[str, Any],
    *, contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> str:
    """Prove a single parameter even when *other* inherited fields are unknown.

    We may verify a directly declared leaf field while declining to claim its
    complete parameter set. Unknown ancestors must never be treated as proof
    that a parameter is absent from upstream NED.
    """
    return parameter_kind(verify_types(inventory, contracts), ned_type, name)


def parameter_kind(types: ReviewedTypes, ned_type: str, name: str) -> str:
    profiles = types.modules
    current = ned_type
    visited: set[str] = set()
    while current is not None:
        if current in visited:
            raise DocumentError("INVALID_NED_CONTRACT", "cyclic NED inheritance")
        visited.add(current)
        profile = profiles.get(current)
        if profile is None:
            raise DocumentError("INCOMPLETE_NED_CONTRACT",
                                "unreviewed inherited NED parameter: " + name)
        if name in profile.own_parameters:
            return profile.own_parameters[name]
        if not profile.complete_parameter_inheritance:
            raise DocumentError("INCOMPLETE_NED_CONTRACT",
                                "unreviewed inherited NED parameter: " + name)
        current = profile.parent
    raise DocumentError("NOT_SEMANTICALLY_BOUND",
                        "unknown NED parameter: " + name)
