"""Resolve reviewed compound children and validate adapter parameter effects."""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Mapping, Sequence

from .domain import DocumentError, TIME_RE
from .engine_ir import EngineNode, EngineSetting
# Keep the public declaration and resolution API at the original import path.
from .ned_declarations import (
    EFFECTIVE_NED_CONTRACTS, INET_VERSION, MAX_REVIEWED_VECTOR_SIZE, NED_CONTRACTS,
    NED_INTERFACE_CONTRACTS, NED_VECTOR_CONTRACTS, PRODUCT_NED_CONTRACTS,
    NedInterfaceContract, NedSubmoduleSlot, NedTypeContract, NedVectorSlotContract,
    ResolvedNedSubmodule, ResolvedNedVectorChild,
)
from .ned_inheritance import (
    ReviewedTypes, effective_parameters, implements, implements_interface,
    parameter_kind, reviewed_parameter, verify_types,
)


class VectorResolver:
    """One local index shared by all app vectors in one final host pass."""

    def __init__(self, inventory: Mapping[str, Any],
                 module_contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS):
        self.inventory = inventory
        self.module_contracts = module_contracts
        self._types: ReviewedTypes | None = None
        self._declared: dict[str, Mapping[str, Any]] | None = None
        self._short_names: dict[str, list[str]] = {}

    def _index(self) -> dict[str, Mapping[str, Any]]:
        if self._declared is None:
            declared = {}
            for entry in self.inventory["declarations"]:
                name = entry["type"]
                declared[name] = entry
                if entry.get("kind") in {"module", "simple"}:
                    self._short_names.setdefault(name.rsplit(".", 1)[-1], []).append(name)
            self._declared = declared
        return self._declared

    def _resolve_type(self, selected: str, contract: NedVectorSlotContract) -> str:
        # A short NED typename is accepted only when the *entire* pinned
        # declaration inventory has exactly one such module name. This is
        # intentionally more conservative than OMNeT++ interface-filtered
        # name resolution: unreviewed competing implementers are never
        # guessed away.
        full_name = selected
        if "." not in selected:
            candidates = self._short_names.get(selected, ())
            if len(candidates) != 1:
                raise DocumentError(
                    "NOT_SEMANTICALLY_BOUND",
                    "ambiguous or unknown NED vector short typename: " + selected,
                )
            full_name = candidates[0]
        if self._types is None:
            self._types = verify_types(self.inventory, self.module_contracts, upstream=self._index())
        if not implements(self._types, full_name, contract.required_interface):
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "NED vector candidate does not have a reviewed IApp implementation",
            )
        return full_name

    def resolve(
        self, owner_ned_type: str, slot: str, size: int, selections: Mapping[int, str],
        *, contracts: Sequence[NedVectorSlotContract] = NED_VECTOR_CONTRACTS,
    ) -> tuple[ResolvedNedVectorChild, ...]:
        if self.inventory.get("inet", {}).get("version") != INET_VERSION:
            raise DocumentError("UNSUPPORTED_BINDING", "vector source requires pinned INET")
        keys = [(x.owner_type, x.slot) for x in contracts]
        if len(keys) != len(set(keys)):
            raise DocumentError("INVALID_NED_CONTRACT", "duplicate submodule vector contracts")
        matches = [
            item for item in contracts
            if item.owner_type == owner_ned_type and item.slot == slot
        ]
        if len(matches) != 1:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "unreviewed NED inherited submodule vector: " + owner_ned_type + "." + slot,
            )
        contract = matches[0]
        declared = self._index()
        for ned_type, sha, expected_kind in (
            (contract.owner_type, contract.owner_source_sha256, "module"),
            (contract.declaring_type, contract.declaring_source_sha256, "module"),
            (contract.required_interface, contract.required_interface_sha256,
             "moduleinterface"),
            *((name, sha, "module") for name, sha in contract.inherited_through),
        ):
            source = declared.get(ned_type)
            if source is None or source["kind"] != expected_kind:
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "reviewed NED vector owner/ancestor/interface missing")
            if source.get("sourceSha256") != sha:
                raise DocumentError("UNSUPPORTED_BINDING",
                                    "NED vector upstream declaration hash changed: " + ned_type)
        # This particular pinned declaration uses an int numApps. No inferred
        # vector size is valid unless the caller provides a bounded exact count.
        if type(size) is not int or not 0 <= size <= MAX_REVIEWED_VECTOR_SIZE:
            raise DocumentError("INVALID_SUBMODULE_VECTOR",
                                "reviewed NED vector has invalid bounded size")
        if not isinstance(selections, Mapping):
            raise DocumentError("INVALID_SUBMODULE_VECTOR",
                                "NED vector selections must be a mapping")
        if any(type(i) is not int for i in selections):
            raise DocumentError("INVALID_SUBMODULE_VECTOR",
                                "NED vector index must be a canonical integer")
        expected = set(range(size))
        actual = set(selections)
        if actual != expected:
            raise DocumentError(
                "INVALID_SUBMODULE_VECTOR",
                "NED vector selections must cover exactly indices 0..size-1",
            )
        resolved: list[ResolvedNedVectorChild] = []
        for index in range(size):
            selected = selections[index]
            if type(selected) is not str or not selected:
                raise DocumentError("INVALID_SUBMODULE_VECTOR",
                                    "NED vector slot requires a nonempty module typename")
            full_name = self._resolve_type(selected, contract)
            resolved.append(ResolvedNedVectorChild(slot, index, full_name))
        return tuple(resolved)


def resolve_reviewed_vector_submodules(
    owner_ned_type: str,
    slot: str,
    size: int,
    selections: Mapping[int, str],
    inventory: Mapping[str, Any],
    *,
    contracts: Sequence[NedVectorSlotContract] = NED_VECTOR_CONTRACTS,
    module_contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> tuple[ResolvedNedVectorChild, ...]:
    """Resolve source-reviewed INET submodule vectors without expanding NED.

    The ApplicationLayerNodeBase app[numApps] vector has no default typename:
    every occupied index must be given one. This is a deterministic contract
    for explicit selections, NOT an INI wildcard matcher or general interpreter.
    """
    return VectorResolver(inventory, module_contracts).resolve(
        owner_ned_type, slot, size, selections, contracts=contracts,
    )


def resolve_effective_submodule(
    owner_ned_type: str, slot: str, inventory: Mapping[str, Any],
    *,
    selected_type: str | None = None,
    contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> ResolvedNedSubmodule:
    """Resolve reviewed NED default, explicit override, and conditional absence.

    None means there is no explicit user override. An explicit empty string is
    different: only a source-verified conditional slot can omit its instance.
    Never claim that every submodule of an INET compound has been discovered.
    """
    return _resolve_child(verify_types(inventory, contracts), owner_ned_type, slot, selected_type)


def _resolve_child(types: ReviewedTypes, owner_ned_type: str, slot: str,
                   selected_type: str | None) -> ResolvedNedSubmodule:
    table = types.modules
    owner = table.get(owner_ned_type)
    fixed_type = owner.static_submodules.get(slot) if owner else None
    if fixed_type is not None:
        if selected_type is not None:
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "a fixed NED submodule cannot have its typename replaced: " + slot,
            )
        return ResolvedNedSubmodule(slot, fixed_type, True, "static")
    descriptor = owner.parametric_slots.get(slot) if owner else None
    if descriptor is None:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "unreviewed NED submodule: " + owner_ned_type + "." + slot,
        )
    source = "explicit" if selected_type is not None else "default"
    selected = descriptor.default_type if selected_type is None else selected_type
    if type(selected) is not str:
        raise DocumentError("INVALID_NED_PARAMETER",
                            "NED submodule typename must be a string")
    if selected == "":
        if descriptor.presence == "typename-nonempty":
            return ResolvedNedSubmodule(slot, None, False, source)
        # OMNeT++ constructs the interface's @omittedTypename module
        # (which may remove itself during initialization). It is incorrect
        # to conflate this with a child omitted by an 'if' condition.
        reviewed = types.interfaces.get(descriptor.required_interface)
        fallback = reviewed.omitted_type if reviewed else None
        if fallback is None or not implements(types, fallback, descriptor.required_interface):
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "non-conditional empty typename has no verified NED fallback: " + slot,
            )
        return ResolvedNedSubmodule(slot, fallback, True, "omitted-fallback")
    if not implements(types, selected, descriptor.required_interface):
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "selected NED type does not implement " + descriptor.required_interface,
        )
    return ResolvedNedSubmodule(slot, selected, True, source)


@dataclass(frozen=True)
class ReviewedNedSubmodules:
    """One direct level only; nested INET children are not implicitly explored."""
    owner_type: str
    children: tuple[ResolvedNedSubmodule, ...]
    complete: bool


def resolve_reviewed_submodules(
    owner_ned_type: str, inventory: Mapping[str, Any],
    *, selections: Mapping[str, str] | None = None,
    contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> ReviewedNedSubmodules:
    """Deterministic one-level snapshot of source-reviewed compound children.

    This never fabricates children for unknown NED types, expands unreviewed
    inherited submodules, or evaluates wildcard INI selectors.
    """
    types = verify_types(inventory, contracts)
    profiles = types.modules
    profile = profiles.get(owner_ned_type)
    if profile is None:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "unreviewed NED compound: " + owner_ned_type)
    selections = {} if selections is None else dict(selections)
    children = set(profile.parametric_slots) | set(profile.static_submodules)
    unknown = set(selections) - children
    if unknown:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "unreviewed NED submodule selectors: "
                            + ", ".join(sorted(unknown)))
    resolved = tuple(
        _resolve_child(types, owner_ned_type, slot, selections.get(slot))
        for slot in sorted(children)
    )
    return ReviewedNedSubmodules(
        owner_ned_type, resolved, profile.complete_direct_submodules,
    )


def resolve_parametric_submodule(
    owner_ned_type: str, slot: str, candidate_ned_type: str,
    inventory: Mapping[str, Any],
    *, contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> None:
    """Compatibility wrapper for an explicitly selected, present child."""
    selected = resolve_effective_submodule(
        owner_ned_type, slot, inventory,
        selected_type=candidate_ned_type, contracts=contracts,
    )
    if not selected.present:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "selected NED module is conditionally absent: " + slot)


def reviewed_parameter(
    ned_type: str, name: str, inventory: Mapping[str, Any],
    *, contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> str:
    """Prove a single parameter even when *other* inherited fields are unknown.

    We may verify a directly declared leaf field while declining to claim its
    complete parameter set. Unknown ancestors must never be treated as proof
    that a parameter is absent from upstream NED.
    """
    types = verify_types(inventory, contracts)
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


def _validate_value(kind: str, value: Any, label: str) -> None:
    if kind == "bool":
        valid = type(value) is bool
    elif kind == "int":
        valid = type(value) is int
    elif kind == "double":
        valid = type(value) in (int, float) and math.isfinite(value)
    elif kind == "string":
        valid = type(value) is str
    elif kind == "duration":
        valid = (type(value) is dict and set(value) == {"type", "value"}
                 and value["type"] == "duration"
                 and type(value["value"]) is str
                 and bool(TIME_RE.fullmatch(value["value"])))
    elif kind == "xml":
        valid = (type(value) is dict and set(value) == {"type", "value"}
                 and value["type"] == "xml" and type(value["value"]) is str)
    else:
        raise DocumentError("INVALID_NED_CONTRACT", "unrecognized NED data type")
    if not valid:
        raise DocumentError("INVALID_NED_PARAMETER",
                            "incorrect " + kind + " NED parameter: " + label)


def validate_profiled_module_effects(
    new_modules: Sequence[EngineNode], added_settings: Sequence[EngineSetting],
    all_nodes: Sequence[EngineNode], inventory: Mapping[str, Any],
    *, contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
    prior_settings: Sequence[EngineSetting] = (),
) -> None:
    """Validate reviewed NED defaults, conditional children and nested fields.

    Earlier verified settings can select a child type for a later adapter's
    nested assignment. This does not try to evaluate unconstrained INI
    wildcard matching or claim all upstream submodule declarations.
    """
    types = verify_types(inventory, contracts)
    profiles = types.modules
    nodes = {node.identity: node for node in all_nodes}
    for node in new_modules:
        if node.ned_type not in profiles or not node.parameters:
            continue
        for param, value in node.parameters.items():
            kind = parameter_kind(types, node.ned_type, param)
            _validate_value(kind, value, node.ned_type + "." + param)

    # Resolve explicit selectors from *both* previous verified adapters and
    # this adapter's independent source oracle, not the renderer result.
    # A previous selector must be authoritative for nested settings.
    selectors: dict[tuple[str, str], str] = {}
    seen: set[tuple[str, str]] = set()
    for setting in (*prior_settings, *added_settings):
        if setting.scope != "module" or setting.module_id not in nodes:
            continue
        node = nodes[setting.module_id]
        if node.ned_type not in profiles:
            continue
        pieces = setting.path.split(".")
        if len(pieces) == 2 and pieces[1] == "typename":
            unique = (setting.module_id, setting.path)
            if unique in seen:
                raise DocumentError("DUPLICATE_SETTING",
                                    "two adapters own a single NED type selector")
            seen.add(unique)
            if type(setting.value) is not str:
                raise DocumentError("INVALID_NED_PARAMETER",
                                    "parametric typename must be a NED type name")
            _resolve_child(types, node.ned_type, pieces[0], setting.value)
            # Preserve the raw explicit selector. In particular,
            # @omittedTypename fallback is a *construction outcome*, not
            # an ordinary user-selected typename.
            selectors[(node.identity, pieces[0])] = setting.value

    for setting in added_settings:
        if setting.scope != "module":
            continue
        node = nodes.get(setting.module_id)
        if node is None or node.ned_type not in profiles:
            continue
        parts = setting.path.split(".")
        if len(parts) == 2 and parts[1] == "typename":
            continue  # Validated in the source-owned selector inventory above.
        if len(parts) == 2:
            slot, child_parameter = parts
            resolved = _resolve_child(
                types, node.ned_type, slot, selectors.get((node.identity, slot)),
            )
            if not resolved.present:
                raise DocumentError(
                    "ABSENT_NED_SUBMODULE",
                    "a setting references a conditionally absent NED child: " + slot,
                )
            kind = parameter_kind(types, resolved.selected_type, child_parameter)
            _validate_value(
                kind, setting.value,
                node.ned_type + "." + slot + "." + child_parameter,
            )
        elif len(parts) == 1:
            kind = parameter_kind(types, node.ned_type, parts[0])
            _validate_value(kind, setting.value, node.ned_type + "." + parts[0])
        else:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "unreviewed nested NED parameter: " + setting.path)
