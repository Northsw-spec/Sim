"""Curated INET 4.7 NED inheritance and parametric-submodule contracts.

The broad discovery inventory proves only that a NED declaration exists. It
does not include effective inherited parameters, interfaces or parametric
submodule assignments. These *partial*, source-reviewed contracts close that
gap for selected types without misrepresenting other discovered INET models
as executable bindings. No packet behavior is implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any, Mapping, Sequence

from .domain import DocumentError, TIME_RE
from .engine_ir import EngineNode, EngineSetting

INET_VERSION = "4.7.0"


@dataclass(frozen=True)
class NedSubmoduleSlot:
    """Reviewed *parametric* NED submodule contract.

    Empty typename only means absence when the upstream declaration has an
    explicit `if typename != ""` guard. This differs from an unconditional
    slot or one with an @omittedTypename fallback, neither of which should
    silently be treated as an absent submodule.
    """
    required_interface: str
    default_type: str
    presence: str = "always"


@dataclass(frozen=True)
class NedInterfaceContract:
    """Reviewed NED interface-level @omittedTypename contract.

    A fallback module is instantiated at network-building time and can later
    remove itself. It is not equivalent to a conditional module that is never
    constructed, and it is not guessed from the submodule declaration.
    """
    ned_type: str
    source_sha256: str
    omitted_type: str | None = None
    omitted_type_sha256: str | None = None


NED_INTERFACE_CONTRACTS: tuple[NedInterfaceContract, ...] = (
    NedInterfaceContract(
        "inet.queueing.contract.IPacketFlow",
        "048694cfd8e1c24072965df18621d244921f6e9517e40728fb5c4eaf65df89b5",
        "inet.queueing.common.OmittedPacketFlow",
        "f89c1312523fc2d9d60bad499878ddd76bd01b6d1f4be65194ccf61292299503",
    ),
)


@dataclass(frozen=True)
class ResolvedNedSubmodule:
    slot: str
    selected_type: str | None
    present: bool
    source: str


@dataclass(frozen=True)
class NedVectorSlotContract:
    """A pinned source-reviewed NED submodule vector inherited by an owner.

    Declaring class and owner class must both be pinned. Inherited submodule
    vectors cannot be assumed from a type-name suffix or application labels.
    """
    owner_type: str
    owner_source_sha256: str
    declaring_type: str
    declaring_source_sha256: str
    slot: str
    size_parameter: str
    required_interface: str
    required_interface_sha256: str
    # Intermediate types in the verified INET NED extends chain, ordered
    # from the concrete owner towards the declaring ancestor.
    inherited_through: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ResolvedNedVectorChild:
    slot: str
    index: int
    selected_type: str


NED_VECTOR_CONTRACTS: tuple[NedVectorSlotContract, ...] = (
    NedVectorSlotContract(
        "inet.node.inet.StandardHost",
        "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112",
        "inet.node.base.ApplicationLayerNodeBase",
        "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
        "app", "numApps", "inet.applications.contract.IApp",
        "a52777aaecb248d3afd3d753fc255ec8199b030fc0cad0dc79f04c87870b4d4a",
    ),
    NedVectorSlotContract(
        "inet.node.inet.AdhocHost",
        "90e0572e043825dd9f576529ef7cec325af9f10879fc32a34181af8d9eec4814",
        "inet.node.base.ApplicationLayerNodeBase",
        "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
        "app", "numApps", "inet.applications.contract.IApp",
        "a52777aaecb248d3afd3d753fc255ec8199b030fc0cad0dc79f04c87870b4d4a",
        inherited_through=(
            ("inet.node.inet.WirelessHost",
             "b9c61aca56085377a0f1715c58c843da8e90a71b122d31a1548977fea8cf3fe0"),
            ("inet.node.inet.StandardHost",
             "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112"),
        ),
    ),
)
MAX_REVIEWED_VECTOR_SIZE = 256


@dataclass(frozen=True)
class NedTypeContract:
    ned_type: str
    source_sha256: str
    parent: str | None = None
    own_parameters: Mapping[str, str] = field(default_factory=dict)
    implements: frozenset[str] = frozenset()
    # Parametric child name -> required NED moduleinterface. These are
    # *submodule typename assignments*, not ordinary node NED parameters.
    parametric_slots: Mapping[str, NedSubmoduleSlot] = field(default_factory=dict)
    # Fixed children are inherited from the real compound module's NED body.
    # Unlike a parametric child, they have no configurable .typename.
    static_submodules: Mapping[str, str] = field(default_factory=dict)
    complete_parameter_inheritance: bool = True
    # True proves the direct child list is complete, not nested descendants
    # or inherited, dynamically created children.
    complete_direct_submodules: bool = False


NED_CONTRACTS: tuple[NedTypeContract, ...] = (
    NedTypeContract(
        "inet.common.ModuleMixin",
        "db95cd448dbe407beeb3ff364e0da96d35e2b745dca1574eea9edb74d54396d8",
        own_parameters={"displayStringTextFormat": "string"},
    ),
    NedTypeContract(
        "inet.common.SimpleModule",
        "99479f659bf8ef494a29dce603348c779e53ba0b6f89a444adb2c76f2878b4f6",
        parent="inet.common.ModuleMixin",
    ),
    NedTypeContract(
        "inet.networklayer.configurator.base.L3NetworkConfiguratorBase",
        "d9f60ff7321a771d39e62757dcc50d56cc768244d7fc8b4fef84dc4dcf1a0ac1",
        parent="inet.common.SimpleModule",
        own_parameters={
            "minLinkWeight": "double",
            "configureIsolatedNetworksSeparatly": "bool",
        },
        implements=frozenset({
            "inet.networklayer.configurator.contract.IL3NetworkConfigurator",
        }),
    ),
    NedTypeContract(
        "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
        "15997fceb85d381a45a1b4717318a67c1900fca321f22ad99f6e1ffd398ff498",
        parent="inet.networklayer.configurator.base.L3NetworkConfiguratorBase",
        own_parameters={
            "config": "xml",
            "assignAddresses": "bool",
            "assignAddressesToHosts": "bool",
            "addStaticRoutes": "bool",
            "addDefaultRoutes": "bool",
            "addDirectRoutes": "bool",
            "addRemoteRoutes": "bool",
            "addManualRoutes": "bool",
            "dumpTopology": "bool",
            "dumpLinks": "bool",
            "dumpAddresses": "bool",
            "dumpRoutes": "bool",
        },
    ),

    # The following five application types are used by the existing native
    # pinned-engine ICMP, UDP, TCP and mixed traffic integration suites.
    # Their NED extends/like declarations have been independently reviewed.
    # Parameter completeness is intentionally NOT asserted by these records.
    NedTypeContract(
        "inet.applications.pingapp.PingApp",
        "40fca9c813225d405967d613d5e3d19d337b0044df2959951306ea8925f2e64a",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.udpapp.UdpBasicApp",
        "7d3048fad04fa2b287e7fbe1d31b314cd2617aa89a4c4d86c0b18e1e4b06b8ab",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.udpapp.UdpEchoApp",
        "ec8df650fc173fe8ac1495a2602747aa44a8a3a1217ddb1a6a20c5988daff09b",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.tcpapp.TcpSessionApp",
        "c7180236aac229bcb9dcb9e1474d5e65f68197986e012578dc2459cd7c7c291b",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.tcpapp.TcpServerHostApp",
        "7f3a3e01f3c837fcda223ba253fe3703eb0fe178e7f4af2fc4c94cdc1a0e31d4",
        parent="inet.common.SimpleModule",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.tcpapp.TcpEchoApp",
        "83a7ee1d9dd49c45f422eebb64b1517c8e3e775c9d0ab73d2b1d2a48170ac3ed",
        parent="inet.applications.tcpapp.TcpServerHostApp",
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.applications.common.SinkApp",
        "6c355e7aa6cc1624dea14eba30210ec41c24309914494669f8a4002e20868073",
        implements=frozenset({"inet.applications.contract.IApp"}),
        parametric_slots={
            "sink": NedSubmoduleSlot(
                required_interface="inet.queueing.contract.IPassivePacketSink",
                default_type="inet.queueing.sink.PassivePacketSink",
                presence="always",
            ),
        },
        complete_direct_submodules=True,
    ),
    # IpApp declares six direct children. Nested descendants are intentionally
    # NOT assumed to be a complete transitive compound-module hierarchy.
    NedTypeContract(
        "inet.applications.ipapp.IpApp",
        "235180b8dc5ebed6f9001d77c1136702aadda62d1baa8e67f9c1445f4661d5cf",
        own_parameters={"interfaceTableModule": "string"},
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
        parametric_slots={
            "source": NedSubmoduleSlot(
                "inet.queueing.contract.IActivePacketSource",
                "inet.queueing.source.ActivePacketSource",
                "typename-nonempty",
            ),
            "sink": NedSubmoduleSlot(
                "inet.queueing.contract.IPassivePacketSink",
                "inet.queueing.sink.PassivePacketSink",
                "typename-nonempty",
            ),
            "tagger": NedSubmoduleSlot(
                "inet.queueing.contract.IPacketFlow", "", "always",
            ),
            "measurementStarter": NedSubmoduleSlot(
                "inet.queueing.contract.IPacketFlow", "", "always",
            ),
            "measurementRecorder": NedSubmoduleSlot(
                "inet.queueing.contract.IPacketFlow", "", "always",
            ),
        },
        static_submodules={
            "io": "inet.applications.ipapp.IpSocketIo",
        },
        complete_direct_submodules=True,
    ),
    NedTypeContract(
        "inet.applications.ipapp.IpSocketIo",
        "4d951f7aff7feba8b59c6002a6ef1ca776f553461e5c5be7d7ab023eea8e2344",
        parent="inet.common.SimpleModule",
        own_parameters={
            "interfaceTableModule": "string",
            "localAddress": "string",
            "destAddress": "string",
            "protocol": "string",
            "stopOperationExtraTime": "duration",
            "stopOperationTimeout": "duration",
        },
    ),
    NedTypeContract(
        "inet.queueing.common.OmittedPacketFlow",
        "f89c1312523fc2d9d60bad499878ddd76bd01b6d1f4be65194ccf61292299503",
        parent="inet.common.Module",
        implements=frozenset({"inet.queueing.contract.IPacketFlow"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.queueing.source.ActivePacketSource",
        "3c83533b3da831dff0af46ef6fc430866990d4410ec4334872c66f2aca28b048",
        parent="inet.queueing.base.ActivePacketSourceBase",
        own_parameters={"clockModule": "string",
                        "scheduleForAbsoluteTime": "bool"},
        implements=frozenset({"inet.queueing.contract.IActivePacketSource"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "inet.queueing.sink.PassivePacketSink",
        "7dde7cf6f16984e761159cba072b761d759c4d68bc9c18c546332c5755099dd9",
        parent="inet.queueing.base.PassivePacketSinkBase",
        own_parameters={"clockModule": "string",
                        "scheduleForAbsoluteTime": "bool"},
        implements=frozenset({
            "inet.queueing.contract.IPassivePacketSink",
        }),
        complete_parameter_inheritance=False,
    ),
)


# Product-owned NED is intentionally NOT present in the pinned UPSTREAM NEDXML
# AST. The upstream AST auditor must see only upstream NED_CONTRACTS, while
# source-registered product extensions are checked against exact repository
# NED/CPP hashes by the product loader and the native runtime replay.
PRODUCT_NED_CONTRACTS: tuple[NedTypeContract, ...] = (
    NedTypeContract(
        "sim.observers.CheckedDhcpServer",
        "6509e05f8ea541c48521c9f8e24e42852e8db804a97bb8fba910c9a4461ee68c",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
    NedTypeContract(
        "sim.observers.Rfc2131DhcpClient",
        "8a4594af5f90e3bb814a2489a22d3fcbb74e5bbef83038d821c06a2a9dd67512",
        implements=frozenset({"inet.applications.contract.IApp"}),
        complete_parameter_inheritance=False,
    ),
)
EFFECTIVE_NED_CONTRACTS = NED_CONTRACTS + PRODUCT_NED_CONTRACTS


def _interface_profiles(
    inventory: Mapping[str, Any],
    contracts: Sequence[NedInterfaceContract] = NED_INTERFACE_CONTRACTS,
) -> dict[str, NedInterfaceContract]:
    declared = {item["type"]: item for item in inventory["declarations"]}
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


def _profiles(
    inventory: Mapping[str, Any],
    contracts: Sequence[NedTypeContract],
) -> dict[str, NedTypeContract]:
    ids = [c.ned_type for c in contracts]
    if len(ids) != len(set(ids)) or any(not name for name in ids):
        raise DocumentError("INVALID_NED_CONTRACT", "duplicate or empty NED contract")
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "NED contract requires pinned INET 4.7.0")
    declared = {x["type"]: x for x in inventory["declarations"]}
    for product in inventory.get("productModules", []):
        name = product["type"]
        if name in declared:
            raise DocumentError("INVALID_NED_CONTRACT", "product NED shadows upstream declaration")
        declared[name] = {
            "type": name,
            "kind": product["kind"],
            "sourceSha256": product["nedSourceSha256"],
        }
    interfaces_reviewed = _interface_profiles(inventory)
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
    return resolved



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
    if inventory.get("inet", {}).get("version") != INET_VERSION:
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
    declared = {x["type"]: x for x in inventory["declarations"]}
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
        # A short NED typename is accepted only when the *entire* pinned
        # declaration inventory has exactly one such module name. This is
        # intentionally more conservative than OMNeT++ interface-filtered
        # name resolution: unreviewed competing implementers are never
        # guessed away.
        full_name = selected
        if "." not in selected:
            candidates = [
                record["type"] for record in inventory["declarations"]
                if record["type"].rsplit(".", 1)[-1] == selected
                and record["kind"] in {"module", "simple"}
            ]
            if len(candidates) != 1:
                raise DocumentError(
                    "NOT_SEMANTICALLY_BOUND",
                    "ambiguous or unknown NED vector short typename: " + selected,
                )
            full_name = candidates[0]
        if not implements_interface(
            full_name, contract.required_interface, inventory,
            contracts=module_contracts,
        ):
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "NED vector candidate does not have a reviewed IApp implementation",
            )
        resolved.append(ResolvedNedVectorChild(slot, index, full_name))
    return tuple(resolved)


def effective_parameters(
    ned_type: str,
    inventory: Mapping[str, Any],
    *,
    contracts: Sequence[NedTypeContract] = EFFECTIVE_NED_CONTRACTS,
) -> dict[str, str]:
    """Resolve reviewed NED inheritance; no heuristic parent-name matching."""
    table = _profiles(inventory, contracts)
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
    table = _profiles(inventory, contracts)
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
    table = _profiles(inventory, contracts)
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
        reviewed = _interface_profiles(inventory).get(descriptor.required_interface)
        fallback = reviewed.omitted_type if reviewed else None
        if fallback is None or not implements_interface(
                fallback, descriptor.required_interface, inventory,
                contracts=contracts):
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                "non-conditional empty typename has no verified NED fallback: " + slot,
            )
        return ResolvedNedSubmodule(slot, fallback, True, "omitted-fallback")
    if not implements_interface(
            selected, descriptor.required_interface, inventory, contracts=contracts):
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
    profiles = _profiles(inventory, contracts)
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
        resolve_effective_submodule(
            owner_ned_type, slot, inventory,
            selected_type=selections.get(slot), contracts=contracts,
        )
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
    profiles = _profiles(inventory, contracts)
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
    profiles = _profiles(inventory, contracts)
    nodes = {node.identity: node for node in all_nodes}
    for node in new_modules:
        if node.ned_type not in profiles or not node.parameters:
            continue
        for param, value in node.parameters.items():
            kind = reviewed_parameter(
                node.ned_type, param, inventory, contracts=contracts,
            )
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
            resolved = resolve_effective_submodule(
                node.ned_type, pieces[0], inventory,
                selected_type=setting.value, contracts=contracts,
            )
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
            resolved = resolve_effective_submodule(
                node.ned_type, slot, inventory,
                selected_type=selectors.get((node.identity, slot)),
                contracts=contracts,
            )
            if not resolved.present:
                raise DocumentError(
                    "ABSENT_NED_SUBMODULE",
                    "a setting references a conditionally absent NED child: " + slot,
                )
            kind = reviewed_parameter(
                resolved.selected_type, child_parameter,
                inventory, contracts=contracts,
            )
            _validate_value(
                kind, setting.value,
                node.ned_type + "." + slot + "." + child_parameter,
            )
        elif len(parts) == 1:
            kind = reviewed_parameter(
                node.ned_type, parts[0], inventory, contracts=contracts,
            )
            _validate_value(kind, setting.value, node.ned_type + "." + parts[0])
        else:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "unreviewed nested NED parameter: " + setting.path)
