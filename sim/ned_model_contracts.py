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

from .domain import DocumentError
from .engine_ir import EngineNode, EngineSetting

INET_VERSION = "4.7.0"


@dataclass(frozen=True)
class NedTypeContract:
    ned_type: str
    source_sha256: str
    parent: str | None = None
    own_parameters: Mapping[str, str] = field(default_factory=dict)
    implements: frozenset[str] = frozenset()
    # Parametric child name -> required NED moduleinterface. These are
    # *submodule typename assignments*, not ordinary node NED parameters.
    parametric_slots: Mapping[str, str] = field(default_factory=dict)
    complete_parameter_inheritance: bool = True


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
    NedTypeContract(
        "inet.applications.common.SinkApp",
        "6c355e7aa6cc1624dea14eba30210ec41c24309914494669f8a4002e20868073",
        parametric_slots={
            "sink": "inet.queueing.contract.IPassivePacketSink",
        },
    ),
    NedTypeContract(
        "inet.queueing.sink.PassivePacketSink",
        "7dde7cf6f16984e761159cba072b761d759c4d68bc9c18c546332c5755099dd9",
        parent="inet.queueing.base.PassivePacketSinkBase",
        implements=frozenset({
            "inet.queueing.contract.IPassivePacketSink",
        }),
        complete_parameter_inheritance=False,
    ),
)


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
    resolved: dict[str, NedTypeContract] = {}
    for c in contracts:
        item = declared.get(c.ned_type)
        if item is None or item.get("kind") not in {"simple", "module"}:
            raise DocumentError("INVALID_NED_CONTRACT",
                                "reviewed NED model is absent or not a module: " + c.ned_type)
        if item.get("sourceSha256") != c.source_sha256:
            raise DocumentError("UNSUPPORTED_BINDING",
                                "reviewed NED source hash changed: " + c.ned_type)
        for interface in c.implements | frozenset(c.parametric_slots.values()):
            declaration = declared.get(interface)
            if declaration is None or declaration["kind"] != "moduleinterface":
                raise DocumentError("INVALID_NED_CONTRACT",
                                    "NED model claims an absent moduleinterface: " + interface)
        resolved[c.ned_type] = c
    return resolved


def effective_parameters(
    ned_type: str,
    inventory: Mapping[str, Any],
    *,
    contracts: Sequence[NedTypeContract] = NED_CONTRACTS,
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
    *, contracts: Sequence[NedTypeContract] = NED_CONTRACTS,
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


def resolve_parametric_submodule(
    owner_ned_type: str, slot: str, candidate_ned_type: str,
    inventory: Mapping[str, Any],
    *, contracts: Sequence[NedTypeContract] = NED_CONTRACTS,
) -> None:
    table = _profiles(inventory, contracts)
    owner = table.get(owner_ned_type)
    required = owner.parametric_slots.get(slot) if owner is not None else None
    if not required:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "unreviewed parametric NED submodule: " + owner_ned_type + "." + slot)
    if not implements_interface(candidate_ned_type, required, inventory, contracts=contracts):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "selected NED type does not implement " + required)


def _validate_value(kind: str, value: Any, label: str) -> None:
    if kind == "bool":
        valid = type(value) is bool
    elif kind == "int":
        valid = type(value) is int
    elif kind == "double":
        valid = type(value) in (int, float) and math.isfinite(value)
    elif kind == "string":
        valid = type(value) is str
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
    *, contracts: Sequence[NedTypeContract] = NED_CONTRACTS,
) -> None:
    """Check only reviewed NED types, never infer unsupported descendants.

    Prior native adapters and unknown modules are handled by their existing
    independent source oracles. This optional, curated layer is NOT a
    replacement for the real OMNeT++ NED type checker.
    """
    profiles = _profiles(inventory, contracts)
    nodes = {node.identity: node for node in all_nodes}
    for node in new_modules:
        if node.ned_type not in profiles or not node.parameters:
            continue
        permitted = effective_parameters(node.ned_type, inventory, contracts=contracts)
        for param, value in node.parameters.items():
            kind = permitted.get(param)
            if kind is None:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "unknown source-created NED parameter: " + param)
            _validate_value(kind, value, node.ned_type + "." + param)
    for setting in added_settings:
        if setting.scope != "module":
            continue
        node = nodes.get(setting.module_id)
        if node is None or node.ned_type not in profiles:
            continue
        if setting.path.endswith(".typename"):
            slot = setting.path[:-len(".typename")]
            if type(setting.value) is not str:
                raise DocumentError("INVALID_NED_PARAMETER",
                                    "parametric typename must be a NED type name")
            resolve_parametric_submodule(
                node.ned_type, slot, setting.value, inventory, contracts=contracts,
            )
        elif "." in setting.path:
            # Nested ordinary fields require a separately reviewed submodule
            # parameter contract, not simply the parent module's parameters.
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "unreviewed nested NED parameter: " + setting.path)
        else:
            permitted = effective_parameters(node.ned_type, inventory, contracts=contracts)
            kind = permitted.get(setting.path)
            if kind is None:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "unknown source-created NED parameter: " + setting.path)
            _validate_value(kind, setting.value, node.ned_type + "." + setting.path)
