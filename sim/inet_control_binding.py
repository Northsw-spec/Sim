"""Typed, bounded Ethernet control-plane lab profiles for the Sim native module.

The module is a control-plane endpoint, not an Ethernet bridge or an IP router.
The physical graph must explicitly describe every link in the isolated lab.
"""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting

BINDING_ID = "inet-4.7.0-ethernet-control-labs-v1"
LLDP = "network.discovery.lldp"
LACP = "network.aggregation.lacp"
VRRP = "network.redundancy.vrrp"
KINDS = frozenset(kind + "@1" for kind in (LLDP, LACP, VRRP))
MODULE = "sim.observers.SimControlPort"
PRODUCT_TYPES = frozenset({MODULE})
PARAMETERS = frozenset({
    "protocol", "systemId", "portId", "chassisId", "portName", "activeMode",
    "actorKey", "routerIp", "virtualIp", "routerPriority", "preempt", "failure",
})
_PROTOCOLS = {LLDP: 1, LACP: 2, VRRP: 3}
_CHANNEL = "inet.node.ethernet.Eth100M"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise DocumentError("INVALID_CONTROL_PROFILE", message)


def _number(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _identifier(value: Any) -> bool:
    return type(value) is str and 1 <= len(value.encode("utf-8")) <= 255


def _address(value: Any) -> IPv4Address:
    try:
        if type(value) is not str:
            raise ValueError()
        address = IPv4Address(value)
        if str(address) != value or address.is_multicast or address.is_unspecified or address.is_loopback:
            raise ValueError()
        return address
    except ValueError as error:
        raise DocumentError("INVALID_CONTROL_PROFILE", "VRRP requires usable IPv4 addresses") from error


def _source_parameters(document: Mapping[str, Any], plan: EngineIR,
                       inventory: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Validate the source profile and return its exact native parameter values."""
    _require(document.get("schemaVersion") == 3 and inventory.get("inet", {}).get("version") == "4.7.0",
             "Control labs require NetworkDocument v3 and INET 4.7.0")
    _require(not plan.native_root and not plan.groups and not document["inetOverrides"]["settings"],
             "Control labs do not accept native roots, groups or overrides")
    facts = document["facts"]
    _require(2 <= len(facts) <= 256, "Control labs require 2 to 256 endpoints")
    kinds = {fact["kind"] for fact in facts if fact["kind"] + "@" + str(fact["kindVersion"]) in KINDS}
    _require(len(kinds) == 1 and all(f["kind"] + "@" + str(f["kindVersion"]) in KINDS for f in facts),
             "Use one control protocol per isolated lab")
    kind = next(iter(kinds))
    count = len(facts)
    _require(kind != VRRP or count <= 16, "VRRP supports at most 16 participants")
    horizon = duration_seconds(document["simulation"]["simTimeLimit"])
    _require(0 < horizon <= 600, "Control lab duration must be at most 600 seconds")

    devices = {n.identity: n for n in plan.nodes}
    elements = {item["id"]: item for item in document["elements"]}
    owners = {fact["ownerId"] for fact in facts}
    _require(len(owners) == count and owners == set(devices)
             and len(elements) == count + sum(e["kind"] == "network.interface" for e in elements.values()),
             "Every endpoint must own exactly one control fact")
    result: dict[str, dict[str, Any]] = {}
    port_ids: set[int] = set()
    system_ids: set[int] = set()
    router_ips: set[int] = set()
    virtual_ips: set[int] = set()
    chassis_by_system: dict[int, str] = {}
    system_by_chassis: dict[str, int] = {}
    lldp_ports: set[tuple[int, str]] = set()
    for fact in sorted(facts, key=lambda item: item["ownerId"]):
        owner, data = fact["ownerId"], fact["data"]
        node = devices[owner]
        _require(elements[owner]["kind"] == "network.device" and node.ned_type == MODULE
                 and not node.parameters and not fact["references"],
                 "Control facts require unparameterized SimControlPort devices without references")
        common = {"systemId", "portId", "failure"}
        specific = {
            LLDP: {"chassisId", "portName"},
            LACP: {"activeMode", "actorKey"},
            VRRP: {"routerAddress", "virtualAddress", "priority", "preempt"},
        }[kind]
        _require(set(data) == common | specific, "Unexpected or missing control parameters")
        system, port, failure = (data[key] for key in ("systemId", "portId", "failure"))
        _require(_number(system, 1, 65535) and _number(port, 1, 65535) and port not in port_ids,
                 "Control port IDs must be unique and IDs must be in 1..65535")
        _require(_number(failure, 0, 3) and (failure not in (1, 2) or horizon > 6),
                 "A timed control fault must occur inside the run")
        _require(kind != LACP or failure != 2, "LACP has no withdrawal mode")
        port_ids.add(port)
        system_ids.add(system)
        params = {"protocol": _PROTOCOLS[kind], "systemId": system, "portId": port, "failure": failure}
        if kind == LLDP:
            _require(_identifier(data["chassisId"]) and _identifier(data["portName"]),
                     "LLDP identifiers must contain 1 to 255 UTF-8 bytes")
            _require(chassis_by_system.setdefault(system, data["chassisId"]) == data["chassisId"],
                     "One system ID cannot represent multiple LLDP chassis")
            _require(system_by_chassis.setdefault(data["chassisId"], system) == system
                     and (system, data["portName"]) not in lldp_ports,
                     "LLDP chassis and port identities must be unambiguous")
            lldp_ports.add((system, data["portName"]))
            params.update(chassisId=data["chassisId"], portName=data["portName"])
        elif kind == LACP:
            _require(type(data["activeMode"]) is bool and _number(data["actorKey"], 1, 65535),
                     "Invalid LACP mode or actor key")
            params.update(activeMode=data["activeMode"], actorKey=data["actorKey"])
        else:
            ip, vip = _address(data["routerAddress"]), _address(data["virtualAddress"])
            _require(int(ip) not in router_ips and ip != vip and _number(data["priority"], 1, 254)
                     and type(data["preempt"]) is bool, "Invalid VRRP participant")
            router_ips.add(int(ip))
            virtual_ips.add(int(vip))
            params.update(routerIp=int(ip), virtualIp=int(vip), routerPriority=data["priority"],
                          preempt=data["preempt"])
        result[owner] = params

    _require(kind != VRRP or (len(system_ids) == count and len(virtual_ips) == 1
                              and not router_ips.intersection(virtual_ips)),
             "VRRP needs distinct routers and one shared virtual address")
    ports: dict[str, tuple[str, int]] = {}
    for element in elements.values():
        if element["kind"] != "network.interface":
            continue
        owner = element.get("parentId")
        props = element["properties"]
        binding = props.get("binding")
        _require(owner in devices and props.get("adminState") == "up"
                 and props.get("mediaKind") == "network.ethernet" and isinstance(binding, Mapping)
                 and set(binding) == {"gate", "index"} and binding["gate"] == "ethg"
                 and type(binding["index"]) is int and binding["index"] >= 0,
                 "Control endpoints require explicit active Ethernet gates")
        ports[element["id"]] = owner, binding["index"]
    used: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    indices_by_owner: dict[str, list[int]] = {owner: [] for owner in devices}
    for owner, index in ports.values():
        indices_by_owner[owner].append(index)
    for link in document["relations"]:
        a, b = link["sourceId"], link["targetId"]
        props = link["properties"]
        _require(link["kind"] == "network.physical-link" and a in ports and b in ports
                 and a != b and a not in used and b not in used
                 and set(props) <= {"channelType", "channelParameters"}
                 and props.get("channelType") == _CHANNEL
                 and props.get("channelParameters", {}) == {},
                 "Control labs require unique, explicit Eth100M links")
        x, y = ports[a][0], ports[b][0]
        pair = tuple(sorted((x, y)))
        _require(x != y and pair not in pairs, "Control links must connect distinct endpoint pairs")
        pairs.add(pair)
        used.update((a, b))
    _require(used == set(ports), "Every control gate must be connected")
    for owner, node in devices.items():
        degree = count - 1 if kind == VRRP else 1
        indices = sorted(indices_by_owner[owner])
        _require(node.gate_sizes == {"ethg": degree} and indices == list(range(degree)),
                 "Expected one link per endpoint or a full VRRP segment")
    _require(len(pairs) == (count * (count - 1) // 2 if kind == VRRP else count // 2),
             "VRRP requires a full mesh and other control endpoints require pairs")
    return result


def source_control_settings(document: Mapping[str, Any], plan: EngineIR,
                            inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    values = _source_parameters(document, plan, inventory)
    return tuple(EngineSetting("module", name, value, module_id=owner)
                 for owner, params in sorted(values.items()) for name, value in sorted(params.items()))


def project_v3_control_to_ir(document: dict[str, Any], plan: EngineIR,
                             inventory: Mapping[str, Any]) -> EngineIR:
    values = _source_parameters(document, plan, inventory)
    settings = list(plan.settings)
    for owner, params in sorted(values.items()):
        for name, value in sorted(params.items()):
            settings.append(EngineSetting("module", name, value, module_id=owner))
    return replace(plan, settings=tuple(settings))
