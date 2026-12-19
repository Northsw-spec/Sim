"""Bounded, typed RIPv2 routing for the pinned INET 4.7.0 Router."""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from . import inet_ripng_binding as ripng
from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-ripv2-direct-router-pair-v1"
INSTANCE = "network.routing.ripv2.instance"
INTERFACE = "network.routing.ripv2.interface"
KINDS = frozenset({INSTANCE + "@1", INTERFACE + "@1"})
IPV4 = "network.ipv4.address"
STATIC_ROUTE = "network.ipv4.static-route"
ROUTER = "inet.node.inet.Router"
HOST = "inet.node.inet.StandardHost"
MODES = frozenset({"NoRIP", "NoSplitHorizon", "SplitHorizon",
                   "SplitHorizonPoisonedReverse"})


def _key(fact: Mapping[str, Any]) -> str:
    return str(fact.get("kind")) + "@" + str(fact.get("kindVersion"))


def _facts(document: Mapping[str, Any], kind: str) -> list[dict[str, Any]]:
    return [fact for fact in document.get("facts", []) if _key(fact) == kind + "@1"]


def _seconds(value: Any, name: str) -> Decimal:
    try:
        result = duration_seconds(value)
    except (TypeError, ValueError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "RIPv2 " + name + " is not a valid duration") from error
    return result


def _address(document: Mapping[str, Any], port_id: str) -> tuple[ipaddress.IPv4Address, int]:
    rows = [fact for fact in _facts(document, "network.ipv4.address")
            if fact.get("ownerId") == port_id]
    if len(rows) != 1:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "RIPv2 @1 requires exactly one typed IPv4 address on every routed Ethernet interface",
        )
    data = rows[0].get("data", {})
    try:
        address = ipaddress.IPv4Address(data["address"])
        prefix = data["prefixLength"]
    except (KeyError, TypeError, ValueError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "RIPv2 interface address is invalid") from error
    if type(prefix) is not int or not 1 <= prefix <= 32 or str(address) != data["address"]:
        raise DocumentError("INVALID_FACT_VALUE", "RIPv2 interface address must be canonical IPv4/CIDR data")
    return address, prefix


def _profile(document: Mapping[str, Any], plan: EngineIR,
             inventory: Mapping[str, Any]) -> list[dict[str, Any]]:
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "RIPv2 adapter requires pinned INET 4.7.0")

    instances = sorted(_facts(document, INSTANCE), key=lambda fact: fact.get("ownerId", ""))
    interface_facts = _facts(document, INTERFACE)
    if not instances and not interface_facts:
        return []
    if len(instances) != 2 or len({fact.get("ownerId") for fact in instances}) != 2:
        raise DocumentError(
            "UNSUPPORTED_RIPV2_PROFILE",
            "RIPv2 @1 supports exactly two explicitly configured INET Router modules",
        )
    owners = {fact["ownerId"] for fact in instances}
    nodes = {node.identity: node for node in plan.nodes}
    router_ids = {node.identity for node in plan.nodes if node.ned_type == ROUTER}
    if owners != router_ids:
        raise DocumentError(
            "UNSUPPORTED_RIPV2_PROFILE",
            "RIPv2 @1 requires one RIPv2 instance for each of the only two Router modules",
        )
    elements = {item["id"]: item for item in document.get("elements", [])}
    by_owner: dict[str, dict[str, Any]] = {}
    for fact in instances:
        owner = fact["ownerId"]
        node = nodes.get(owner)
        if node is None or node.ned_type != ROUTER:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "RIPv2 instance owner must be inet.node.inet.Router")
        if any(name.casefold() == "hasrip" for name in node.parameters):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "typed RIPv2 owns Router.hasRip")
        by_owner[owner] = fact

    for fact in document.get("facts", []):
        key = _key(fact)
        if key == STATIC_ROUTE + "@1" and fact.get("ownerId") in owners:
            raise DocumentError(
                "UNSUPPORTED_RIPV2_COMPOSITION",
                "RIPv2 @1 does not combine with router-owned static routes",
            )
        if key.startswith(("network.routing.ospfv2.", "network.routing.bgpv4.")) \
                and fact.get("ownerId") in owners:
            raise DocumentError(
                "UNSUPPORTED_RIPV2_COMPOSITION",
                "RIPv2 @1 does not combine with OSPF or BGP on the same routers",
            )
    for setting in plan.settings:
        if setting.path.casefold().startswith("rip."):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "typed RIPv2 owns all rip module settings",
            )

    ports_by_owner: dict[str, list[dict[str, Any]]] = {owner: [] for owner in owners}
    for element in elements.values():
        if element.get("kind") != "network.interface" or element.get("parentId") not in owners:
            continue
        properties = element.get("properties", {})
        binding = properties.get("binding", {})
        if (properties.get("mediaKind") != "network.ethernet"
                or properties.get("adminState") != "up"
                or binding.get("gate") != "ethg"
                or type(binding.get("index")) is not int
                or binding["index"] < 0):
            raise DocumentError(
                "UNSUPPORTED_RIPV2_PROFILE",
                "RIPv2 @1 supports active Ethernet interfaces with explicit ethg indices only",
            )
        ports_by_owner[element["parentId"]].append(element)
    if any(len(ports_by_owner[owner]) != 2 for owner in owners):
        raise DocumentError(
            "UNSUPPORTED_RIPV2_PROFILE",
            "RIPv2 @1 requires two active Ethernet interfaces on each router",
        )

    policy_by_port: dict[str, dict[str, Any]] = {}
    for fact in interface_facts:
        port_id = fact.get("ownerId")
        if port_id in policy_by_port:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "RIPv2 interface policy is duplicated")
        port = elements.get(port_id)
        if port is None or port.get("kind") != "network.interface" or port.get("parentId") not in owners:
            raise DocumentError("INVALID_RIPV2_BINDING", "RIPv2 interface policy must own a router Ethernet interface")
        data = fact.get("data", {})
        metric, mode = data.get("metric"), data.get("mode")
        if type(metric) is not int or not 1 <= metric <= 15 or mode not in MODES:
            raise DocumentError("INVALID_FACT_VALUE", "RIPv2 interface requires metric 1..15 and a pinned INET mode")
        policy_by_port[port_id] = data
    expected_ports = {port["id"] for ports in ports_by_owner.values() for port in ports}
    if set(policy_by_port) != expected_ports:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "RIPv2 @1 requires one explicit metric and mode fact for every participating router interface",
        )

    for owner, fact in by_owner.items():
        data = fact.get("data", {})
        startup = _seconds(data.get("startupTime"), "startupTime")
        interval = _seconds(data.get("updateInterval"), "updateInterval")
        expiry = _seconds(data.get("routeExpiryTime"), "routeExpiryTime")
        purge = _seconds(data.get("routePurgeTime"), "routePurgeTime")
        hold_down = _seconds(data.get("holdDownTime"), "holdDownTime")
        trigger_delay = _seconds(data.get("triggeredUpdateDelay"), "triggeredUpdateDelay")
        if (type(data.get("triggeredUpdate")) is not bool
                or startup < 0 or interval <= 0 or expiry <= interval or purge <= 0
                or hold_down < 0 or trigger_delay < 0 or trigger_delay > interval):
            raise DocumentError(
                "UNSUPPORTED_RIPV2_PROFILE",
                "RIPv2 timers require fixed nonnegative durations, expiry beyond update interval, and positive purge time",
            )
        if startup + interval >= duration_seconds(document["simulation"]["simTimeLimit"]):
            raise DocumentError(
                "UNSUPPORTED_RIPV2_PROFILE",
                "RIPv2 @1 simulation must include startup and at least one regular update interval",
            )

    addresses = {port_id: _address(document, port_id)
                 for port_id in expected_ports}
    links = [row for row in document.get("relations", [])
             if row.get("kind") == "network.physical-link"]
    if len(links) != 3:
        raise DocumentError(
            "UNSUPPORTED_RIPV2_TOPOLOGY",
            "RIPv2 @1 requires one direct router link and one attached host link per router",
        )
    degree: dict[str, list[tuple[dict[str, Any], str]]] = {port_id: [] for port_id in expected_ports}
    for link in links:
        source, target = link.get("sourceId"), link.get("targetId")
        if source not in elements or target not in elements:
            raise DocumentError("INVALID_RIPV2_TOPOLOGY", "RIPv2 physical link has an unknown endpoint")
        for port_id, remote_id in ((source, target), (target, source)):
            if port_id in degree:
                degree[port_id].append((link, remote_id))
    if any(len(rows) != 1 for rows in degree.values()):
        raise DocumentError("INVALID_RIPV2_TOPOLOGY", "each RIPv2 router interface must have one physical cable")

    router_pairs: list[tuple[str, str, str, str]] = []
    host_pairs: list[tuple[str, str, str, str]] = []
    for owner, ports in ports_by_owner.items():
        for port in ports:
            port_id = port["id"]
            link, remote_id = degree[port_id][0]
            remote = elements[remote_id]
            remote_owner = remote.get("parentId")
            remote_device = elements.get(remote_owner, {})
            remote_type = remote_device.get("properties", {}).get("binding", {}).get("nedType")
            gate_index = port["properties"]["binding"]["index"]
            if remote_owner in owners:
                router_pairs.append((owner, port_id, remote_owner, remote_id))
            elif remote_type == HOST:
                host_pairs.append((owner, port_id, remote_owner, remote_id))
            else:
                raise DocumentError(
                    "UNSUPPORTED_RIPV2_TOPOLOGY",
                    "RIPv2 @1 connects only two routers and one StandardHost to each router",
                )
            if type(gate_index) is not int:
                raise DocumentError("INVALID_RIPV2_BINDING", "RIPv2 interface gate index must be an integer")
    if (len(router_pairs) != 2 or len(host_pairs) != 2
            or {pair[0] for pair in router_pairs} != owners
            or len({pair[2] for pair in host_pairs}) != 2):
        raise DocumentError(
            "UNSUPPORTED_RIPV2_TOPOLOGY",
            "RIPv2 @1 requires two routers joined by one cable and one distinct host per router",
        )
    for owner in owners:
        own_peer = [pair for pair in router_pairs if pair[0] == owner]
        own_host = [pair for pair in host_pairs if pair[0] == owner]
        if len(own_peer) != 1 or len(own_host) != 1:
            raise DocumentError("UNSUPPORTED_RIPV2_TOPOLOGY", "each RIPv2 router needs one peer and one host-facing interface")

    peer_networks = []
    access_networks = []
    for owner, local_port, peer_owner, peer_port in router_pairs:
        local_address, local_prefix = addresses[local_port]
        peer_address, peer_prefix = addresses[peer_port]
        local_network = ipaddress.IPv4Network((local_address, local_prefix), strict=False)
        peer_network = ipaddress.IPv4Network((peer_address, peer_prefix), strict=False)
        if (local_prefix != 30 or peer_prefix != 30 or local_network != peer_network
                or local_address == peer_address
                or local_address in {local_network.network_address, local_network.broadcast_address}
                or peer_address in {peer_network.network_address, peer_network.broadcast_address}):
            raise DocumentError(
                "UNSUPPORTED_RIPV2_TOPOLOGY",
                "RIPv2 @1 requires an explicit directly connected Ethernet /30 router link",
            )
        peer_networks.append(local_network)
    for owner, router_port, host_owner, host_port in host_pairs:
        router_address, router_prefix = addresses[router_port]
        host_address, host_prefix = _address(document, host_port)
        router_network = ipaddress.IPv4Network((router_address, router_prefix), strict=False)
        host_network = ipaddress.IPv4Network((host_address, host_prefix), strict=False)
        if (router_prefix != 24 or host_prefix != 24 or router_network != host_network
                or router_address == host_address):
            raise DocumentError(
                "UNSUPPORTED_RIPV2_TOPOLOGY",
                "RIPv2 @1 requires one explicit /24 Ethernet host LAN per router",
            )
        access_networks.append(router_network)
        routes = [fact for fact in _facts(document, "network.ipv4.static-route")
                  if fact.get("ownerId") == host_owner]
        if len(routes) != 1 or routes[0].get("data", {}).get("destination") != "0.0.0.0/0":
            raise DocumentError(
                "UNSUPPORTED_RIPV2_TOPOLOGY",
                "RIPv2 @1 requires one explicit default route on each attached StandardHost",
            )
        route = routes[0]
        outgoing = [ref.get("targetId") for ref in route.get("references", [])
                    if ref.get("role") == "outgoing-interface"]
        if (route.get("data", {}).get("nextHop") != str(router_address)
                or outgoing != [host_port]):
            raise DocumentError(
                "INVALID_RIPV2_TOPOLOGY",
                "attached host default route must explicitly use its router-facing interface and address",
            )
    if (len(set(peer_networks)) != 1
            or any(a.overlaps(b) for a in peer_networks for b in access_networks)
            or access_networks[0] == access_networks[1]):
        raise DocumentError("INVALID_RIPV2_TOPOLOGY", "RIPv2 connected router and host networks must be distinct")

    normalized = []
    for owner, fact in by_owner.items():
        interfaces = []
        for port in ports_by_owner[owner]:
            binding = port["properties"]["binding"]
            interfaces.append({
                "port": port["id"],
                # INET's Rip adapter uses InterfaceMatcher against the NED
                # module full name (eth[0]), not NetworkInterface's display
                # name (eth0). A bare eth0 selector silently leaves Rip's
                # interface mode at NO_RIP.
                "name": "eth[" + str(binding["index"]) + "]",
                "metric": policy_by_port[port["id"]]["metric"],
                "mode": policy_by_port[port["id"]]["mode"],
            })
        if len({item["name"] for item in interfaces}) != len(interfaces):
            raise DocumentError("INVALID_RIPV2_BINDING", "RIPv2 ports must map to unique ethg indices")
        normalized.append({"owner": owner, "data": fact["data"],
                           "interfaces": sorted(interfaces, key=lambda item: item["name"])})
    return sorted(normalized, key=lambda item: item["owner"])


def _use_ripng(document):
    # Both address families share the same single Router.rip slot.
    if not _facts(document, ripng.KIND):
        if (_facts(document, INSTANCE) or _facts(document, INTERFACE)) and not _facts(document, IPV4):
            raise DocumentError("MISSING_BINDING", "RIPv2 requires IPv4 addressing")
        return False
    if _facts(document, INSTANCE) or _facts(document, INTERFACE):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "this RIP profile supports one address family per network")
    if not _facts(document, "network.ipv6.address"):
        raise DocumentError("MISSING_BINDING", "RIPng requires IPv6 addressing")
    return True


def source_ripv2_node_contract(document: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Independently declare the Router parameter effect of typed RIPv2 facts."""
    if _use_ripng(document):
        return ripng.source_nodes(document)
    expected: dict[str, dict[str, Any]] = {}
    for fact in _facts(document, INSTANCE):
        owner = fact.get("ownerId")
        if not isinstance(owner, str) or owner in expected:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "RIPv2 instance must be unique per router")
        expected[owner] = {"hasRip": True}
    return expected


def _source_xml(item: Mapping[str, Any]) -> str:
    root = ET.Element("config")
    for interface in item["interfaces"]:
        ET.SubElement(root, "interface", {
            "names": interface["name"],
            "metric": str(interface["metric"]),
            "mode": interface["mode"],
        })
    return ET.tostring(root, encoding="unicode", short_empty_elements=True)


def _source_settings(item: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    owner, data = item["owner"], item["data"]
    return (
        EngineSetting("module", "rip.mode", "RIPv2", module_id=owner),
        EngineSetting("module", "rip.udpPort", 520, module_id=owner),
        EngineSetting("module", "rip.ripConfig",
                      {"type": "xml", "value": _source_xml(item)}, module_id=owner),
        EngineSetting("module", "rip.startupTime",
                      {"type": "duration", "value": data["startupTime"]}, module_id=owner),
        EngineSetting("module", "rip.updateInterval",
                      {"type": "duration", "value": data["updateInterval"]}, module_id=owner),
        EngineSetting("module", "rip.routeExpiryTime",
                      {"type": "duration", "value": data["routeExpiryTime"]}, module_id=owner),
        EngineSetting("module", "rip.routePurgeTime",
                      {"type": "duration", "value": data["routePurgeTime"]}, module_id=owner),
        EngineSetting("module", "rip.holdDownTime",
                      {"type": "duration", "value": data["holdDownTime"]}, module_id=owner),
        EngineSetting("module", "rip.triggeredUpdate", data["triggeredUpdate"], module_id=owner),
        EngineSetting("module", "rip.triggeredUpdateDelay",
                      {"type": "duration", "value": data["triggeredUpdateDelay"]}, module_id=owner),
    )


def source_ripv2_ini_contract(
    document: Mapping[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> tuple[EngineSetting, ...]:
    """Build expected RIPv2 settings independently from the renderer output."""
    if _use_ripng(document):
        return ripng.source_settings(document, plan, inventory)
    if not _facts(document, INSTANCE) and not _facts(document, INTERFACE):
        return ()
    model = _profile(document, plan, inventory)
    return tuple(setting for item in model for setting in _source_settings(item))


def _render_xml(item: Mapping[str, Any]) -> str:
    # Separate serialization from the source oracle so renderer drift is detected.
    interfaces = "".join(
        '<interface names="' + row["name"] + '" metric="' + str(row["metric"])
        + '" mode="' + row["mode"] + '" />'
        for row in item["interfaces"]
    )
    return "<config>" + interfaces + "</config>"


def _render_settings(item: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    owner, data = item["owner"], item["data"]
    return (
        EngineSetting("module", "rip.mode", "RIPv2", module_id=owner),
        EngineSetting("module", "rip.udpPort", 520, module_id=owner),
        EngineSetting("module", "rip.ripConfig",
                      {"type": "xml", "value": _render_xml(item)}, module_id=owner),
        EngineSetting("module", "rip.startupTime",
                      {"type": "duration", "value": data["startupTime"]}, module_id=owner),
        EngineSetting("module", "rip.updateInterval",
                      {"type": "duration", "value": data["updateInterval"]}, module_id=owner),
        EngineSetting("module", "rip.routeExpiryTime",
                      {"type": "duration", "value": data["routeExpiryTime"]}, module_id=owner),
        EngineSetting("module", "rip.routePurgeTime",
                      {"type": "duration", "value": data["routePurgeTime"]}, module_id=owner),
        EngineSetting("module", "rip.holdDownTime",
                      {"type": "duration", "value": data["holdDownTime"]}, module_id=owner),
        EngineSetting("module", "rip.triggeredUpdate", data["triggeredUpdate"], module_id=owner),
        EngineSetting("module", "rip.triggeredUpdateDelay",
                      {"type": "duration", "value": data["triggeredUpdateDelay"]}, module_id=owner),
    )


def project_v3_ripv2_to_ir(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    if _use_ripng(document):
        return ripng.project(document, plan, inventory)
    model = _profile(document, plan, inventory)
    if not model:
        return plan
    by_owner = {item["owner"]: item for item in model}
    nodes = tuple(
        replace(node, parameters={**node.parameters, "hasRip": True})
        if node.identity in by_owner else node
        for node in plan.nodes
    )
    settings = tuple(
        setting
        for item in model
        for setting in _render_settings(item)
    )
    return replace(plan, nodes=nodes, settings=plan.settings + settings)
