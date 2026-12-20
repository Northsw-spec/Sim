"""Bounded IPv6 OSPFv3 configuration for the pinned INET 4.7.0 adapter."""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .inet_ipv6_binding import CONFIGURATOR as IPV6_CONFIGURATOR
from .physical_bindings import resolve_port

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-ospfv3-ipv6-direct-router-pair-v1"
ROUTER = "inet.node.ospfv3.Ospfv3Router"
HOST = "inet.node.inet.StandardHost"
INSTANCE = "network.routing.ospfv3.instance"
INTERFACE = "network.routing.ospfv3.interface"
INSTANCE_KIND = INSTANCE + "@1"
INTERFACE_KIND = INTERFACE + "@1"
KINDS = frozenset({INSTANCE_KIND, INTERFACE_KIND})
IPV6_ADDRESS = "network.ipv6.address"
IPV6_ROUTE = "network.ipv6.static-route"
ROUTING_CONFIG = "ospf.ospfv3Splitter.ospfv3RoutingConfig"
INTERFACE_CONFIG = "ospf.ospfv3Splitter.ospfv3IntConfig"
CHECKSUM_MODE = "ospf.checksumMode"
SETTING_PATHS = frozenset({ROUTING_CONFIG, INTERFACE_CONFIG, CHECKSUM_MODE})


def _key(fact: Mapping[str, Any]) -> str:
    return str(fact.get("kind")) + "@" + str(fact.get("kindVersion"))


def _ipv4(value: Any, label: str) -> ipaddress.IPv4Address:
    try:
        result = ipaddress.IPv4Address(value)
    except (TypeError, ValueError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "OSPFv3 " + label + " must be a dotted IPv4 identifier") from error
    if str(result) != value:
        raise DocumentError("INVALID_FACT_VALUE", "OSPFv3 " + label + " must use canonical dotted notation")
    return result


def _ipv6(value: Any) -> ipaddress.IPv6Address:
    try:
        result = ipaddress.IPv6Address(value)
    except (TypeError, ValueError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "OSPFv3 topology contains an invalid IPv6 address") from error
    if (str(result) != value or result.is_multicast or result.is_unspecified
            or result.is_loopback or result.is_link_local or result.ipv4_mapped is not None):
        raise DocumentError("INVALID_FACT_VALUE", "OSPFv3 profile requires canonical unicast IPv6 addresses")
    return result


def _profile(document: Mapping[str, Any], plan: EngineIR,
             inventory: Mapping[str, Any]) -> list[dict[str, Any]]:
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "OSPFv3 adapter requires pinned INET 4.7.0")

    nodes = {node.identity: node for node in plan.nodes}
    routers = {identity for identity, node in nodes.items() if node.ned_type == ROUTER}
    router_facts = [fact for fact in document.get("facts", []) if _key(fact) == INSTANCE_KIND]
    interface_facts = [fact for fact in document.get("facts", []) if _key(fact) == INTERFACE_KIND]
    if not routers and not router_facts and not interface_facts:
        return []
    if len(routers) != 2 or len(router_facts) != 2 or {f.get("ownerId") for f in router_facts} != routers:
        raise DocumentError("UNSUPPORTED_OSPFV3_PROFILE", "OSPFv3 @1 supports exactly two explicitly configured Ospfv3Router modules")

    allowed_nodes = routers | {node.identity for node in nodes.values() if node.ned_type == HOST}
    configs = {node.identity for node in nodes.values() if node.ned_type == IPV6_CONFIGURATOR}
    if (len(allowed_nodes - routers) != 2 or len(configs) != 1
            or set(nodes) != allowed_nodes | configs
            or any(node.ned_type not in {ROUTER, HOST, IPV6_CONFIGURATOR} for node in nodes.values())):
        raise DocumentError("UNSUPPORTED_OSPFV3_PROFILE", "OSPFv3 @1 requires two routers, two StandardHosts and one IPv6 configurator")

    for node_id in routers:
        params = nodes[node_id].parameters
        if any(name.casefold() == "hasospf" or name.casefold() == "ospf.typename"
               or name.casefold().startswith("ospf.") for name in params):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "OSPFv3 NED parameters are fixed by the typed adapter")
    for setting in plan.settings:
        if (setting.path.casefold() in {path.casefold() for path in SETTING_PATHS}
                and (setting.scope != "module" or setting.module_id in routers)):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "typed OSPFv3 owns its process and interface XML")

    instances: dict[str, dict[str, Any]] = {}
    process_ids: dict[str, int] = {}
    router_ids: set[ipaddress.IPv4Address] = set()
    for fact in router_facts:
        owner = fact.get("ownerId")
        if owner in instances or owner not in routers:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "OSPFv3 process must be unique per router")
        data = fact.get("data", {})
        process_id = data.get("processId")
        router_id = _ipv4(data.get("routerId"), "router ID")
        if (type(process_id) is not int or not 1 <= process_id <= 65535
                or router_id.is_unspecified or router_id in router_ids):
            raise DocumentError("INVALID_FACT_VALUE", "OSPFv3 process ID and router IDs must be unique, bounded values")
        instances[owner] = fact
        process_ids[owner] = process_id
        router_ids.add(router_id)

    ports = {entry["id"]: entry for entry in document.get("elements", [])
             if entry.get("kind") == "network.interface"}
    device_ports: dict[str, list[dict[str, Any]]] = {identity: [] for identity in allowed_nodes}
    for port in ports.values():
        parent = port.get("parentId")
        if parent not in device_ports:
            raise DocumentError("UNSUPPORTED_OSPFV3_PROFILE", "OSPFv3 @1 does not permit unbound devices or interfaces")
        props = port.get("properties", {})
        binding = props.get("binding", {})
        if (props.get("adminState") != "up" or props.get("mediaKind") != "network.ethernet"
                or binding.get("gate") != "ethg" or type(binding.get("index")) is not int
                or binding["index"] < 0):
            raise DocumentError("UNSUPPORTED_OSPFV3_PROFILE", "OSPFv3 @1 requires enabled Ethernet ethg interfaces")
        device_ports[parent].append(port)
    if (any(len(device_ports[router]) != 2 for router in routers)
            or any(len(device_ports[host]) != 1 for host in allowed_nodes - routers)):
        raise DocumentError("UNSUPPORTED_OSPFV3_PROFILE", "OSPFv3 @1 requires two ports per router and one per host")

    port_ids = set(ports)
    address_rows = [fact for fact in document.get("facts", [])
                    if _key(fact) == IPV6_ADDRESS + "@1"]
    addresses: dict[str, tuple[str, ipaddress.IPv6Address, ipaddress.IPv6Network]] = {}
    for fact in address_rows:
        port_id = fact.get("ownerId")
        data = fact.get("data", {})
        address = _ipv6(data.get("address"))
        if (port_id not in port_ids or type(data.get("prefixLength")) is not int
                or data["prefixLength"] != 64 or port_id in addresses):
            raise DocumentError("INVALID_IPV6_PROFILE", "OSPFv3 @1 needs one explicit unicast /64 per interface")
        addresses[port_id] = (ports[port_id]["parentId"], address,
                              ipaddress.IPv6Network((address, 64), strict=False))
    if set(addresses) != port_ids or len({row[1] for row in addresses.values()}) != len(addresses):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPFv3 @1 requires a unique IPv6 address on every interface")

    interface_policy: dict[str, dict[str, Any]] = {}
    for fact in interface_facts:
        port_id = fact.get("ownerId")
        if port_id in interface_policy or port_id not in ports or ports[port_id]["parentId"] not in routers:
            raise DocumentError("INVALID_OSPFV3_BINDING", "OSPFv3 interface facts must own router Ethernet interfaces")
        data = fact.get("data", {})
        area = _ipv4(data.get("areaId"), "area ID")
        priority, cost = data.get("routerPriority"), data.get("cost")
        hello_interval = data.get("helloIntervalSeconds")
        dead_interval = data.get("deadIntervalSeconds")
        if (data.get("networkType") != "broadcast" or type(priority) is not int
                or not 0 <= priority <= 255 or type(cost) is not int or not 1 <= cost <= 65535
                or type(hello_interval) is not int or not 1 <= hello_interval <= 32767
                or type(dead_interval) is not int or not hello_interval < dead_interval <= 32767):
            raise DocumentError(
                "INVALID_FACT_VALUE",
                "OSPFv3 @1 requires broadcast type, priority 0..255, cost 1..65535, "
                "HelloInterval 1..32767 seconds, and a larger DeadInterval up to 32767 seconds",
            )
        node_id = ports[port_id]["parentId"]
        binding = ports[port_id]["properties"]["binding"]
        resolve_port(ROUTER, binding["gate"], "network.ethernet", inventory)
        interface_policy[port_id] = {
            "router": node_id, "name": "eth" + str(binding["index"]),
            "area": area, "priority": priority, "cost": cost,
            "helloIntervalSeconds": hello_interval,
            "deadIntervalSeconds": dead_interval,
        }
    expected_router_ports = {port_id for port_id, port in ports.items()
                             if port["parentId"] in routers}
    if set(interface_policy) != expected_router_ports:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "every active OSPFv3 router interface needs an explicit process instance")
    for router in routers:
        names = [entry["name"] for port_id, entry in interface_policy.items()
                 if ports[port_id]["parentId"] == router]
        if len(names) != len(set(names)):
            raise DocumentError("DUPLICATE_OSPFV3_INTERFACE", "OSPFv3 router interfaces must map to unique eth names")

    route_facts = [fact for fact in document.get("facts", []) if _key(fact) == IPV6_ROUTE + "@1"]
    if any(fact.get("ownerId") in routers for fact in route_facts):
        raise DocumentError("UNSUPPORTED_OSPFV3_COMPOSITION", "OSPFv3 @1 routers cannot mix dynamic routes with static routes")
    hosts = allowed_nodes - routers
    if len(route_facts) != 2 or {fact.get("ownerId") for fact in route_facts} != hosts:
        raise DocumentError("UNSUPPORTED_OSPFV3_PROFILE", "OSPFv3 @1 requires one explicit host default route per endpoint")

    other_routing = [fact for fact in document.get("facts", [])
                     if fact.get("kind", "").startswith("network.routing.")
                     and _key(fact) not in KINDS]
    if other_routing:
        raise DocumentError("UNSUPPORTED_OSPFV3_COMPOSITION", "OSPFv3 @1 is isolated from other dynamic routing facts")
    if any(fact.get("kind", "").startswith("network.ipv4.") for fact in document.get("facts", [])):
        raise DocumentError("UNSUPPORTED_OSPFV3_PROFILE", "OSPFv3 @1 is an IPv6-only profile")
    unsupported_ipv6 = [fact for fact in document.get("facts", [])
                        if fact.get("kind", "").startswith("network.ipv6.")
                        and _key(fact) not in {IPV6_ADDRESS + "@1", IPV6_ROUTE + "@1"}]
    if unsupported_ipv6:
        raise DocumentError("UNSUPPORTED_OSPFV3_COMPOSITION", "OSPFv3 @1 does not combine with RA, SLAAC or other IPv6 profiles")
    supported_fact_kinds = KINDS | {
        IPV6_ADDRESS + "@1", IPV6_ROUTE + "@1", "network.traffic.icmpv6@1",
    }
    unsupported_facts = [fact for fact in document.get("facts", [])
                         if _key(fact) not in supported_fact_kinds]
    if unsupported_facts:
        raise DocumentError("UNSUPPORTED_OSPFV3_COMPOSITION",
                            "OSPFv3 @1 rejects facts outside its declared IPv6 routing profile")

    degree: dict[str, list[str]] = {port_id: [] for port_id in port_ids}
    link_rows = [row for row in document.get("relations", []) if row.get("kind") == "network.physical-link"]
    if len(link_rows) != 3:
        raise DocumentError("UNSUPPORTED_OSPFV3_TOPOLOGY", "OSPFv3 @1 requires two host links and one router link")
    prefixes: set[ipaddress.IPv6Network] = set()
    for link in link_rows:
        left, right = link.get("sourceId"), link.get("targetId")
        if left not in port_ids or right not in port_ids or left == right:
            raise DocumentError("INVALID_OSPFV3_TOPOLOGY", "OSPFv3 link has an invalid endpoint")
        degree[left].append(right)
        degree[right].append(left)
        left_network, right_network = addresses[left][2], addresses[right][2]
        if left_network != right_network or left_network in prefixes:
            raise DocumentError("INVALID_OSPFV3_TOPOLOGY", "each direct Ethernet segment needs its own shared /64")
        prefixes.add(left_network)
    if any(len(neighbors) != 1 for neighbors in degree.values()):
        raise DocumentError("INVALID_OSPFV3_TOPOLOGY", "OSPFv3 @1 requires exactly one direct link per interface")

    router_pairs: list[tuple[str, str, str, str]] = []
    host_pairs: list[tuple[str, str, str, str]] = []
    for port_id, neighbors in degree.items():
        peer = neighbors[0]
        owner, peer_owner = ports[port_id]["parentId"], ports[peer]["parentId"]
        if owner in routers and peer_owner in routers:
            router_pairs.append((owner, port_id, peer_owner, peer))
        elif owner in routers and peer_owner in hosts:
            host_pairs.append((owner, port_id, peer_owner, peer))
    if (len(router_pairs) != 2 or len(host_pairs) != 2
            or {pair[0] for pair in router_pairs} != routers
            or {pair[0] for pair in host_pairs} != routers
            or len({pair[2] for pair in host_pairs}) != 2):
        raise DocumentError("UNSUPPORTED_OSPFV3_TOPOLOGY", "OSPFv3 @1 requires two routers joined directly and one host on each end")
    for left_router, left_port, right_router, right_port in router_pairs:
        left_policy, right_policy = interface_policy[left_port], interface_policy[right_port]
        timer_names = ("helloIntervalSeconds", "deadIntervalSeconds")
        if any(left_policy[name] != right_policy[name] for name in timer_names):
            raise DocumentError(
                "INVALID_OSPFV3_TOPOLOGY",
                "adjacent OSPFv3 interfaces must use matching HelloInterval and DeadInterval values",
            )

    for route in route_facts:
        host = route["ownerId"]
        data = route.get("data", {})
        outgoing = [ref.get("targetId") for ref in route.get("references", [])
                    if ref.get("role") == "outgoing-interface"]
        host_port = next((port["id"] for port in device_ports[host]), None)
        if (data.get("destination") != "::/0" or outgoing != [host_port]):
            raise DocumentError("INVALID_OSPFV3_TOPOLOGY", "host default route must use its single authored interface")
        neighbor = degree[host_port][0]
        router_id = ports[neighbor]["parentId"]
        if (router_id not in routers or data.get("nextHop") != str(addresses[neighbor][1])
                or addresses[host_port][2] != addresses[neighbor][2]):
            raise DocumentError("INVALID_OSPFV3_TOPOLOGY", "host default route must name its directly connected OSPFv3 router")

    rows = []
    for router in sorted(routers):
        instance = instances[router]["data"]
        rows.append({
            "router": router,
            "routerId": str(_ipv4(instance["routerId"], "router ID")),
            "processId": process_ids[router],
            "interfaces": sorted(
                ({"port": port_id, **policy}
                 for port_id, policy in interface_policy.items()
                 if policy["router"] == router),
                key=lambda item: item["name"],
            ),
        })
    return rows


def _settings(rows: list[dict[str, Any]]) -> tuple[EngineSetting, ...]:
    result: list[EngineSetting] = []
    for router in rows:
        routing = ET.Element("OSPFv3")
        process = ET.SubElement(routing, "Process", {
            "id": str(router["processId"]), "af": "IPv6",
        })
        ET.SubElement(process, "RouterID").text = router["routerId"]

        interfaces = ET.Element("Interfaces")
        for item in router["interfaces"]:
            interface = ET.SubElement(interfaces, "Interface", {"name": item["name"]})
            process_config = ET.SubElement(interface, "Process", {"id": str(router["processId"])})
            instance = ET.SubElement(process_config, "Instance", {"AF": "IPv6"})
            ET.SubElement(instance, "InterfaceType").text = "Broadcast"
            ET.SubElement(instance, "Area").text = str(item["area"])
            ET.SubElement(instance, "RouterPriority").text = str(item["priority"])
            ET.SubElement(instance, "InterfaceCost").text = str(item["cost"])
            ET.SubElement(instance, "HelloInterval").text = str(item["helloIntervalSeconds"])
            ET.SubElement(instance, "DeadInterval").text = str(item["deadIntervalSeconds"])

        result.extend((
            EngineSetting("module", ROUTING_CONFIG,
                          {"type": "xml", "value": ET.tostring(routing, encoding="unicode")},
                          module_id=router["router"]),
            EngineSetting("module", INTERFACE_CONFIG,
                          {"type": "xml", "value": ET.tostring(interfaces, encoding="unicode")},
                          module_id=router["router"]),
            EngineSetting("module", CHECKSUM_MODE, "computed", module_id=router["router"]),
        ))
    return tuple(result)


def source_ospfv3_ini_contract(document: Mapping[str, Any], plan: EngineIR,
                               inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    rows = _profile(document, plan, inventory)
    return _settings(rows)


def project_v3_ospfv3_to_ir(document: dict[str, Any], plan: EngineIR,
                            inventory: Mapping[str, Any]) -> EngineIR:
    if not any(_key(fact) in KINDS for fact in document.get("facts", [])):
        return plan
    return replace(plan, settings=plan.settings + _settings(_profile(document, plan, inventory)))
