"""Explicit OSPFv2 area/router/interface graph facts -> pinned INET 4.7.0 XML.

This adapter configures the real INET Ospfv2 module; it implements no routing
algorithm in Python and does not infer a router ID, an area or a port mode.
"""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .protocol_contracts import RuntimeCompositionGuard

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-ospfv2-typed-config-v1"
ROUTER_TYPE = "inet.node.ospfv2.OspfRouter"
AREA = "network.routing.ospfv2.area@1"
ROUTER = "network.routing.ospfv2.instance@1"
ROUTER_MULTI_AREA = "network.routing.ospfv2.instance@2"
PORT = "network.routing.ospfv2.interface@1"
KINDS = frozenset({AREA, ROUTER, ROUTER_MULTI_AREA, PORT})

# This digest identifies the product-patched INET library on which the exact
# tested OSPF reconnect profile is accepted. Stock INET 4.7.0 remains blocked.
PRODUCT_INET_LIBRARY_SHA256 = "4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0"


def _verified_reconnect_profile(
    document: Mapping[str, Any], link: Mapping[str, Any],
    node_types: Mapping[str, str], elements: Mapping[str, Any],
) -> bool:
    """Match the only OSPF reconnect topology independently tested natively."""
    ports = (link["sourceId"], link["targetId"])
    if any(node_types.get(elements[port].get("parentId")) != ROUTER_TYPE
           or elements[port]["properties"].get("mediaKind") != "network.ethernet"
           for port in ports):
        return False
    interfaces = [fact for fact in document["facts"]
                  if fact["kind"] == "network.routing.ospfv2.interface"
                  and fact.get("ownerId") in ports]
    return (len(interfaces) == len(ports)
            and {interface["ownerId"] for interface in interfaces} == set(ports)
            and all(interface["kindVersion"] == 1
                    and interface["data"].get("networkType") == "point-to-point"
                    and interface["data"].get("areaId") == "0.0.0.0"
                    for interface in interfaces))


COMPOSITION_GUARDS = (
    RuntimeCompositionGuard(
        identity="inet-4.7.0-ospfv2-physical-reconnect-v1",
        inet_version=INET_VERSION,
        event_kind="network.fault.link-up@1",
        endpoint_ned_types=frozenset({ROUTER_TYPE}),
        reason=(
            "INET 4.7.0 Ospfv2::receiveSignal does not restart an "
            "INTERFACE_DOWN interface when F_CARRIER returns; real "
            "39s/41s product acceptance runs observed persistent missing routes"
        ),
        permitted_library_sha256=PRODUCT_INET_LIBRARY_SHA256,
        permitted_profile=_verified_reconnect_profile,
    ),
)


def _key(fact: dict[str, Any]) -> str:
    return fact["kind"] + "@" + str(fact["kindVersion"])


def source_ospfv2_ini_contract(
    document: Mapping[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> tuple[EngineSetting, ...]:
    """Independently project every original OSPF area/router/interface fact.

    This frozen contract predates all renderer calls and is checked against
    the complete emitted INET OSPFASConfig XML, not just its existence.
    It performs no OSPF state machine, packet routing, or topology inference.
    """
    facts = [fact for fact in document["facts"] if _key(fact) in KINDS]
    if not facts:
        return ()
    elements = {entry["id"]: entry for entry in document["elements"]}
    node_paths = plan.resolved_ned_names()[2]
    area_facts: dict[str, dict[str, Any]] = {}
    router_facts: dict[str, dict[str, Any]] = {}
    interfaces: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for fact in facts:
        kind = _key(fact)
        if kind == AREA:
            area_id = str(ipaddress.IPv4Address(fact["data"]["areaId"]))
            if area_id in area_facts:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "source OSPF area is duplicated")
            area_facts[area_id] = fact
        elif kind in {ROUTER, ROUTER_MULTI_AREA}:
            owner = fact["ownerId"]
            if owner in router_facts:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "source OSPF router is duplicated")
            router_facts[owner] = fact
        elif kind == PORT:
            port = elements[fact["ownerId"]]
            parent = port["parentId"]
            binding = port["properties"]["binding"]
            if binding["gate"] != "ethg":
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "source OSPF interface requires ethg")
            interfaces.setdefault(parent, []).append(
                ("eth" + str(binding["index"]), fact["data"])
            )
    root = ET.Element("OSPFASConfig")
    for area_id in sorted(area_facts):
        area = ET.SubElement(root, "Area", {"id": area_id})
        for network in sorted(
                (ipaddress.IPv4Network(value, strict=True)
                 for value in area_facts[area_id]["data"]["ranges"]),
                key=lambda value: str(value)):
            ET.SubElement(area, "AddressRange", {
                "address": str(network.network_address),
                "mask": str(network.netmask),
            })
    for owner in sorted(router_facts):
        fact = router_facts[owner]
        attrs = {
            "name": node_paths[owner],
            "RFC1583Compatible": "true"
            if fact["data"]["rfc1583Compatible"] else "false",
        }
        router = ET.SubElement(root, "Router", attrs)
        for if_name, data in sorted(interfaces.get(owner, []), key=lambda x: x[0]):
            mode = data["networkType"]
            if mode not in {"broadcast", "point-to-point"}:
                raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                    "unregistered OSPF interface mode")
            port_attrs = {
                "ifName": if_name,
                "areaID": str(ipaddress.IPv4Address(data["areaId"])),
                "interfaceOutputCost": str(data["cost"]),
            }
            if mode == "broadcast":
                port_attrs["routerPriority"] = str(data["priority"])
            ET.SubElement(router, "BroadcastInterface"
                          if mode == "broadcast" else "PointToPointInterface",
                          port_attrs)
    return (EngineSetting(
        "pattern", "ospf.ospfConfig",
        {"type": "xml", "value": ET.tostring(
            root, encoding="unicode", short_empty_elements=True)},
        pattern="**",
    ),)


def project_v3_ospfv2_to_ir(document: dict[str, Any], plan: EngineIR,
                           inventory: Mapping[str, Any]) -> EngineIR:
    relevant = [f for f in document["facts"] if _key(f) in KINDS]
    if not relevant:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "OSPFv2 adapter needs INET 4.7.0")
    for setting in plan.settings:
        if setting.path.casefold() == "ospf.ospfconfig":
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "typed OSPF owns the OSPFASConfig XML parameter")
    elements = {e["id"]: e for e in document["elements"]}
    nodes = {n.identity: n for n in plan.nodes}
    # INET OSPFASConfig <Router name=...> is a *node path*, not a
    # leaf module name. Reuse precisely the same scoped paths as the NED
    # compiler and IPv4 adapter. Two routers in distinct generated pods
    # may legitimately share one local NED name.
    module_paths = plan.resolved_ned_names()[2]
    areas: dict[str, list[str]] = {}
    routers: dict[str, dict[str, Any]] = {}
    ports: dict[str, list[dict[str, Any]]] = {}
    for fact in relevant:
        kind = _key(fact)
        if kind == AREA:
            area_id = str(ipaddress.IPv4Address(fact["data"]["areaId"]))
            if area_id in areas:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "OSPF area is declared twice")
            ranges = fact["data"]["ranges"]
            if not isinstance(ranges, list) or not ranges:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPF area requires explicit advertised ranges")
            try:
                networks = [str(ipaddress.IPv4Network(value, strict=True)) for value in ranges]
            except (TypeError, ValueError) as error:
                raise DocumentError("INVALID_FACT_VALUE", "OSPF range must be a strict IPv4 network") from error
            if len(set(networks)) != len(networks):
                raise DocumentError("DUPLICATE_FACT", "OSPF area range is duplicated")
            areas[area_id] = sorted(networks)
        elif kind in {ROUTER, ROUTER_MULTI_AREA}:
            identity = fact["ownerId"]
            if identity in routers:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "OSPF router instance is duplicated")
            if identity not in nodes or nodes[identity].ned_type != ROUTER_TYPE:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPFv2 instance needs inet OspfRouter")
            routers[identity] = fact
        elif kind == PORT:
            port = elements[fact["ownerId"]]
            parent = port.get("parentId")
            if parent not in nodes or nodes[parent].ned_type != ROUTER_TYPE:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPF port must belong to inet OspfRouter")
            if port["properties"].get("mediaKind") != "network.ethernet":
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPF port requires explicit Ethernet media")
            binding = port["properties"].get("binding")
            if not binding or binding.get("gate") != "ethg":
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPF port needs mapped ethg[index]")
            ports.setdefault(parent, []).append({"interfaceId":port["id"],
                                                  "portName":"eth"+str(binding["index"]),
                                                  **fact["data"]})
    if not routers or not areas:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPF needs both router instances and explicit areas")
    for node in plan.nodes:
        if node.ned_type == ROUTER_TYPE and node.identity not in routers:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "unbound OspfRouter would use implicit routing defaults")
    root = ET.Element("OSPFASConfig")
    for area_id in sorted(areas):
        area_el = ET.SubElement(root, "Area", {"id": area_id})
        for network in areas[area_id]:
            prefix = ipaddress.IPv4Network(network)
            ET.SubElement(area_el, "AddressRange", {
                "address": str(prefix.network_address), "mask": str(prefix.netmask),
            })
    for identity in sorted(routers):
        router_fact = routers[identity]
        instance = router_fact["data"]
        multi_area = _key(router_fact) == ROUTER_MULTI_AREA
        # The @1 contract binds every port to one declared area. The @2
        # contract has no router-wide area: every interface owns its area
        # explicitly, including on an area-border router (ABR).
        area_id = None if multi_area else str(ipaddress.IPv4Address(instance["areaId"]))
        if area_id is not None and area_id not in areas:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "router area has no matching OSPF area fact")
        node = nodes[identity]
        expected = set(range(node.gate_sizes.get("ethg", 0)))
        observed = {int(port["portName"][3:]) for port in ports.get(identity, [])}
        if observed != expected or len(ports.get(identity, [])) != len(expected):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "OSPF router requires exact explicit interface configuration")
        attrs = {"name": module_paths[identity],
                 "RFC1583Compatible": "true" if instance["rfc1583Compatible"] else "false"}
        router_el = ET.SubElement(root, "Router", attrs)
        attached_areas: set[str] = set()
        for port in sorted(ports[identity], key=lambda item:item["portName"]):
            port_area = str(ipaddress.IPv4Address(port["areaId"]))
            if port_area not in areas:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPF port area has no declared area fact")
            if not multi_area and port_area != area_id:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "OSPF @1 port area disagrees with router instance")
            attached_areas.add(port_area)
            kind = port["networkType"]
            if kind not in {"broadcast", "point-to-point"}:
                raise DocumentError("NOT_SEMANTICALLY_BOUND", "unsupported OSPF interface mode")
            cost = port["cost"]
            if type(cost) is not int or not (1 <= cost <= 65535):
                raise DocumentError("INVALID_FACT_VALUE", "OSPF interface cost out of range")
            attributes = {"ifName": port["portName"], "areaID": port_area,
                          "interfaceOutputCost": str(cost)}
            if kind == "broadcast":
                priority = port.get("priority")
                if type(priority) is not int or not (0 <= priority <= 255):
                    raise DocumentError("INVALID_FACT_VALUE", "broadcast port requires explicit priority")
                attributes["routerPriority"] = str(priority)
            elif "priority" in port:
                raise DocumentError("INVALID_FACT_VALUE", "point-to-point port cannot declare DR priority")
            ET.SubElement(router_el, "BroadcastInterface" if kind=="broadcast" else "PointToPointInterface",
                          attributes)
        if multi_area and len(attached_areas) > 1 and "0.0.0.0" not in attached_areas:
            # Backbone-less multi-area configurations require explicit virtual
            # link semantics, which this binding intentionally does not invent.
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "multi-area router requires an explicit backbone attachment")
    xml = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    return replace(plan, settings=plan.settings+(
        EngineSetting("pattern", "ospf.ospfConfig", {"type":"xml","value":xml}, pattern="**"),
    ))
