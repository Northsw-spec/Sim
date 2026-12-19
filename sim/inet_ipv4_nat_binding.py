"""Bounded static UDP address translation for pinned INET 4.7.0."""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .inet_ipv4_binding import INET_VERSION
from .physical_bindings import resolve_port

ROUTER = "inet.node.inet.Router"
HOST = "inet.node.inet.StandardHost"
NAT_TABLE = "inet.networklayer.ipv4.Ipv4NatTable"
BINDING_ID = "inet-4.7.0-ipv4-static-udp-address-map-v1"
KIND = "network.nat.ipv4.static-map@1"
IPV4_ADDRESS = "network.ipv4.address@1"
SETTING_PATH = "ipv4.natTable.config"


def _key(fact: Mapping[str, Any]) -> str:
    return str(fact.get("kind")) + "@" + str(fact.get("kindVersion"))


def _address(value: Any, label: str) -> ipaddress.IPv4Address:
    try:
        result = ipaddress.IPv4Address(value)
    except (TypeError, ValueError) as error:
        raise DocumentError("INVALID_FACT_VALUE", "IPv4 static NAT " + label + " must be an IPv4 address") from error
    if str(result) != value:
        raise DocumentError("INVALID_FACT_VALUE", "IPv4 static NAT " + label + " must use canonical dotted notation")
    if result.is_multicast or result.is_loopback or result.is_reserved or result.packed[0] == 0:
        raise DocumentError("INVALID_FACT_VALUE", "IPv4 static NAT requires a unicast interface address")
    return result


def _profile(document: Mapping[str, Any], plan: EngineIR,
             inventory: Mapping[str, Any]) -> list[dict[str, Any]]:
    facts = [fact for fact in document.get("facts", []) if _key(fact) == KIND]
    if not facts:
        return []
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "IPv4 static NAT requires exactly INET 4.7.0")
    declarations = {
        row.get("type"): row for row in inventory.get("declarations", [])
        if isinstance(row, Mapping)
    }
    nat_decl = declarations.get(NAT_TABLE)
    if (not isinstance(nat_decl, Mapping)
            or nat_decl.get("source") != "src/inet/networklayer/ipv4/Ipv4NatTable.ned"):
        raise DocumentError("MISSING_BINDING", "pinned INET inventory does not expose the reviewed IPv4 NAT table")
    if len(facts) != 1:
        raise DocumentError("UNSUPPORTED_NAT_PROFILE", "IPv4 static NAT @1 supports one address map per document")

    nodes = {node.identity: node for node in plan.nodes}
    fact = facts[0]
    router_id = fact.get("ownerId")
    router = nodes.get(router_id)
    if router is None or router.ned_type != ROUTER:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv4 static NAT @1 must be owned by an INET Router")
    data = fact.get("data", {})
    if data != {"protocol": "udp"}:
        raise DocumentError("UNSUPPORTED_NAT_PROFILE", "IPv4 static NAT @1 supports UDP address translation only")
    roles: dict[str, list[str]] = {}
    for reference in fact.get("references", []):
        roles.setdefault(reference.get("role"), []).append(reference.get("targetId"))
    if (set(roles) != {"inside-host", "inside-interface", "outside-interface"}
            or any(len(values) != 1 or not isinstance(values[0], str) for values in roles.values())):
        raise DocumentError("INVALID_FACT_REFERENCE", "IPv4 static NAT needs one inside host and two router interfaces")
    inside_host_id = roles["inside-host"][0]
    inside_port_id = roles["inside-interface"][0]
    outside_port_id = roles["outside-interface"][0]
    inside_host = nodes.get(inside_host_id)
    if inside_host is None or inside_host.ned_type != HOST:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv4 static NAT @1 requires a StandardHost inside endpoint")

    ports = {
        element["id"]: element for element in document.get("elements", [])
        if element.get("kind") == "network.interface"
    }
    inside_port, outside_port = ports.get(inside_port_id), ports.get(outside_port_id)
    if (inside_port is None or outside_port is None
            or inside_port.get("parentId") != router_id
            or outside_port.get("parentId") != router_id
            or inside_port_id == outside_port_id):
        raise DocumentError("INVALID_FACT_REFERENCE", "IPv4 static NAT interfaces must be distinct ports owned by its Router")
    host_ports = [port for port in ports.values() if port.get("parentId") == inside_host_id]
    if len(host_ports) != 1:
        raise DocumentError("UNSUPPORTED_NAT_PROFILE", "IPv4 static NAT @1 requires one explicitly bound inside-host interface")
    host_port = host_ports[0]

    for port, node_type in ((inside_port, ROUTER), (outside_port, ROUTER), (host_port, HOST)):
        properties = port.get("properties", {})
        binding = properties.get("binding", {})
        if (properties.get("adminState") != "up"
                or properties.get("mediaKind") != "network.ethernet"
                or binding.get("gate") != "ethg"
                or type(binding.get("index")) is not int or binding["index"] < 0):
            raise DocumentError("UNSUPPORTED_NAT_PROFILE", "IPv4 static NAT @1 requires enabled bound Ethernet interfaces")
        resolve_port(node_type, binding["gate"], "network.ethernet", inventory)

    direct_links = [
        relation for relation in document.get("relations", [])
        if relation.get("kind") == "network.physical-link"
        and {relation.get("sourceId"), relation.get("targetId")} == {inside_port_id, host_port["id"]}
    ]
    if len(direct_links) != 1:
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "IPv4 static NAT @1 requires one direct inside Ethernet link")
    direct_ir_links = [
        connection for connection in plan.connections
        if connection.identity == direct_links[0]["id"]
    ]
    def endpoint_key(port: Mapping[str, Any]) -> tuple[str, str, int | None]:
        binding = port["properties"]["binding"]
        return port["parentId"], binding["gate"], binding["index"]

    inside_endpoints = {endpoint_key(inside_port), endpoint_key(host_port)}
    if (len(direct_ir_links) != 1
            or direct_ir_links[0].direction != "bidirectional"
            or {
                (direct_ir_links[0].source.node_id,
                 direct_ir_links[0].source.gate,
                 direct_ir_links[0].source.index),
                (direct_ir_links[0].target.node_id,
                 direct_ir_links[0].target.gate,
                 direct_ir_links[0].target.index),
            } != inside_endpoints):
        raise DocumentError(
            "UNSUPPORTED_NAT_TOPOLOGY",
            "IPv4 static NAT source link does not match the compiled inside gate endpoints",
        )

    # A configured outside address alone does not establish an egress link.
    outside_links = [link for link in document.get("relations", [])
                     if link.get("kind") == "network.physical-link"
                     and outside_port_id in (link["sourceId"], link["targetId"])]
    if len(outside_links) != 1 or endpoint_key(inside_port) == endpoint_key(outside_port):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "NAT requires a distinct connected outside gate")
    link = outside_links[0]
    peer_id = link["targetId"] if link["sourceId"] == outside_port_id else link["sourceId"]
    peer = ports.get(peer_id, {})
    props = peer.get("properties", {})
    binding = props.get("binding", {})
    if (peer.get("parentId") not in nodes or peer["parentId"] in (router_id, inside_host_id)
            or props.get("adminState") != "up" or props.get("mediaKind") != "network.ethernet"
            or binding.get("gate") != "ethg" or type(binding.get("index")) is not int
            or binding["index"] < 0):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "NAT requires an enabled external Ethernet peer")
    compiled = [connection for connection in plan.connections if connection.identity == link["id"]]
    if (len(compiled) != 1 or compiled[0].direction != "bidirectional"
            or {(end.node_id, end.gate, end.index) for end in (compiled[0].source, compiled[0].target)}
            != {endpoint_key(outside_port), endpoint_key(peer)}):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "NAT outside link differs from compiled gates")

    addresses: dict[str, list[dict[str, Any]]] = {}
    for address_fact in document.get("facts", []):
        if _key(address_fact) == IPV4_ADDRESS:
            addresses.setdefault(address_fact.get("ownerId"), []).append(address_fact)

    def endpoint_address(port_id: str, label: str) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Network]:
        rows = addresses.get(port_id, [])
        if len(rows) != 1:
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "IPv4 static NAT requires one IPv4 address on " + label)
        item = rows[0]["data"]
        address = _address(item.get("address"), label)
        prefix = item.get("prefixLength")
        if type(prefix) is not int or not 1 <= prefix <= 30:
            raise DocumentError("INVALID_FACT_VALUE", "IPv4 static NAT requires host-capable explicit subnets")
        network = ipaddress.IPv4Network((str(address), prefix), strict=False)
        if address in (network.network_address, network.broadcast_address):
            raise DocumentError("INVALID_FACT_VALUE", "IPv4 static NAT interface address must be a usable host address")
        return address, network

    inside_address, inside_network = endpoint_address(host_port["id"], "inside host interface")
    router_inside_address, router_inside_network = endpoint_address(inside_port_id, "inside Router interface")
    outside_address, outside_network = endpoint_address(outside_port_id, "outside Router interface")
    if (inside_address == router_inside_address
            or inside_network != router_inside_network
            or inside_network.overlaps(outside_network)):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "IPv4 static NAT needs equal inside subnets and a nonoverlapping outside subnet")

    def conflicts(path: str) -> bool:
        folded = "." + path.casefold()
        return folded.endswith((".nattable.config", ".nattable.typename", ".ipv4.typename"))

    if (any(conflicts(name) for name in router.parameters)
            or any(conflicts(setting.path)
                   and (setting.scope != "module" or setting.module_id == router_id)
                   for setting in plan.settings)):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "typed IPv4 static NAT owns Router NAT-table configuration")

    return [{
        "router": router_id,
        "insideHost": inside_host_id,
        "insidePort": inside_port_id,
        "outsidePort": outside_port_id,
        "insideAddress": str(inside_address),
        "outsideAddress": str(outside_address),
    }]


def _settings(rows: list[dict[str, Any]]) -> tuple[EngineSetting, ...]:
    result: list[EngineSetting] = []
    for row in rows:
        config = ET.Element("config")
        # INET 4.7.0 passes packetFilter directly to PacketFilter::setExpression.
        # Address values come only from explicit v3 facts.
        ET.SubElement(config, "entry", {
            "type": "prerouting",
            "packetFilter": "has(udp) && ipv4.destAddress.str() == '" + row["outsideAddress"] + "'",
            "destAddress": row["insideAddress"],
        })
        ET.SubElement(config, "entry", {
            "type": "postrouting",
            "packetFilter": "has(udp) && ipv4.srcAddress.str() == '" + row["insideAddress"] + "'",
            "srcAddress": row["outsideAddress"],
        })
        result.append(EngineSetting(
            "module", SETTING_PATH,
            {"type": "xml", "value": ET.tostring(config, encoding="unicode")},
            module_id=row["router"],
        ))
    return tuple(result)


def source_ipv4_nat_ini_contract(
    document: Mapping[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> tuple[EngineSetting, ...]:
    """Independently derive the expected NAT XML directly from typed source.

    Keep this oracle separate from the renderer. It resolves the owned fact,
    endpoint interfaces and explicit addresses without calling ``_profile``
    or ``_settings`` so a renderer mutation cannot validate itself.
    """
    facts = [fact for fact in document.get("facts", []) if _key(fact) == KIND]
    if not facts:
        return ()
    if len(facts) != 1 or facts[0].get("data") != {"protocol": "udp"}:
        raise DocumentError("UNSUPPORTED_NAT_PROFILE", "source NAT oracle requires one UDP static-map fact")
    fact = facts[0]
    router_id = fact.get("ownerId")
    router = next((node for node in plan.nodes if node.identity == router_id), None)
    if router is None or router.ned_type != ROUTER:
        raise DocumentError("INVALID_BINDING_SOURCE_CONTRACT", "source NAT oracle owner is not a Router")
    references = fact.get("references", [])
    roles = {reference.get("role"): reference.get("targetId") for reference in references}
    if (len(references) != 3 or roles.keys() !=
            {"inside-host", "inside-interface", "outside-interface"}
            or any(not isinstance(value, str) for value in roles.values())):
        raise DocumentError("INVALID_BINDING_SOURCE_CONTRACT", "source NAT oracle references are ambiguous")

    elements = {item.get("id"): item for item in document.get("elements", [])}
    inside_host_id = roles["inside-host"]
    inside_port_id = roles["inside-interface"]
    outside_port_id = roles["outside-interface"]
    inside_port = elements.get(inside_port_id)
    outside_port = elements.get(outside_port_id)
    if (inside_port is None or outside_port is None or inside_port_id == outside_port_id
            or inside_port.get("kind") != "network.interface"
            or outside_port.get("kind") != "network.interface"
            or inside_port.get("parentId") != router_id
            or outside_port.get("parentId") != router_id):
        raise DocumentError("INVALID_BINDING_SOURCE_CONTRACT", "source NAT oracle interfaces are not Router-owned")
    host = elements.get(inside_host_id)
    if host is None or host.get("kind") != "network.device":
        raise DocumentError("INVALID_BINDING_SOURCE_CONTRACT", "source NAT oracle inside host is absent")
    inside_host = next((node for node in plan.nodes if node.identity == inside_host_id), None)
    if inside_host is None or inside_host.ned_type != HOST:
        raise DocumentError("INVALID_BINDING_SOURCE_CONTRACT", "source NAT oracle endpoint is not a StandardHost")
    host_ports = [item for item in elements.values()
                  if item.get("kind") == "network.interface"
                  and item.get("parentId") == inside_host_id]
    if len(host_ports) != 1:
        raise DocumentError("INVALID_BINDING_SOURCE_CONTRACT", "source NAT oracle host must have one interface")
    links = [relation for relation in document.get("relations", [])
             if relation.get("kind") == "network.physical-link"
             and {relation.get("sourceId"), relation.get("targetId")}
             == {inside_port_id, host_ports[0]["id"]}]
    if len(links) != 1:
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "source NAT oracle inside link is not direct")

    def gate_endpoint(port: Mapping[str, Any]) -> tuple[str, str, int | None]:
        binding = port.get("properties", {}).get("binding", {})
        return port["parentId"], binding.get("gate"), binding.get("index")

    expected_endpoints = {gate_endpoint(inside_port), gate_endpoint(host_ports[0])}
    compiled_links = [connection for connection in plan.connections
                      if connection.identity == links[0].get("id")]
    if (len(compiled_links) != 1
            or compiled_links[0].direction != "bidirectional"
            or {
                (compiled_links[0].source.node_id, compiled_links[0].source.gate,
                 compiled_links[0].source.index),
                (compiled_links[0].target.node_id, compiled_links[0].target.gate,
                 compiled_links[0].target.index),
            } != expected_endpoints):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "source NAT oracle link differs from EngineIR")

    external = [rel for rel in document["relations"] if rel["kind"] == "network.physical-link"
                and outside_port_id in (rel["sourceId"], rel["targetId"])]
    if len(external) != 1 or gate_endpoint(outside_port) == gate_endpoint(inside_port):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "source NAT oracle needs a distinct external link")
    cable = external[0]
    endpoints = [elements[cable[key]] for key in ("sourceId", "targetId")]
    matches = [c for c in plan.connections if c.identity == cable["id"]]
    if (len(matches) != 1 or matches[0].direction != "bidirectional"
            or {gate_endpoint(p) for p in endpoints}
            != {(e.node_id, e.gate, e.index) for e in (matches[0].source, matches[0].target)}):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "source NAT oracle external link differs from EngineIR")

    def address_for(port_id: str) -> tuple[str, ipaddress.IPv4Network]:
        matches = [item for item in document.get("facts", [])
                   if _key(item) == IPV4_ADDRESS and item.get("ownerId") == port_id]
        if len(matches) != 1:
            raise DocumentError("INVALID_BINDING_SOURCE_CONTRACT", "source NAT oracle needs one explicit IPv4 address")
        data = matches[0].get("data", {})
        address = _address(data.get("address"), "source-oracle interface")
        prefix = data.get("prefixLength")
        if type(prefix) is not int or not 1 <= prefix <= 30:
            raise DocumentError("INVALID_FACT_VALUE", "source NAT oracle subnet is invalid")
        network = ipaddress.IPv4Network((str(address), prefix), strict=False)
        if address in (network.network_address, network.broadcast_address):
            raise DocumentError("INVALID_FACT_VALUE", "source NAT oracle address is not a usable host")
        return str(address), network

    inside_address, inside_network = address_for(host_ports[0]["id"])
    router_inside_address, router_inside_network = address_for(inside_port_id)
    outside_address, outside_network = address_for(outside_port_id)
    if (inside_address == router_inside_address
            or inside_network != router_inside_network
            or inside_network.overlaps(outside_network)):
        raise DocumentError("UNSUPPORTED_NAT_TOPOLOGY", "source NAT oracle interface subnets contradict the profile")
    config = ET.Element("config")
    ET.SubElement(config, "entry", {
        "type": "prerouting",
        "packetFilter": "has(udp) && ipv4.destAddress.str() == '" + outside_address + "'",
        "destAddress": inside_address,
    })
    ET.SubElement(config, "entry", {
        "type": "postrouting",
        "packetFilter": "has(udp) && ipv4.srcAddress.str() == '" + inside_address + "'",
        "srcAddress": outside_address,
    })
    return (EngineSetting(
        "module", SETTING_PATH,
        {"type": "xml", "value": ET.tostring(config, encoding="unicode")},
        module_id=router_id,
    ),)


def project_v3_ipv4_nat_to_ir(
    document: dict[str, Any], plan: EngineIR,
    inventory: Mapping[str, Any],
) -> EngineIR:
    if not any(_key(fact) == KIND for fact in document.get("facts", [])):
        return plan
    return replace(plan, settings=plan.settings + _settings(_profile(document, plan, inventory)))
