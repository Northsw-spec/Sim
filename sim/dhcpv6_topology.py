"""Shared, protocol-family topology gate for bounded DHCPv6 adapters."""
from __future__ import annotations

from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR

INET_VERSION = "4.7.0"
HOST_NED_TYPE = "inet.node.inet.StandardHost"


def direct_dhcpv6_profile(
    document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    server_kind: str, client_kind: str, version: int = 1,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate the common two-host, one-link DHCPv6 source envelope.

    DHCPv6 Information and IA_NA are independent registered adapters. They
    share only this explicit topology contract and do not import each other's
    packet or application semantics.
    """
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "DHCPv6 requires pinned INET 4.7.0")
    facts = document["facts"]
    servers = [f for f in facts if f["kind"] == server_kind and f["kindVersion"] == version]
    clients = [f for f in facts if f["kind"] == client_kind and f["kindVersion"] == version]
    if len(servers) != 1 or len(clients) != 1 or len(facts) != 4:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "DHCPv6 requires one server and one client of the same version")
    server, client = servers[0], clients[0]
    nodes = {node.identity: node for node in plan.nodes}
    elements = {element["id"]: element for element in document["elements"]}
    hosts = {server["ownerId"], client["ownerId"]}
    if (len(hosts) != 2 or set(nodes) != hosts or
            any(nodes[host].ned_type != HOST_NED_TYPE for host in hosts) or
            document.get("inetOverrides", {}).get("settings") or
            any(nodes[host].gate_sizes != {"ethg": 1} or nodes[host].parameters
                for host in hosts) or len(elements) != 4 or
            sum(element["kind"] == "network.device" for element in elements.values()) != 2 or
            sum(element["kind"] == "network.interface" for element in elements.values()) != 2):
        raise DocumentError("UNSUPPORTED_DHCPV6_PROFILE", "requires two plain Ethernet StandardHosts and their two interfaces")
    ports = []
    for fact in (server, client):
        refs = [row["targetId"] for row in fact["references"] if row["role"] == "interface"]
        if len(refs) != 1 or refs[0] not in elements:
            raise DocumentError("INVALID_FACT_REFERENCE", "DHCPv6 requires one owned interface")
        port = elements[refs[0]]
        props = port["properties"]
        if (port.get("parentId") != fact["ownerId"] or port["kind"] != "network.interface" or
                props != {"mediaKind": "network.ethernet", "adminState": "up",
                          "binding": {"gate": "ethg", "index": 0}}):
            raise DocumentError("INVALID_DHCPV6_BINDING", "DHCPv6 requires owned active eth0")
        ports.append(port["id"])
    links = document["relations"]
    if (len(links) != 1 or links[0]["kind"] != "network.physical-link" or
            {links[0]["sourceId"], links[0]["targetId"]} != set(ports)):
        raise DocumentError("INVALID_DHCPV6_TOPOLOGY", "requires one direct Ethernet link")
    return server, client
