"""Bounded DHCPv6 information service over native INET UDP/IPv6."""
from dataclasses import replace
import ipaddress

from .domain import DocumentError
from .engine_ir import EngineSetting
from .inet_icmp_traffic_binding import _seconds

BINDING_ID = "inet-4.7.0-dhcpv6-information-v1"
SERVER = "network.service.dhcpv6-information-server"
CLIENT = "network.service.dhcpv6-information-client"
KINDS = frozenset({SERVER + "@1", CLIENT + "@1"})
APP = "sim.observers.SimDhcpv6Information"
PRODUCT_TYPES = frozenset({APP})
HOST = "inet.node.inet.StandardHost"


def _direct_profile(document, plan, inventory, server_kind, client_kind, version=1):
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "DHCPv6 requires INET 4.7.0")
    facts = document["facts"]
    servers = [f for f in facts if f["kind"] == server_kind and f["kindVersion"] == version]
    clients = [f for f in facts if f["kind"] == client_kind and f["kindVersion"] == version]
    if len(servers) != 1 or len(clients) != 1 or len(facts) != 4:
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "DHCPv6 requires one server and one client of the same version")
    server, client = servers[0], clients[0]
    nodes = {n.identity: n for n in plan.nodes}
    elements = {e["id"]: e for e in document["elements"]}
    hosts = {server["ownerId"], client["ownerId"]}
    if (len(hosts) != 2 or set(nodes) != hosts or any(nodes[h].ned_type != HOST for h in hosts)
            or document.get("inetOverrides", {}).get("settings")
            or any(nodes[h].gate_sizes != {"ethg": 1} or nodes[h].parameters for h in hosts)):
        raise DocumentError("UNSUPPORTED_DHCPV6_PROFILE", "requires two plain Ethernet StandardHosts")
    ports = []
    for fact in (server, client):
        refs = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
        if len(refs) != 1 or refs[0] not in elements:
            raise DocumentError("INVALID_FACT_REFERENCE", "DHCPv6 requires one owned interface")
        port = elements[refs[0]]
        props = port["properties"]
        if (port["parentId"] != fact["ownerId"] or port["kind"] != "network.interface"
                or props["adminState"] != "up" or props["mediaKind"] != "network.ethernet"
                or props["binding"] != {"gate": "ethg", "index": 0}):
            raise DocumentError("INVALID_DHCPV6_BINDING", "DHCPv6 requires owned active eth0")
        ports.append(port["id"])
    links = document["relations"]
    if (len(links) != 1 or links[0]["kind"] != "network.physical-link"
            or {links[0]["sourceId"], links[0]["targetId"]} != set(ports)
            or len([e for e in elements.values() if e["kind"] == "network.interface"]) != 2):
        raise DocumentError("INVALID_DHCPV6_TOPOLOGY", "requires one direct Ethernet link")
    return server, client


def _profile(document, plan, inventory):
    server, client = _direct_profile(document, plan, inventory, SERVER, CLIENT)
    dns = ipaddress.IPv6Address(server["data"]["dnsAddress"])
    start = _seconds(client["data"]["startTime"])
    if (dns.is_unspecified or dns.is_multicast or dns.is_link_local or dns.is_loopback
            or dns.ipv4_mapped is not None
            or not 3 <= start < _seconds(document["simulation"]["simTimeLimit"])):
        raise DocumentError("INVALID_DHCPV6_PROFILE", "requires global DNS and a start within the run")
    return server, client


def source_dhcpv6_apps(document):
    apps = {}
    for fact in document["facts"]:
        if fact["kind"] == SERVER:
            values = {"typename": APP, "server": True,
                      "dnsAddress": str(ipaddress.IPv6Address(fact["data"]["dnsAddress"]))}
        elif fact["kind"] == CLIENT:
            values = {"typename": APP, "requestDns": fact["data"]["requestDns"],
                      "startTime": {"type": "duration", "value": fact["data"]["startTime"]}}
        else:
            continue
        apps[fact["ownerId"]] = [values]
    return apps


def project_v3_dhcpv6(document, plan, inventory):
    server, client = _profile(document, plan, inventory)
    settings = []
    for fact, parameters in (
        (server, (("typename", APP), ("server", True),
                  ("dnsAddress", str(ipaddress.IPv6Address(server["data"]["dnsAddress"]))))),
        (client, (("typename", APP), ("requestDns", client["data"]["requestDns"]),
                  ("startTime", {"type": "duration", "value": client["data"]["startTime"]}))),
    ):
        host = fact["ownerId"]
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        for key, value in parameters:
            settings.append(EngineSetting("module", "app[0]." + key, value, module_id=host))
    return replace(plan, settings=plan.settings + tuple(settings))
