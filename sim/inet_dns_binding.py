"""Versioned, bounded DNS-over-UDP IPv4 A-query product adapter."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .duration_values import duration_seconds

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-dns-a-udp-v1"
SERVER = "network.service.dns-server"
CLIENT = "network.traffic.dns-query"
KINDS = frozenset({SERVER + "@2", CLIENT + "@1"})
APP = "sim.observers.SimDns"
HOST = "inet.node.inet.StandardHost"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
PRODUCT_TYPES = frozenset({APP})


def _name(value: Any) -> str:
    if type(value) is not str or len(value) > 253 or value.endswith("."):
        raise DocumentError("INVALID_DNS_PROFILE", "DNS names must be explicit ASCII hostnames without a trailing dot")
    labels = value.split(".")
    if not labels or any(not _LABEL.fullmatch(label) for label in labels):
        raise DocumentError("INVALID_DNS_PROFILE", "DNS profile accepts lowercase ASCII hostname labels only")
    if sum(len(label) + 1 for label in labels) + 1 > 255:
        raise DocumentError("INVALID_DNS_PROFILE", "DNS wire name exceeds 255 octets")
    return value


def _profile(document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any]):
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "typed DNS requires pinned INET 4.7.0")
    facts = document["facts"]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 2)]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    addresses = [f for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)]
    if len(servers) != 1 or len(clients) != 1 or len(addresses) != 2 or len(facts) != 4:
        raise DocumentError("UNSUPPORTED_DNS_PROFILE", "DNS A/UDP @1 requires one server, one client and two explicit IPv4 addresses")
    server, client = servers[0], clients[0]
    elements = {item["id"]: item for item in document["elements"]}
    devices = [item for item in elements.values() if item["kind"] == "network.device"]
    device_ids = {item["id"] for item in devices}
    owners = {server["ownerId"], client["ownerId"]}
    configurators = [item for item in devices
                     if item["properties"]["binding"]["nedType"] == CONFIGURATOR]
    if (len(owners) != 2 or len(configurators) != 1 or len(device_ids) != 3
            or device_ids != owners | {configurators[0]["id"]} or len(elements) != 5
            or sum(item["kind"] == "network.interface" for item in elements.values()) != 2
            or any(item["properties"]["binding"]["nedType"] != HOST
                   for item in devices if item["id"] in owners)
            or configurators[0]["properties"]["binding"].get("gateSizes") != {}
            or configurators[0]["properties"]["binding"].get("parameters")
            or document.get("inetOverrides", {}).get("settings")
            or any(item["properties"]["binding"].get("parameters")
                   or item["properties"]["binding"].get("gateSizes") != {"ethg": 1}
                   for item in devices if item["id"] in owners)):
        raise DocumentError("UNSUPPORTED_DNS_PROFILE", "requires two plain one-interface INET StandardHosts")
    nodes = {item.identity: item for item in plan.nodes}
    if set(nodes) != device_ids:
        raise DocumentError("UNSUPPORTED_DNS_PROFILE", "DNS profile contains an undeclared native node")
    for owner in owners:
        if owner not in nodes or nodes[owner].ned_type != HOST or nodes[owner].parameters:
            raise DocumentError("UNSUPPORTED_DNS_PROFILE", "DNS hosts must have no unowned native parameters")
    config_id, = (item["id"] for item in configurators)
    if (nodes[config_id].ned_type != CONFIGURATOR or nodes[config_id].parameters
            or nodes[config_id].gate_sizes):
        raise DocumentError("UNSUPPORTED_DNS_PROFILE", "IPv4 configuration node must be explicit and unparameterized")
    ports = {}
    for fact in (server, client):
        refs = [row["targetId"] for row in fact["references"] if row["role"] == "interface"]
        if len(refs) != 1 or refs[0] not in elements:
            raise DocumentError("INVALID_FACT_REFERENCE", "each DNS application requires one explicit owned interface")
        port = elements[refs[0]]
        if (port["kind"] != "network.interface" or port.get("parentId") != fact["ownerId"]
                or port["properties"] != {"mediaKind": "network.ethernet", "adminState": "up",
                                          "binding": {"gate": "ethg", "index": 0}}):
            raise DocumentError("INVALID_DNS_BINDING", "DNS applications require the owned active eth0 interface")
        ports[fact["ownerId"]] = refs[0]
    links = document["relations"]
    if (len(links) != 1 or links[0]["kind"] != "network.physical-link"
            or {links[0]["sourceId"], links[0]["targetId"]} != set(ports.values())
            or any(item["kind"] not in {"network.device", "network.interface"}
                   for item in elements.values())):
        raise DocumentError("INVALID_DNS_TOPOLOGY", "DNS A/UDP @1 requires one direct Ethernet link")
    by_port = {fact["ownerId"]: fact["data"] for fact in addresses}
    if set(by_port) != set(ports.values()) or any(data["prefixLength"] != 24 for data in by_port.values()):
        raise DocumentError("INVALID_DNS_TOPOLOGY", "both DNS hosts require explicit /24 interface addresses")
    server_ip = ipaddress.IPv4Address(by_port[ports[server["ownerId"]]]["address"])
    client_ip = ipaddress.IPv4Address(by_port[ports[client["ownerId"]]]["address"])
    if server_ip == client_ip or ipaddress.IPv4Network((server_ip, 24), strict=False) != ipaddress.IPv4Network((client_ip, 24), strict=False):
        raise DocumentError("INVALID_DNS_TOPOLOGY", "explicit DNS host addresses must be distinct and on one /24")
    data_s, data_c = server["data"], client["data"]
    _name(data_s["recordName"]); _name(data_c["queryName"])
    record_address = ipaddress.IPv4Address(data_s["recordAddress"])
    if (type(data_s["listenPort"]) is not int or type(data_c["destinationPort"]) is not int
            or type(data_s["recordTtl"]) is not int
            or not 1 <= data_s["recordTtl"] <= 2147483647
            or str(record_address) != data_s["recordAddress"]
            or data_s["listenPort"] != data_c["destinationPort"]
            or ipaddress.IPv4Address(data_c["destinationAddress"]) != server_ip
            or data_c["destinationAddress"] != str(server_ip)):
        raise DocumentError("INVALID_DNS_PROFILE", "the client must address the explicit DNS server IPv4 and UDP port")
    destination, = [ref["targetId"] for ref in client["references"] if ref["role"] == "destination"]
    if destination != server["ownerId"]:
        raise DocumentError("INVALID_FACT_REFERENCE", "DNS query destination must be the configured server device")
    start = duration_seconds(data_c["startTime"])
    horizon = duration_seconds(document["simulation"]["simTimeLimit"])
    if not Decimal(0) < start < horizon:
        raise DocumentError("INVALID_DNS_PROFILE", "DNS query start must be inside the simulation horizon")
    return server, client


def source_dns_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    apps: dict[str, list[dict[str, Any]]] = {}
    for fact in document["facts"]:
        kind = fact["kind"] + "@" + str(fact["kindVersion"])
        if kind == SERVER + "@2":
            data = fact["data"]
            app = {"typename": APP, "server": True, "listenPort": data["listenPort"],
                   "recordName": data["recordName"], "recordAddress": data["recordAddress"],
                   "recordTtl": data["recordTtl"]}
        elif kind == CLIENT + "@1":
            data = fact["data"]
            app = {"typename": APP, "server": False,
                   "serverAddress": str(ipaddress.IPv4Address(data["destinationAddress"])),
                   "serverPort": data["destinationPort"], "queryName": data["queryName"],
                   "startTime": {"type": "duration", "value": data["startTime"]}}
        else:
            continue
        apps[fact["ownerId"]] = [app]
    return apps


def source_dns_settings(document: Mapping[str, Any], _plan: EngineIR,
                        _inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for host, apps in sorted(source_dns_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return tuple(settings)


def project_v3_dns_to_ir(document: dict[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> EngineIR:
    server, client = _profile(document, plan, inventory)
    apps = source_dns_apps(document)
    settings = []
    for host in sorted(apps):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[host][0].items())
    return replace(plan, settings=plan.settings + tuple(settings))
