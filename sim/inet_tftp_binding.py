"""Bounded TFTP octet reads over IPv4 on one direct Ethernet link."""
from __future__ import annotations

import ipaddress
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-tftp-read-v1"
SERVER = "network.service.tftp-server"
CLIENT = "network.traffic.tftp-read"
KINDS = frozenset({SERVER + "@1", CLIENT + "@1"})
APP = "sim.observers.SimTftp"
HOST = "inet.node.inet.StandardHost"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
PRODUCT_TYPES = frozenset({APP})


def _fail(message: str) -> None:
    raise DocumentError("INVALID_TFTP_PROFILE", message)


def _filename(value: Any) -> None:
    if (type(value) is not str or not 1 <= len(value) <= 127
            or not value.isascii() or not value.isprintable() or not value.strip()):
        _fail("TFTP file names must contain 1–127 printable ASCII bytes")


def _profile(document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any]) -> None:
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "TFTP requires pinned INET 4.7.0")
    facts = document["facts"]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 1)]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    addresses = [f for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)]
    if len(servers) != 1 or len(clients) != 1 or len(addresses) != 2 or len(facts) != 4:
        _fail("TFTP requires one server, one client and two explicit IPv4 addresses")
    server, client = servers[0], clients[0]
    elements = {item["id"]: item for item in document["elements"]}
    devices = [item for item in elements.values() if item["kind"] == "network.device"]
    owners = {server["ownerId"], client["ownerId"]}
    configs = [item for item in devices
               if item["properties"]["binding"]["nedType"] == CONFIGURATOR]
    if (len(owners) != 2 or len(configs) != 1 or len(devices) != 3 or len(elements) != 5
            or {item["id"] for item in devices} != owners | {configs[0]["id"]}
            or sum(item["kind"] == "network.interface" for item in elements.values()) != 2
            or any(item["properties"]["binding"]["nedType"] != HOST
                   or item["properties"]["binding"].get("parameters")
                   or item["properties"]["binding"].get("gateSizes") != {"ethg": 1}
                   for item in devices if item["id"] in owners)
            or configs[0]["properties"]["binding"].get("gateSizes") != {}
            or configs[0]["properties"]["binding"].get("parameters")
            or document.get("inetOverrides", {}).get("settings")):
        _fail("TFTP requires two unmodified one-interface StandardHosts and an IPv4 configurator")
    nodes = {item.identity: item for item in plan.nodes}
    if set(nodes) != {item["id"] for item in devices}:
        _fail("TFTP topology contains undeclared nodes")
    for item in devices:
        node = nodes[item["id"]]
        if node.ned_type != item["properties"]["binding"]["nedType"] or node.parameters:
            _fail("TFTP nodes must have no unowned native parameters")
    ports = {}
    for fact in (server, client):
        refs = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
        if len(refs) != 1 or refs[0] not in elements:
            _fail("Each TFTP application needs one owned interface")
        port = elements[refs[0]]
        if (port["kind"] != "network.interface" or port.get("parentId") != fact["ownerId"]
                or port["properties"] != {"mediaKind": "network.ethernet", "adminState": "up",
                                          "binding": {"gate": "ethg", "index": 0}}):
            _fail("TFTP requires the active owned eth0 interface")
        ports[fact["ownerId"]] = refs[0]
    links = document["relations"]
    if (len(links) != 1 or links[0]["kind"] != "network.physical-link"
            or {links[0]["sourceId"], links[0]["targetId"]} != set(ports.values())
            or any(e["kind"] not in {"network.device", "network.interface"} for e in elements.values())):
        _fail("TFTP requires one direct Ethernet link")
    by_port = {f["ownerId"]: f["data"] for f in addresses}
    if set(by_port) != set(ports.values()) or any(d["prefixLength"] != 24 for d in by_port.values()):
        _fail("TFTP requires explicit /24 addresses")
    server_ip = ipaddress.IPv4Address(by_port[ports[server["ownerId"]]]["address"])
    client_ip = ipaddress.IPv4Address(by_port[ports[client["ownerId"]]]["address"])
    if server_ip == client_ip or ipaddress.IPv4Network((server_ip, 24), strict=False) != ipaddress.IPv4Network((client_ip, 24), strict=False):
        _fail("TFTP addresses must be distinct and on the same /24")
    _filename(server["data"]["fileName"])
    _filename(client["data"]["fileName"])
    content = server["data"]["fileText"]
    if (type(content) is not str or not 1 <= len(content) <= 8192
            or not content.isascii() or not content.isprintable()):
        _fail("TFTP file content must contain 1–8192 printable ASCII bytes")
    destination = [r["targetId"] for r in client["references"] if r["role"] == "destination"]
    if destination != [server["ownerId"]]:
        _fail("TFTP client must reference the configured server")
    start = duration_seconds(client["data"]["startTime"])
    if not Decimal(0) < start < duration_seconds(document["simulation"]["simTimeLimit"]):
        _fail("TFTP request must start within the simulation horizon")


def source_tftp_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    facts = document["facts"]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 1)]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    if not servers or not clients:
        raise DocumentError("MISSING_BINDING", "TFTP needs a server and a reader before it can run")
    if len(servers) != 1 or len(clients) != 1:
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "TFTP supports one server and one reader")
    server, = servers
    client, = clients
    address, = (f["data"]["address"] for f in facts
                if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1
                and f["ownerId"] == next(r["targetId"] for r in server["references"] if r["role"] == "interface"))
    return {
        server["ownerId"]: [{"typename": APP, "server": True, "fileName": server["data"]["fileName"],
                             "fileText": server["data"]["fileText"]}],
        client["ownerId"]: [{"typename": APP, "server": False, "fileName": client["data"]["fileName"],
                             "serverAddress": address,
                             "startTime": {"type": "duration", "value": client["data"]["startTime"]}}],
    }


def source_tftp_settings(document: Mapping[str, Any], _plan: EngineIR,
                         _inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for host, apps in sorted(source_tftp_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return tuple(settings)


def project_v3_tftp_to_ir(document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any]) -> EngineIR:
    _profile(document, plan, inventory)
    settings = []
    for host, apps in sorted(source_tftp_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return replace(plan, settings=plan.settings + tuple(settings))
