"""Bounded NTPv4 unicast exchanges on one direct IPv4 Ethernet link."""
from __future__ import annotations

import ipaddress
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-ntpv4-udp-v1"
SERVER = "network.service.ntp-server"
CLIENT = "network.traffic.ntp-query"
KINDS = frozenset({SERVER + "@2", CLIENT + "@1"})
APP = "sim.observers.SimNtp"
HOST = "inet.node.inet.StandardHost"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
PRODUCT_TYPES = frozenset({APP})
POLL_SECONDS = 16
# The native fixture uses a fixed NTP epoch. Keep the entire simulation
# within that 32-bit era even with the maximum supported positive offset.
ERA_END_SECONDS = (1 << 32) - 3900000000


def _fail(message: str) -> None:
    raise DocumentError("INVALID_NTP_PROFILE", message)


def _profile(document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any]) -> None:
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "NTP requires pinned INET 4.7.0")
    facts = document["facts"]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 2)]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    addresses = [f for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)]
    if len(servers) != 1 or len(clients) != 1 or len(addresses) != 2 or len(facts) != 4:
        _fail("NTP requires one server, one client and two explicit IPv4 addresses")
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
        _fail("NTP requires two unmodified one-interface StandardHosts and an IPv4 configurator")
    nodes = {item.identity: item for item in plan.nodes}
    if set(nodes) != {item["id"] for item in devices}:
        _fail("NTP topology contains undeclared nodes")
    for item in devices:
        node = nodes[item["id"]]
        if node.ned_type != item["properties"]["binding"]["nedType"] or node.parameters:
            _fail("NTP nodes must have no unowned native parameters")
    ports = {}
    for fact in (server, client):
        refs = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
        if len(refs) != 1 or refs[0] not in elements:
            _fail("Each NTP application needs one owned interface")
        port = elements[refs[0]]
        if (port["kind"] != "network.interface" or port.get("parentId") != fact["ownerId"]
                or port["properties"] != {"mediaKind": "network.ethernet", "adminState": "up",
                                          "binding": {"gate": "ethg", "index": 0}}):
            _fail("NTP requires the active owned eth0 interface")
        ports[fact["ownerId"]] = refs[0]
    links = document["relations"]
    if (len(links) != 1 or links[0]["kind"] != "network.physical-link"
            or {links[0]["sourceId"], links[0]["targetId"]} != set(ports.values())
            or any(e["kind"] not in {"network.device", "network.interface"} for e in elements.values())):
        _fail("NTP requires one direct Ethernet link")
    by_port = {f["ownerId"]: f["data"] for f in addresses}
    if set(by_port) != set(ports.values()) or any(d["prefixLength"] != 24 for d in by_port.values()):
        _fail("NTP requires explicit /24 addresses")
    server_ip = ipaddress.IPv4Address(by_port[ports[server["ownerId"]]]["address"])
    client_ip = ipaddress.IPv4Address(by_port[ports[client["ownerId"]]]["address"])
    if server_ip == client_ip or ipaddress.IPv4Network((server_ip, 24), strict=False) != ipaddress.IPv4Network((client_ip, 24), strict=False):
        _fail("NTP addresses must be distinct and on the same /24")
    if [r["targetId"] for r in client["references"] if r["role"] == "destination"] != [server["ownerId"]]:
        _fail("NTP client must reference the configured server")
    start = duration_seconds(client["data"]["startTime"])
    last = start + POLL_SECONDS * (client["data"]["samples"] - 1)
    horizon = duration_seconds(document["simulation"]["simTimeLimit"])
    if not Decimal(0) < start <= last < horizon:
        _fail("All NTP polls must start inside the simulation")
    if horizon + Decimal(60) >= ERA_END_SECONDS:
        _fail("NTP simulation must remain within the supported timestamp era")


def source_ntp_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    facts = document["facts"]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 2)]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    if not servers or not clients:
        raise DocumentError("MISSING_BINDING", "NTP needs a server and a client before it can run")
    if len(servers) != 1 or len(clients) != 1:
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "NTP supports one server and one client")
    server, = servers
    client, = clients
    address, = (f["data"]["address"] for f in facts
                if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1
                and f["ownerId"] == next(r["targetId"] for r in server["references"] if r["role"] == "interface"))
    return {
        server["ownerId"]: [{"typename": APP, "server": True, **server["data"]}],
        client["ownerId"]: [{"typename": APP, "server": False, "serverAddress": address,
                             "samples": client["data"]["samples"],
                             "startTime": {"type": "duration", "value": client["data"]["startTime"]}}],
    }


def source_ntp_settings(document: Mapping[str, Any], _plan: EngineIR,
                        _inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for host, apps in sorted(source_ntp_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return tuple(settings)


def project_v3_ntp_to_ir(document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any]) -> EngineIR:
    _profile(document, plan, inventory)
    settings = []
    for host, apps in sorted(source_ntp_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return replace(plan, settings=plan.settings + tuple(settings))
