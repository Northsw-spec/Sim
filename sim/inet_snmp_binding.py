"""Bounded SNMPv2c GET over UDP on a direct IPv4 Ethernet link."""
from __future__ import annotations

import ipaddress
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting
from .host_app_contracts import assert_no_raw_application_ownership

BINDING_ID = "inet-4.7.0-snmpv2c-udp-v1"
SERVER = "network.service.snmp-agent"
CLIENT = "network.traffic.snmp-get"
KINDS = frozenset({SERVER + "@1", CLIENT + "@1"})
APP = "sim.observers.SimSnmp"
HOST = "inet.node.inet.StandardHost"
CONFIGURATOR = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"
PRODUCT_TYPES = frozenset({APP})
SYS_NAME = "1.3.6.1.2.1.1.5.0"
UNKNOWN_OBJECT = "1.3.6.1.2.1.1.99.0"


def _fail(message: str) -> None:
    raise DocumentError("INVALID_SNMP_PROFILE", message)


def _profile(document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any]):
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "SNMP requires pinned INET 4.7.0")
    facts = document["facts"]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 1)]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    addresses = [f for f in facts if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)]
    if len(servers) != 1 or len(clients) != 1 or len(addresses) != 2 or len(facts) != 4:
        _fail("SNMP requires one manager, one agent and two explicit IPv4 addresses")
    server, client = servers[0], clients[0]
    elements = {item["id"]: item for item in document["elements"]}
    devices = [item for item in elements.values() if item["kind"] == "network.device"]
    owners = {server["ownerId"], client["ownerId"]}
    configs = [item for item in devices if item["properties"]["binding"]["nedType"] == CONFIGURATOR]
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
        _fail("SNMP requires two unmodified one-interface StandardHosts and an IPv4 configurator")
    nodes = {item.identity: item for item in plan.nodes}
    if set(nodes) != {item["id"] for item in devices}:
        _fail("SNMP topology contains undeclared nodes")
    for item in devices:
        node = nodes[item["id"]]
        if node.ned_type != item["properties"]["binding"]["nedType"] or node.parameters:
            _fail("SNMP nodes must have no unowned native parameters")
    ports = {}
    for fact in (server, client):
        refs = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
        if len(refs) != 1 or refs[0] not in elements:
            _fail("Each SNMP application needs one owned interface")
        port = elements[refs[0]]
        if (port["kind"] != "network.interface" or port.get("parentId") != fact["ownerId"]
                or port["properties"] != {"mediaKind": "network.ethernet", "adminState": "up",
                                          "binding": {"gate": "ethg", "index": 0}}):
            _fail("SNMP requires the active owned eth0 interface")
        ports[fact["ownerId"]] = refs[0]
    links = document["relations"]
    if (len(links) != 1 or links[0]["kind"] != "network.physical-link"
            or {links[0]["sourceId"], links[0]["targetId"]} != set(ports.values())
            or any(e["kind"] not in {"network.device", "network.interface"} for e in elements.values())):
        _fail("SNMP requires one direct Ethernet link")
    by_port = {f["ownerId"]: f["data"] for f in addresses}
    if set(by_port) != set(ports.values()) or any(d["prefixLength"] != 24 for d in by_port.values()):
        _fail("SNMP requires explicit /24 addresses")
    ips = {owner: ipaddress.IPv4Address(by_port[port]["address"]) for owner, port in ports.items()}
    a, b = ips.values()
    if a == b or ipaddress.IPv4Network((a, 24), strict=False) != ipaddress.IPv4Network((b, 24), strict=False):
        _fail("SNMP addresses must be distinct and on the same /24")
    if [r["targetId"] for r in client["references"] if r["role"] == "destination"] != [server["ownerId"]]:
        _fail("SNMP manager must reference the configured agent")
    data = client["data"]
    start = duration_seconds(data["startTime"])
    last = start + data["intervalSeconds"] * (data["samples"] - 1)
    if not 0 < start <= last < duration_seconds(document["simulation"]["simTimeLimit"]):
        _fail("All SNMP polls must start inside the simulation")
    name = server["data"]["systemName"]
    if not (1 <= len(name) <= 48 and name.isascii()
            and all(c.isalnum() or c in ".-_" for c in name)):
        _fail("Use 1–48 ASCII letters, digits, dots, underscores or hyphens for the system name")
    if data["objectId"] not in (SYS_NAME, UNKNOWN_OBJECT):
        _fail("SNMP supports sysName.0 and the bounded unknown-object control only")
    for owner in owners:
        assert_no_raw_application_ownership(owner, plan, required_ned_type=HOST, binding_label="SNMP")
    return server, client, ips


def source_snmp_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    facts = document["facts"]
    servers = [f for f in facts if (f["kind"], f["kindVersion"]) == (SERVER, 1)]
    clients = [f for f in facts if (f["kind"], f["kindVersion"]) == (CLIENT, 1)]
    if not servers or not clients:
        raise DocumentError("MISSING_BINDING", "SNMP needs an agent and a client before it can run")
    if len(servers) != 1 or len(clients) != 1:
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "SNMP supports one agent and one client")
    server, = servers
    client, = clients
    addresses = {f["ownerId"]: f["data"]["address"] for f in facts
                 if (f["kind"], f["kindVersion"]) == ("network.ipv4.address", 1)}
    def address(owner):
        port, = (r["targetId"] for r in owner["references"] if r["role"] == "interface")
        return addresses[port]
    return {
        server["ownerId"]: [{"typename": APP, "server": True, **server["data"]}],
        client["ownerId"]: [{"typename": APP, "server": False, "serverAddress": address(server),
                             **client["data"],
                             "startTime": {"type": "duration", "value": client["data"]["startTime"]}}],
    }


def source_snmp_settings(document: Mapping[str, Any], _plan: EngineIR,
                           _inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for host, apps in sorted(source_snmp_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", 1, module_id=host))
        settings.extend(EngineSetting("module", "app[0]." + key, value, module_id=host)
                        for key, value in apps[0].items())
    return tuple(settings)


def project_v3_snmp_to_ir(document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any]) -> EngineIR:
    _profile(document, plan, inventory)
    return replace(plan, settings=plan.settings + source_snmp_settings(document, plan, inventory))
