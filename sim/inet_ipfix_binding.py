"""IPFIX v10 over INET UDP, projected from two owned NetworkDocument v3 facts."""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Interface
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting

BINDING_ID = "inet-4.7.0-ipfix-udp-v1"
EXPORT = "network.traffic.ipfix-export"
COLLECT = "network.service.ipfix-collector"
KINDS = frozenset({EXPORT + "@1", COLLECT + "@1"})
APP = "sim.observers.SimIpfix"
PRODUCT_TYPES = frozenset({APP})
HOST = "inet.node.inet.StandardHost"
CONFIG = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise DocumentError("INVALID_IPFIX_PROFILE", message)


def source_ipfix_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    facts = document["facts"]
    endpoints = {f["kind"]: f for f in facts
                 if f["kind"] in (EXPORT, COLLECT) and f["kindVersion"] == 1}
    addresses = {f["ownerId"]: f["data"] for f in facts
                 if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1}
    require(len(facts) == 4 and len(endpoints) == len(addresses) == 2,
            "IPFIX requires one exporter, one collector and two IPv4 addresses")
    exporter, collector = endpoints[EXPORT], endpoints[COLLECT]
    require(exporter["ownerId"] != collector["ownerId"] and
            [r["targetId"] for r in exporter["references"] if r["role"] == "destination"]
            == [collector["ownerId"]], "IPFIX export must target the other host's collector")
    elements = {e["id"]: e for e in document["elements"]}
    ips = {}
    for kind, fact in endpoints.items():
        refs = [r["targetId"] for r in fact["references"] if r["role"] == "interface"]
        require(len(refs) == 1 and refs[0] in addresses, "Expected an addressed interface")
        port = elements[refs[0]]
        require(port.get("parentId") == fact["ownerId"] and port["properties"] == {
            "mediaKind": "network.ethernet", "adminState": "up",
            "binding": {"gate": "ethg", "index": 0}}, "Expected active owned Ethernet port")
        data = addresses[refs[0]]
        ip = IPv4Interface((data["address"], data["prefixLength"]))
        require(ip.network.prefixlen == 24 and not ip.ip.is_multicast and not ip.ip.is_loopback
                and ip.ip not in (ip.network.network_address, ip.network.broadcast_address),
                "Expected a usable unicast /24 host address")
        ips[kind] = ip
    require(ips[EXPORT].network == ips[COLLECT].network and ips[EXPORT].ip != ips[COLLECT].ip,
            "IPFIX requires two distinct addresses on one subnet")
    links = document["relations"]
    require(len(links) == 1 and links[0]["kind"] == "network.physical-link"
            and {links[0]["sourceId"], links[0]["targetId"]} == set(addresses),
            "Expected one direct Ethernet connection")
    require(6 <= duration_seconds(document["simulation"]["simTimeLimit"]) <= 600,
            "IPFIX needs 6 to 600 simulation seconds")
    return {
        exporter["ownerId"]: [{"typename": APP, "collector": False,
                               "peerAddress": str(ips[COLLECT].ip), **exporter["data"]}],
        collector["ownerId"]: [{"typename": APP, "collector": True,
                                "peerAddress": str(ips[EXPORT].ip), **collector["data"]}],
    }


def source_ipfix_settings(document: Mapping[str, Any], _plan: EngineIR,
                          _inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for host, apps in sorted(source_ipfix_apps(document).items()):
        settings.append(EngineSetting("module", "numApps", len(apps), module_id=host))
        for index, app in enumerate(apps):
            settings.extend(EngineSetting("module", f"app[{index}].{key}", value, module_id=host)
                            for key, value in app.items())
    return tuple(settings)


def project_v3_ipfix_to_ir(document: dict[str, Any], plan: EngineIR,
                           inventory: Mapping[str, Any]) -> EngineIR:
    require(document["schemaVersion"] == 3 and inventory["inet"]["version"] == "4.7.0",
            "IPFIX requires NetworkDocument v3 and INET 4.7.0")
    apps = source_ipfix_apps(document)
    require(len(document["elements"]) == 5 and len(plan.nodes) == 3
            and not plan.native_root and not document["inetOverrides"]["settings"]
            and sum(n.ned_type == CONFIG for n in plan.nodes) == 1,
            "Expected two StandardHosts and an IPv4 configurator without overrides")
    settings = []
    for node in sorted(plan.nodes, key=lambda n: n.identity):
        require(not node.parameters, "Additional native parameters are unsupported")
        if node.ned_type == CONFIG:
            require(not node.gate_sizes, "The configurator must have no ports")
            continue
        require(node.ned_type == HOST and node.identity in apps and node.gate_sizes == {"ethg": 1},
                "Each IPFIX endpoint must be a one-port StandardHost")
        settings.append(EngineSetting("module", "numApps", 1, module_id=node.identity))
        for key, value in apps[node.identity][0].items():
            settings.append(EngineSetting("module", "app[0]." + key, value, module_id=node.identity))
    return replace(plan, settings=plan.settings + tuple(settings))
