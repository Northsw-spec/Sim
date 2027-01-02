"""Direct NetworkDocument v3 projection for static IPv4 VXLAN endpoints."""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Interface
from typing import Any, Mapping

from .domain import DocumentError
from .duration_values import duration_seconds
from .engine_ir import EngineIR, EngineSetting

BINDING_ID = "inet-4.7.0-vxlan-udp-v1"
KIND = "network.overlay.vxlan.vtep"
KINDS = frozenset({KIND + "@1"})
APP = "sim.observers.SimVxlan"
PRODUCT_TYPES = frozenset({APP})
HOST = "inet.node.inet.StandardHost"
CONFIG = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise DocumentError("INVALID_VXLAN_PROFILE", message)


def _target(fact: Mapping[str, Any], role: str) -> str:
    ids = [ref["targetId"] for ref in fact["references"] if ref["role"] == role]
    _require(len(ids) == 1, "VXLAN requires one " + role + " reference")
    return ids[0]


def source_vxlan_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    facts = document["facts"]
    sessions = [f for f in facts if f["kind"] == KIND and f["kindVersion"] == 1]
    peers = {f["ownerId"]: f for f in sessions}
    _require(len(sessions) == len(peers) == 2, "Configure one session on each of two peers")
    addresses = [f for f in facts if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1]
    _require(len(addresses) == 2 and len(facts) == 4, "Expected two VXLAN sessions and two IPv4 addresses")
    by_port = {f["ownerId"]: f["data"] for f in addresses}
    _require(len(by_port) == 2, "One address per interface is required")
    elements = {e["id"]: e for e in document["elements"]}
    ports = {host: _target(f, "interface") for host, f in peers.items()}
    _require(set(ports.values()) == set(by_port), "VXLAN must use the addressed ports")
    ips = {}
    for host, port in ports.items():
        interface = elements[port]
        _require(interface.get("parentId") == host and interface["kind"] == "network.interface"
                 and interface["properties"] == {"mediaKind": "network.ethernet", "adminState": "up",
                                                 "binding": {"gate": "ethg", "index": 0}},
                 "VXLAN requires the local active Ethernet interface")
        address = by_port[port]
        ip = IPv4Interface((address["address"], address["prefixLength"]))
        _require(1 <= ip.network.prefixlen <= 31 and not ip.ip.is_multicast
                 and not ip.ip.is_unspecified and not ip.ip.is_loopback
                 and (ip.network.prefixlen == 31 or ip.ip not in
                      (ip.network.network_address, ip.network.broadcast_address)),
                 "Expected a usable unicast interface address")
        ips[host] = ip
    left, right = ips.values()
    _require(left.network == right.network and left.ip != right.ip,
             "VXLAN peers require distinct addresses on one subnet")
    links = document["relations"]
    _require(len(links) == 1 and links[0]["kind"] == "network.physical-link"
             and {links[0]["sourceId"], links[0]["targetId"]} == set(by_port),
             "This VXLAN profile requires one direct Ethernet connection")
    horizon = duration_seconds(document["simulation"]["simTimeLimit"])
    _require(4 <= horizon <= 600, "VXLAN runs must be at least 4 s and at most 600 s")
    _require(sum(f["data"]["initiate"] for f in sessions) == 1,
             "Choose one VTEP to initiate the tenant ARP request")
    tenants = {host: IPv4Interface((fact["data"]["tenantAddress"], 24))
               for host, fact in peers.items()}
    first, second = tenants.values()
    _require(first.network == second.network and first.ip != second.ip
             and not first.network.overlaps(left.network)
             and all(not t.ip.is_multicast and not t.ip.is_loopback and not t.ip.is_reserved
                     and t.ip not in (t.network.network_address, t.network.broadcast_address)
                     for t in tenants.values()),
             "Use distinct inner IPv4 addresses in one /24 separate from the underlay")
    apps = {}
    for host, fact in sorted(peers.items()):
        other = _target(fact, "destination")
        _require(other in peers and other != host, "Session references must be reciprocal")
        data = fact["data"]
        # A VNI mismatch is a valid fault to observe in the native receiver.
        apps[host] = [{"typename": APP, "peerAddress": str(ips[other].ip),
                       "tenantAddress": str(tenants[host].ip),
                       "targetAddress": str(tenants[other].ip),
                       "vni": data["vni"], "initiate": data["initiate"]}]
    return apps


def source_vxlan_settings(document: Mapping[str, Any], _plan: EngineIR,
                        _inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    settings = []
    for host, apps in source_vxlan_apps(document).items():
        settings.append(EngineSetting("module", "numApps", len(apps), module_id=host))
        for index, app in enumerate(apps):
            settings.extend(EngineSetting("module", f"app[{index}].{key}", value, module_id=host)
                            for key, value in app.items())
    return tuple(settings)


def project_v3_vxlan_to_ir(document: dict[str, Any], plan: EngineIR,
                         inventory: Mapping[str, Any]) -> EngineIR:
    _require(document["schemaVersion"] == 3 and inventory["inet"]["version"] == "4.7.0",
             "VXLAN requires NetworkDocument v3 and pinned INET 4.7.0")
    apps = source_vxlan_apps(document)
    configs = [node for node in plan.nodes if node.ned_type == CONFIG]
    _require(len(configs) == 1 and len(plan.nodes) == 3 and len(document["elements"]) == 5
             and not document["inetOverrides"]["settings"] and not plan.native_root,
             "Expected two StandardHosts and the IPv4 configurator without overrides")
    settings = []
    for node in sorted(plan.nodes, key=lambda n: n.identity):
        _require(not node.parameters, "VXLAN does not accept additional native parameters")
        if node.ned_type == CONFIG:
            _require(not node.gate_sizes, "The IPv4 configurator must have no ports")
            continue
        _require(node.ned_type == HOST and node.identity in apps and node.gate_sizes == {"ethg": 1},
                 "Each VXLAN endpoint must be a one-port StandardHost")
        settings.append(EngineSetting("module", "numApps", 1, module_id=node.identity))
        for name, value in apps[node.identity][0].items():
            settings.append(EngineSetting("module", "app[0]." + name, value, module_id=node.identity))
    return replace(plan, settings=plan.settings + tuple(settings))
