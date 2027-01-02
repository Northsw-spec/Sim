"""Typed GPSR and bounded DSDV configuration for native INET ad hoc routers.

INET owns routing and forwarding. DSDV in INET 4.7.0 is a partial
implementation and does not provide complete routing-table updates.
"""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .inet_wlan_interface_binding import GPSR_ROUTER, DSDV_ROUTER, MANET_ROUTERS, resolve_wlan_interface

BINDING_ID = "inet-4.7.0-native-gpsr-dsdv-ipv4-v1"
GPSR_KIND = "network.routing.gpsr"
DSDV_KIND = "network.routing.dsdv"
KINDS = frozenset({GPSR_KIND + "@1", DSDV_KIND + "@1"})
NODE_TYPES = MANET_ROUTERS
PROTOCOLS = {GPSR_KIND: (GPSR_ROUTER, "gpsr"), DSDV_KIND: (DSDV_ROUTER, "dsdv")}
SOURCE_HASHES = {
    GPSR_ROUTER: "7735e90cae2eb9550ec7bd2e23af09f3fb3f0af413dd7df8b0c2f9623a89a2b5",
    DSDV_ROUTER: "4fe1a284bc61f5f392818ed3f933170e8c575a59a6bafeae48ca8d0af30f4b6c",
    "inet.routing.gpsr.Gpsr": "a4887947a21d92d7f846077fa72cd329750d9969fd5bf29f98a551d44465c4eb",
    "inet.routing.dsdv.Dsdv": "8a294ef9e0efad84881c78e60e0a37f9110ef95c08301c8d88ee3fe934f98bf2",
    "inet.node.inet.AdhocHost": "90e0572e043825dd9f576529ef7cec325af9f10879fc32a34181af8d9eec4814",
    "inet.node.inet.WirelessHost": "b9c61aca56085377a0f1715c58c843da8e90a71b122d31a1548977fea8cf3fe0",
    "inet.node.inet.StandardHost": "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112",
    "inet.networklayer.ipv4.Ipv4RoutingTable": "f357dba74480e7c9d5dbffefd2d2f3060eabc8bfc5b0c8c3aaf8b71e1a052655",
}


def _require(ok: bool, message: str, code: str = "UNSUPPORTED_MANET_PROFILE") -> None:
    if not ok:
        raise DocumentError(code, message)


def _profiles(document: Mapping[str, Any], plan: EngineIR,
              inventory: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    facts = sorted((f for f in document["facts"] if f["kind"] in PROTOCOLS
                    and f["kindVersion"] == 1), key=lambda f: f["ownerId"])
    nodes = {n.identity: n for n in plan.nodes}
    expected = {n.identity for n in plan.nodes if n.ned_type in NODE_TYPES}
    owners = {f["ownerId"] for f in facts}
    _require(len(owners) == len(facts) and owners == expected,
             "Each native GPSR or DSDV router requires exactly one matching typed fact")
    if not facts:
        return []
    _require(inventory.get("inet", {}).get("version") == "4.7.0" and not plan.native_root,
             "MANET routing requires the pinned INET 4.7.0 graph model")
    declarations = {d["type"]: d for d in inventory["declarations"]}
    _require(all(declarations.get(t, {}).get("sourceSha256") == sha
                 for t, sha in SOURCE_HASHES.items()),
             "Pinned MANET NED source changed", "MODEL_SOURCE_DRIFT")
    elements = {e["id"]: e for e in document["elements"]}
    addresses = {}
    for f in document["facts"]:
        if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1:
            addresses.setdefault(f["ownerId"], []).append(f["data"])
    for fact in facts:
        owner, data = fact["ownerId"], fact["data"]
        node = nodes.get(owner)
        node_type, prefix = PROTOCOLS[fact["kind"]]
        _require(node is not None and node.ned_type == node_type and not fact["references"],
                 "MANET fact must belong to its matching native router")
        _require(set(node.parameters) == {"numWlanInterfaces"}
                 and type(node.parameters["numWlanInterfaces"]) is int
                 and node.parameters["numWlanInterfaces"] == 1 and not node.gate_sizes,
                 "MANET requires one explicit WLAN and no raw router parameters")
        ports = [e for e in elements.values() if e["kind"] == "network.interface"
                 and e.get("parentId") == owner]
        _require(len(ports) == 1 and ports[0]["properties"].get("mediaKind") == "network.wlan"
                 and ports[0]["properties"].get("adminState") == "up",
                 "MANET requires one active logical WLAN")
        port = ports[0]
        resolve_wlan_interface(node_type, port["properties"].get("binding", {}),
                               elements[owner]["properties"]["binding"], inventory)
        entries = addresses.get(port["id"], [])
        _require(len(entries) == 1, "MANET requires one typed IPv4 address on wlan0")
        try:
            ip = IPv4Address(entries[0]["address"])
        except (KeyError, ValueError, TypeError) as error:
            raise DocumentError("INVALID_FACT_VALUE", "Invalid MANET IPv4 address") from error
        _require(not (ip.is_multicast or ip.is_unspecified or ip.is_loopback)
                 and str(ip) == entries[0]["address"], "MANET requires canonical unicast IPv4")
        if fact["kind"] == GPSR_KIND:
            _require(set(data) == {"planarization", "beaconSeconds", "validitySeconds"}
                     and data["planarization"] in {"GG", "RNG"}
                     and type(data["beaconSeconds"]) is int and 1 <= data["beaconSeconds"] <= 60
                     and type(data["validitySeconds"]) is int and 2 <= data["validitySeconds"] <= 600
                     and data["validitySeconds"] >= 2 * data["beaconSeconds"],
                     "GPSR requires GG/RNG and a validity interval of at least two beacons")
        else:
            _require(set(data) == {"helloSeconds", "lifetimeSeconds"}
                     and type(data["helloSeconds"]) is int and 1 <= data["helloSeconds"] <= 60
                     and type(data["lifetimeSeconds"]) is int and 2 <= data["lifetimeSeconds"] <= 600
                     and data["lifetimeSeconds"] > data["helloSeconds"],
                     "DSDV requires a route lifetime longer than its HELLO interval")
        _require(not any(f is not fact and f["ownerId"] == owner
                         and f["kind"].startswith("network.routing.")
                         for f in document["facts"]),
                 "Only one routing protocol may own a MANET router", "DUPLICATE_SEMANTIC_AUTHORITY")
        for setting in document.get("inetOverrides", {}).get("settings", ()):
            name = setting["path"].casefold()
            if setting["scope"] == "module" and setting["moduleId"] != owner:
                continue
            _require(not (name in {"hasipv4", "hasipv6", "hasudp"}
                          or name.startswith(("gpsr.", "dsdv.", "ipv4.", "udp."))),
                     "Raw settings conflict with typed MANET routing: " + name, "DUPLICATE_SEMANTIC_AUTHORITY")
    return facts


def _values(fact: Mapping[str, Any]) -> dict[str, Any]:
    data = fact["data"]
    if fact["kind"] == GPSR_KIND:
        return {
            "gpsr.interfaceTableModule": "^.interfaceTable",
            "gpsr.interfaces": "wlan0",
            "gpsr.planarizationMode": data["planarization"],
            "gpsr.beaconInterval": {"type": "duration", "value": f'{data["beaconSeconds"]}s'},
            "gpsr.maxJitter": {"type": "duration", "value": f'{data["beaconSeconds"] / 2:g}s'},
            "gpsr.neighborValidityInterval": {"type": "duration", "value": f'{data["validitySeconds"]}s'},
        }
    return {
        "dsdv.interfaceTableModule": "^.interfaceTable",
        "dsdv.routingTableModule": "^.ipv4.routingTable",
        "dsdv.helloInterval": {"type": "duration", "value": f'{data["helloSeconds"]}s'},
        "dsdv.routeLifetime": {"type": "duration", "value": f'{data["lifetimeSeconds"]}s'},
    }


def source_manet_settings(document: Mapping[str, Any], plan: EngineIR,
                          inventory: Mapping[str, Any]) -> tuple[EngineSetting, ...]:
    return tuple(EngineSetting("module", path, value, module_id=fact["ownerId"])
                 for fact in _profiles(document, plan, inventory)
                 for path, value in _values(fact).items())


def project_v3_manet(document: dict[str, Any], plan: EngineIR,
                     inventory: Mapping[str, Any]) -> EngineIR:
    additions = []
    for fact in _profiles(document, plan, inventory):
        data, owner = fact["data"], fact["ownerId"]
        if fact["kind"] == GPSR_KIND:
            values = (
                ("gpsr.interfaceTableModule", "^.interfaceTable"),
                ("gpsr.interfaces", "wlan0"),
                ("gpsr.planarizationMode", data["planarization"]),
                ("gpsr.beaconInterval", {"type": "duration", "value": str(data["beaconSeconds"]) + "s"}),
                ("gpsr.maxJitter", {"type": "duration", "value": f'{data["beaconSeconds"] / 2:g}s'}),
                ("gpsr.neighborValidityInterval", {"type": "duration", "value": str(data["validitySeconds"]) + "s"}),
            )
        else:
            values = (
                ("dsdv.interfaceTableModule", "^.interfaceTable"),
                ("dsdv.routingTableModule", "^.ipv4.routingTable"),
                ("dsdv.helloInterval", {"type": "duration", "value": str(data["helloSeconds"]) + "s"}),
                ("dsdv.routeLifetime", {"type": "duration", "value": str(data["lifetimeSeconds"]) + "s"}),
            )
        additions.extend(EngineSetting("module", path, value, module_id=owner) for path, value in values)
    return replace(plan, settings=plan.settings + tuple(additions))
