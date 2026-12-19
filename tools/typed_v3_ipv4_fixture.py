"""Direct NetworkDocument v3 fixtures for pinned IPv4/static-route native tests.

The graph, source facts and native NED names are authored here. No historical
v1/v2 document, migration helper, or compatibility compiler is invoked.
"""
from __future__ import annotations

from typing import Any


def _device(identity: str, kind: str, gates: int,
            parameters: dict[str, Any] | None = None) -> dict[str, Any]:
    kinds = {
        "host": ("inet.node.inet.StandardHost", "H"),
        "router": ("inet.node.inet.Router", "R"),
        "configurator": ("inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator", "cfg"),
    }
    ned_type, prefix = kinds[kind]
    return {
        "id": identity, "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet", "nedType": ned_type,
            "nedName": prefix + identity.replace("-", "").title(),
            "gateSizes": {"ethg": gates} if gates else {},
            "parameters": parameters or {},
        }},
    }


def port_id(device_id: str, index: int) -> str:
    return f"if-{device_id}-eth{index}"


def _new_document(identity: str, devices: list[dict[str, Any]],
                  seed: int) -> dict[str, Any]:
    return {
        "schemaVersion": 3, "id": identity, "revision": 1,
        "simulation": {"simTimeLimit": "12s", "seed": seed},
        "elements": devices, "relations": [], "facts": [],
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": []},
    }


def _add_interface(doc: dict[str, Any], device: str, index: int,
                   address: str, prefix: int = 24) -> str:
    identity = port_id(device, index)
    doc["elements"].append({
        "id": identity, "kind": "network.interface", "parentId": device,
        "properties": {
            "mediaKind": "network.ethernet", "adminState": "up",
            "binding": {"gate": "ethg", "index": index},
        },
    })
    doc["facts"].append({
        "id": f"ip-{device}-eth{index}", "kind": "network.ipv4.address",
        "kindVersion": 1, "ownerId": identity,
        "data": {"address": address, "prefixLength": prefix}, "references": [],
    })
    return identity


def _add_link(doc: dict[str, Any], identity: str, a: str, b: str) -> None:
    doc["relations"].append({
        "id": identity, "kind": "network.physical-link",
        "sourceId": a, "targetId": b,
        "properties": {
            "channelType": "inet.node.ethernet.Eth100M",
            "channelParameters": {},
        },
    })


def _add_route(doc: dict[str, Any], identity: str, device: str, destination: str,
               next_hop: str, interface_id: str) -> None:
    doc["facts"].append({
        "id": identity, "kind": "network.ipv4.static-route", "kindVersion": 1,
        "ownerId": device, "data": {"destination": destination, "nextHop": next_hop},
        "references": [{"role": "outgoing-interface", "targetId": interface_id}],
    })


def _add_ping_stimulus(doc: dict[str, Any], source: str, target: str,
                       start: str = "1s") -> None:
    """Preserve the eight original raw-PingApp oracle stimuli as controls."""
    settings = doc["inetOverrides"]["settings"]
    settings.extend([
        {"scope": "pattern", "pattern": "**", "path": "fcsMode", "value": "computed"},
        {"scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "computed"},
        {"scope": "module", "moduleId": source, "path": "numApps", "value": 1},
        {"scope": "module", "moduleId": source, "path": "app[0].typename", "value": "PingApp"},
        {"scope": "module", "moduleId": source, "path": "app[0].destAddr", "value": target},
        {"scope": "module", "moduleId": source, "path": "app[0].startTime",
         "value": {"type": "duration", "value": start}},
        {"scope": "module", "moduleId": source, "path": "app[0].stopTime",
         "value": {"type": "duration", "value": "7s"}},
    ])
    for item in doc["elements"]:
        if (item["kind"] == "network.device"
                and item["properties"]["binding"]["nedType"] == "inet.node.inet.StandardHost"
                and item["id"] != source):
            settings.append({"scope": "module", "moduleId": item["id"],
                             "path": "numApps", "value": 0})
    settings.extend([
        {"scope": "module", "moduleId": "configurator",
         "path": "dumpConfig", "value": "actual-config.xml"},
        {"scope": "module", "moduleId": "configurator", "path": "dumpRoutes", "value": True},
    ])


def _configurator_parameters() -> dict[str, bool]:
    return {
        "addDefaultRoutes": False, "addDirectRoutes": False,
        "addRemoteRoutes": False, "addStaticRoutes": False,
        "addSubnetRoutes": False, "dumpAddresses": True, "dumpLinks": True,
        "dumpRoutes": True, "dumpTopology": True,
    }


def two_router_document(identity: str = "typed-v3-two-router",
                        seed: int = 1701) -> dict[str, Any]:
    doc = _new_document(identity, [
        _device("host-a", "host", 1),
        _device("router-a", "router", 2),
        _device("router-b", "router", 2),
        _device("host-b", "host", 1),
        _device("configurator", "configurator", 0, _configurator_parameters()),
    ], seed)
    for device, index, address in [
        ("host-a", 0, "192.168.1.1"),
        ("router-a", 0, "192.168.1.2"),
        ("router-a", 1, "192.168.60.1"),
        ("router-b", 0, "192.168.60.2"),
        ("router-b", 1, "192.168.2.1"),
        ("host-b", 0, "192.168.2.2"),
    ]:
        _add_interface(doc, device, index, address)
    _add_link(doc, "access-a", port_id("host-a", 0), port_id("router-a", 0))
    _add_link(doc, "router-core", port_id("router-a", 1), port_id("router-b", 0))
    _add_link(doc, "access-b", port_id("router-b", 1), port_id("host-b", 0))
    _add_route(doc, "host-a-default", "host-a", "0.0.0.0/0",
               "192.168.1.2", port_id("host-a", 0))
    _add_route(doc, "router-a-right-net", "router-a", "192.168.2.0/24",
               "192.168.60.2", port_id("router-a", 1))
    _add_route(doc, "router-b-left-net", "router-b", "192.168.1.0/24",
               "192.168.60.1", port_id("router-b", 0))
    _add_route(doc, "host-b-default", "host-b", "0.0.0.0/0",
               "192.168.2.1", port_id("host-b", 0))
    _add_ping_stimulus(doc, "host-a", "192.168.2.2")
    return doc


def three_router_document(identity: str = "typed-v3-three-router",
                          seed: int = 1702,
                          destination: str = "192.0.2.2") -> dict[str, Any]:
    doc = _new_document(identity, [
        _device("host-a", "host", 1), _device("router-a", "router", 2),
        _device("router-b", "router", 3), _device("router-c", "router", 2),
        _device("host-c", "host", 1), _device("host-d", "host", 1),
        _device("configurator", "configurator", 0, _configurator_parameters()),
    ], seed)
    for device, index, address in [
        ("host-a", 0, "10.1.0.2"), ("router-a", 0, "10.1.0.1"),
        ("router-a", 1, "10.12.0.1"), ("router-b", 0, "10.12.0.2"),
        ("router-b", 1, "10.23.0.2"), ("router-c", 0, "10.23.0.3"),
        ("router-c", 1, "10.3.0.1"), ("host-d", 0, "10.3.0.2"),
        ("router-b", 2, "10.2.0.1"), ("host-c", 0, "10.2.0.2"),
    ]:
        _add_interface(doc, device, index, address)
    for identity_, a, b in [
        ("edge-a", port_id("host-a", 0), port_id("router-a", 0)),
        ("a-b", port_id("router-a", 1), port_id("router-b", 0)),
        ("b-c", port_id("router-b", 1), port_id("router-c", 0)),
        ("edge-d", port_id("router-c", 1), port_id("host-d", 0)),
        ("edge-c", port_id("router-b", 2), port_id("host-c", 0)),
    ]:
        _add_link(doc, identity_, a, b)
    for row in [
        ("host-a-default", "host-a", "0.0.0.0/0", "10.1.0.1", port_id("host-a", 0)),
        ("a-to-c-subnet", "router-a", "10.2.0.0/24", "10.12.0.2", port_id("router-a", 1)),
        ("a-to-d-subnet", "router-a", "10.3.0.0/24", "10.12.0.2", port_id("router-a", 1)),
        ("b-to-a-subnet", "router-b", "10.1.0.0/24", "10.12.0.1", port_id("router-b", 0)),
        ("b-to-d-subnet", "router-b", "10.3.0.0/24", "10.23.0.3", port_id("router-b", 1)),
        ("c-to-a-subnet", "router-c", "10.1.0.0/24", "10.23.0.2", port_id("router-c", 0)),
        ("c-to-local-host-subnet", "router-c", "10.2.0.0/24", "10.23.0.2", port_id("router-c", 0)),
        ("host-c-default", "host-c", "0.0.0.0/0", "10.2.0.1", port_id("host-c", 0)),
        ("host-d-default", "host-d", "0.0.0.0/0", "10.3.0.1", port_id("host-d", 0)),
    ]:
        _add_route(doc, *row)
    _add_ping_stimulus(doc, "host-a", destination)
    return doc


def traffic_document() -> dict[str, Any]:
    """Ninth native oracle: v3 ICMP@2 binding, no raw host-a PingApp override."""
    doc = two_router_document("typed-v3-icmp-integration")
    doc["inetOverrides"]["settings"] = [
        item for item in doc["inetOverrides"]["settings"]
        if not (item["scope"] == "module" and item.get("moduleId") == "host-a"
                and (item["path"] == "numApps" or item["path"].startswith("app[")))
    ]
    doc["facts"].append({
        "id": "probe-1", "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a", "data": {
            "destinationAddress": "192.168.2.2",
            "startTime": "1s", "stopTime": "7s",
        },
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    return doc
