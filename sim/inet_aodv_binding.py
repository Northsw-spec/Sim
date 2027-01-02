"""Typed IPv4 AODV on the pinned INET AdhocHost application slot.

The adapter configures the native AODV routing hook. It does not implement
route discovery, radio propagation or packet forwarding in Python.
"""
from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .inet_wlan_interface_binding import ADHOC_HOST, resolve_wlan_interface

BINDING_ID = "inet-4.7.0-aodv-adhoc-ipv4-v1"
KIND = "network.routing.aodv@1"
AODV = "inet.routing.aodv.Aodv"
AODV_SHA256 = "893a082ca2670c7764e62db01927f025931474f107437dd548db893171da2682"
HOST_SHA256 = "90e0572e043825dd9f576529ef7cec325af9f10879fc32a34181af8d9eec4814"


def _facts(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return sorted((fact for fact in document["facts"]
                   if fact["kind"] + "@" + str(fact["kindVersion"]) == KIND),
                  key=lambda fact: fact["ownerId"])


def _validate(document: Mapping[str, Any], plan: EngineIR,
              inventory: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    facts = _facts(document)
    if not facts:
        return []
    declarations = {row["type"]: row for row in inventory.get("declarations", ())}
    pinned = {
        AODV: AODV_SHA256, ADHOC_HOST: HOST_SHA256,
        "inet.node.inet.WirelessHost": "b9c61aca56085377a0f1715c58c843da8e90a71b122d31a1548977fea8cf3fe0",
        "inet.node.inet.StandardHost": "25b0ac998ee06b1e3c11bc3fcb611b94e04df7250b888df473837f42bfcf9112",
        "inet.node.base.ApplicationLayerNodeBase": "7ba10fd2ff3659396a141489e8cbb13596cbbc351a6779e66f7e76c441dcbda4",
        "inet.node.base.TransportLayerNodeBase": "45856da1465f6e5b6a1757bf83a285d0402dffb16f4a0fe2e87e0b8f33856244",
        "inet.transportlayer.udp.Udp": "42bd1a49e4f442b65f0c94b5614efff1c1ee05da97db41978b63182240abf656",
    }
    # The pinned TransportLayerNodeBase enables Udp by default when its
    # native type is available. Reject overrides below to preserve that path.
    if (inventory.get("inet", {}).get("version") != "4.7.0"
            or any(declarations.get(name, {}).get("sourceSha256") != digest
                   for name, digest in pinned.items()) or plan.native_root):
        raise DocumentError("MODEL_SOURCE_DRIFT", "AODV requires the pinned INET 4.7.0 AdhocHost and Aodv")
    nodes = {node.identity: node for node in plan.nodes}
    elements = {element["id"]: element for element in document["elements"]}
    addresses = {fact["ownerId"]: fact["data"] for fact in document["facts"]
                 if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1}
    owners: set[str] = set()
    for fact in facts:
        owner = fact["ownerId"]
        node = nodes.get(owner)
        if owner in owners or node is None or node.ned_type != ADHOC_HOST:
            raise DocumentError("INVALID_AODV_BINDING", "AODV requires one fact per explicit AdhocHost")
        owners.add(owner)
        data = fact["data"]
        if (set(data) != {"hello", "destinationOnly", "retries", "lifetimeSeconds"}
                or type(data["hello"]) is not bool or type(data["destinationOnly"]) is not bool
                or type(data["retries"]) is not int or not 1 <= data["retries"] <= 10
                or type(data["lifetimeSeconds"]) is not int or not 3 <= data["lifetimeSeconds"] <= 300):
            raise DocumentError("INVALID_FACT_VALUE", "AODV requires typed flags, 1..10 retries and a 3..300 s lifetime")
        if fact["references"]:
            raise DocumentError("INVALID_AODV_BINDING", "AODV is owned directly by the host")
        ports = [e for e in elements.values() if e["kind"] == "network.interface"
                 and e.get("parentId") == owner]
        if (len(ports) != 1 or ports[0]["properties"].get("mediaKind") != "network.wlan"
                or ports[0]["properties"].get("adminState") != "up"):
            raise DocumentError("INVALID_AODV_BINDING", "AODV requires one active logical wlan0")
        port = ports[0]
        if resolve_wlan_interface(ADHOC_HOST, port["properties"].get("binding", {}),
                                  elements[owner]["properties"]["binding"], inventory) != "wlan0":
            raise DocumentError("INVALID_AODV_BINDING", "AODV must use wlan0")
        try:
            address = IPv4Address(addresses[port["id"]]["address"])
        except (KeyError, ValueError, TypeError) as error:
            raise DocumentError("INVALID_AODV_BINDING", "AODV wlan0 needs a typed IPv4 address") from error
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise DocumentError("INVALID_AODV_BINDING", "AODV requires a unicast IPv4 address")
        if ("numApps" in node.parameters or "hasUdp" in node.parameters
                or any(key.startswith(("app[", "udp.")) for key in node.parameters)):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "AODV owns its host application and UDP activation")
        for setting in plan.settings:
            name = setting.path.casefold()
            if ((name in {"numapps", "hasudp"} or name.startswith(("app[", "udp.")))
                    and (setting.scope != "module" or setting.module_id == owner)):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "Raw app or UDP settings conflict with typed AODV")
    return facts


def source_aodv_apps(document: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Independent source oracle for one native AODV app per fact."""
    return {
        fact["ownerId"]: [{
            "typename": "Aodv", "interface": "wlan0",
            "useHelloMessages": fact["data"]["hello"],
            "destinationOnlyFlag": fact["data"]["destinationOnly"],
            "rreqRetries": fact["data"]["retries"],
            "activeRouteTimeout": {"type": "duration", "value": str(fact["data"]["lifetimeSeconds"]) + "s"},
        }]
        for fact in _facts(document)
    }


def project_v3_aodv(document: dict[str, Any], plan: EngineIR,
                    inventory: Mapping[str, Any]) -> EngineIR:
    facts = _validate(document, plan, inventory)
    settings = []
    for fact in facts:
        owner, data = fact["ownerId"], fact["data"]
        values = (
            ("numApps", 1), ("app[0].typename", "Aodv"), ("app[0].interface", "wlan0"),
            ("app[0].useHelloMessages", data["hello"]),
            ("app[0].destinationOnlyFlag", data["destinationOnly"]),
            ("app[0].rreqRetries", data["retries"]),
            ("app[0].activeRouteTimeout", {"type": "duration", "value": f'{data["lifetimeSeconds"]}s'}),
        )
        settings.extend(EngineSetting("module", path, value, module_id=owner) for path, value in values)
    return replace(plan, settings=plan.settings + tuple(settings))
