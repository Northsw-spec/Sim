"""Versioned UDP echo source/server facts mapped to real INET UDP applications.

This module emits INI configuration only. All UDP, IPv4, echo processing,
retransmissions, routing and packet transport belong to pinned OMNeT++/INET.
"""
from __future__ import annotations

import ipaddress
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .inet_icmp_traffic_binding import _seconds

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-udp-echo-apps-v1"
KIND_TRAFFIC = "network.traffic.udp-echo@1"
KIND_SERVICE = "network.service.udp-echo@1"
KINDS = frozenset({KIND_TRAFFIC, KIND_SERVICE})
HOST_NED_TYPE = "inet.node.inet.StandardHost"


def _kind(fact: Mapping[str, Any]) -> str:
    return fact["kind"] + "@" + str(fact["kindVersion"])


def _assert_app_ownership(owner: str, plan: EngineIR) -> None:
    node = next((node for node in plan.nodes if node.identity == owner), None)
    if node is None or node.ned_type != HOST_NED_TYPE:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "UDP echo @1 requires explicit INET StandardHost endpoints")
    if "numApps" in node.parameters or any(key.startswith("app[") for key in node.parameters):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                            "UDP typed app cannot override raw NED application parameters")
    for setting in plan.settings:
        name = setting.path.casefold()
        is_app = name == "numapps" or name.startswith("app[")
        if is_app and (setting.scope != "module" or setting.module_id == owner):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "UDP echo typed application conflicts with raw/typed INI app ownership")


def source_udp_app_contract(
    document: Mapping[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Independent source->INET field contract for UDP client and listener."""
    apps: dict[str, list[dict[str, Any]]] = {}
    for fact in document["facts"]:
        kind = _kind(fact)
        if kind not in KINDS:
            continue
        data = fact["data"]
        if kind == KIND_SERVICE:
            fields = {
                "typename": "UdpEchoApp",
                "localPort": data["listenPort"],
            }
        else:
            fields = {
                "typename": "UdpBasicApp",
                "destAddresses": str(ipaddress.IPv4Address(data["destinationAddress"])),
                "destPort": data["destinationPort"],
                "messageLength": {
                    "type": "quantity", "value": str(data["messageBytes"]) + "B",
                },
                "sendInterval": {"type": "duration", "value": data["sendInterval"]},
                "startTime": {"type": "duration", "value": data["startTime"]},
                "stopTime": {"type": "duration", "value": data["stopTime"]},
            }
        apps.setdefault(fact["ownerId"], []).append(fields)
    return apps


def project_v3_udp_echo_to_ir(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    relevant = [fact for fact in document["facts"] if _kind(fact) in KINDS]
    if not relevant:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "typed UDP echo requires pinned INET 4.7.0")

    elements = {element["id"]: element for element in document["elements"]}
    addresses: dict[str, set[str]] = {}
    for fact in document["facts"]:
        if _kind(fact) == "network.ipv4.address@1":
            parent = elements[fact["ownerId"]].get("parentId")
            if parent:
                addresses.setdefault(parent, set()).add(
                    str(ipaddress.IPv4Address(fact["data"]["address"]))
                )
    services: dict[str, dict[str, Any]] = {}
    sources: dict[str, dict[str, Any]] = {}
    for fact in relevant:
        owner = fact.get("ownerId")
        _assert_app_ownership(owner, plan)
        if _kind(fact) == KIND_SERVICE:
            if owner in services:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "one UDP echo service per host in @1")
            services[owner] = fact
        else:
            if owner in sources:
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "one UDP source application per host in @1")
            sources[owner] = fact
    if not services or not sources:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "UDP echo requires source traffic and an explicit destination listener")
    if set(services) & set(sources):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "UDP echo @1 requires different source and listening hosts")

    extras: list[EngineSetting] = []
    def add(owner: str, path: str, value: Any) -> None:
        extras.append(EngineSetting("module", path, value, module_id=owner))

    for host in sorted(services):
        service = services[host]
        port = service["data"]["listenPort"]
        add(host, "numApps", 1)
        add(host, "app[0].typename", "UdpEchoApp")
        add(host, "app[0].localPort", port)

    for host in sorted(sources):
        fact = sources[host]
        destinations = [ref["targetId"] for ref in fact["references"]
                        if ref["role"] == "destination"]
        if len(destinations) != 1:
            raise DocumentError("INVALID_FACT_REFERENCE",
                                "UDP echo has exactly one explicit destination device")
        target = destinations[0]
        if target not in services:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "UDP echo destination lacks a typed listening service")
        data = fact["data"]
        address = str(ipaddress.IPv4Address(data["destinationAddress"]))
        if address not in addresses.get(target, set()):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "UDP echo destination IPv4 must be a typed address of target")
        if data["destinationPort"] != services[target]["data"]["listenPort"]:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "UDP source port target must match explicit echo listener port")
        start, stop, interval = (
            _seconds(data["startTime"]),
            _seconds(data["stopTime"]),
            _seconds(data["sendInterval"]),
        )
        if not (Decimal(0) < interval and
                Decimal(0) <= start < stop <= _seconds(plan.time_limit)):
            raise DocumentError("INVALID_DURATION",
                                "UDP echo interval and bounded send window must be explicit")
        add(host, "numApps", 1)
        add(host, "app[0].typename", "UdpBasicApp")
        add(host, "app[0].destAddresses", address)
        add(host, "app[0].destPort", data["destinationPort"])
        add(host, "app[0].messageLength", {
            "type": "quantity", "value": str(data["messageBytes"]) + "B",
        })
        add(host, "app[0].sendInterval", {
            "type": "duration", "value": data["sendInterval"],
        })
        add(host, "app[0].startTime", {
            "type": "duration", "value": data["startTime"],
        })
        add(host, "app[0].stopTime", {
            "type": "duration", "value": data["stopTime"],
        })
    return replace(plan, settings=plan.settings + tuple(extras))
