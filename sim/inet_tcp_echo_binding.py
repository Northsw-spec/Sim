"""Versioned TCP session source and echo service facts mapped to real INET apps.

Only OMNeT++/INET implements transport, sequence numbers and socket state.
This adapter emits explicit, bounded INI settings for a proven NED family.
"""
from __future__ import annotations

import ipaddress
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .duration_values import duration_seconds
from .host_app_contracts import assert_no_raw_application_ownership

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-tcp-session-echo-v1"
SESSION_KIND = "network.traffic.tcp-session@1"
SERVICE_KIND = "network.service.tcp-echo@1"
KINDS = frozenset({SESSION_KIND, SERVICE_KIND})
HOST_NED_TYPE = "inet.node.inet.StandardHost"


def _key(fact: Mapping[str, Any]) -> str:
    return fact["kind"] + "@" + str(fact["kindVersion"])


def source_tcp_app_contract(
    document: Mapping[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Independent source->INET field contract for TCP client and echo app."""
    apps: dict[str, list[dict[str, Any]]] = {}
    for fact in document["facts"]:
        kind = _key(fact)
        if kind not in KINDS:
            continue
        data = fact["data"]
        if kind == SERVICE_KIND:
            fields = {
                "typename": "TcpEchoApp",
                "localAddress": "",
                "localPort": data["listenPort"],
            }
        else:
            fields = {
                "typename": "TcpSessionApp",
                "connectAddress": str(ipaddress.IPv4Address(data["destinationAddress"])),
                "connectPort": data["destinationPort"],
                "sendBytes": {"type": "quantity", "value": str(data["sendBytes"]) + "B"},
                "tOpen": {"type": "duration", "value": data["tOpen"]},
                "tSend": {"type": "duration", "value": data["tSend"]},
            }
        apps.setdefault(fact["ownerId"], []).append(fields)
    return apps


def project_v3_tcp_session_to_ir(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    relevant = [fact for fact in document["facts"] if _key(fact) in KINDS]
    if not relevant:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", "typed TCP requires pinned INET 4.7.0")
    elements = {element["id"]: element for element in document["elements"]}
    addresses: dict[str, set[str]] = {}
    for fact in document["facts"]:
        if _key(fact) == "network.ipv4.address@1":
            parent = elements[fact["ownerId"]].get("parentId")
            if parent:
                addresses.setdefault(parent, set()).add(
                    str(ipaddress.IPv4Address(fact["data"]["address"]))
                )
    services: dict[str, dict[str, Any]] = {}
    sources: dict[str, dict[str, Any]] = {}
    for fact in relevant:
        owner = fact.get("ownerId")
        assert_no_raw_application_ownership(
            owner, plan, required_ned_type=HOST_NED_TYPE, binding_label="TCP session @1",
        )
        by_owner = services if _key(fact) == SERVICE_KIND else sources
        if owner in by_owner:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "TCP v1 supports one typed session or listener per device")
        by_owner[owner] = fact
    if not sources or not services or set(sources) & set(services):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "typed TCP requires separate explicit client and echo server hosts")
    extras: list[EngineSetting] = []
    def add(owner: str, path: str, value: Any) -> None:
        extras.append(EngineSetting("module", path, value, module_id=owner))

    for host in sorted(services):
        port = services[host]["data"]["listenPort"]
        add(host, "numApps", 1)
        add(host, "app[0].typename", "TcpEchoApp")
        add(host, "app[0].localAddress", "")
        add(host, "app[0].localPort", port)

    for host in sorted(sources):
        fact = sources[host]
        destinations = [ref["targetId"] for ref in fact["references"]
                        if ref["role"] == "destination"]
        if len(destinations) != 1:
            raise DocumentError("INVALID_FACT_REFERENCE",
                                "TCP v1 source requires one explicit destination host")
        target = destinations[0]
        if target not in services:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "TCP source destination must have a typed listening service")
        data = fact["data"]
        addr = str(ipaddress.IPv4Address(data["destinationAddress"]))
        if addr not in addresses.get(target, set()):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "TCP destination address is not a typed IP of the target")
        if data["destinationPort"] != services[target]["data"]["listenPort"]:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "TCP connectPort mismatches declared listener port")
        open_time, send_time = duration_seconds(data["tOpen"]), duration_seconds(data["tSend"])
        if not (0 <= open_time <= send_time <= duration_seconds(plan.time_limit)):
            raise DocumentError("INVALID_DURATION",
                                "TCP session times must be monotonic and inside simTimeLimit")
        add(host, "numApps", 1)
        add(host, "app[0].typename", "TcpSessionApp")
        add(host, "app[0].connectAddress", addr)
        add(host, "app[0].connectPort", data["destinationPort"])
        add(host, "app[0].sendBytes", {
            "type": "quantity", "value": str(data["sendBytes"]) + "B",
        })
        add(host, "app[0].tOpen", {"type": "duration", "value": data["tOpen"]})
        add(host, "app[0].tSend", {"type": "duration", "value": data["tSend"]})
    return replace(plan, settings=plan.settings + tuple(extras))
