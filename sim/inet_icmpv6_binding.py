"""Typed IPv6 echo stimulus via the pinned INET PingApp, not an ICMP simulator."""
from __future__ import annotations

import ipaddress
from dataclasses import replace
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting
from .duration_values import duration_seconds
from .inet_ipv6_binding import HOST

BINDING_ID = "inet-4.7.0-icmpv6-echo-v1"
KIND = "network.traffic.icmpv6"


def _probes(document: Mapping[str, Any], plan: EngineIR, inventory: Mapping[str, Any]):
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise DocumentError("UNSUPPORTED_BINDING", "ICMPv6 requires INET 4.7.0")
    nodes = {n.identity: n for n in plan.nodes}
    elements = {e["id"]: e for e in document["elements"]}
    addresses = {}
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv6.address" and fact["kindVersion"] == 1:
            host = elements[fact["ownerId"]]["parentId"]
            addresses.setdefault(host, set()).add(ipaddress.IPv6Address(fact["data"]["address"]))
    dynamic_hosts = {elements[f["ownerId"]]["parentId"] for f in document["facts"]
                     if f["kind"] == "network.ipv6.slaac-client" and f["kindVersion"] == 1}
    probes = sorted((f for f in document["facts"] if f["kind"] == KIND
                     and f["kindVersion"] == 1), key=lambda f: f["id"])
    groups = {}
    for fact in probes:
        host = fact["ownerId"]
        target = [r["targetId"] for r in fact["references"] if r["role"] == "destination"]
        data = fact["data"]
        address = ipaddress.IPv6Address(data["destinationAddress"])
        if (host not in nodes or nodes[host].ned_type != HOST or not (addresses.get(host) or host in dynamic_hosts)
                or len(target) != 1 or target[0] == host
                or address not in addresses.get(target[0], set())):
            raise DocumentError("NOT_SEMANTICALLY_BOUND", "ICMPv6 endpoints need explicit IPv6 addresses")
        if not (0 <= duration_seconds(data["startTime"]) < duration_seconds(data["stopTime"]) <= duration_seconds(plan.time_limit)):
            raise DocumentError("INVALID_DURATION", "ICMPv6 interval must fit the simulation")
        if ("numApps" in nodes[host].parameters
                or any(k.startswith("app[") for k in nodes[host].parameters)
                or any((s.path.casefold() == "numapps" or s.path.casefold().startswith("app["))
                       and (s.scope != "module" or s.module_id == host) for s in plan.settings)):
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY", "ICMPv6 owns its host app configuration")
        groups.setdefault(host, []).append((str(address), data["startTime"], data["stopTime"]))
        if len(groups[host]) > 16:
            raise DocumentError("RESOURCE_LIMIT", "too many ICMPv6 applications on one host")
    return groups


def source_icmpv6_app_contract(document: Mapping[str, Any]):
    apps = {}
    facts = sorted((f for f in document["facts"] if f["kind"] == KIND
                    and f["kindVersion"] == 1), key=lambda f: f["id"])
    for fact in facts:
        data = fact["data"]
        apps.setdefault(fact["ownerId"], []).append({
            "typename": "PingApp", "destAddr": str(ipaddress.IPv6Address(data["destinationAddress"])),
            "startTime": {"type": "duration", "value": data["startTime"]},
            "stopTime": {"type": "duration", "value": data["stopTime"]},
        })
    return apps


def project_v3_icmpv6_to_ir(document: dict[str, Any], plan: EngineIR,
                           inventory: Mapping[str, Any]) -> EngineIR:
    groups = _probes(document, plan, inventory)
    settings = []
    for host in sorted(groups):
        settings.append(EngineSetting("module", "numApps", len(groups[host]), module_id=host))
        for index, (address, start, stop) in enumerate(groups[host]):
            base = f"app[{index}]."
            for key, value in (("typename", "PingApp"), ("destAddr", address),
                               ("startTime", {"type": "duration", "value": start}),
                               ("stopTime", {"type": "duration", "value": stop})):
                settings.append(EngineSetting("module", base + key, value, module_id=host))
    return replace(plan, settings=plan.settings + tuple(settings))
