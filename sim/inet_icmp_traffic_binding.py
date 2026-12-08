"""Versioned v3 ICMP application stimulus mapped to pinned INET PingApp.

No ICMP protocol is simulated here. A compiled PingApp is not engine evidence.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import replace
from decimal import Decimal
from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting

INET_VERSION = "4.7.0"
BINDING_ID = "inet-4.7.0-icmp-ping-app-v2"
KIND = "network.traffic.icmp"
VERSION = 2
NODE_TYPES = frozenset({"inet.node.inet.StandardHost", "inet.node.inet.AdhocHost"})
_UNITS = {"ns": Decimal("0.000000001"), "us": Decimal("0.000001"),
          "ms": Decimal("0.001"), "s": Decimal(1), "min": Decimal(60), "h": Decimal(3600)}


def _seconds(value: str) -> Decimal:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ns|us|ms|s|min|h)", value)
    if not match:
        raise DocumentError("INVALID_DURATION", "invalid typed ICMP duration")
    return Decimal(match.group(1)) * _UNITS[match.group(2)]


def source_icmp_app_contract(
    document: Mapping[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Independently map every original ICMP @2 fact to one full PingApp.

    Host and provisional slot order is stable by fact ID, matching the
    published adapter contract, not the renderer's mutable IR output.
    """
    apps: dict[str, list[dict[str, Any]]] = {}
    probes = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] == KIND and fact["kindVersion"] == VERSION),
        key=lambda fact: fact["id"],
    )
    for fact in probes:
        data = fact["data"]
        apps.setdefault(fact["ownerId"], []).append({
            "typename": "PingApp",
            "destAddr": str(ipaddress.IPv4Address(data["destinationAddress"])),
            "startTime": {"type": "duration", "value": data["startTime"]},
            "stopTime": {"type": "duration", "value": data["stopTime"]},
        })
    return apps


def project_v3_icmp_to_ir(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
) -> EngineIR:
    """Bind any number of explicit @2 PingApp facts with stable source slots.

    Single-app documents emit precisely their historical INET settings.
    Multiple probes on a host receive deterministic provisional app[i] slots,
    which can be composed with other trusted traffic adapters at the v3/IR
    boundary. Older @1 traffic remains intentionally document-only.
    """
    probes = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] == KIND and fact["kindVersion"] == VERSION),
        key=lambda fact: fact["id"],
    )
    if not probes:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", BINDING_ID + " requires pinned INET 4.7.0")
    from .host_app_composition import MAX_TYPED_APPS_PER_HOST

    elements = {item["id"]: item for item in document["elements"]}
    nodes = {node.identity: node for node in plan.nodes}
    addresses: dict[str, set[str]] = {}
    for fact in document["facts"]:
        if fact["kind"] == "network.ipv4.address" and fact["kindVersion"] == 1:
            port = elements[fact["ownerId"]]
            parent = port.get("parentId")
            if parent:
                addresses.setdefault(parent, set()).add(
                    str(ipaddress.IPv4Address(fact["data"]["address"]))
                )
    by_host: dict[str, list[tuple[str, str, str]]] = {}
    for probe in probes:
        source = probe.get("ownerId")
        node = nodes.get(source)
        if node is None or node.ned_type not in NODE_TYPES:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "typed ICMP @2 source lacks a version-bound INET PingApp host type")
        # A non-default NED numApps assignment is authoritative in
        # OMNeT++ and cannot safely be superseded by an INI setting.
        # UDP and TCP typed adapters already reject the same conflict;
        # ICMP must not silently claim its app[0..N] vector is in
        # charge when the original host NED also owns numApps.
        if ("numApps" in node.parameters
                or any(name.startswith("app[") for name in node.parameters)):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                "typed ICMP PingApp conflicts with source NED application parameters",
            )
        if node.ned_type == "inet.node.inet.AdhocHost" and not addresses.get(source):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "typed ad-hoc ICMP requires an explicit source IPv4 address")
        destinations = [ref["targetId"] for ref in probe["references"]
                        if ref["role"] == "destination"]
        if len(destinations) != 1:
            raise DocumentError("INVALID_FACT_REFERENCE", "typed ICMP requires one destination device")
        target = destinations[0]
        address = str(ipaddress.IPv4Address(probe["data"]["destinationAddress"]))
        if address not in addresses.get(target, set()):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "ICMP destination must have this explicit typed IPv4 address")
        start = probe["data"]["startTime"]
        stop = probe["data"]["stopTime"]
        if not (Decimal(0) <= _seconds(start) < _seconds(stop) <= _seconds(plan.time_limit)):
            raise DocumentError("INVALID_DURATION",
                                "probe must start before stop and finish within simTimeLimit")
        for setting in plan.settings:
            name = setting.path.casefold()
            is_app = name == "numapps" or name.startswith("app[")
            if is_app and (setting.scope != "module" or setting.module_id == source):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "typed ICMP owns its source-host application configuration")
        groups = by_host.setdefault(source, [])
        groups.append((address, start, stop))
        if len(groups) > MAX_TYPED_APPS_PER_HOST:
            raise DocumentError("RESOURCE_LIMIT", "too many ICMP probes on one INET host")

    extras: list[EngineSetting] = []
    for source in sorted(by_host):
        instances = by_host[source]
        extras.append(EngineSetting("module", "numApps", len(instances), module_id=source))
        for index, (address, start, stop) in enumerate(instances):
            base = f"app[{index}]."
            extras.extend((
                EngineSetting("module", base + "typename", "PingApp", module_id=source),
                EngineSetting("module", base + "destAddr", address, module_id=source),
                EngineSetting("module", base + "startTime",
                              {"type": "duration", "value": start}, module_id=source),
                EngineSetting("module", base + "stopTime",
                              {"type": "duration", "value": stop}, module_id=source),
            ))
    return replace(plan, settings=plan.settings + tuple(extras))
