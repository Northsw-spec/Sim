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
NODE_TYPE = "inet.node.inet.StandardHost"
_UNITS = {"ns": Decimal("0.000000001"), "us": Decimal("0.000001"),
          "ms": Decimal("0.001"), "s": Decimal(1), "min": Decimal(60), "h": Decimal(3600)}


def _seconds(value: str) -> Decimal:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ns|us|ms|s|min|h)", value)
    if not match:
        raise DocumentError("INVALID_DURATION", "invalid typed ICMP duration")
    return Decimal(match.group(1)) * _UNITS[match.group(2)]


def project_v3_icmp_to_ir(document: dict[str, Any], plan: EngineIR,
                       inventory: Mapping[str, Any]) -> EngineIR:
    """Bind the explicit @2 fact; older @1 traffic remains document-only."""
    probes = [f for f in document["facts"] if f["kind"] == KIND and f["kindVersion"] == VERSION]
    if not probes:
        return plan
    if inventory.get("inet", {}).get("version") != INET_VERSION:
        raise DocumentError("UNSUPPORTED_BINDING", BINDING_ID + " requires pinned INET 4.7.0")
    elements = {e["id"]: e for e in document["elements"]}
    nodes = {node.identity: node for node in plan.nodes}
    addresses: dict[str, set[str]] = {}
    for f in document["facts"]:
        if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1:
            port = elements[f["ownerId"]]
            parent = port.get("parentId")
            if parent:
                addresses.setdefault(parent, set()).add(str(ipaddress.IPv4Address(f["data"]["address"])))

    sources: set[str] = set()
    extras: list[EngineSetting] = []
    for probe in probes:
        source = probe.get("ownerId")
        if source in sources:
            raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                "multiple PingApp probes require an explicit multi-app contract")
        sources.add(source)
        node = nodes.get(source)
        if node is None or node.ned_type != NODE_TYPE:
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "typed ICMP @2 currently binds only inet StandardHost")
        destinations = [r["targetId"] for r in probe["references"] if r["role"] == "destination"]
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
            raise DocumentError("INVALID_DURATION", "probe must start before stop and finish within simTimeLimit")
        for setting in plan.settings:
            name = setting.path.casefold()
            is_app = name == "numapps" or name.startswith("app[")
            if is_app and (setting.scope != "module" or setting.module_id == source):
                raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                                    "typed ICMP owns the source host application configuration")
        extras.extend((
            EngineSetting("module", "numApps", 1, module_id=source),
            EngineSetting("module", "app[0].typename", "PingApp", module_id=source),
            EngineSetting("module", "app[0].destAddr", address, module_id=source),
            EngineSetting("module", "app[0].startTime", {"type": "duration", "value": start}, module_id=source),
            EngineSetting("module", "app[0].stopTime", {"type": "duration", "value": stop}, module_id=source),
        ))
    return replace(plan, settings=plan.settings + tuple(extras))
