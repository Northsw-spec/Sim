"""Replay the bounded EIGRP-only route-learning fixture from native .rt bytes."""
from __future__ import annotations

import hashlib
from decimal import Decimal, InvalidOperation
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any, Mapping

from .duration_values import duration_seconds
from .evidence_io import read_bounded_regular_bytes

MAX_ROUTE_LOG_BYTES = 16 * 1024 * 1024


def verify_eigrp_route_state(root: Path, manifest: Mapping[str, Any],
                             document: Mapping[str, Any]) -> dict[str, Any]:
    identity = document.get("id")
    if document.get("schemaVersion") != 3 or identity not in {
            "typed-v3-eigrp-direct-pair", "typed-v3-eigrp-passive-peer"}:
        raise ValueError("unexpected EIGRP proof source")
    positive = identity == "typed-v3-eigrp-direct-pair"
    facts = document["facts"]
    instances = [f for f in facts if f["kind"] == "network.routing.eigrp" and f["kindVersion"] == 1]
    if len(instances) != 2 or {f["ownerId"] for f in instances} != {"router-a", "router-b"}:
        raise ValueError("EIGRP proof requires the two reviewed routers")
    a = next(f for f in instances if f["ownerId"] == "router-a")
    b = next(f for f in instances if f["ownerId"] == "router-b")
    if (a["data"]["asNumber"] != b["data"]["asNumber"]
            or {r["targetId"] for r in a["references"] if r["role"] == "passive"}
            != ({"if-router-a-eth0"} if positive else {"if-router-a-eth0", "if-router-a-eth1"})
            or {r["targetId"] for r in b["references"] if r["role"] == "passive"} != {"if-router-b-eth1"}):
        raise ValueError("EIGRP proof source has a different AS or passive intervention")
    if any((f["kind"] == "network.ipv4.static-route" or f["kind"].startswith("network.routing."))
           and f["kind"] != "network.routing.eigrp" and f.get("ownerId") in {"router-a", "router-b"}
           for f in facts):
        raise ValueError("EIGRP proof cannot contain competing router routes")
    probe, = (f for f in facts if f["id"] == "eigrp-probe" and f["kind"] == "network.traffic.icmp"
              and f["kindVersion"] == 2 and f["ownerId"] == "host-a")
    if probe["data"]["destinationAddress"] != "192.168.2.2":
        raise ValueError("EIGRP proof probe has a different destination")
    sample = duration_seconds(probe["data"]["startTime"])
    if not 0 <= sample < duration_seconds(document["simulation"]["simTimeLimit"]):
        raise ValueError("EIGRP proof probe has an invalid time")
    logs = sorted((root / "results").glob("*.rt"))
    if len(logs) != 1:
        raise ValueError("EIGRP proof requires exactly one native routing log")
    path = logs[0]
    raw = read_bounded_regular_bytes(path, MAX_ROUTE_LOG_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if manifest.get("rawFilesSha256", {}).get(path.relative_to(root).as_posix()) != digest:
        raise ValueError("EIGRP routing log differs from the native raw manifest")
    transitions = []
    for line in raw.decode("utf-8", errors="strict").splitlines():
        fields = line.split()
        if not fields or fields[0] not in {"+R", "*R", "-R"}:
            continue
        if len(fields) < 8:
            raise ValueError("malformed native routing record")
        if not fields[3].endswith(".R1") or fields[5] != "192.168.2.0/24":
            continue
        try:
            at = Decimal(fields[2].removesuffix("s"))
            next_hop = IPv4Address(fields[6])
        except (InvalidOperation, ValueError) as error:
            raise ValueError("invalid EIGRP route time or next hop") from error
        if (not at.is_finite() or at < 0 or next_hop != IPv4Address("192.168.60.2")
                or fields[7] != "eth1" or fields[4] != "192.168.60.1"):
            raise ValueError("EIGRP route uses an unexpected router ID, next hop or interface")
        transitions.append({"atSeconds": str(at), "operation": fields[0]})
    transitions.sort(key=lambda t: Decimal(t["atSeconds"]))
    present = False
    for event in transitions:
        if Decimal(event["atSeconds"]) <= sample:
            present = event["operation"] != "-R"
    if positive and (not present or not transitions):
        raise ValueError("EIGRP route was not installed before the probe")
    if not positive and any(t["operation"] != "-R" for t in transitions):
        raise ValueError("passive EIGRP peer unexpectedly installed the route")
    return {"claim": "NATIVE_EIGRP_ONLY_ROUTE_STATE_AT_PROBE", "prefix": str(IPv4Network("192.168.2.0/24")),
            "nextHop": "192.168.60.2", "interface": "eth1", "expectedPresent": positive,
            "presentAtProbe": present, "transitions": transitions, "rawRouteLogSha256": digest,
            "routeSourceTypeDirectlyObserved": False}
