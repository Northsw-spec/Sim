"""Independent replay of the bounded BGP route-change proof from INET .rt."""
from __future__ import annotations

import hashlib
import json
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes

MAX_ROUTE_LOG_BYTES = 16 * 1024 * 1024
PREFIX = "192.168.2.0/24"
NEXT_HOP = "192.168.60.2"
EGRESS = "eth1"


def verify_bgp_route_transitions(
    scenario_dir: Path, manifest: Mapping[str, Any], document: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify native route install, withdrawal and reinstall for the fixture.

    This parser asserts only the route table's recorded state. The companion
    native rubric checks BGP OPEN/UPDATE scalars and packet delivery windows.
    """
    if (document.get("id") != "typed-v3-bgpv4-direct-ebgp-route-cycle"
            or document.get("schemaVersion") != 3
            or document.get("simulation", {}).get("simTimeLimit") != "45s"):
        raise ValueError("BGP route replay received an unexpected source profile")
    elements = {item.get("id"): item for item in document.get("elements", [])}
    router = elements.get("router-a", {}).get("properties", {}).get("binding", {})
    if router.get("nedType") != "inet.node.inet.Router" or router.get("nedName") != "R1":
        raise ValueError("BGP route replay source is not bound to the named INET router")
    for fact in document.get("facts", []):
        if (fact.get("kind") == "network.ipv4.static-route"
                and fact.get("ownerId") in {"router-a", "router-b"}
                and fact.get("data", {}).get("destination") == PREFIX):
            raise ValueError("BGP peer route is also authored as a static route")
        if fact.get("kind", "").startswith("network.routing.ospfv2."):
            raise ValueError("BGP route replay source unexpectedly contains typed OSPF")

    hashes = manifest.get("rawFilesSha256")
    if not isinstance(hashes, Mapping):
        raise ValueError("native replay manifest has no raw-file hash map")
    logs = sorted(scenario_dir.glob("results/*.rt"))
    if len(logs) != 1:
        raise ValueError("expected exactly one original INET routing-table log")
    route_log = logs[0]
    raw = read_bounded_regular_bytes(route_log, MAX_ROUTE_LOG_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    rel = route_log.relative_to(scenario_dir).as_posix()
    if hashes.get(rel) != digest:
        raise ValueError("native route log does not match the independently replayed raw manifest")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("native routing-table log is not UTF-8") from error

    transitions: list[dict[str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        if (len(fields) != 8 or fields[0] not in {"+R", "-R", "*R"}
                or not fields[3].endswith(".R1") or fields[5] != PREFIX):
            continue
        try:
            at = Decimal(fields[2].removesuffix("s"))
        except InvalidOperation as error:
            raise ValueError("native route log has a malformed transition time") from error
        if not at.is_finite() or at < 0:
            raise ValueError("native route log has an invalid transition time")
        if fields[6:] != [NEXT_HOP, EGRESS]:
            raise ValueError("BGP route used an unexpected next hop or egress interface")
        transitions.append({"atSeconds": str(at), "operation": fields[0]})

    transitions.sort(key=lambda item: Decimal(item["atSeconds"]))
    operational = [item for item in transitions if Decimal(item["atSeconds"]) < Decimal(45)]
    if [item["operation"] for item in operational] != ["+R", "-R", "+R"]:
        raise ValueError("INET route log did not show one install, withdrawal and reinstall")
    times = [Decimal(item["atSeconds"]) for item in operational]
    if not (times[0] < Decimal(12) < times[1] < Decimal(20)
            and Decimal(30) < times[2] <= Decimal(38)):
        raise ValueError("INET route changes did not straddle the source-owned link outage windows")

    def present(at: Decimal) -> bool:
        state = False
        for item in operational:
            if Decimal(item["atSeconds"]) > at:
                break
            state = item["operation"] != "-R"
        return state

    windows = {"before": present(Decimal(12)),
               "during": present(Decimal(23)),
               "after": present(Decimal(42))}
    if windows != {"before": True, "during": False, "after": True}:
        raise ValueError("INET route state at the three source-authored probe windows is incorrect")
    return {
        "claim": "REAL_INET_ROUTING_TABLE_ROUTE_CHANGES_ONLY",
        "routePrefix": PREFIX,
        "nextHop": NEXT_HOP,
        "egressInterface": EGRESS,
        "routePresentAtProbeWindows": windows,
        "transitions": operational,
        "rawRouteLogSha256": digest,
        "routeSourceFieldVerified": False,
    }
