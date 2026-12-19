"""Independent replay of the bounded BGP route-change proof from INET .rt."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes

MAX_ROUTE_LOG_BYTES = 16 * 1024 * 1024
PREFIX = "192.168.2.0/24"
NEXT_HOP = "192.168.60.2"
EGRESS = "eth1"
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BGP_OPEN = re.compile(r"myAS\s*=\s*(\d+).*?bgpIdentifier\s*=\s*([0-9.]+)")


def verify_bgp_route_transitions(
    scenario_dir: Path, manifest: Mapping[str, Any], document: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify native route install, withdrawal and reinstall for the fixture.

    This parser asserts only the route table's recorded state. The companion
    native rubric checks BGP OPEN/UPDATE scalars and packet delivery windows.
    """
    if (document.get("id") != "typed-v3-bgpv4-direct-ebgp-route-cycle"
            or document.get("schemaVersion") != 3):
        raise ValueError("BGP route replay received an unexpected source profile")
    try:
        sim_limit = _time_seconds(document.get("simulation", {}).get("simTimeLimit"))
    except ValueError as error:
        raise ValueError("BGP route replay source has an invalid time horizon") from error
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

    facts_by_id = {fact.get("id"): fact for fact in document.get("facts", [])}
    before_probe = facts_by_id.get("bgp-ping-01-before-link-loss")
    during_probe = facts_by_id.get("bgp-ping-02-during-link-loss")
    after_probe = facts_by_id.get("bgp-ping-03-after-link-restore")
    link_down = facts_by_id.get("bgp-break-peer-link")
    link_up = facts_by_id.get("bgp-restore-peer-link")
    if any(item is None for item in (before_probe, during_probe, after_probe, link_down, link_up)):
        raise ValueError("BGP route replay source is missing a phase probe or peer-link fault")
    if (before_probe["kind"] != "network.traffic.icmp" or before_probe["kindVersion"] != 2
            or during_probe["kind"] != "network.traffic.icmp" or during_probe["kindVersion"] != 2
            or after_probe["kind"] != "network.traffic.icmp" or after_probe["kindVersion"] != 2
            or link_down["kind"] != "network.fault.link-down" or link_down["kindVersion"] != 2
            or link_up["kind"] != "network.fault.link-up" or link_up["kindVersion"] != 1):
        raise ValueError("BGP route replay source has unexpected probe or peer-link fact versions")
    try:
        before_start = _time_seconds(before_probe["data"]["startTime"])
        before_stop = _time_seconds(before_probe["data"]["stopTime"])
        during_start = _time_seconds(during_probe["data"]["startTime"])
        during_stop = _time_seconds(during_probe["data"]["stopTime"])
        after_start = _time_seconds(after_probe["data"]["startTime"])
        after_stop = _time_seconds(after_probe["data"]["stopTime"])
        link_down_at = _time_seconds(link_down["data"]["at"])
        link_up_at = _time_seconds(link_up["data"]["at"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("BGP route replay source has invalid phase times") from error
    if not (before_start < before_stop < link_down_at < during_start < during_stop
            < link_up_at < after_start < after_stop < sim_limit):
        raise ValueError("BGP route replay phase probes must bracket the typed peer-link outage")
    during_sample = (during_stop + link_up_at) / 2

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
    operational = [item for item in transitions if Decimal(item["atSeconds"]) < sim_limit]
    if [item["operation"] for item in operational] != ["+R", "-R", "+R"]:
        raise ValueError("INET route log did not show one install, withdrawal and reinstall")
    times = [Decimal(item["atSeconds"]) for item in operational]
    if not (times[0] < before_stop < link_down_at < times[1] < during_sample
            < link_up_at < times[2] < after_start):
        raise ValueError("INET route changes did not straddle the source-owned phase samples")

    def present(at: Decimal) -> bool:
        state = False
        for item in operational:
            if Decimal(item["atSeconds"]) > at:
                break
            state = item["operation"] != "-R"
        return state

    sample_times = {"before": before_stop, "during": during_sample, "after": after_start}
    windows = {name: present(at) for name, at in sample_times.items()}
    if windows != {"before": True, "during": False, "after": True}:
        raise ValueError("INET route state at the three source-owned phase samples is incorrect")
    return {
        "claim": "REAL_INET_ROUTING_TABLE_ROUTE_CHANGES_ONLY",
        "routePrefix": PREFIX,
        "nextHop": NEXT_HOP,
        "egressInterface": EGRESS,
        "routePresentAtPhaseSamples": windows,
        "routeSampleAtSeconds": {name: str(at) for name, at in sample_times.items()},
        "transitions": operational,
        "rawRouteLogSha256": digest,
        "routeSourceFieldVerified": False,
    }


def _time_seconds(value: Any) -> Decimal:
    if not isinstance(value, str) or not value.endswith("s"):
        raise ValueError("duration must be represented in seconds")
    try:
        parsed = Decimal(value[:-1])
    except InvalidOperation as error:
        raise ValueError("duration must contain valid decimal seconds") from error
    if not parsed.is_finite() or parsed < 0:
        raise ValueError("duration must be finite and nonnegative")
    return parsed


def verify_bgp_open_identifiers(
    scenario_dir: Path, manifest: Mapping[str, Any], document: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify hash-bound native BGP OPEN log fields match typed AS and IDs."""
    if document.get("id") != "typed-v3-bgpv4-direct-ebgp-route-cycle":
        raise ValueError("BGP OPEN replay received an unexpected source profile")
    facts = [fact for fact in document.get("facts", [])
             if fact.get("kind") == "network.routing.bgpv4.instance"
             and fact.get("kindVersion") == 1]
    if len(facts) != 2:
        raise ValueError("BGP OPEN source must contain exactly two typed peer facts")
    expected: set[tuple[int, str]] = set()
    elements = {item.get("id"): item for item in document.get("elements", [])}
    for fact in facts:
        references = [ref.get("targetId") for ref in fact.get("references", [])
                      if ref.get("role") == "peering-interface"]
        if len(references) != 1:
            raise ValueError("BGP OPEN source needs one explicit peer interface per router")
        addresses = [row for row in document.get("facts", [])
                     if row.get("kind") == "network.ipv4.address"
                     and row.get("kindVersion") == 1
                     and row.get("ownerId") == references[0]]
        if len(addresses) != 1:
            raise ValueError("BGP OPEN peer interface needs one typed IPv4 address")
        try:
            as_number = fact["data"]["asNumber"]
            router_id = ipaddress.IPv4Address(fact["data"]["routerId"])
            interface_address = ipaddress.IPv4Address(addresses[0]["data"]["address"])
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("BGP OPEN source identity fields are invalid") from error
        if (type(as_number) is not int or as_number < 1
                or router_id != interface_address):
            raise ValueError("BGP OPEN typed router ID must match INET's IPv4 peer-interface identifier")
        if elements.get(fact.get("ownerId"), {}).get("properties", {}).get("binding", {}).get(
                "nedType") != "inet.node.inet.Router":
            raise ValueError("BGP OPEN source owner is not a typed INET Router")
        expected.add((as_number, str(router_id)))
    if len(expected) != 2:
        raise ValueError("BGP OPEN AS/identifier pairs must be unique")

    raw_hashes = manifest.get("rawFilesSha256")
    if not isinstance(raw_hashes, Mapping):
        raise ValueError("BGP OPEN replay manifest has no raw-file hash map")
    log_path = scenario_dir / "run.log"
    raw = read_bounded_regular_bytes(log_path, MAX_ROUTE_LOG_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if raw_hashes.get("run.log") != digest:
        raise ValueError("native BGP OPEN log does not match the raw manifest")
    try:
        log_text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("native BGP OPEN log is not UTF-8") from error

    observed: set[tuple[int, str]] = set()
    for line in log_text.splitlines():
        if "BgpOpenMessage" not in line:
            continue
        normalized = _ANSI_ESCAPE.sub("", line)
        match = _BGP_OPEN.search(normalized)
        if match:
            observed.add((int(match.group(1)), str(ipaddress.IPv4Address(match.group(2)))))
    if not expected <= observed:
        raise ValueError("native BGP OPEN identifier fields do not match the typed source")
    return {
        "claim": "HASH_BOUND_INET_BGP_OPEN_SOURCE_IDENTIFIERS",
        "rawRunLogSha256": digest,
        "observedIdentityPairs": [
            {"asNumber": as_number, "routerId": router_id}
            for as_number, router_id in sorted(expected)
        ],
    }
