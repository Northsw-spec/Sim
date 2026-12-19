"""Independent replay of bounded RIPv2 routes from hash-bound INET .rt output."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes

MAX_ROUTE_LOG_BYTES = 16 * 1024 * 1024
EXPECTED_PREFIX = ipaddress.IPv4Network("192.168.2.0/24")
EXPECTED_NEXT_HOP = ipaddress.IPv4Address("192.168.60.2")
EXPECTED_EGRESS = "eth1"


def _time(value: Any) -> Decimal:
    if not isinstance(value, str) or not value.endswith("s"):
        raise ValueError("RIPv2 source time must be an explicit duration in seconds")
    try:
        result = Decimal(value[:-1])
    except InvalidOperation as error:
        raise ValueError("RIPv2 source duration is malformed") from error
    if not result.is_finite() or result < 0:
        raise ValueError("RIPv2 source duration must be finite and nonnegative")
    return result


def verify_ripv2_route_state(
    scenario_dir: Path, manifest: Mapping[str, Any], document: Mapping[str, Any],
) -> dict[str, Any]:
    """Prove router A's dynamic route presence or absence for the exact fixture."""
    positive_id = "typed-v3-ripv2-direct-pair-positive"
    negative_id = "typed-v3-ripv2-peer-interface-disabled"
    identity = document.get("id")
    if identity not in {positive_id, negative_id} or document.get("schemaVersion") != 3:
        raise ValueError("RIPv2 route replay received an unexpected source profile")
    expect_route = identity == positive_id
    by_id = {fact.get("id"): fact for fact in document.get("facts", [])}
    probe = by_id.get("ripv2-icmp-through-learned-route")
    instances = [fact for fact in document.get("facts", [])
                 if fact.get("kind") == "network.routing.ripv2.instance"
                 and fact.get("kindVersion") == 1]
    interfaces = [fact for fact in document.get("facts", [])
                  if fact.get("kind") == "network.routing.ripv2.interface"
                  and fact.get("kindVersion") == 1]
    if (probe is None or probe.get("ownerId") != "host-a"
            or probe.get("data", {}).get("destinationAddress") != "192.168.2.2"
            or {fact.get("ownerId") for fact in instances} != {"router-a", "router-b"}
            or len(instances) != 2 or len(interfaces) != 4):
        raise ValueError("RIPv2 route replay source is missing the reviewed instance or packet facts")
    if any(fact.get("kind") == "network.ipv4.static-route"
           and fact.get("ownerId") in {"router-a", "router-b"}
           for fact in document.get("facts", [])):
        raise ValueError("RIPv2 route replay source includes a router-owned static route")
    interface_modes = {
        fact.get("ownerId"): fact.get("data", {}).get("mode") for fact in interfaces
    }
    expected_mode = "NoRIP" if not expect_route else "SplitHorizonPoisonedReverse"
    if interface_modes.get("if-router-a-ethg-1") != expected_mode:
        raise ValueError("RIPv2 source's causal peer-interface mode was changed")
    try:
        sample = _time(probe["data"]["startTime"])
        sim_limit = _time(document["simulation"]["simTimeLimit"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("RIPv2 source has an invalid probe or simulation time") from error
    if not sample < sim_limit:
        raise ValueError("RIPv2 route sample must fall inside the simulation horizon")

    raw_hashes = manifest.get("rawFilesSha256")
    if not isinstance(raw_hashes, Mapping):
        raise ValueError("RIPv2 native replay manifest has no raw-file hash map")
    route_logs = sorted((scenario_dir / "results").glob("*.rt"))
    if len(route_logs) != 1:
        raise ValueError("RIPv2 scenario must contain exactly one native routing-table log")
    route_path = route_logs[0]
    raw = read_bounded_regular_bytes(route_path, MAX_ROUTE_LOG_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    relative = route_path.relative_to(scenario_dir).as_posix()
    if raw_hashes.get(relative) != digest:
        raise ValueError("RIPv2 route log does not match the independently replayed raw manifest")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("RIPv2 routing-table log is not UTF-8") from error

    transitions: list[dict[str, str]] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 8 or fields[0] not in {"+R", "-R", "*R"}:
            continue
        if not fields[3].endswith(".R1") or fields[5] != str(EXPECTED_PREFIX):
            continue
        try:
            at = Decimal(fields[2].removesuffix("s"))
            next_hop = ipaddress.IPv4Address(fields[6])
        except (InvalidOperation, ValueError) as error:
            raise ValueError("RIPv2 native route line has malformed time or next hop") from error
        if not at.is_finite() or at < 0:
            raise ValueError("RIPv2 native route line has invalid time")
        if next_hop != EXPECTED_NEXT_HOP or fields[7] != EXPECTED_EGRESS:
            raise ValueError("RIPv2 route used an unexpected next hop or egress interface")
        transitions.append({"atSeconds": str(at), "operation": fields[0]})
    transitions.sort(key=lambda item: Decimal(item["atSeconds"]))

    present = False
    state_at_sample = False
    for item in transitions:
        at = Decimal(item["atSeconds"])
        if at <= sample:
            present = item["operation"] != "-R"
            state_at_sample = present
        elif not expect_route and item["operation"] != "-R":
            present = True
    if expect_route and (not state_at_sample or not present):
        raise ValueError("INET routing table did not install the RIPv2 route before the source ping")
    if not expect_route and any(item["operation"] != "-R" for item in transitions):
        raise ValueError("disabled RIPv2 peer still installed the remote route")
    return {
        "claim": "REAL_INET_ROUTING_TABLE_RIPV2_ROUTE_STATE",
        "routePrefix": str(EXPECTED_PREFIX),
        "nextHop": str(EXPECTED_NEXT_HOP),
        "egressInterface": EXPECTED_EGRESS,
        "expectedPresent": expect_route,
        "routePresentAtPingStart": state_at_sample,
        "transitions": transitions,
        "rawRouteLogSha256": digest,
    }
