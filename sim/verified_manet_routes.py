"""Replay bounded native GPSR diagnostics and DSDV route-install messages.

The GPSR proof covers direct neighbors, not perimeter routing. The DSDV proof
covers direct host-route installation, not complete table advertisements.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes

MAX_LOG_BYTES = 16 * 1024 * 1024


def verify_manet_routes(root: Path, manifest: Mapping[str, Any],
                        document: Mapping[str, Any]) -> dict[str, Any]:
    from tools.typed_v3_manet_fixture import CASE_IDS, manet_document
    identity = document.get("id")
    if identity not in CASE_IDS or document != manet_document(identity):
        raise ValueError("unexpected MANET proof source")
    raw = read_bounded_regular_bytes(root / "run.log", MAX_LOG_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if manifest.get("rawFilesSha256", {}).get("run.log") != digest:
        raise ValueError("MANET native log differs from its manifest")
    log = raw.decode("utf-8", errors="strict")
    if "-gpsr-" in identity:
        distant = identity.endswith("distant")
        counts = {
            "beaconsFromDestination": log.count("Processing beacon: address = 192.168.42.2,"),
            "nextHopsToDestination": log.count(
                "destination = 192.168.42.2, nextHop: 192.168.42.2"),
            "droppedWithoutNextHop": len(re.findall(
                r"No next hop found, dropping packet: source = (?:<unspec>|192\.168\.42\.1|0\.0\.0\.0), "
                r"destination = 192\.168\.42\.2(?:\s|$)", log)),
        }
        if distant:
            if counts["beaconsFromDestination"] or counts["nextHopsToDestination"] or not counts["droppedWithoutNextHop"]:
                raise ValueError("distant GPSR control did not fail without a neighbor: " + str(counts))
        elif not counts["beaconsFromDestination"] or not counts["nextHopsToDestination"]:
            raise ValueError("GPSR did not receive a beacon and select the direct next hop")
        return {"claim": "NATIVE_GPSR_DIRECT_NEIGHBOR_DIAGNOSTICS",
                "planarization": "RNG" if identity.endswith("rng") else "GG",
                "distant": distant, "counts": counts, "logSha256": digest,
                "perimeterVerified": False, "packetContentsVerified": False}
    enabled = identity == "typed-v3-dsdv-discovery"
    # INET 4.7.0's Ipv4Route abbreviation does not name MANET.
    # DsdvIpv4Route adds the sequence number and expiry to the route string.
    route = re.compile(
        r"add route \?\?\? 192\.168\.42\.2/32 gw:192\.168\.42\.2 "
        r"metric:1 if:wlan0 seqNo:([0-9]+) expiryTime:([0-9.]+)")
    sequences = [int(match.group(1)) for match in route.finditer(log)]
    count = len(sequences)
    if bool(count) != enabled:
        raise ValueError("DSDV native route installation contradicts the source profile")
    return {"claim": "NATIVE_DSDV_DIRECT_HOST_ROUTE_INSTALLATION",
            "destinationEnabled": enabled, "destinationRouteAdditions": count,
            "sequenceNumbers": sequences,
            "logSha256": digest, "fullTableUpdatesVerified": False}
