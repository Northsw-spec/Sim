"""Replay bounded native AODV route-discovery diagnostics from the run log.

This observes INET's routing messages and the separately asserted PingApp
counters. It makes no claim about raw packet contents or multi-hop routing.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Mapping

from .evidence_io import read_bounded_regular_bytes

MAX_LOG_BYTES = 16 * 1024 * 1024
_REQUEST = ("AODV Route Request arrived with source addr: 192.168.42.1"
            " originator addr: 192.168.42.1 destination addr: 192.168.42.2")
_DISCOVERY = ("Starting route discovery with originator 192.168.42.1"
              " and destination 192.168.42.2")
_REPLY = ("AODV Route Reply arrived with source addr: 192.168.42.2"
          " originator addr: 192.168.42.1 destination addr: 192.168.42.2")


def verify_aodv_discovery(root: Path, manifest: Mapping[str, Any],
                          document: Mapping[str, Any]) -> dict[str, Any]:
    identity = document.get("id")
    if document.get("schemaVersion") != 3 or identity not in {
            "typed-v3-aodv-discovery", "typed-v3-aodv-no-destination"}:
        raise ValueError("unexpected AODV discovery proof source")
    enabled = identity == "typed-v3-aodv-discovery"
    owners = [f["ownerId"] for f in document["facts"]
              if f["kind"] == "network.routing.aodv" and f["kindVersion"] == 1]
    if sorted(owners) != (["host-a", "host-b"] if enabled else ["host-a"]):
        raise ValueError("AODV proof has different typed protocol owners")
    raw = read_bounded_regular_bytes(root / "run.log", MAX_LOG_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if manifest.get("rawFilesSha256", {}).get("run.log") != digest:
        raise ValueError("AODV native log differs from its evidence manifest")
    log = raw.decode("utf-8", errors="strict")
    counts = {"discovery": log.count(_DISCOVERY), "requests": log.count(_REQUEST),
              "replies": log.count(_REPLY)}
    if (counts["discovery"] < 1 or (enabled and (counts["requests"] < 1 or counts["replies"] < 1))
            or (not enabled and counts["replies"] != 0)):
        raise ValueError("native AODV route discovery contradicts the source profile")
    return {"claim": "NATIVE_AODV_ROUTE_DISCOVERY_DIAGNOSTICS",
            "destinationEnabled": enabled, "counts": counts, "logSha256": digest,
            "packetContentsVerified": False}
