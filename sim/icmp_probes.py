"""Source-validated isolated ICMP probes for the pinned INET runner.

This constructs an ephemeral NetworkDocument v3 run candidate, NEVER a packet
trace, routing decision, transport substitute, RTT or implicit project write.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import secrets
from typing import Any, Mapping

from .domain import DocumentError, validate_document

STANDARD_HOST = "inet.node.inet.StandardHost"
REQUIRED = frozenset({
    "document", "sourceInterfaceId", "sourceIPv4", "destinationIPv4",
    "requestTtl", "replyTtl", "acknowledgeUnboundTtl",
})


def prepare_icmp_probe(payload: dict[str, Any], inventory: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Construct and validate a real PingApp stimulus without asserting delivery."""
    if not isinstance(payload, dict) or set(payload) not in (REQUIRED, REQUIRED | {"captureEthernetPcap"}):
        raise ValueError("isolated probe requires a document, exact source/destination and explicit TTL acknowledgement")
    if type(payload.get("captureEthernetPcap", False)) is not bool:
        raise ValueError("captureEthernetPcap must be an explicit boolean")
    for field in ("requestTtl", "replyTtl"):
        value = payload[field]
        if type(value) is not int or not 1 <= value <= 255:
            raise ValueError(field + " must be an integer from 1 through 255")
    if payload["acknowledgeUnboundTtl"] is not True:
        raise ValueError("INET PingApp TTL/reply TTL are unbound: explicit acknowledgement is required")
    if not isinstance(payload["sourceInterfaceId"], str):
        raise ValueError("sourceInterfaceId must be a stable source port ID")
    if not isinstance(payload["sourceIPv4"], str) or not isinstance(payload["destinationIPv4"], str):
        raise ValueError("the source and destination must be explicitly supplied IPv4 addresses")
    source = validate_document(payload["document"], inventory)
    if source["schemaVersion"] != 3:
        raise ValueError("isolated ICMP probe requires NetworkDocument v3")
    port_id = payload["sourceInterfaceId"]
    by_id = {e["id"]: e for e in source["elements"]}
    port = by_id.get(port_id)
    if port is None or port["kind"] != "network.interface":
        raise DocumentError("INVALID_FACT_REFERENCE", "probe source must be an existing network.interface")
    source_id = port.get("parentId")
    node = by_id.get(source_id)
    if (node is None or node["kind"] != "network.device"
            or node.get("properties", {}).get("binding", {}).get("nedType") != STANDARD_HOST):
        raise DocumentError("NOT_SEMANTICALLY_BOUND", "typed ICMP probe requires an explicitly bound INET StandardHost")
    source_ip = str(ipaddress.IPv4Address(payload["sourceIPv4"]))
    dest_ip = str(ipaddress.IPv4Address(payload["destinationIPv4"]))
    source_ports = {e["id"] for e in source["elements"] if
                    e["kind"] == "network.interface" and e.get("parentId") == source_id}
    addresses = [
        (f["ownerId"], str(ipaddress.IPv4Address(f["data"]["address"])))
        for f in source["facts"]
        if f["kind"] == "network.ipv4.address" and f["kindVersion"] == 1
        and f.get("ownerId") in source_ports
    ]
    if len(addresses) != 1 or addresses[0] != (port_id, source_ip):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "source host must have exactly one documented IPv4 on the selected interface")
    destinations = []
    for fact in source["facts"]:
        if fact["kind"] != "network.ipv4.address" or fact["kindVersion"] != 1:
            continue
        if str(ipaddress.IPv4Address(fact["data"]["address"])) != dest_ip:
            continue
        target_port = by_id.get(fact.get("ownerId"))
        if target_port and target_port["kind"] == "network.interface":
            target = by_id.get(target_port.get("parentId"))
            if target and target["kind"] == "network.device":
                destinations.append(target["id"])
    if len(destinations) != 1 or destinations[0] == source_id:
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "destination IPv4 must identify exactly one different documented device")
    candidate = copy.deepcopy(source)
    previous_traffic = len([f for f in candidate["facts"] if f["kind"].startswith("network.traffic.")])
    candidate["facts"] = [f for f in candidate["facts"] if not f["kind"].startswith("network.traffic.")]
    candidate["facts"].append({
        "id": "ui-probe-" + secrets.token_hex(8),
        "kind": "network.traffic.icmp", "kindVersion": 2, "ownerId": source_id,
        "data": {"destinationAddress": dest_ip, "startTime": "0.2s", "stopTime": "1.5s"},
        "references": [{"role": "destination", "targetId": destinations[0]}],
    })
    candidate["simulation"] = {**candidate["simulation"], "simTimeLimit": "2s"}
    candidate = validate_document(candidate, inventory)
    fingerprint = hashlib.sha256(json.dumps(source, sort_keys=True, ensure_ascii=False,
                                separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()
    metadata = {
        "sourceDocumentId": source["id"], "sourceRevision": source["revision"],
        "sourceDocumentSha256": fingerprint, "probeSourceId": source_id,
        "probeSourceInterfaceId": port_id, "probeSourceIPv4": source_ip,
        "probeDestinationIPv4": dest_ip, "excludedExistingTrafficFacts": previous_traffic,
        "ttlApplied": False, "packetPathObservable": False,
        "captureEthernetPcapRequested": payload.get("captureEthernetPcap", False),
        "claim": "REAL_INET_RUN_WITHOUT_VERIFIED_PORT_TO_PORT_TRACE",
    }
    return candidate, metadata
