"""Isolated source-validated timed cable interruption using real INET ScenarioManager.

Creates an ephemeral NetworkDocument v3 run candidate. Never mutates the
saved network, computes packet delivery, fabricates packet observations, or
asserts recovery merely because a ScenarioManager command was compiled.
"""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
from typing import Any, Mapping

from .domain import DocumentError, validate_document
from .duration_values import duration_seconds
from .inet_link_failure_binding import SCENARIO_TYPE

REQUIRED = frozenset({"document", "linkId", "downAt", "restoreAt"})
_SUPPORTED_TRAFFIC = frozenset({
    ("network.traffic.icmp", 2),
    ("network.traffic.udp-echo", 1),
    ("network.traffic.tcp-session", 1),
})


def prepare_link_fault_probe(payload: dict[str, Any],
                             inventory: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Construct typed INET fault facts; compiler must independently preflight."""
    if not isinstance(payload, dict) or set(payload) != REQUIRED:
        raise ValueError("link fault run needs document, exact linkId, downAt and restoreAt")
    if not isinstance(payload["linkId"], str):
        raise ValueError("linkId must be a canonical source relation ID")
    if not isinstance(payload["downAt"], str) or not (
            payload["restoreAt"] is None or isinstance(payload["restoreAt"], str)):
        raise ValueError("timed fault fields must be explicit durations or null")
    if not isinstance(payload["document"], dict):
        raise ValueError("source document must be an object")
    source = validate_document(payload["document"], inventory)
    if source["schemaVersion"] != 3:
        raise ValueError("timed link fault requires NetworkDocument v3")
    link = next((r for r in source["relations"] if r["id"] == payload["linkId"]), None)
    if link is None or link["kind"] != "network.physical-link":
        raise DocumentError("INVALID_FACT_OWNER", "fault requires an existing physical cable ID")
    if not any((f["kind"], f["kindVersion"]) in _SUPPORTED_TRAFFIC
               for f in source["facts"]):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "an engine-bound source traffic fact is required; no packets are inferred")
    if any(f["kind"] in {"network.fault.link-down", "network.fault.link-up"}
           for f in source["facts"]):
        raise DocumentError("DUPLICATE_SEMANTIC_AUTHORITY",
                            "existing link faults must be edited or explicitly isolated first")
    down = duration_seconds(payload["downAt"])
    limit = duration_seconds(source["simulation"]["simTimeLimit"])
    if not 0 < down < limit:
        raise DocumentError("INVALID_DURATION",
                            "disconnect must occur inside the source simulation interval")
    restore_value = payload["restoreAt"]
    if restore_value is not None:
        restore = duration_seconds(restore_value)
        if not down < restore < limit:
            raise DocumentError("INVALID_DURATION",
                                "reconnect must follow disconnect before simulation ends")
        # A custom channel cannot be reconnected faithfully by the current
        # INET adapter; refuse BEFORE enqueuing a worker.
        if (not link["properties"].get("channelType")
                or link["properties"].get("channelParameters")):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "reconnect requires a typed channel without custom parameters")
    source_digest = hashlib.sha256(json.dumps(
        source, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        allow_nan=False).encode("utf-8")).hexdigest()
    candidate = copy.deepcopy(source)
    scenario_managers = [e for e in candidate["elements"] if
        e["kind"] == "network.device" and
        e["properties"].get("binding", {}).get("nedType") == SCENARIO_TYPE]
    if len(scenario_managers) > 1:
        raise DocumentError("MISSING_BINDING", "exactly one ScenarioManager is supported")
    added_manager = False
    if not scenario_managers:
        used_ids = {item["id"] for name in ("elements", "relations", "facts")
                    for item in candidate[name]}
        scenario_id = "ui-link-scenario-" + secrets.token_hex(8)
        while scenario_id in used_ids:
            scenario_id = "ui-link-scenario-" + secrets.token_hex(8)
        candidate["elements"].append({
            "id": scenario_id, "kind": "network.device",
            "properties": {"binding": {
                "engine": "inet", "nedType": SCENARIO_TYPE,
                "nedName": "uiScenarioManager",
                "gateSizes": {}, "parameters": {},
            }},
        })
        added_manager = True
    fid = "ui-link-break-" + secrets.token_hex(8)
    candidate["facts"].append({
        "id": fid, "kind": "network.fault.link-down", "kindVersion": 2,
        "ownerId": link["id"], "data": {"at": payload["downAt"]}, "references": [],
    })
    if restore_value is not None:
        candidate["facts"].append({
            "id": "ui-link-restore-" + secrets.token_hex(8),
            "kind": "network.fault.link-up", "kindVersion": 1,
            "ownerId": link["id"], "data": {"at": restore_value}, "references": [],
        })
    candidate = validate_document(candidate, inventory)
    metadata = {
        "sourceDocumentId": source["id"], "sourceRevision": source["revision"],
        "sourceDocumentSha256": source_digest,
        "linkId": link["id"], "sourcePortId": link["sourceId"],
        "targetPortId": link["targetId"],
        "downAt": payload["downAt"], "restoreAt": restore_value,
        "temporaryScenarioManagerAdded": added_manager,
        "originalNetworkModified": False, "physicalTransitionObserved": False,
        "packetLossObserved": False, "recoveryVerified": False,
        "claim": "REAL_INET_LINK_FAULT_RUN_WITHOUT_PACKET_DELIVERY_PROOF",
    }
    return candidate, metadata
