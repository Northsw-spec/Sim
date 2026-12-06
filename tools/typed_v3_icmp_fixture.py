"""Canonical v3 traffic case used by source and pinned real-engine tests."""
from __future__ import annotations

import json
from pathlib import Path
from sim.semantic_v3 import migrate_v2_to_v3
from tools.run_typed_v2_integration import _base_two_router

ROOT = Path(__file__).resolve().parents[1]


def typed_traffic_document():
    inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
    source = _base_two_router("typed-v3-icmp-integration")
    source["inetOverrides"]["settings"] = [
        item for item in source["inetOverrides"]["settings"]
        if not (item["scope"] == "module" and item.get("moduleId") == "host-a"
                and (item["path"] == "numApps" or item["path"].startswith("app[")))
    ]
    doc = migrate_v2_to_v3(source, inventory)
    doc["facts"].append({
        "id": "probe-1", "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a", "data": {"destinationAddress": "192.168.2.2",
                                   "startTime": "1s", "stopTime": "7s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    return doc, source
