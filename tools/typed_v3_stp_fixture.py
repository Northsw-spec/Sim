"""A three-bridge typed RSTP ring retaining the proven product observer."""
from __future__ import annotations
import json
from pathlib import Path
from sim.semantic_v3 import migrate_v1_to_v3

ROOT=Path(__file__).resolve().parents[1]


def typed_stp_document():
    inventory=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
    old=json.loads((ROOT/"tests/fixtures/g3/rstp-ring.json").read_text(encoding="utf-8"))
    doc=migrate_v1_to_v3(old,inventory)
    # This native v3 product fixture does not inherit legacy G3 catalogue approval.
    doc["id"]="typed-v3-rstp-ring"
    for element in doc["elements"]:
        if element["kind"] != "network.device":
            continue
        binding=element["properties"]["binding"]
        params=binding["parameters"]
        if params.get("hasStp") is True and params.get("spanningTreeProtocol") == "Rstp":
            del params["hasStp"]
            del params["spanningTreeProtocol"]
            doc["facts"].append({
                "id":"stp-"+element["id"],
                "kind":"network.layer2.stp.instance","kindVersion":1,
                "ownerId":element["id"],"data":{"protocol":"rstp"},"references":[],
            })
    return doc
