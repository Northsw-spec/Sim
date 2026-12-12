"""Explicit OSPFv2 area mismatch on a multi-area router for real-engine proof."""
from __future__ import annotations

from tools.typed_v3_ospf_fixture import typed_ospf_document


def typed_ospf_area_mismatch_document():
    doc = typed_ospf_document()
    doc["id"] = "typed-v3-ospfv2-area-mismatch"
    doc["facts"].append({
        "id": "ospf-area-1", "kind": "network.routing.ospfv2.area", "kindVersion": 1,
        "data": {"areaId": "0.0.0.1", "ranges": ["192.168.60.0/24"]},
        "references": [],
    })
    instance = next(f for f in doc["facts"] if f["id"] == "ospf-router-b")
    instance["kindVersion"] = 2
    # @2 removes the router-wide area: interface facts are the authority.
    del instance["data"]["areaId"]
    interface = next(f for f in doc["facts"] if f["id"] == "ospf-router-b-eth0")
    interface["data"]["areaId"] = "0.0.0.1"
    return doc
