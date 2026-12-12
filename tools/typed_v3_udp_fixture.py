"""Versioned UDP source and echo service, routed by genuine INET OSPFv2."""
from __future__ import annotations

from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_ospf_negative_fixture import typed_ospf_area_mismatch_document


def typed_udp_echo_document(*, area_mismatch: bool = False):
    doc = typed_ospf_area_mismatch_document() if area_mismatch else typed_ospf_document()
    doc["id"] = "typed-v3-udp-ospf-" + ("area-mismatch" if area_mismatch else "positive")
    doc["inetOverrides"]["settings"] = [
        setting for setting in doc["inetOverrides"]["settings"]
        if not (setting["scope"] == "module"
                and setting.get("moduleId") in {"host-a", "host-b"}
                and (setting["path"] == "numApps" or setting["path"].startswith("app[")))
    ]
    doc["facts"].extend([
        {
            "id": "udp-echo-server", "kind": "network.service.udp-echo",
            "kindVersion": 1, "ownerId": "host-b",
            "data": {"listenPort": 1234}, "references": [],
        },
        {
            "id": "udp-echo-source", "kind": "network.traffic.udp-echo",
            "kindVersion": 1, "ownerId": "host-a",
            "data": {
                "destinationAddress": "192.168.2.2",
                "destinationPort": 1234,
                "messageBytes": 32,
                "sendInterval": "1s",
                "startTime": "35s",
                "stopTime": "45s",
            },
            "references": [{"role": "destination", "targetId": "host-b"}],
        },
    ])
    return doc
