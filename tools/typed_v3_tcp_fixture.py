"""V3-native, strict TCP echo transfer across explicit INET 802.1Q VLAN policy."""
from __future__ import annotations

from tools.typed_v3_vlan_fixture import typed_vlan_document, typed_vlan_bad_tag_document


def typed_tcp_vlan_document(*, bad_tag: bool = False):
    doc = typed_vlan_bad_tag_document() if bad_tag else typed_vlan_document()
    doc["id"] = "typed-v3-tcp-vlan-" + ("bad-tag" if bad_tag else "positive")
    doc["inetOverrides"]["settings"] = [
        setting for setting in doc["inetOverrides"]["settings"]
        if not (setting["scope"] == "module"
                and setting.get("moduleId") in {"host-a", "host-b"}
                and (setting["path"] == "numApps" or setting["path"].startswith("app[")))
    ]
    doc["facts"].extend([
        {
            "id": "tcp-echo-listener", "kind": "network.service.tcp-echo",
            "kindVersion": 1, "ownerId": "host-b",
            "data": {"listenPort": 1000}, "references": [],
        },
        {
            "id": "tcp-echo-transfer", "kind": "network.traffic.tcp-session",
            "kindVersion": 1, "ownerId": "host-a",
            "data": {"destinationAddress": "10.42.0.2",
                     "destinationPort": 1000,
                     "sendBytes": 1048576,
                     "tOpen": "0s", "tSend": "0s"},
            "references": [{"role": "destination", "targetId": "host-b"}],
        },
    ])
    return doc
