"""Canonical v3 product WLAN fixture: two typed IPv4 hosts and PingApp.

The test uses the same registered source document and INET engine adapter
as the desktop application. It has no separate sidecar execution path.
"""
from __future__ import annotations

RADIO = "inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211ScalarRadioMedium"


def typed_adhoc_ping_document(*, distant: bool = False) -> dict:
    def host(identity: str, name: str, x: int) -> dict:
        return {"id": identity, "kind": "network.device", "properties": {"binding": {
            "engine": "inet", "nedType": "inet.node.inet.AdhocHost",
            "nedName": name, "nedPosition": {"x": x, "y": 120},
            "gateSizes": {}, "parameters": {"numWlanInterfaces": 1},
        }}}

    def setting(identity: str, path: str, value: object) -> dict:
        return {"scope": "module", "moduleId": identity, "path": path, "value": value}

    document = {
        "schemaVersion": 3,
        "id": "v3-typed-adhoc-far-icmp-control" if distant else "v3-typed-adhoc-near-icmp",
        "revision": 0,
        "elements": [
            host("host-a", "hostA", 180),
            host("host-b", "hostB", 90000 if distant else 200),
            {"id": "medium", "kind": "network.module", "properties": {
                "binding": {"engine": "inet", "nedType": RADIO,
                            "nedName": "radioMedium", "gateSizes": {}, "parameters": {}},
            }},
            {"id": "ip-config", "kind": "network.module", "properties": {
                "binding": {
                    "engine": "inet",
                    "nedType": "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
                    "nedName": "configurator", "gateSizes": {}, "parameters": {},
                },
            }},
        ],
        "relations": [],
        "facts": [
            {"id": "ip-a", "kind": "network.ipv4.address", "kindVersion": 1,
             "ownerId": "if-host-a-wlan0",
             "data": {"address": "192.168.42.1", "prefixLength": 24},
             "references": []},
            {"id": "ip-b", "kind": "network.ipv4.address", "kindVersion": 1,
             "ownerId": "if-host-b-wlan0",
             "data": {"address": "192.168.42.2", "prefixLength": 24},
             "references": []},
            {"id": "icmp-radio", "kind": "network.traffic.icmp", "kindVersion": 2,
             "ownerId": "host-a",
             "data": {"destinationAddress": "192.168.42.2",
                      "startTime": "5s", "stopTime": "14s"},
             "references": [{"role": "destination", "targetId": "host-b"}]},
        ],
        "simulation": {"simTimeLimit": "16s", "seed": 17},
        # Pinned INET ad-hoc physical parameters are required for the
        # product WLAN profile. All IPv4 and ICMP settings are typed facts.
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            *[setting(device, path, value)
              for device in ("host-a", "host-b")
              for path, value in (
                  ("mobility.typename", "StationaryMobility"),
                  ("mobility.initFromDisplayString", True),
                  ("mobility.updateFromDisplayString", False),
              )],
            {"scope": "pattern", "pattern": "**",
             "path": "arp.typename", "value": "GlobalArp"},
        ]},
    }
    document["elements"].extend([
        {"id": "if-" + identity + "-wlan0",
         "kind": "network.interface", "parentId": identity,
         "properties": {"mediaKind": "network.wlan", "adminState": "up",
                        "binding": {"wlanIndex": 0}}}
        for identity in ("host-a", "host-b")
    ])
    return document


def typed_adhoc_ping_expectations(*, distant: bool = False) -> dict:
    """Engine-produced PingApp scalars: sent both cases, replies only near."""
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 4},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count",
         "operator": "=" if distant else ">", "value": 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "ping loss rate (%)",
         "operator": "=" if distant else "<", "value": 100},
    ]}
