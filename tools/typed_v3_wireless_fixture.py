"""Real-engine research fixture; no typed executable WLAN product adapter.

Same seeded applications, two physical NED positions, one shared IEEE 802.11
medium. No cable or inferred Wi-Fi graph link. Success needs real engine data.
"""
from __future__ import annotations

RADIO = "inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211ScalarRadioMedium"


def adhoc_document(*, distant: bool = False) -> dict:
    def host(identity: str, name: str, x: int, num_apps: int) -> dict:
        return {"id": identity, "kind": "network.device", "properties": {"binding": {
            "engine": "inet", "nedType": "inet.node.inet.AdhocHost",
            "nedName": name, "nedPosition": {"x": x, "y": 120},
            "gateSizes": {}, "parameters": {
                "numWlanInterfaces": 1, "numApps": num_apps,
            },
        }}}

    def setting(identity: str, path: str, value: object) -> dict:
        return {"scope": "module", "moduleId": identity, "path": path, "value": value}

    duration = lambda value: {"type": "duration", "value": value}
    quantity = lambda value: {"type": "quantity", "value": value}
    return {
        "schemaVersion": 3,
        "id": "v3-inet-adhoc-far-radio-control" if distant else "v3-inet-adhoc-near-radio",
        "revision": 0,
        "elements": [
            host("host-a", "hostA", 180, 1),
            host("host-b", "hostB", 90000 if distant else 200, 1),
            {"id": "medium", "kind": "network.module", "properties": {
                "binding": {"engine": "inet", "nedType": RADIO,
                            "nedName": "radioMedium", "gateSizes": {},
                            "parameters": {}},
            }},
            {"id": "ip-config", "kind": "network.module", "properties": {
                "binding": {
                    "engine": "inet",
                    "nedType": "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
                    "nedName": "configurator", "gateSizes": {},
                    "parameters": {},
                },
            }},
        ], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "16s", "seed": 17},
        # Research-only INET NED/INI experiment, explicitly not a bound
        # product WLAN/IPv4 fact. Default IPv4 autoconfiguration here must
        # never be mistaken for Sims typed manual IPv4 execution policy.
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            *[setting(device, path, value)
              for device in ("host-a", "host-b")
              for path, value in (
                  ("mobility.typename", "StationaryMobility"),
                  ("mobility.initFromDisplayString", True),
                  ("mobility.updateFromDisplayString", False),
              )],
            setting("host-a", "app[0].typename", "UdpBasicApp"),
            setting("host-a", "app[0].destAddresses", "hostB"),
            setting("host-a", "app[0].destPort", 1000),
            setting("host-a", "app[0].messageLength", quantity("100B")),
            setting("host-a", "app[0].sendInterval", duration("250ms")),
            setting("host-a", "app[0].startTime", duration("5s")),
            setting("host-a", "app[0].stopTime", duration("14s")),
            setting("host-b", "app[0].typename", "UdpSink"),
            setting("host-b", "app[0].localPort", 1000),
            {"scope": "pattern", "pattern": "**", "path": "arp.typename", "value": "GlobalArp"},
            {"scope": "pattern", "pattern": "**", "path": "netmaskRoutes", "value": ""},
        ]},
    }


def adhoc_expectations(*, distant: bool = False) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "packetSent:count", "operator": ">=", "value": 4},
        {"moduleId": "host-b", "moduleSuffix": "app[0]",
         "scalar": "packetReceived:count",
         "operator": "=" if distant else ">=", "value": 0 if distant else 4},
    ]}
