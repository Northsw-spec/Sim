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


def typed_adhoc_ping_document(*, distant: bool = False) -> dict:
    """Explicit v3 WLAN interfaces and *manual* IPv4 + typed ICMP facts.

    There is no radioIn NED gate binding: wlanIndex=0 names INET's
    logical wlan0, never an Ethernet/PPP connector or a cable.
    """
    doc = adhoc_document(distant=distant)
    doc["id"] = "v3-typed-adhoc-far-icmp-control" if distant else "v3-typed-adhoc-near-icmp"
    for entity in doc["elements"]:
        if entity["id"] in {"host-a", "host-b"}:
            entity["properties"]["binding"]["parameters"].pop("numApps")
    doc["elements"].extend([
        {"id": "if-" + identity + "-wlan0",
         "kind": "network.interface", "parentId": identity,
         "properties": {"mediaKind": "network.wlan", "adminState": "up",
                        "binding": {"wlanIndex": 0}}}
        for identity in ("host-a", "host-b")
    ])
    doc["facts"] = [
        {"id": "ip-a", "kind": "network.ipv4.address", "kindVersion": 1,
         "ownerId": "if-host-a-wlan0", "data": {
             "address": "192.168.42.1", "prefixLength": 24}, "references": []},
        {"id": "ip-b", "kind": "network.ipv4.address", "kindVersion": 1,
         "ownerId": "if-host-b-wlan0", "data": {
             "address": "192.168.42.2", "prefixLength": 24}, "references": []},
        {"id": "icmp-radio", "kind": "network.traffic.icmp", "kindVersion": 2,
         "ownerId": "host-a", "data": {
             "destinationAddress": "192.168.42.2", "startTime": "5s", "stopTime": "14s"},
         "references": [{"role": "destination", "targetId": "host-b"}]},
    ]
    doc["inetOverrides"]["settings"] = [
        entry for entry in doc["inetOverrides"]["settings"]
        if not (
            (entry["scope"] == "module"
             and entry["moduleId"] in {"host-a", "host-b"}
             and entry["path"].startswith("app["))
            # The upstream UDP research scenario used this override, but
            # typed/manual IPv4 must retain INET's directly connected
            # interface route; shortest-path auto-routing remains disabled.
            or (entry["scope"] == "pattern" and entry["path"] == "netmaskRoutes")
        )
    ]
    return doc


def typed_adhoc_ping_expectations(*, distant: bool = False) -> dict:
    """Motor-produced PingApp scalars: sent in both cases; replies only near."""
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 4},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count",
         "operator": "=" if distant else ">", "value": 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "ping loss rate (%)",
         "operator": "=" if distant else "<",
         "value": 100},
    ]}
