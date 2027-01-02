"""Two-router IPv4 PIM multicast delivery with a downstream PIM-disabled control."""
from __future__ import annotations

from tools.typed_v3_ppp_fixture import _address, _device, _document, _link, _port, _route

GROUP = "239.1.2.3"
CASE_IDS = (
    "typed-v3-pim-dm-forward", "typed-v3-pim-dm-no-downstream",
    "typed-v3-pim-sm-forward", "typed-v3-pim-sm-no-downstream",
)


def forwarding_document(case: str) -> dict:
    if case not in CASE_IDS:
        raise ValueError("unknown PIM forwarding case")
    mode = "dm" if "-dm-" in case else "sm"
    downstream = case.endswith("-forward")
    host = "inet.node.inet.StandardHost"
    multicast = "inet.node.inet.MulticastRouter"
    router = "inet.node.inet.Router"
    doc = _document(case, [
        _device("source", host, {"ethg": 1}),
        _device("r1", multicast, {"ethg": 2}),
        _device("r2", multicast if downstream else router, {"ethg": 2}),
        _device("receiver", host, {"ethg": 1}),
        _device("ip-config", "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator", {}),
        _port("source-eth", "source", "network.ethernet", "ethg"),
        _port("r1-source", "r1", "network.ethernet", "ethg", 0),
        _port("r1-transit", "r1", "network.ethernet", "ethg", 1),
        _port("r2-transit", "r2", "network.ethernet", "ethg", 0),
        _port("r2-receiver", "r2", "network.ethernet", "ethg", 1),
        _port("receiver-eth", "receiver", "network.ethernet", "ethg"),
    ], [
        _link("source-link", "source-eth", "r1-source", ppp=False),
        _link("transit-link", "r1-transit", "r2-transit", ppp=False),
        _link("receiver-link", "r2-receiver", "receiver-eth", ppp=False),
    ], [
        _address("ip-source", "source-eth", "10.77.1.2"),
        _address("ip-r1-source", "r1-source", "10.77.1.1"),
        _address("ip-r1-transit", "r1-transit", "10.77.2.1"),
        _address("ip-r2-transit", "r2-transit", "10.77.2.2"),
        _address("ip-r2-receiver", "r2-receiver", "10.77.3.1"),
        _address("ip-receiver", "receiver-eth", "10.77.3.2"),
        _route("source-default", "source", "source-eth", "0.0.0.0/0", "10.77.1.1"),
        _route("r2-source-route", "r2", "r2-transit", "10.77.1.0/24", "10.77.2.1"),
        {"id": "receiver-membership", "kind": "network.ipv4.igmp-membership",
         "kindVersion": 1, "ownerId": "receiver-eth", "data": {"group": GROUP}, "references": []},
        {"id": "stream-receiver", "kind": "network.service.udp-multicast", "kindVersion": 1,
         "ownerId": "receiver", "data": {"listenPort": 5000},
         "references": [{"role": "interface", "targetId": "receiver-eth"}]},
        {"id": "stream-source", "kind": "network.traffic.udp-multicast", "kindVersion": 1,
         "ownerId": "source", "data": {"destinationAddress": GROUP, "destinationPort": 5000,
             "messageBytes": 100, "sendInterval": "1s", "startTime": "12s", "stopTime": "18s",
             "timeToLive": 16}, "references": [{"role": "interface", "targetId": "source-eth"}]},
    ])
    doc["simulation"] = {"simTimeLimit": "20s", "seed": 17}
    for owner in ("r1", "r2"):
        doc["facts"].append({
            "id": "igmp-" + owner, "kind": "network.ipv4.igmp-querier", "kindVersion": 1,
            "ownerId": owner, "data": {"querySeconds": 4, "responseSeconds": 1, "robustness": 2},
            "references": [],
        })
    for owner, port in (("r1", "r1-source"), ("r1", "r1-transit"),
                        *(("r2", p) for p in ("r2-transit", "r2-receiver") if downstream)):
        doc["facts"].append({
            "id": "pim-" + port, "kind": "network.routing.pim-" + mode, "kindVersion": 1,
            "ownerId": owner,
            "data": {"stateRefresh": False} if mode == "dm" else {"rpAddress": "10.77.2.1"},
            "references": [{"role": "interface", "targetId": port}],
        })
    return doc


def forwarding_expectations(case: str) -> dict:
    if case not in CASE_IDS:
        raise ValueError("unknown PIM forwarding case")
    enabled = case.endswith("-forward")
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "source", "moduleSuffix": "app[0]", "scalar": "packetSent:count",
         "operator": "=", "value": 6},
        {"moduleId": "receiver", "moduleSuffix": "app[0]", "scalar": "packetReceived:count",
         "operator": ">" if enabled else "=", "value": 0},
    ]}
