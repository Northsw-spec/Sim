"""Pinned INET 4.7.0 functional module topology with genuine unidirectional gates.

These are explicit authored functional NED module connections, not fabricated
network interfaces, switch cables or simulated traffic from Python.
"""
from __future__ import annotations


SOURCE = "inet.queueing.source.ActivePacketSource"
SINK = "inet.queueing.sink.PassivePacketSink"


def directed_packet_document(*, slow: bool = False) -> dict:
    interval = "5s" if slow else "0.5s"
    return {
        "schemaVersion": 3,
        "id": "v3-directed-source-sink-" + ("slow" if slow else "positive"),
        "revision": 0,
        "elements": [
            {
                "id": "packet-producer", "kind": "network.module",
                "properties": {"binding": {
                    "engine": "inet", "nedType": SOURCE, "gateSizes": {},
                    "parameters": {
                        "packetLength": {"type": "quantity", "value": "100B"},
                        "productionInterval": {"type": "duration", "value": interval},
                    },
                }},
            },
            {
                "id": "packet-consumer", "kind": "network.module",
                "properties": {"binding": {
                    "engine": "inet", "nedType": SINK, "gateSizes": {},
                    "parameters": {},
                }},
            },
            {
                "id": "producer-out", "kind": "network.gate",
                "parentId": "packet-producer",
                "properties": {"direction": "output", "binding": {"gate": "out"}},
            },
            {
                "id": "consumer-in", "kind": "network.gate",
                "parentId": "packet-consumer",
                "properties": {"direction": "input", "binding": {"gate": "in"}},
            },
        ],
        "relations": [{
            "id": "packet-processing-arc",
            "kind": "network.directed-connection",
            "sourceId": "producer-out", "targetId": "consumer-in",
            "properties": {},
        }],
        "facts": [],
        "simulation": {"simTimeLimit": "3s", "seed": 17},
        "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
    }


def directed_packet_expectations(*, slow: bool = False) -> dict:
    expected = 1 if slow else 3
    comparison = "=" if slow else ">="
    return {
        "schemaVersion": 1,
        "assertions": [
            {"moduleId": "packet-producer", "scalar": "packets:count",
             "operator": comparison, "value": expected},
            {"moduleId": "packet-consumer", "scalar": "packets:count",
             "operator": comparison, "value": expected},
        ],
    }
