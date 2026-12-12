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


# The version-pinned INET PacketMultiplexer has a genuine input vector in[]
# and a scalar output out. These are authored NED gate identities, never
# inferred from the number of sources or the desired number of connections.
MULTIPLEXER = "inet.queueing.common.PacketMultiplexer"


def directed_vector_document(*, slow_second: bool = False) -> dict:
    def source(identity: str, interval: str) -> dict:
        return {
            "id": identity, "kind": "network.module",
            "properties": {"binding": {
                "engine": "inet", "nedType": SOURCE, "gateSizes": {},
                "parameters": {
                    "packetLength": {"type": "quantity", "value": "100B"},
                    "productionInterval": {"type": "duration", "value": interval},
                },
            }},
        }

    def gate(identity: str, owner: str, name: str, direction: str,
             *, index: int | None = None) -> dict:
        binding = {"gate": name}
        if index is not None:
            binding["index"] = index
        return {
            "id": identity, "kind": "network.gate", "parentId": owner,
            "properties": {"direction": direction, "binding": binding},
        }

    def directed(identity: str, left: str, right: str) -> dict:
        return {
            "id": identity, "kind": "network.directed-connection",
            "sourceId": left, "targetId": right, "properties": {},
        }

    return {
        "schemaVersion": 3,
        "id": ("v3-directed-multiplexer-slow-control" if slow_second
               else "v3-directed-multiplexer-positive"),
        "revision": 0,
        "elements": [
            source("producer-a", "0.5s"),
            source("producer-b", "5s" if slow_second else "0.7s"),
            {"id": "packet-mux", "kind": "network.module",
             "properties": {"binding": {
                 "engine": "inet", "nedType": MULTIPLEXER,
                 "gateSizes": {"in": 2}, "parameters": {},
             }}},
            {"id": "consumer", "kind": "network.module",
             "properties": {"binding": {
                 "engine": "inet", "nedType": SINK,
                 "gateSizes": {}, "parameters": {},
             }}},
            gate("producer-a-out", "producer-a", "out", "output"),
            gate("producer-b-out", "producer-b", "out", "output"),
            gate("mux-in-0", "packet-mux", "in", "input", index=0),
            gate("mux-in-1", "packet-mux", "in", "input", index=1),
            gate("mux-out", "packet-mux", "out", "output"),
            gate("consumer-in", "consumer", "in", "input"),
        ],
        "relations": [
            directed("producer-a-to-mux", "producer-a-out", "mux-in-0"),
            directed("producer-b-to-mux", "producer-b-out", "mux-in-1"),
            directed("mux-to-consumer", "mux-out", "consumer-in"),
        ],
        "facts": [],
        "simulation": {"simTimeLimit": "3s", "seed": 17},
        "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
    }


def directed_vector_expectations(*, slow_second: bool = False) -> dict:
    return {
        "schemaVersion": 1,
        "assertions": [
            {"moduleId": "producer-a", "scalar": "packets:count",
             "operator": ">=", "value": 3},
            {"moduleId": "producer-b", "scalar": "packets:count",
             "operator": "=" if slow_second else ">=",
             "value": 1 if slow_second else 2},
            {"moduleId": "consumer", "scalar": "packets:count",
             "operator": ">=", "value": 4 if slow_second else 5},
        ],
    }
