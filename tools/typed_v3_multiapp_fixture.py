"""Two independently versioned traffic protocols on ONE genuine INET host.

All traffic shares the same OMNeT++/INET discrete-event timeline.
"""
from __future__ import annotations

from tools.typed_v3_udp_fixture import typed_udp_echo_document


def multiapp_document(*, area_mismatch: bool = False):
    doc = typed_udp_echo_document(area_mismatch=area_mismatch)
    doc["id"] = "v3-ospf-shared-host-icmp-udp-" + (
        "mismatch" if area_mismatch else "positive"
    )
    doc["facts"].append({
        "id": "shared-host-ping",
        "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a",
        "data": {"destinationAddress": "192.168.2.2",
                 "startTime": "35s", "stopTime": "45s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    return doc


def multiapp_expectations(*, area_mismatch: bool = False):
    received_op = "=" if area_mismatch else ">="
    received = 0 if area_mismatch else 5
    return {
        "schemaVersion": 1,
        "assertions": [
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "Pings sent", "operator": ">=", "value": 5},
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "pingRxSeq:count",
             "operator": "=" if area_mismatch else ">", "value": 0},
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "ping loss rate (%)", "operator": "=",
             "value": 100 if area_mismatch else 0},
            {"moduleId": "host-a", "moduleSuffix": "app[1]",
             "scalar": "packetSent:count", "operator": ">=", "value": 5},
            {"moduleId": "host-a", "moduleSuffix": "app[1]",
             "scalar": "packetReceived:count", "operator": received_op,
             "value": received},
            {"moduleId": "host-b", "moduleSuffix": "app[0]",
             "scalar": "echoedPk:count", "operator": received_op,
             "value": received},
        ],
    }
