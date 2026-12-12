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


def repeated_icmp_document(*, area_mismatch: bool = False):
    """Two independent PingApp instances plus UDP on one source host."""
    doc = multiapp_document(area_mismatch=area_mismatch)
    doc["id"] = "v3-ospf-shared-host-double-icmp-udp-" + (
        "mismatch" if area_mismatch else "positive"
    )
    doc["facts"].append({
        "id": "shared-host-second-ping",
        "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a",
        "data": {"destinationAddress": "192.168.2.2",
                 "startTime": "36s", "stopTime": "44s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    return doc


def repeated_icmp_expectations(*, area_mismatch: bool = False):
    positive = not area_mismatch
    assertions = []
    for index in (0, 1):
        assertions.extend([
            {"moduleId": "host-a", "moduleSuffix": f"app[{index}]",
             "scalar": "Pings sent", "operator": ">=", "value": 5},
            {"moduleId": "host-a", "moduleSuffix": f"app[{index}]",
             "scalar": "pingRxSeq:count",
             "operator": ">" if positive else "=", "value": 0},
            {"moduleId": "host-a", "moduleSuffix": f"app[{index}]",
             "scalar": "ping loss rate (%)", "operator": "=",
             "value": 0 if positive else 100},
        ])
    assertions.extend([
        {"moduleId": "host-a", "moduleSuffix": "app[2]",
         "scalar": "packetSent:count", "operator": ">=", "value": 5},
        {"moduleId": "host-a", "moduleSuffix": "app[2]",
         "scalar": "packetReceived:count",
         "operator": ">=" if positive else "=",
         "value": 5 if positive else 0},
        {"moduleId": "host-b", "moduleSuffix": "app[0]",
         "scalar": "echoedPk:count",
         "operator": ">=" if positive else "=",
         "value": 5 if positive else 0},
    ])
    return {"schemaVersion": 1, "assertions": assertions}


def three_family_document():
    """ICMP+UDP+TCP concurrently on source; TCP+UDP listeners on target."""
    doc = multiapp_document(area_mismatch=False)
    doc["id"] = "v3-ospf-shared-host-icmp-udp-tcp-positive"
    doc["facts"].extend([
        {
            "id": "shared-host-tcp-listener",
            "kind": "network.service.tcp-echo", "kindVersion": 1,
            "ownerId": "host-b",
            "data": {"listenPort": 1000}, "references": [],
        },
        {
            "id": "shared-host-tcp-session",
            "kind": "network.traffic.tcp-session", "kindVersion": 1,
            "ownerId": "host-a",
            "data": {
                "destinationAddress": "192.168.2.2",
                "destinationPort": 1000,
                "sendBytes": 2048,
                "tOpen": "35s",
                "tSend": "38s",
            },
            "references": [{"role": "destination", "targetId": "host-b"}],
        },
    ])
    return doc


def three_family_expectations():
    return {
        "schemaVersion": 1,
        "assertions": [
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "Pings sent", "operator": ">=", "value": 5},
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "pingRxSeq:count", "operator": ">", "value": 0},
            {"moduleId": "host-a", "moduleSuffix": "app[1]",
             "scalar": "bytesSent", "operator": ">=", "value": 2048},
            {"moduleId": "host-b", "moduleSuffix": "app[0]",
             "scalar": "bytesRcvd", "operator": ">=", "value": 2048},
            {"moduleId": "host-a", "moduleSuffix": "app[2]",
             "scalar": "packetSent:count", "operator": ">=", "value": 5},
            {"moduleId": "host-a", "moduleSuffix": "app[2]",
             "scalar": "packetReceived:count", "operator": ">=", "value": 5},
            {"moduleId": "host-b", "moduleSuffix": "app[1]",
             "scalar": "echoedPk:count", "operator": ">=", "value": 5},
        ],
    }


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
