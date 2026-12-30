"""One native SCTP echo association with a matched broken-link control."""
from tools.typed_v3_fault_fixture import direct_link_document


def sctp_document(*, broken: bool = False) -> dict:
    document = direct_link_document(broken=broken)
    document["id"] = "typed-v3-sctp-link-down" if broken else "typed-v3-sctp-echo"
    document["simulation"]["simTimeLimit"] = "10s"
    document["facts"] = [f for f in document["facts"] if f["kind"] != "network.traffic.icmp"]
    if broken:
        fault, = (f for f in document["facts"] if f["kind"] == "network.fault.link-down")
        fault["id"] = "break-access-at-200ms"
        fault["data"]["at"] = "0.2s"
    document["facts"].extend([
        {"id": "sctp-server", "kind": "network.service.sctp-echo", "kindVersion": 1,
         "ownerId": "host-b", "data": {"listenPort": 5000, "streams": 4}, "references": []},
        {"id": "sctp-client", "kind": "network.traffic.sctp-association", "kindVersion": 1,
         "ownerId": "host-a", "data": {"destinationAddress": "192.168.42.2",
             "destinationPort": 5000, "streams": 4, "messageCount": 12,
             "messageBytes": 512, "ordered": True, "startTime": "1s"},
         "references": [{"role": "destination", "targetId": "host-b"}]},
    ])
    return document


def sctp_expectations(*, broken: bool) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "packetSent:count",
         "operator": "=", "value": 0 if broken else 12},
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "packetReceived:count",
         "operator": "=", "value": 0 if broken else 12},
    ]}
