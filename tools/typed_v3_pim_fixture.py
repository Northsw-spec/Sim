"""Bounded PIM-DM and PIM-SM Hello cases on pinned INET MulticastRouters."""
from __future__ import annotations

from tools.typed_v3_fault_fixture import direct_link_document


def pim_document(*, mode: str, enabled_pair: bool) -> dict:
    if mode not in {"dm", "sm"}:
        raise ValueError("unsupported PIM fixture mode")
    document = direct_link_document(broken=False)
    positive = "positive" if enabled_pair else "single-peer-control"
    document["id"] = f"typed-v3-pim-{mode}-{positive}"
    document["simulation"]["simTimeLimit"] = "12s"
    ping, = (fact for fact in document["facts"] if fact["kind"] == "network.traffic.icmp")
    ping["data"] = {"destinationAddress": "192.168.42.2",
                     "startTime": "1s", "stopTime": "11s"}

    def device(identity: str, ned: str, ned_name: str, gates: dict) -> dict:
        return {"id": identity, "kind": "network.device", "properties": {
            "binding": {"engine": "inet", "nedType": ned, "nedName": ned_name,
                        "gateSizes": gates, "parameters": {}}}}

    routers = ("router-a", "router-b")
    document["elements"].extend(
        device(owner, "inet.node.inet.MulticastRouter", "R" + owner[-1].upper(), {"ethg": 1})
        for owner in routers
    )
    ports = ("if-router-a-eth0", "if-router-b-eth0")
    for owner, port in zip(routers, ports):
        document["elements"].append({
            "id": port, "kind": "network.interface", "parentId": owner,
            "properties": {"mediaKind": "network.ethernet", "adminState": "up",
                           "binding": {"gate": "ethg", "index": 0}},
        })
    document["relations"].append({
        "id": "pim-link", "kind": "network.physical-link",
        "sourceId": ports[0], "targetId": ports[1],
        "properties": {"channelType": "inet.node.ethernet.Eth100M",
                       "channelParameters": {}},
    })
    document["facts"].extend((
        {"id": "ip-router-a-eth0", "kind": "network.ipv4.address", "kindVersion": 1,
         "ownerId": ports[0], "data": {"address": "192.168.60.1", "prefixLength": 30},
         "references": []},
        {"id": "ip-router-b-eth0", "kind": "network.ipv4.address", "kindVersion": 1,
         "ownerId": ports[1], "data": {"address": "192.168.60.2", "prefixLength": 30},
         "references": []},
    ))
    active = routers if enabled_pair else ("router-b",)
    for index, owner in enumerate(active):
        port = ports[routers.index(owner)]
        fact = {"id": f"pim-{mode}-{index}",
                "kind": "network.routing.pim-dm" if mode == "dm" else "network.routing.pim-sm",
                "kindVersion": 1, "ownerId": owner,
                "data": {"stateRefresh": False} if mode == "dm"
                        else {"rpAddress": "192.168.60.1" if enabled_pair else "192.168.60.2"},
                "references": [{"role": "interface", "targetId": port}]}
        document["facts"].append(fact)
    return document


def pim_expectations() -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "Pings sent",
         "operator": ">", "value": 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "pingRxSeq:count",
         "operator": ">", "value": 0},
    ]}

