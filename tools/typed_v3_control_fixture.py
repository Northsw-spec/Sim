"""Explicit source documents for bounded native Ethernet control-plane probes."""

from sim.inet_control_binding import MODULE


def control_document(kind: str) -> dict:
    count = 3 if kind == "network.redundancy.vrrp" else 2
    edges = [(i, j) for i in range(count) for j in range(i + 1, count)]
    elements, relations, facts = [], [], []
    for i in range(count):
        owner = f"node{i}"
        elements.append({"id": owner, "kind": "network.device", "properties": {
            "binding": {"engine": "inet", "nedType": MODULE, "nedName": owner,
                        "gateSizes": {"ethg": count - 1}},
        }})
        data = {"systemId": i + 1, "portId": i + 1, "failure": 0}
        if kind == "network.discovery.lldp":
            data.update(chassisId=owner, portName="eth0")
        elif kind == "network.aggregation.lacp":
            data.update(activeMode=i == 0, actorKey=10 + i)
        else:
            data.update(routerAddress=f"192.0.2.{i + 2}", virtualAddress="192.0.2.1",
                        priority=100 + i, preempt=True)
        facts.append({"id": f"fact{i}", "kind": kind, "kindVersion": 1,
                      "ownerId": owner, "data": data, "references": []})
    indexes = [0] * count
    for i, j in edges:
        ids = []
        for n in (i, j):
            index = indexes[n]
            indexes[n] += 1
            port = f"node{n}port{index}"
            elements.append({"id": port, "kind": "network.interface", "parentId": f"node{n}",
                             "properties": {"adminState": "up", "mediaKind": "network.ethernet",
                                            "binding": {"gate": "ethg", "index": index}}})
            ids.append(port)
        relations.append({"id": f"link{i}-{j}", "kind": "network.physical-link",
                          "sourceId": ids[0], "targetId": ids[1],
                          "properties": {"channelType": "inet.node.ethernet.Eth100M"}})
    return {"schemaVersion": 3, "id": "control-lab", "revision": 0, "elements": elements,
            "relations": relations, "facts": facts,
            "simulation": {"simTimeLimit": "125s" if "lldp" in kind else "12s", "seed": 1},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []}}

