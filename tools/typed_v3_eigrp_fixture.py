"""IPv4 EIGRP over a direct router link with passive access interfaces."""
from tools.typed_v3_ipv4_fixture import (
    _add_interface, _add_link, _add_route, _configurator_parameters, _device, _new_document, port_id,
)


def eigrp_document(*, passive_peer: bool = False) -> dict:
    name = "typed-v3-eigrp-passive-peer" if passive_peer else "typed-v3-eigrp-direct-pair"
    document = _new_document(name, [
        _device("host-a", "host", 1), _device("router-a", "router", 2),
        _device("router-b", "router", 2), _device("host-b", "host", 1),
        _device("configurator", "configurator", 0, _configurator_parameters()),
    ], 1706)
    document["simulation"]["simTimeLimit"] = "25s"
    for element in document["elements"]:
        if element["id"] in {"router-a", "router-b"}:
            element["properties"]["binding"]["nedName"] = "R1" if element["id"] == "router-a" else "R2"
    for device, index, address, prefix in (
        ("host-a", 0, "192.168.1.1", 24), ("router-a", 0, "192.168.1.2", 24),
        ("router-a", 1, "192.168.60.1", 30), ("router-b", 0, "192.168.60.2", 30),
        ("router-b", 1, "192.168.2.1", 24), ("host-b", 0, "192.168.2.2", 24),
    ):
        _add_interface(document, device, index, address, prefix)
    for name, a, b in (
        ("access-a", port_id("host-a", 0), port_id("router-a", 0)),
        ("peer", port_id("router-a", 1), port_id("router-b", 0)),
        ("access-b", port_id("router-b", 1), port_id("host-b", 0)),
    ):
        _add_link(document, name, a, b)
    _add_route(document, "host-a-default", "host-a", "0.0.0.0/0", "192.168.1.2", port_id("host-a", 0))
    _add_route(document, "host-b-default", "host-b", "0.0.0.0/0", "192.168.2.1", port_id("host-b", 0))
    for owner, passive in (
        ("router-a", [port_id("router-a", 0)] + ([port_id("router-a", 1)] if passive_peer else [])),
        ("router-b", [port_id("router-b", 1)]),
    ):
        document["facts"].append({
            "id": "eigrp-" + owner, "kind": "network.routing.eigrp", "kindVersion": 1,
            "ownerId": owner, "data": {"asNumber": 100, "maximumPaths": 4, "variance": 1},
            "references": [{"role": "passive", "targetId": port} for port in passive],
        })
    document["facts"].append({
        "id": "eigrp-probe", "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a", "data": {"destinationAddress": "192.168.2.2",
                                       "startTime": "12s", "stopTime": "18s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    document["elements"].append({
        "id": "routing-recorder", "kind": "network.module", "properties": {"binding": {
            "engine": "inet", "nedType": "inet.networklayer.ipv4.RoutingTableRecorder",
            "gateSizes": {}, "parameters": {},
        }},
    })
    return document


def eigrp_expectations(*, passive_peer: bool) -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "Pings sent",
         "operator": ">", "value": 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "pingRxSeq:count",
         "operator": "=" if passive_peer else ">", "value": 0},
    ]}
