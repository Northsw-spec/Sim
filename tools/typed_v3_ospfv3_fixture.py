"""Small IPv6 OSPFv3 routing cases for INET 4.7.0 native acceptance."""
from __future__ import annotations

from tools.typed_v3_ipv4_fixture import _add_link, _device, _new_document, port_id
from sim.inet_ipv6_binding import CONFIGURATOR
from sim.inet_ospfv3_binding import ROUTER as OSPFV3_ROUTER


def _ospfv3_router(identity: str) -> dict:
    return {
        "id": identity,
        "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet", "nedType": OSPFV3_ROUTER,
            "nedName": "Ospf" + identity.replace("-", "").title(),
            "gateSizes": {"ethg": 2}, "parameters": {},
        }},
    }


def ospfv3_document(*, area_mismatch: bool = False) -> dict:
    doc = _new_document(
        "typed-v3-ospfv3-area-mismatch" if area_mismatch else "typed-v3-ospfv3-route",
        [
            _device("host-a", "host", 1), _ospfv3_router("router-a"),
            _ospfv3_router("router-b"), _device("host-b", "host", 1),
            {"id": "ipv6-config", "kind": "network.device", "properties": {
                "binding": {"engine": "inet", "nedType": CONFIGURATOR,
                            "nedName": "cfg6", "gateSizes": {}, "parameters": {}}}},
        ],
        2718,
    )
    doc["simulation"]["simTimeLimit"] = "24s"
    doc["inetOverrides"]["settings"].append(
        {"scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "computed"})

    port_ids = {}
    for device, count in (("host-a", 1), ("router-a", 2),
                          ("router-b", 2), ("host-b", 1)):
        for index in range(count):
            identity = port_id(device, index)
            port_ids[device, index] = identity
            doc["elements"].append({
                "id": identity, "kind": "network.interface", "parentId": device,
                "properties": {"mediaKind": "network.ethernet", "adminState": "up",
                               "binding": {"gate": "ethg", "index": index}},
            })

    for device, index, address in (
        ("host-a", 0, "2001:db8:1::1"),
        ("router-a", 0, "2001:db8:1::fe"),
        ("router-a", 1, "2001:db8:12::1"),
        ("router-b", 0, "2001:db8:12::2"),
        ("router-b", 1, "2001:db8:2::fe"),
        ("host-b", 0, "2001:db8:2::1"),
    ):
        doc["facts"].append({
            "id": f"ipv6-{device}-eth{index}", "kind": "network.ipv6.address",
            "kindVersion": 1, "ownerId": port_ids[device, index],
            "references": [], "data": {"address": address, "prefixLength": 64},
        })

    _add_link(doc, "host-a-access", port_ids["host-a", 0], port_ids["router-a", 0])
    _add_link(doc, "router-transit", port_ids["router-a", 1], port_ids["router-b", 0])
    _add_link(doc, "host-b-access", port_ids["router-b", 1], port_ids["host-b", 0])

    for router, router_id in (("router-a", "10.0.0.1"), ("router-b", "10.0.0.2")):
        doc["facts"].append({
            "id": "process-" + router, "kind": "network.routing.ospfv3.instance",
            "kindVersion": 1, "ownerId": router,
            "references": [], "data": {"processId": 100, "routerId": router_id},
        })
        area = "0.0.0.1" if area_mismatch and router == "router-b" else "0.0.0.0"
        for index in (0, 1):
            doc["facts"].append({
                "id": f"ospfv3-{router}-eth{index}",
                "kind": "network.routing.ospfv3.interface", "kindVersion": 1,
                "ownerId": port_ids[router, index], "references": [],
                "data": {"areaId": area, "networkType": "broadcast",
                         "routerPriority": 1 + index, "cost": 1,
                         "helloIntervalSeconds": 1, "deadIntervalSeconds": 4},
            })

    for host, router, router_port in (
        ("host-a", "router-a", port_ids["router-a", 0]),
        ("host-b", "router-b", port_ids["router-b", 1]),
    ):
        host_port = port_ids[host, 0]
        next_hop = next(f["data"]["address"] for f in doc["facts"]
                        if f["kind"] == "network.ipv6.address" and f["ownerId"] == router_port)
        doc["facts"].append({
            "id": "default-" + host, "kind": "network.ipv6.static-route",
            "kindVersion": 1, "ownerId": host,
            "data": {"destination": "::/0", "nextHop": next_hop},
            "references": [{"role": "outgoing-interface", "targetId": host_port}],
        })

    doc["facts"].append({
        "id": "echo6", "kind": "network.traffic.icmpv6", "kindVersion": 1,
        "ownerId": "host-a", "references": [{"role": "destination", "targetId": "host-b"}],
        "data": {"destinationAddress": "2001:db8:2::1", "startTime": "14s", "stopTime": "20s"},
    })
    return doc
