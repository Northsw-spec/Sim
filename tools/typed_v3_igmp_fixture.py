"""One Ethernet link with an IGMPv2 querier and an optional host membership."""
from tools.typed_v3_ipv4_fixture import (
    _add_interface, _add_link, _device, _new_document, port_id,
)

HOST_IP = "192.0.2.10"
ROUTER_IP = "192.0.2.1"
GROUP = "239.1.1.10"


def igmp_document(*, member: bool) -> dict:
    document = _new_document(
        "typed-v3-igmp-member" if member else "typed-v3-igmp-no-member",
        [_device("host", "host", 1), _device("router", "router", 1),
         _device("configurator", "configurator", 0)], 1705,
    )
    host = _add_interface(document, "host", 0, HOST_IP)
    router = _add_interface(document, "router", 0, ROUTER_IP)
    _add_link(document, "access-link", host, router)
    document["facts"].extend([
        {"id": "querier", "kind": "network.ipv4.igmp-querier", "kindVersion": 1,
         "ownerId": "router", "data": {"querySeconds": 4, "responseSeconds": 1,
                                      "robustness": 2}, "references": []},
        {"id": "ping", "kind": "network.traffic.icmp", "kindVersion": 2,
         "ownerId": "host", "data": {"destinationAddress": ROUTER_IP,
                                      "startTime": "2s", "stopTime": "6s"},
         "references": [{"role": "destination", "targetId": "router"}]},
    ])
    if member:
        document["facts"].append({
            "id": "membership", "kind": "network.ipv4.igmp-membership",
            "kindVersion": 1, "ownerId": port_id("host", 0),
            "data": {"group": GROUP}, "references": [],
        })
    return document
