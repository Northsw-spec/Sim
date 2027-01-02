"""IPv4 proxy-ARP lab. INET performs all address resolution and forwarding."""
from tools.typed_v3_ipv4_fixture import (
    _device, _new_document, _configurator_parameters, _add_interface,
    _add_link, _add_route, port_id,
)


def arp_document(proxy: bool) -> dict:
    label = "proxy-enabled" if proxy else "proxy-disabled"
    document = _new_document("typed-v3-arp-" + label, [
        _device("host-a", "host", 1), _device("router", "router", 2),
        _device("host-b", "host", 1),
        _device("configurator", "configurator", 0, _configurator_parameters()),
    ], 1703)
    # The source deliberately uses a broader on-link prefix than the router.
    # Permit the overlapping authored subnets during INET address assignment.
    configurator = next(e for e in document["elements"] if e["id"] == "configurator")
    configurator["properties"]["binding"]["parameters"]["assignDisjunctSubnetAddresses"] = False
    for device, index, address, prefix in (
        ("host-a", 0, "10.1.1.2", 16), ("router", 0, "10.1.1.1", 24),
        ("router", 1, "10.1.2.1", 24), ("host-b", 0, "10.1.2.2", 24),
    ):
        _add_interface(document, device, index, address, prefix)
    _add_link(document, "left", port_id("host-a", 0), port_id("router", 0))
    _add_link(document, "right", port_id("router", 1), port_id("host-b", 0))
    _add_route(document, "return-route", "host-b", "0.0.0.0/0", "10.1.2.1", port_id("host-b", 0))
    for owner, enabled in (("host-a", False), ("router", proxy)):
        document["facts"].append({
            "id": "arp-" + owner, "kind": "network.ipv4.arp", "kindVersion": 1,
            "ownerId": owner, "data": {"retryCount": 2, "retrySeconds": 1,
            "cacheSeconds": 30, "proxyArp": enabled}, "references": [],
        })
    document["facts"].append({
        "id": "probe", "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "host-a", "data": {"destinationAddress": "10.1.2.2",
        "startTime": "1s", "stopTime": "7s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    return document
