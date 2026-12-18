"""Small directly connected IPv6 links, authored as NetworkDocument v3."""
from tools.typed_v3_ipv4_fixture import _device, _new_document, _add_link, port_id
from sim.inet_ipv6_binding import CONFIGURATOR


def ipv6_document(*, isolated=False):
    devices = [_device("host-" + name, "host", 1) for name in "abcd"]
    devices.append({"id": "ipv6-config", "kind": "network.device", "properties": {
        "binding": {"engine": "inet", "nedType": CONFIGURATOR, "nedName": "cfg6",
                    "gateSizes": {}, "parameters": {}}}})
    doc = _new_document("ipv6-isolated" if isolated else "ipv6-onlink", devices, 1701)
    # INET defaults ICMPv6 checksum mode to declared. The native proof
    # records whether the computed checksum covers the IPv6 pseudoheader
    # or the ICMP chunk used by INET 4.7.0.
    doc["inetOverrides"]["settings"].append(
        {"scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "computed"})
    for name, address in zip("abcd", ("2001:db8:1::1", "2001:db8:1::2",
                                       "2001:db8:2::1", "2001:db8:2::2")):
        host = "host-" + name
        port = port_id(host, 0)
        doc["elements"].append({"id": port, "kind": "network.interface", "parentId": host,
                                "properties": {"mediaKind": "network.ethernet", "adminState": "up",
                                               "binding": {"gate": "ethg", "index": 0}}})
        doc["facts"].append({"id": "ip-" + name, "kind": "network.ipv6.address",
                             "kindVersion": 1, "ownerId": port, "references": [],
                             "data": {"address": address, "prefixLength": 64}})
    _add_link(doc, "link-ab", port_id("host-a", 0), port_id("host-b", 0))
    _add_link(doc, "link-cd", port_id("host-c", 0), port_id("host-d", 0))
    target, address = ("host-d", "2001:db8:2::2") if isolated else ("host-b", "2001:db8:1::2")
    doc["facts"].append({"id": "echo6", "kind": "network.traffic.icmpv6", "kindVersion": 1,
                         "ownerId": "host-a", "references": [{"role": "destination", "targetId": target}],
                         "data": {"destinationAddress": address, "startTime": "3s", "stopTime": "7s"}})
    return doc


def ipv6_routed_document(*, missing_return=False):
    """Two /64 links and one forwarding router, with explicit host routes."""
    devices = [_device("host-a", "host", 1), _device("router-r", "router", 2),
               _device("host-b", "host", 1),
               {"id": "ipv6-config", "kind": "network.device", "properties": {
                   "binding": {"engine": "inet", "nedType": CONFIGURATOR, "nedName": "cfg6",
                               "gateSizes": {}, "parameters": {}}}}]
    doc = _new_document("ipv6-routed-no-return" if missing_return else "ipv6-routed", devices, 1701)
    doc["inetOverrides"]["settings"].append(
        {"scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "computed"})
    for host, index, address in (
        ("host-a", 0, "2001:db8:1::1"), ("router-r", 0, "2001:db8:1::fe"),
        ("router-r", 1, "2001:db8:2::fe"), ("host-b", 0, "2001:db8:2::1"),
    ):
        port = port_id(host, index)
        doc["elements"].append({"id": port, "kind": "network.interface", "parentId": host,
                                "properties": {"mediaKind": "network.ethernet", "adminState": "up",
                                               "binding": {"gate": "ethg", "index": index}}})
        doc["facts"].append({"id": f"ip-{host}-{index}", "kind": "network.ipv6.address",
                             "kindVersion": 1, "ownerId": port, "references": [],
                             "data": {"address": address, "prefixLength": 64}})
    _add_link(doc, "link-left", port_id("host-a", 0), port_id("router-r", 0))
    _add_link(doc, "link-right", port_id("router-r", 1), port_id("host-b", 0))
    doc["facts"].append({"id": "route-out", "kind": "network.ipv6.static-route", "kindVersion": 1,
                         "ownerId": "host-a", "data": {"destination": "2001:db8:2::/64",
                                                         "nextHop": "2001:db8:1::fe"},
                         "references": [{"role": "outgoing-interface", "targetId": port_id("host-a", 0)}]})
    if not missing_return:
        doc["facts"].append({"id": "route-back", "kind": "network.ipv6.static-route", "kindVersion": 1,
                             "ownerId": "host-b", "data": {"destination": "2001:db8:1::/64",
                                                            "nextHop": "2001:db8:2::fe"},
                             "references": [{"role": "outgoing-interface", "targetId": port_id("host-b", 0)}]})
    doc["facts"].append({"id": "echo6", "kind": "network.traffic.icmpv6", "kindVersion": 1,
                         "ownerId": "host-a", "references": [{"role": "destination", "targetId": "host-b"}],
                         "data": {"destinationAddress": "2001:db8:2::1", "startTime": "3s", "stopTime": "7s"}})
    return doc
