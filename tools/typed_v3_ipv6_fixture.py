"""Small directly connected IPv6 links, authored as NetworkDocument v3."""
from tools.typed_v3_ipv4_fixture import _device, _new_document, _add_link, port_id
from sim.inet_ipv6_binding import CONFIGURATOR


def ipv6_document(*, isolated=False):
    devices = [_device("host-" + name, "host", 1) for name in "abcd"]
    devices.append({"id": "ipv6-config", "kind": "network.device", "properties": {
        "binding": {"engine": "inet", "nedType": CONFIGURATOR, "nedName": "cfg6",
                    "gateSizes": {}, "parameters": {}}}})
    doc = _new_document("ipv6-isolated" if isolated else "ipv6-onlink", devices, 1701)
    # INET defaults ICMPv6 checksum mode to declared. Packet evidence must
    # contain the actual computed checksum, including the IPv6 pseudoheader.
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
