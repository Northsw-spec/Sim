"""Direct source fixtures for one bounded IPv4 UDP egress ACL."""
from tools.typed_v3_ipv4_fixture import (
    _add_interface, _add_link, _add_route, _configurator_parameters,
    _device, _new_document, port_id,
)

SOURCE = "192.0.2.2"
DESTINATION = "198.51.100.2"
DENIED_PORT = 1234
PERMITTED_PORT = 1235


def ipv4_acl_document(case: str) -> dict:
    if case not in {"deny", "permit", "no-policy"}:
        raise ValueError("unknown ACL case")
    doc = _new_document("typed-v3-ipv4-acl-" + case, [
        _device("client", "host", 1), _device("router", "router", 2),
        _device("server", "host", 1),
        _device("configurator", "configurator", 0, _configurator_parameters()),
    ], 1705)
    doc["simulation"]["simTimeLimit"] = "8s"
    client = _add_interface(doc, "client", 0, SOURCE)
    left = _add_interface(doc, "router", 0, "192.0.2.1")
    right = _add_interface(doc, "router", 1, "198.51.100.1")
    server = _add_interface(doc, "server", 0, DESTINATION)
    _add_link(doc, "client-link", client, left)
    _add_link(doc, "server-link", right, server)
    _add_route(doc, "client-default", "client", "0.0.0.0/0", "192.0.2.1", client)
    _add_route(doc, "server-default", "server", "0.0.0.0/0", "198.51.100.1", server)
    if case != "no-policy":
        doc["facts"].append({
            "id": "egress-discard", "kind": "network.security.ipv4.egress-acl",
            "kindVersion": 1, "ownerId": "router",
            "data": {"protocol": "udp", "destinationPort": DENIED_PORT,
                     "action": "discard", "defaultAction": "bypass"},
            "references": [{"role": "source-host", "targetId": "client"},
                           {"role": "destination-host", "targetId": "server"}],
        })
    port = PERMITTED_PORT if case == "permit" else DENIED_PORT
    doc["facts"].extend([
        {"id": "echo-service", "kind": "network.service.udp-echo", "kindVersion": 1,
         "ownerId": "server", "data": {"listenPort": port}, "references": []},
        {"id": "echo-traffic", "kind": "network.traffic.udp-echo", "kindVersion": 1,
         "ownerId": "client", "data": {"destinationAddress": DESTINATION,
            "destinationPort": port, "messageBytes": 32, "sendInterval": "1s",
            "startTime": "2s", "stopTime": "3s"},
         "references": [{"role": "destination", "targetId": "server"}]},
    ])
    # INET's recorder emits no classic-PCAP header until its first frame.
    # A separately typed ICMP probe exercises the bypass default and provides
    # nonempty captures on both sides even when the UDP request is discarded.
    doc["facts"].append({
        "id": "bypass-icmp", "kind": "network.traffic.icmp", "kindVersion": 2,
        "ownerId": "client",
        "data": {"destinationAddress": DESTINATION, "startTime": "4s", "stopTime": "5s"},
        "references": [{"role": "destination", "targetId": "server"}],
    })
    return doc
