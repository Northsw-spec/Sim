"""Direct v3 source fixtures for bounded DNS A/UDP native proof."""
from tools.typed_v3_ipv4_fixture import _add_interface, _add_link, _device, _new_document, port_id

SERVER_IP = "192.0.2.53"
CLIENT_IP = "192.0.2.10"
RECORD_IP = "198.51.100.27"
RECORD_NAME = "www.example.test"
RECORD_TTL = 300


def dns_document(*, positive: bool = True) -> dict:
    document = _new_document(
        "typed-v3-dns-a-positive" if positive else "typed-v3-dns-nxdomain",
        [_device("server", "host", 1), _device("client", "host", 1),
         _device("configurator", "configurator", 0)], 1701,
    )
    server_port = _add_interface(document, "server", 0, SERVER_IP)
    client_port = _add_interface(document, "client", 0, CLIENT_IP)
    _add_link(document, "dns-direct-link", server_port, client_port)
    document["simulation"]["simTimeLimit"] = "8s"
    document["facts"].extend([
        {
            "id": "dns-server-record", "kind": "network.service.dns-server",
            "kindVersion": 2, "ownerId": "server",
            "data": {
                "listenPort": 53, "recordName": RECORD_NAME,
                "recordAddress": RECORD_IP, "recordTtl": RECORD_TTL,
            },
            "references": [{"role": "interface", "targetId": server_port}],
        },
        {
            "id": "dns-client-query", "kind": "network.traffic.dns-query",
            "kindVersion": 1, "ownerId": "client",
            "data": {
                "destinationAddress": SERVER_IP, "destinationPort": 53,
                "queryName": RECORD_NAME if positive else "missing.example.test",
                "startTime": "2s",
            },
            "references": [
                {"role": "interface", "targetId": client_port},
                {"role": "destination", "targetId": "server"},
            ],
        },
    ])
    return document
