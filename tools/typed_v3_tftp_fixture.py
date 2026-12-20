"""Explicit two-host TFTP read source fixtures."""
from tools.typed_v3_ipv4_fixture import _add_interface, _add_link, _device, _new_document

SERVER_IP = "192.0.2.69"
CLIENT_IP = "192.0.2.10"
FILE_NAME = "config.txt"


def tftp_document(mode: str = "multi") -> dict:
    if mode not in {"small", "multi", "missing"}:
        raise ValueError("unknown TFTP fixture")
    doc = _new_document("typed-v3-tftp-" + mode,
                        [_device("server", "host", 1), _device("client", "host", 1),
                         _device("configurator", "configurator", 0)], 1702)
    server = _add_interface(doc, "server", 0, SERVER_IP)
    client = _add_interface(doc, "client", 0, CLIENT_IP)
    _add_link(doc, "tftp-direct-link", server, client)
    doc["simulation"]["simTimeLimit"] = "20s"
    content = "A" * 512 if mode == "multi" else "router configuration"
    doc["facts"].extend([
        {"id": "tftp-server", "kind": "network.service.tftp-server", "kindVersion": 1,
         "ownerId": "server", "data": {"fileName": FILE_NAME, "fileText": content},
         "references": [{"role": "interface", "targetId": server}]},
        {"id": "tftp-read", "kind": "network.traffic.tftp-read", "kindVersion": 1,
         "ownerId": "client", "data": {"fileName": "missing.txt" if mode == "missing" else FILE_NAME,
                                       "startTime": "2s"},
         "references": [{"role": "interface", "targetId": client},
                        {"role": "destination", "targetId": "server"}]},
    ])
    return doc
