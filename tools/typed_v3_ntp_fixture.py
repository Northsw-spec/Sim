"""Direct-link NTPv4 unicast and silent-server source fixtures."""
from tools.typed_v3_ipv4_fixture import _add_interface, _add_link, _device, _new_document

SERVER_IP = "192.0.2.123"
CLIENT_IP = "192.0.2.10"
CASES = {"ahead": "ntp-server-ahead-positive", "behind": "ntp-server-behind-positive",
         "silent": "ntp-server-silent"}


def ntp_document(mode: str = "ahead") -> dict:
    if mode not in CASES:
        raise ValueError("unknown NTP fixture")
    doc = _new_document("typed-v3-ntp-" + mode,
                        [_device("server", "host", 1), _device("client", "host", 1),
                         _device("configurator", "configurator", 0)], 1703)
    server = _add_interface(doc, "server", 0, SERVER_IP)
    client = _add_interface(doc, "client", 0, CLIENT_IP)
    _add_link(doc, "ntp-direct-link", server, client)
    doc["simulation"]["simTimeLimit"] = "22s"
    doc["facts"].extend([
        {"id": "ntp-server", "kind": "network.service.ntp-server", "kindVersion": 2,
         "ownerId": "server", "data": {"offsetMs": -400 if mode == "behind" else 250,
                                       "respond": mode != "silent"},
         "references": [{"role": "interface", "targetId": server}]},
        {"id": "ntp-query", "kind": "network.traffic.ntp-query", "kindVersion": 1,
         "ownerId": "client", "data": {"samples": 2, "startTime": "2s"},
         "references": [{"role": "interface", "targetId": client},
                        {"role": "destination", "targetId": "server"}]},
    ])
    return doc
