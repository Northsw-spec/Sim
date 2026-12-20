"""Direct-link RFC 5424 syslog delivery and severity-filter controls."""
from tools.typed_v3_ipv4_fixture import _add_interface, _add_link, _device, _new_document

SENDER_IP = "192.0.2.10"
COLLECTOR_IP = "192.0.2.123"
CASES = {"accepted": "syslog-accepted-positive", "filtered": "syslog-severity-filtered"}


def syslog_document(mode: str = "accepted") -> dict:
    if mode not in CASES:
        raise ValueError("unknown Syslog fixture")
    doc = _new_document("typed-v3-syslog-" + mode,
                        [_device("collector", "host", 1), _device("sender", "host", 1),
                         _device("configurator", "configurator", 0)], 1704)
    collector = _add_interface(doc, "collector", 0, COLLECTOR_IP)
    sender = _add_interface(doc, "sender", 0, SENDER_IP)
    _add_link(doc, "syslog-direct-link", sender, collector)
    doc["simulation"]["simTimeLimit"] = "8s"
    doc["facts"].extend([
        {"id": "syslog-collector", "kind": "network.service.syslog-collector", "kindVersion": 1,
         "ownerId": "collector", "data": {"maxSeverity": 5 if mode == "accepted" else 3},
         "references": [{"role": "interface", "targetId": collector}]},
        {"id": "syslog-send", "kind": "network.traffic.syslog-send", "kindVersion": 1,
         "ownerId": "sender", "data": {"facility": 16, "severity": 5, "messageText": "Link established",
                                      "messageCount": 2, "startTime": "2s"},
         "references": [{"role": "interface", "targetId": sender},
                        {"role": "destination", "targetId": "collector"}]},
    ])
    return doc
