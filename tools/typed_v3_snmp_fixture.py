"""Direct-link SNMPv2c sysName GET and unknown-object controls."""
from sim.inet_snmp_binding import SYS_NAME, UNKNOWN_OBJECT
from tools.typed_v3_ipv4_fixture import _add_interface, _add_link, _device, _new_document

MANAGER_IP = "192.0.2.10"
AGENT_IP = "192.0.2.123"
CASES = {"known": "snmp-sysname-positive", "unknown": "snmp-unknown-object"}


def snmp_document(mode: str = "known") -> dict:
    if mode not in CASES:
        raise ValueError("unknown SNMP fixture")
    doc = _new_document("typed-v3-snmp-" + mode,
                        [_device("agent", "host", 1), _device("manager", "host", 1),
                         _device("configurator", "configurator", 0)], 1705)
    agent = _add_interface(doc, "agent", 0, AGENT_IP)
    manager = _add_interface(doc, "manager", 0, MANAGER_IP)
    _add_link(doc, "snmp-direct-link", manager, agent)
    doc["simulation"]["simTimeLimit"] = "8s"
    doc["facts"].extend([
        {"id": "snmp-agent", "kind": "network.service.snmp-agent", "kindVersion": 1,
         "ownerId": "agent", "data": {"systemName": "router-01"},
         "references": [{"role": "interface", "targetId": agent}]},
        {"id": "snmp-get", "kind": "network.traffic.snmp-get", "kindVersion": 1,
         "ownerId": "manager", "data": {"objectId": SYS_NAME if mode == "known" else UNKNOWN_OBJECT,
                                        "samples": 2, "intervalSeconds": 1, "startTime": "2s"},
         "references": [{"role": "interface", "targetId": manager},
                        {"role": "destination", "targetId": "agent"}]},
    ])
    return doc
