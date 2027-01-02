"""One real Ethernet MRP ring, with an optional timed break and restoration."""
from __future__ import annotations

from tools.typed_v3_ipv4_fixture import (
    _add_interface, _add_link, _configurator_parameters, _device, _new_document, port_id,
)
from sim.inet_mrp_binding import SWITCH, L2_CONFIG


def mrp_document(*, broken: bool = True) -> dict:
    identity = "typed-v3-mrp-ring-recovery" if broken else "typed-v3-mrp-ring-intact"
    devices = [_device("host-a", "host", 1), _device("host-b", "host", 1),
               _device("ipv4-config", "configurator", 0, _configurator_parameters())]
    for switch, gates in (("switch-a", 2), ("switch-b", 3), ("switch-c", 3)):
        devices.append({"id": switch, "kind": "network.device", "properties": {"binding": {
            "engine": "inet", "nedType": SWITCH,
            "nedName": "Switch" + switch[-1].upper(),
            "gateSizes": {"ethg": gates}, "parameters": {},
        }}})
    for name, ned, ned_name in (
        ("l2-config", L2_CONFIG, "l2NetworkConfigurator"),
        ("scenario-manager", "inet.common.scenario.ScenarioManager", "scenarioManager"),
    ):
        devices.append({"id": name, "kind": "network.device", "properties": {"binding": {
            "engine": "inet", "nedType": ned, "nedName": ned_name,
            "gateSizes": {}, "parameters": {},
        }}})
    doc = _new_document(identity, devices, 31415)
    doc["simulation"]["simTimeLimit"] = "16s"
    for host, address in (("host-a", "10.42.0.1"), ("host-b", "10.42.0.2")):
        _add_interface(doc, host, 0, address)
    for switch, count in (("switch-a", 2), ("switch-b", 3), ("switch-c", 3)):
        for index in range(count):
            doc["elements"].append({
                "id": port_id(switch, index), "kind": "network.interface", "parentId": switch,
                "properties": {"mediaKind": "network.ethernet", "adminState": "up",
                               "binding": {"gate": "ethg", "index": index}},
            })
        doc["facts"].append({
            "id": "mrp-" + switch, "kind": "network.layer2.mrp", "kindVersion": 1,
            "ownerId": switch,
            "data": {"manager": switch == "switch-a", "domain": 42, "recoveryMs": 500},
            "references": [{"role": role, "targetId": port_id(switch, index)}
                           for role, index in (("primary", 0), ("secondary", 1))],
        })
    for name, a, ai, b, bi in (
        ("ring-a-b", "switch-a", 0, "switch-b", 0),
        ("ring-b-c", "switch-b", 1, "switch-c", 0),
        ("ring-c-a", "switch-c", 1, "switch-a", 1),
        ("access-a", "host-a", 0, "switch-b", 2),
        ("access-b", "host-b", 0, "switch-c", 2),
    ):
        _add_link(doc, name, port_id(a, ai), port_id(b, bi))
    doc["inetOverrides"]["settings"].extend([
        # MRP emits periodic control frames on every ring port. The native
        # state and ping vectors carry the evidence, so bound the console
        # output without changing the engine's log or evidence limits.
        {"scope": "pattern", "pattern": "**", "path": "cmdenv-log-level", "value": "warn"},
        {"scope": "global", "path": "cmdenv-event-banners", "value": False},
        {"scope": "pattern", "pattern": "**", "path": "fcsMode", "value": "computed"},
        {"scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "computed"},
        {"scope": "pattern", "pattern": "**", "path": "llc.typename", "value": "Ieee8022Llc"},
    ])
    doc["facts"].append({
        "id": "ring-ping", "kind": "network.traffic.icmp", "kindVersion": 2, "ownerId": "host-a",
        "data": {"destinationAddress": "10.42.0.2", "startTime": "2s", "stopTime": "15s"},
        "references": [{"role": "destination", "targetId": "host-b"}],
    })
    if broken:
        for kind, version, at in (("network.fault.link-down", 2, "5s"),
                                 ("network.fault.link-up", 1, "10s")):
            doc["facts"].append({"id": "ring-" + kind.rsplit(".", 1)[-1],
                                 "kind": kind, "kindVersion": version, "ownerId": "ring-b-c",
                                 "data": {"at": at}, "references": []})
    return doc


def mrp_expectations() -> dict:
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "Pings sent",
         "operator": ">=", "value": 10},
        {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "pingRxSeq:count",
         "operator": ">=", "value": 5},
    ]}
