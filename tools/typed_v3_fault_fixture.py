"""An OSPF/ICMP network with a genuine, deterministic timed cable break.

The positive control and fault case use the same physical topology,
OSPF routing, application workload and random seed. The ONLY semantic
difference is the explicitly owned network.fault.link-down@2 fact.
"""
from __future__ import annotations

from tools.typed_v3_mixed_fixture import ospf_icmp_document

SCENARIO_TYPE = "inet.common.scenario.ScenarioManager"


def timed_link_failure_document(*, broken: bool = True, recovered: bool = False):
    if recovered and not broken:
        raise ValueError('recovery requires a preceding break')
    doc = ospf_icmp_document(area_mismatch=False)
    doc["id"] = "typed-v3-timed-link-down-" + ("recovered" if recovered else ("broken" if broken else "baseline"))
    doc["elements"].append({
        "id": "scenario-manager", "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet", "nedType": SCENARIO_TYPE,
            "nedName": "scenarioManager",
            "gateSizes": {}, "parameters": {},
        }},
    })
    elements = {item["id"]: item for item in doc["elements"]}
    matching = [
        relation for relation in doc["relations"]
        if relation["kind"] == "network.physical-link"
        and {elements[relation["sourceId"]]["parentId"],
             elements[relation["targetId"]]["parentId"]} == {"host-a", "router-a"}
    ]
    if len(matching) != 1:
        raise ValueError("the timed-fault fixture requires exactly one host-a/router-a link")
    if broken:
        doc["facts"].append({
            "id": "break-host-a-router-a-at-39s",
            "kind": "network.fault.link-down", "kindVersion": 2,
            "ownerId": matching[0]["id"],
            "data": {"at": "39s"}, "references": [],
        })
    if recovered:
        doc["facts"].append({
            "id": "restore-host-a-router-a-at-41s",
            "kind": "network.fault.link-up", "kindVersion": 1,
            "ownerId": matching[0]["id"],
            "data": {"at": "41s"}, "references": [],
        })
    return doc


def timed_link_failure_expectations(*, broken: bool = True, recovered: bool = False):
    if recovered and not broken:
        raise ValueError("recovery requires a preceding break")
    assertions = [
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "Pings sent", "operator": ">=", "value": 5},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "pingRxSeq:count", "operator": ">", "value": 0},
        {"moduleId": "host-a", "moduleSuffix": "app[0]",
         "scalar": "ping loss rate (%)", "operator": ">" if broken else "=",
         "value": 0},
    ]
    if broken:
        assertions.append({
            "moduleId": "host-a", "moduleSuffix": "app[0]",
            "scalar": "ping loss rate (%)", "operator": "<", "value": 60 if recovered else 100,
        })
    return {"schemaVersion": 1, "assertions": assertions}
