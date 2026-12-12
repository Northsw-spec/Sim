#!/usr/bin/env python3
"""Verify a three-router OSPF path, a transit cut and the pinned recovery guard."""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.semantic_v3 import validate_v3
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_mixed_fixture import ospf_icmp_document


def transit_network():
    source = ospf_icmp_document()
    source["id"] = "three-router-ospf-fault"
    source["simulation"]["simTimeLimit"] = "160s"
    elements = {item["id"]: item for item in source["elements"]}
    transit = copy.deepcopy(elements["router-a"])
    transit["id"] = "router-transit"
    transit["properties"]["binding"]["nedName"] = "Transit"
    source["elements"].append(transit)

    core = next(link for link in source["relations"] if link["id"] == "router-core")
    east = copy.deepcopy(core)
    east.update(id="router-core-east", sourceId="transit-eth1")
    core["targetId"] = "transit-eth0"
    source["relations"].append(east)
    source["elements"].append({
        "id": "scenario-manager", "kind": "network.device",
        "properties": {"binding": {"engine": "inet", "nedType": "inet.common.scenario.ScenarioManager",
                                   "nedName": "scenarioManager", "gateSizes": {}, "parameters": {}}},
    })
    facts = {fact["id"]: fact for fact in source["facts"]}
    facts["ip-router-b-eth0"]["data"]["address"] = "192.168.61.2"
    facts["ospf-area-0"]["data"]["ranges"].append("192.168.61.0/24")
    instance = copy.deepcopy(facts["ospf-router-a"])
    instance.update(id="ospf-transit", ownerId="router-transit")
    source["facts"].append(instance)
    for index, address in enumerate(("192.168.60.2", "192.168.61.1")):
        port_id = f"transit-eth{index}"
        port = copy.deepcopy(elements[core["sourceId"]])
        port.update(id=port_id, parentId="router-transit")
        port["properties"]["binding"]["index"] = index
        source["elements"].append(port)
        ip = copy.deepcopy(facts["ip-router-a-eth1"])
        ip.update(id=f"ip-{port_id}", ownerId=port_id)
        ip["data"]["address"] = address
        interface = copy.deepcopy(facts["ospf-router-a-eth1"])
        interface.update(id=f"ospf-{port_id}", ownerId=port_id)
        source["facts"].extend((ip, interface))

    template = facts["mixed-icmp-probe"]
    source["facts"].remove(template)
    # Stable fact IDs order the three otherwise identical workload windows.
    for label, start, stop in (("a-before", 35, 40), ("b-during", 80, 85), ("c-after", 145, 150)):
        probe = copy.deepcopy(template)
        probe["id"] = label
        probe["data"].update(startTime=f"{start}s", stopTime=f"{stop}s")
        source["facts"].append(probe)
    return source


def ping_expectations(replies):
    assertions = []
    for app_index, needs_reply in enumerate(replies):
        target = {"moduleId": "host-a", "moduleSuffix": f"app[{app_index}]"}
        assertions.extend((
            {**target, "scalar": "Pings sent", "operator": ">=", "value": 1},
            {**target, "scalar": "pingRxSeq:count",
             "operator": ">" if needs_reply else "=", "value": 0},
        ))
    return {"schemaVersion": 1, "assertions": assertions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    inventory_path = ROOT / "capabilities/inet-4.7.0.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    intact = transit_network()
    cut = copy.deepcopy(intact)
    cut["facts"].append({"id": "break-core", "kind": "network.fault.link-down", "kindVersion": 2,
                         "ownerId": "router-core-east", "data": {"at": "45s"}, "references": []})
    restored = copy.deepcopy(cut)
    restored["facts"].append({"id": "restore-core", "kind": "network.fault.link-up", "kindVersion": 1,
                              "ownerId": "router-core-east", "data": {"at": "90s"}, "references": []})
    validated = validate_v3(restored, inventory)
    try:
        compile_document(validated, inventory)
    except DocumentError as error:
        if error.code != "UNVERIFIED_PROTOCOL_COMPOSITION" or "inet-4.7.0-ospfv2-physical-reconnect-v1" not in error.message:
            raise
        guard = {"code": error.code, "message": error.message}
    else:
        raise RuntimeError("Known unverified OSPF reconnect compiled without the version-bound guard")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = [
        _verified_case(label, source, ping_expectations(replies), output=output,
                       engine_root=args.engine_root.resolve(), inventory_path=inventory_path,
                       timeout=40, record_eventlog=True)
        for label, source, replies in (
            ("three-router-intact", intact, (True, True, True)),
            ("three-router-cut", cut, (True, False, False)),
        )
    ]
    if any(not entry["workingTreeClean"] or entry["seed"] != intact["simulation"]["seed"]
           for entry in results) or len({entry["commitSha"] for entry in results}) != 1:
        raise RuntimeError("OSPF evidence differs in seed or source revision")
    (output / "reconnect-source.json").write_text(json.dumps(restored, indent=2) + "\n", encoding="utf-8")
    (output / "report.json").write_text(
        json.dumps({"commitSha": results[0]["commitSha"], "nativeCases": results,
                    "reconnect": guard}, indent=2) + "\n", encoding="utf-8",
    )


if __name__ == "__main__":
    main()
