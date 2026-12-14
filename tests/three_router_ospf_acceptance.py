#!/usr/bin/env python3
"""Verify a three-router OSPF path, a transit cut and physical-link recovery."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from decimal import Decimal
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
    source["inetOverrides"]["settings"].extend((
        {"scope": "global", "path": "cmdenv-express-mode", "value": False},
        {"scope": "global", "path": "cmdenv-log-prefix", "value": "[P1 %t %M] "},
    ))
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
    source["elements"].append({
        "id": "routing-recorder", "kind": "network.module",
        "properties": {"binding": {"engine": "inet", "nedType": "inet.networklayer.ipv4.RoutingTableRecorder",
                                   "gateSizes": {}, "parameters": {}}},
    })
    return source


def verify_routes(output, label, result, expected, probe_times=(35, 80, 145)):
    routes = list((output / label).glob("scenario-*/results/*.rt"))
    if len(routes) != 1:
        raise RuntimeError(f"{label}: expected exactly one original routing-table log")
    route_file = routes[0]
    raw = route_file.read_bytes()
    archived_path = route_file.relative_to(route_file.parent.parent).as_posix()
    if hashlib.sha256(raw).hexdigest() != result["rawFilesSha256"].get(archived_path):
        raise RuntimeError(f"{label}: route log does not match replayed native evidence")

    updates = []
    for line in raw.decode("utf-8").splitlines():
        fields = line.split()
        if (len(fields) == 8 and fields[0] in {"+R", "-R", "*R"}
                and fields[3].endswith(".R1")
                and fields[5:] == ["192.168.2.0/24", "192.168.60.2", "eth1"]):
            updates.append((Decimal(fields[2].removesuffix("s")), fields[0]))
    installed = []
    for at in map(Decimal, probe_times):
        observed = [action for stamp, action in updates if stamp <= at]
        if not observed:
            raise RuntimeError(f"{label}: route still unobserved by {at} s")
        installed.append(observed[-1] != "-R")
    if installed != expected:
        raise RuntimeError(f"{label}: route state {installed} differed from {expected}")
    result["routeAtProbeStart"] = installed
    result["routeTransitions"] = [
        {"timeSeconds": str(stamp), "operation": action} for stamp, action in updates
    ]
    result["routeLogSha256"] = hashlib.sha256(raw).hexdigest()


ADJACENCY_LINE = re.compile(
    r"^\[P1 ([\d.]+) (\S+)\] Changing neighborhood state of "
    r"([\d.]+) from '(\w+)' to '(\w+)'$"
)


def verify_adjacencies(output, label, result, expected, probe_times=(35, 80, 145)):
    (log,) = (output / label).glob("scenario-*/run.log")
    native = log.read_bytes()
    digest = hashlib.sha256(native).hexdigest()
    if digest != result["rawFilesSha256"].get("run.log"):
        raise RuntimeError(f"{label}: OSPF log does not match replayed native evidence")
    peers = {("Transit", "192.168.61.2"): [], ("R2", "192.168.61.1"): []}
    for line in native.decode("utf-8").splitlines():
        match = ADJACENCY_LINE.fullmatch(line)
        if not match:
            continue
        time, path, peer, before, after = match.groups()
        node = path.removesuffix(".ospf").rsplit(".", 1)[-1]
        if path.endswith(".ospf") and (node, peer) in peers:
            peers[node, peer].append({"timeSeconds": time, "from": before, "to": after})
    for (node, peer), transitions in peers.items():
        state = []
        for at in map(Decimal, probe_times):
            before_probe = [event for event in transitions if Decimal(event["timeSeconds"]) <= at]
            state.append(bool(before_probe and before_probe[-1]["to"] == "Full"))
        if state != expected:
            raise RuntimeError(f"{label}: native OSPF states {state} differ from {expected} for {node}/{peer}")
    result["neighborTransitions"] = [
        {"router": router, "peerRouterId": peer, "transitions": transitions}
        for (router, peer), transitions in peers.items()
    ]
    result["neighborLogSha256"] = digest


def verify_repeated_reconnects(result):
    """Require one real OSPF adjacency and route reinstall per carrier cycle."""
    for peer in result["neighborTransitions"]:
        full = [event for event in peer["transitions"] if event["to"] == "Full"]
        after_first_reconnect = [event for event in full
                                 if Decimal(event["timeSeconds"]) >= 90]
        if len(after_first_reconnect) != 2:
            raise RuntimeError(
                "repeated carrier cycles produced an unexpected number of Full transitions "
                f"for {peer['router']}/{peer['peerRouterId']}: {after_first_reconnect}"
            )

    # RoutingTableRecorder emits close-out rows at the simulation stop time;
    # they are not protocol transitions caused by either carrier cycle.
    operations = [event["operation"] for event in result["routeTransitions"]
                  if Decimal(event["timeSeconds"]) < Decimal(160)]
    if operations != ["+R", "-R", "+R", "-R", "+R"]:
        raise RuntimeError(
            "repeated carrier cycles should install, withdraw, reinstall, withdraw and "
            f"reinstall the route exactly once per real transition: {operations}"
        )
    second_neighbor_full = max(
        min(Decimal(event["timeSeconds"]) for event in peer["transitions"]
            if event["to"] == "Full" and Decimal(event["timeSeconds"]) >= 120)
        for peer in result["neighborTransitions"]
    )
    second_route_install = min(
        Decimal(event["timeSeconds"]) for event in result["routeTransitions"]
        if event["operation"] == "+R" and Decimal(event["timeSeconds"]) >= 120
    )
    if not second_neighbor_full <= second_route_install < Decimal(145):
        raise RuntimeError("the second route was not reinstalled after both neighbors became Full")


def verify_recorder_boundary(source, inventory):
    authored_path = copy.deepcopy(source)
    recorder = next(node for node in authored_path["elements"] if node["id"] == "routing-recorder")
    recorder["properties"]["binding"]["parameters"]["logfile"] = "alternate.rt"
    ini_path = copy.deepcopy(source)
    ini_path["inetOverrides"]["settings"].append({
        "scope": "module", "moduleId": "routing-recorder", "path": "logfile",
        "value": "alternate.rt",
    })
    for document in (authored_path, ini_path):
        try:
            compile_document(document, inventory)
        except DocumentError as error:
            if error.code != "UNSAFE_INI_SETTING":
                raise
        else:
            raise RuntimeError("The recorder accepted an authored output path")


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


def recovery_cases(intact):
    cut = copy.deepcopy(intact)
    cut["facts"].append({"id": "break-core", "kind": "network.fault.link-down", "kindVersion": 2,
                         "ownerId": "router-core-east", "data": {"at": "45s"}, "references": []})
    restored = copy.deepcopy(cut)
    restored["facts"].append({"id": "restore-core", "kind": "network.fault.link-up", "kindVersion": 1,
                              "ownerId": "router-core-east", "data": {"at": "90s"}, "references": []})
    repeated = copy.deepcopy(restored)
    repeated["simulation"]["simTimeLimit"] = "160s"
    repeated["facts"].extend((
        {"id": "break-core-again", "kind": "network.fault.link-down", "kindVersion": 2,
         "ownerId": "router-core-east", "data": {"at": "110s"}, "references": []},
        {"id": "restore-core-again", "kind": "network.fault.link-up", "kindVersion": 1,
         "ownerId": "router-core-east", "data": {"at": "125s"}, "references": []},
    ))
    repeated["facts"] = [fact for fact in repeated["facts"]
                         if fact["id"] not in {"a-before", "b-during", "c-after"}]
    template = next(fact for fact in intact["facts"] if fact["id"] == "a-before")
    repeated["facts"].extend(
        {**copy.deepcopy(template), "id": identity,
         "data": {**template["data"], "startTime": f"{start}s", "stopTime": f"{stop}s"}}
        for identity, start, stop in (
            ("cycle-a-before", 35, 40),
            ("cycle-b-during-first-cut", 80, 85),
            ("cycle-c-after-first-reconnect", 103, 107),
            ("cycle-d-during-second-cut", 112, 116),
            ("cycle-e-after-second-reconnect", 145, 150),
        )
    )
    return cut, restored, repeated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    inventory_path = ROOT / "capabilities/inet-4.7.0.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    intact = transit_network()
    verify_recorder_boundary(intact, inventory)
    cut, restored, repeated = recovery_cases(intact)
    # The stock hash and an unqualified OSPF profile must still fail closed.
    stock = copy.deepcopy(inventory)
    stock["engineArtifacts"]["inetLibrarySha256"] = (
        "89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096"
    )
    unsupported = copy.deepcopy(restored)
    endpoint = next(fact for fact in unsupported["facts"] if fact["id"] == "ospf-transit-eth1")
    endpoint["data"]["networkType"] = "broadcast"
    for negative_source, negative_inventory in ((restored, stock), (unsupported, inventory)):
        validated = validate_v3(negative_source, negative_inventory)
        try:
            compile_document(validated, negative_inventory)
        except DocumentError as error:
            if error.code != "UNVERIFIED_PROTOCOL_COMPOSITION":
                raise
        else:
            raise RuntimeError("An unverified OSPF recovery configuration compiled")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = []
    for label, source, replies in (
        ("three-router-intact", intact, (True, True, True)),
        ("three-router-cut", cut, (True, False, False)),
        ("three-router-recovered", restored, (True, False, True)),
        ("three-router-recovered-twice", repeated, (True, False, True, False, True)),
    ):
        result = _verified_case(
            label, source, ping_expectations(replies), output=output,
            engine_root=args.engine_root.resolve(), inventory_path=inventory_path,
            timeout=40, record_eventlog=True,
        )
        probe_times = (35, 80, 103, 112, 145) if label == "three-router-recovered-twice" else (35, 80, 145)
        verify_routes(output, label, result, list(replies), probe_times)
        verify_adjacencies(output, label, result, list(replies), probe_times)
        if label == "three-router-recovered":
            last_neighbor_full = max(
                min(Decimal(event["timeSeconds"]) for event in peer["transitions"]
                    if event["to"] == "Full" and Decimal(event["timeSeconds"]) >= 90)
                for peer in result["neighborTransitions"]
            )
            reinstall = min(Decimal(event["timeSeconds"]) for event in result["routeTransitions"]
                            if event["operation"] == "+R" and Decimal(event["timeSeconds"]) >= 90)
            if not last_neighbor_full <= reinstall < Decimal(145):
                raise RuntimeError("The route was not reinstalled after both neighbors became Full")
        if label == "three-router-recovered-twice":
            verify_repeated_reconnects(result)
        results.append(result)
    if any(not entry["workingTreeClean"] or entry["seed"] != intact["simulation"]["seed"]
           for entry in results) or len({entry["commitSha"] for entry in results}) != 1:
        raise RuntimeError("OSPF evidence differs in seed or source revision")
    (output / "reconnect-source.json").write_text(json.dumps(restored, indent=2) + "\n", encoding="utf-8")
    (output / "repeated-reconnect-source.json").write_text(
        json.dumps(repeated, indent=2) + "\n", encoding="utf-8")
    (output / "report.json").write_text(
        json.dumps({"commitSha": results[0]["commitSha"], "nativeCases": results,
                    "reconnect": "CUSTOM_ASSERTIONS_PASSED",
                    "repeatedReconnects": "CUSTOM_ASSERTIONS_PASSED"},
                   indent=2) + "\n", encoding="utf-8",
    )


if __name__ == "__main__":
    main()
