#!/usr/bin/env python3
"""Run typed NetworkDocument v2 IPv4/static-route cases on pinned INET.

This suite delegates execution to tools/run_scenario.py and delegates evidence
replay to tools/verify_evidence.py. Its traffic probes are explicit PingApp
test stimuli in inetOverrides; this does not bind the v2 traffic fact model.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import DocumentError, validate_document  # noqa: E402
from sim.runner_protocol import evidence_directory_relative_to_output  # noqa: E402
from sim.semantic_v3 import migrate_v2_to_v3  # noqa: E402


def _device(identity: str, kind: str, gates: int, parameters: dict[str, Any] | None = None) -> dict[str, Any]:
    if kind == "host":
        ned_type, prefix = "inet.node.inet.StandardHost", "H"
    elif kind == "router":
        ned_type, prefix = "inet.node.inet.Router", "R"
    elif kind == "configurator":
        ned_type, prefix = "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator", "cfg"
    else:
        raise ValueError(f"unknown test device kind: {kind}")
    return {
        "id": identity,
        "binding": {
            "engine": "inet", "nedType": ned_type, "nedName": prefix + identity.replace("-", "").title(),
            "gateSizes": {"ethg": gates} if gates else {}, "parameters": parameters or {},
        },
    }


def _port(device_id: str, index: int) -> str:
    return f"if-{device_id}-eth{index}"


def _new_document(identity: str, devices: list[dict[str, Any]], seed: int = 1701) -> dict[str, Any]:
    return {
        "schemaVersion": 2, "id": identity, "revision": 1,
        "simulation": {"simTimeLimit": "12s", "seed": seed},
        "devices": devices, "interfaces": [], "links": [], "ipv4Addresses": [], "staticRoutes": [],
        "vlans": [], "ospfInstances": [], "services": [], "traffic": [], "faults": [],
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": []},
    }


def _add_interface(doc: dict[str, Any], device: str, index: int, address: str, prefix: int = 24) -> str:
    interface_id = _port(device, index)
    doc["interfaces"].append({
        "id": interface_id, "deviceId": device, "kind": "ethernet", "adminState": "up",
        "binding": {"gate": "ethg", "index": index},
    })
    doc["ipv4Addresses"].append({
        "id": f"ip-{device}-eth{index}", "interfaceId": interface_id,
        "address": address, "prefixLength": prefix,
    })
    return interface_id


def _add_link(doc: dict[str, Any], identity: str, a: str, b: str) -> None:
    doc["links"].append({
        "id": identity, "sourceInterfaceId": a, "destinationInterfaceId": b,
        "binding": {"channelType": "inet.node.ethernet.Eth100M", "channelParameters": {}},
    })


def _add_route(doc: dict[str, Any], identity: str, device: str, destination: str,
               next_hop: str, interface_id: str) -> None:
    doc["staticRoutes"].append({
        "id": identity, "deviceId": device, "destination": destination,
        "nextHop": next_hop, "outgoingInterfaceId": interface_id,
    })


def _add_ping(doc: dict[str, Any], source: str, target: str, start: str = "1s") -> None:
    settings = doc["inetOverrides"]["settings"]
    settings.extend([
        {"scope": "pattern", "pattern": "**", "path": "fcsMode", "value": "computed"},
        {"scope": "pattern", "pattern": "**", "path": "checksumMode", "value": "computed"},
        {"scope": "module", "moduleId": source, "path": "numApps", "value": 1},
        {"scope": "module", "moduleId": source, "path": "app[0].typename", "value": "PingApp"},
        {"scope": "module", "moduleId": source, "path": "app[0].destAddr", "value": target},
        {"scope": "module", "moduleId": source, "path": "app[0].startTime", "value": {"type": "duration", "value": start}},
        {"scope": "module", "moduleId": source, "path": "app[0].stopTime", "value": {"type": "duration", "value": "7s"}},
    ])
    for device in doc["devices"]:
        if device["binding"]["nedType"] == "inet.node.inet.StandardHost" and device["id"] != source:
            settings.append({"scope": "module", "moduleId": device["id"], "path": "numApps", "value": 0})
    settings.extend([
        {"scope": "module", "moduleId": "configurator", "path": "dumpConfig", "value": "actual-config.xml"},
        {"scope": "module", "moduleId": "configurator", "path": "dumpRoutes", "value": True},
    ])


def _base_two_router(identity: str = "typed-v2-two-router", seed: int = 1701) -> dict[str, Any]:
    configurator_parameters = {
        "addDefaultRoutes": False, "addDirectRoutes": False, "addRemoteRoutes": False,
        "addStaticRoutes": False, "addSubnetRoutes": False,
        "dumpAddresses": True, "dumpLinks": True, "dumpRoutes": True, "dumpTopology": True,
    }
    doc = _new_document(identity, [
        _device("host-a", "host", 1), _device("router-a", "router", 2),
        _device("router-b", "router", 2), _device("host-b", "host", 1),
        _device("configurator", "configurator", 0, configurator_parameters),
    ], seed)
    for device, index, address in [
        ("host-a", 0, "192.168.1.1"), ("router-a", 0, "192.168.1.2"),
        ("router-a", 1, "192.168.60.1"), ("router-b", 0, "192.168.60.2"),
        ("router-b", 1, "192.168.2.1"), ("host-b", 0, "192.168.2.2"),
    ]:
        _add_interface(doc, device, index, address)
    _add_link(doc, "access-a", _port("host-a", 0), _port("router-a", 0))
    _add_link(doc, "router-core", _port("router-a", 1), _port("router-b", 0))
    _add_link(doc, "access-b", _port("router-b", 1), _port("host-b", 0))
    _add_route(doc, "host-a-default", "host-a", "0.0.0.0/0", "192.168.1.2", _port("host-a", 0))
    _add_route(doc, "router-a-right-net", "router-a", "192.168.2.0/24", "192.168.60.2", _port("router-a", 1))
    _add_route(doc, "router-b-left-net", "router-b", "192.168.1.0/24", "192.168.60.1", _port("router-b", 0))
    _add_route(doc, "host-b-default", "host-b", "0.0.0.0/0", "192.168.2.1", _port("host-b", 0))
    _add_ping(doc, "host-a", "192.168.2.2")
    return doc


def _base_three_router(identity: str = "typed-v2-three-router", seed: int = 1702,
                       destination: str = "192.0.2.2") -> dict[str, Any]:
    parameters = {"addDefaultRoutes": False, "addDirectRoutes": False, "addRemoteRoutes": False,
                  "addStaticRoutes": False, "addSubnetRoutes": False,
                  "dumpAddresses": True, "dumpLinks": True, "dumpRoutes": True, "dumpTopology": True}
    doc = _new_document(identity, [
        _device("host-a", "host", 1), _device("router-a", "router", 2),
        _device("router-b", "router", 3), _device("router-c", "router", 2),
        _device("host-c", "host", 1), _device("host-d", "host", 1),
        _device("configurator", "configurator", 0, parameters),
    ], seed)
    assignments = [
        ("host-a", 0, "10.1.0.2"), ("router-a", 0, "10.1.0.1"),
        ("router-a", 1, "10.12.0.1"), ("router-b", 0, "10.12.0.2"),
        ("router-b", 1, "10.23.0.2"), ("router-c", 0, "10.23.0.3"),
        ("router-c", 1, "10.3.0.1"), ("host-d", 0, "10.3.0.2"),
        ("router-b", 2, "10.2.0.1"), ("host-c", 0, "10.2.0.2"),
    ]
    for device, index, address in assignments:
        _add_interface(doc, device, index, address)
    for identity_, a, b in [
        ("edge-a", _port("host-a", 0), _port("router-a", 0)),
        ("a-b", _port("router-a", 1), _port("router-b", 0)),
        ("b-c", _port("router-b", 1), _port("router-c", 0)),
        ("edge-d", _port("router-c", 1), _port("host-d", 0)),
        ("edge-c", _port("router-b", 2), _port("host-c", 0)),
    ]:
        _add_link(doc, identity_, a, b)
    routes = [
        ("host-a-default", "host-a", "0.0.0.0/0", "10.1.0.1", _port("host-a", 0)),
        ("a-to-c-subnet", "router-a", "10.2.0.0/24", "10.12.0.2", _port("router-a", 1)),
        ("a-to-d-subnet", "router-a", "10.3.0.0/24", "10.12.0.2", _port("router-a", 1)),
        ("b-to-a-subnet", "router-b", "10.1.0.0/24", "10.12.0.1", _port("router-b", 0)),
        ("b-to-d-subnet", "router-b", "10.3.0.0/24", "10.23.0.3", _port("router-b", 1)),
        ("c-to-a-subnet", "router-c", "10.1.0.0/24", "10.23.0.2", _port("router-c", 0)),
        ("c-to-local-host-subnet", "router-c", "10.2.0.0/24", "10.23.0.2", _port("router-c", 0)),
        ("host-c-default", "host-c", "0.0.0.0/0", "10.2.0.1", _port("host-c", 0)),
        ("host-d-default", "host-d", "0.0.0.0/0", "10.3.0.1", _port("host-d", 0)),
    ]
    for row in routes:
        _add_route(doc, *row)
    _add_ping(doc, "host-a", destination)
    return doc


def _expectations(source: str, reachable: bool) -> dict[str, Any]:
    rows = [
        {"moduleId": source, "moduleSuffix": "app[0]", "scalar": "Pings sent", "operator": ">=", "value": 1},
        {"moduleId": source, "moduleSuffix": "app[0]", "scalar": "pingRxSeq:count", "operator": ">" if reachable else "=", "value": 0},
        {"moduleId": source, "moduleSuffix": "app[0]", "scalar": "ping loss rate (%)", "operator": "=" if reachable else ">=", "value": 0 if reachable else 100},
    ]
    return {"schemaVersion": 1, "assertions": rows}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _check_config_dump(run_root: Path, document: dict[str, Any], expected_routes: list[dict[str, Any]]) -> dict[str, Any]:
    config_path = run_root / "actual-config.xml"
    if not config_path.is_file():
        raise RuntimeError("actual-config.xml was not produced by INET")
    root = ET.parse(config_path).getroot()
    devices = {item["id"]: item["binding"]["nedName"] for item in document["devices"]}
    interfaces = []
    for address in document["ipv4Addresses"]:
        port = next(item for item in document["interfaces"] if item["id"] == address["interfaceId"])
        expected = (devices[port["deviceId"]], f"eth{port['binding']['index']}", address["address"])
        observed = [item for item in root.findall("interface")
                    if item.get("hosts", "").split(".")[-1] == expected[0]
                    and item.get("names") == expected[1] and item.get("address") == expected[2]]
        if len(observed) != 1:
            raise RuntimeError(f"typed IPv4 address was not observed exactly once by INET: {expected}")
        interfaces.append({"deviceId": port["deviceId"], "interfaceId": port["id"], "name": expected[1],
                           "address": expected[2], "netmask": observed[0].get("netmask")})
    routes = []
    for expected in expected_routes:
        device_name = devices[expected["deviceId"]]
        output_port = next(item for item in document["interfaces"] if item["id"] == expected["outgoingInterfaceId"])
        output_name = f"eth{output_port['binding']['index']}"
        destination = "*" if expected["destination"] == "0.0.0.0/0" else expected["destination"].split("/")[0]
        mask = "*" if expected["destination"] == "0.0.0.0/0" else str(ipaddress.IPv4Network(expected["destination"]).netmask)
        observed = [item for item in root.findall("route")
                    if item.get("hosts", "").split(".")[-1] == device_name
                    and item.get("destination") == destination and item.get("netmask") == mask
                    and item.get("gateway") == expected["nextHop"] and item.get("interface") == output_name]
        if len(observed) != 1:
            raise RuntimeError(f"typed static route was not observed exactly once by INET: {expected}")
        routes.append({"deviceId": expected["deviceId"], "destination": expected["destination"],
                       "nextHop": expected["nextHop"], "outgoingInterface": output_name})
    manual_routes = [item for item in root.findall("route") if item.get("gateway") not in {None, "*"}]
    if len(manual_routes) != len(expected_routes):
        raise RuntimeError(
            "INET installed an unexpected manual/automatic gateway route; "
            f"observed {len(manual_routes)}, expected {len(expected_routes)}"
        )
    return {"inetObservedAddresses": interfaces, "inetObservedRoutes": routes,
            "actualConfigSha256": _sha256(config_path), "observedManualRouteCount": len(manual_routes),
            "automaticGatewayRoutesAbsent": True}


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def _run_case(name: str, document: dict[str, Any], reachable: bool, *, engine_root: Path,
              inventory_path: Path, output_root: Path, timeout: int,
               source_v2: dict[str, Any] | None = None) -> dict[str, Any]:
    input_root = output_root / "inputs"
    doc_path, expectation_path = input_root / f"{name}.document.json", input_root / f"{name}.expectations.json"
    _write_json(doc_path, document)
    expectations = _expectations("host-a", reachable)
    _write_json(expectation_path, expectations)
    run_root = output_root / "runs" / name
    run_root.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(doc_path), str(expectation_path),
        "--engine-root", str(engine_root), "--inventory", str(inventory_path),
        "--output", str(run_root), "--timeout", str(timeout),
    ], cwd=ROOT, text=True, capture_output=True, timeout=timeout + 90)
    candidates = sorted(run_root.glob("scenario-*/manifest.json"))
    if len(candidates) != 1:
        raise RuntimeError(f"runner produced {len(candidates)} evidence manifests for {name}: {result.stderr[-2000:]}")
    manifest_path = candidates[0]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_status = "CUSTOM_ASSERTIONS_PASSED"
    if manifest.get("status") != expected_status or result.returncode != 0:
        raise RuntimeError(f"{name} expected {expected_status}, got {manifest.get('status')}; {result.stderr[-2000:]}\n{result.stdout[-2000:]}")
    replay = subprocess.run([
        sys.executable, str(ROOT / "tools/verify_evidence.py"), str(manifest_path),
        "--inventory", str(inventory_path), "--engine-root", str(engine_root),
    ], cwd=ROOT, text=True, capture_output=True, timeout=timeout + 30)
    if replay.returncode != 0:
        raise RuntimeError(f"independent evidence replay failed for {name}: {replay.stderr[-3000:]}")
    replay_json = json.loads(replay.stdout)
    baseline = source_v2 if source_v2 is not None else document
    config_observations = _check_config_dump(manifest_path.parent, baseline, baseline["staticRoutes"])
    return {
        "id": name, "documentId": document["id"], "behaviorExpectation": "REACHABLE" if reachable else "EXPECTED_UNREACHABLE",
        "status": manifest["status"], "commitSha": manifest["commitSha"],
        "workingTreeClean": manifest["workingTreeClean"], "seed": manifest["seed"],
        "engine": {"omnetppVersion": manifest["omnetppVersion"], "omnetppBuild": manifest["omnetppBuild"],
                   "inetLibrarySha256": manifest["inetLibrarySha256"], "oppRunSha256": manifest["oppRunSha256"]},
        "evidenceDirectory": evidence_directory_relative_to_output(manifest_path, output_root),
        "branch": manifest["branch"],
        "manifestSha256": _sha256(manifest_path), "independentReplay": replay_json,
        "rawFilesSha256": manifest["rawFilesSha256"], **config_observations,
        "assertions": manifest["assertions"], "memoryDiagnostics": manifest["memoryDiagnostics"],
    }


def _source_negative_checks(inventory: dict[str, Any]) -> list[dict[str, str]]:
    checks: list[tuple[str, Any, str]] = []
    wrong_address = _base_two_router("typed-v2-invalid-address")
    wrong_address["ipv4Addresses"][0]["prefixLength"] = 33
    checks.append(("bad-address-mask", wrong_address, "INVALID_IPV4"))
    wrong_owner = _base_two_router("typed-v2-wrong-owner-route")
    wrong_owner["staticRoutes"][1]["outgoingInterfaceId"] = _port("router-b", 0)
    checks.append(("wrong-owner-egress", wrong_owner, "MISSING_REFERENCE"))
    duplicate_authority = _base_two_router("typed-v2-competing-config")
    duplicate_authority["inetOverrides"]["settings"].append({
        "scope": "module", "moduleId": "configurator", "path": "config",
        "value": {"type": "xml", "value": '<config><interface hosts="H1" address="192.168.9.9"/></config>'},
    })
    checks.append(("competing-configurator-override", duplicate_authority, "DUPLICATE_SEMANTIC_AUTHORITY"))
    competing_node_binding = _base_two_router("typed-v2-competing-node-configurator")
    competing_node_binding["inetOverrides"]["settings"].append({
        "scope": "pattern", "pattern": "**", "path": "ipv4.configurator.networkConfiguratorModule",
        "value": "wrongConfigurator",
    })
    checks.append(("competing-node-configurator-binding", competing_node_binding,
                   "DUPLICATE_SEMANTIC_AUTHORITY"))
    results = []
    for label, document, expected_code in checks:
        try:
            compile_document(document, inventory)
        except DocumentError as error:
            if error.code != expected_code:
                raise RuntimeError(f"{label}: expected {expected_code}, got {error.code}") from error
            results.append({"id": label, "result": "REJECTED_BEFORE_ENGINE", "code": error.code})
        else:
            raise RuntimeError(f"{label}: invalid configuration unexpectedly compiled")
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--document-version", type=int, choices=[2, 3], default=2)
    args = parser.parse_args()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    engine_root = args.engine_root.resolve()
    inventory_path = args.inventory.resolve()
    output_root = args.output.resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    two = _base_two_router()
    three_to_c = _base_three_router(destination="10.2.0.2")
    three_chain = _base_three_router(identity="typed-v2-three-router-chain", seed=1703, destination="10.3.0.2")
    missing = copy.deepcopy(two)
    missing["id"] = "typed-v2-missing-route"
    missing["staticRoutes"] = [route for route in missing["staticRoutes"] if route["id"] != "router-a-right-net"]
    irrelevant = copy.deepcopy(missing)
    irrelevant["id"] = missing["id"]  # Hold scenario identity fixed for the causal comparison.
    for setting in irrelevant["inetOverrides"]["settings"]:
        if setting.get("path") == "app[0].startTime":
            setting["value"] = {"type": "duration", "value": "2s"}
            break
    repaired = copy.deepcopy(two)
    repaired["id"] = missing["id"]  # Same identity, seed and topology; only route differs.
    repaired["staticRoutes"] = [route for route in repaired["staticRoutes"] if route["id"] != "router-a-right-net"]
    missing_route = next(route for route in two["staticRoutes"] if route["id"] == "router-a-right-net")
    repaired["staticRoutes"].append(copy.deepcopy(missing_route))

    wrong_gateway = copy.deepcopy(two)
    wrong_gateway["id"] = "typed-v2-wrong-next-hop"
    next(route for route in wrong_gateway["staticRoutes"] if route["id"] == "router-a-right-net")["nextHop"] = "192.168.60.254"
    wrong_egress = copy.deepcopy(two)
    wrong_egress["id"] = "typed-v2-wrong-egress"
    next(route for route in wrong_egress["staticRoutes"] if route["id"] == "router-a-right-net")["outgoingInterfaceId"] = _port("router-a", 0)

    source_checks = _source_negative_checks(inventory)
    cases = [
        ("two-router-positive", two, True),
        ("three-interface-router-positive", three_to_c, True),
        ("three-router-chain-positive", three_chain, True),
        ("missing-route-baseline", missing, False),
        ("missing-route-irrelevant-change", irrelevant, False),
        ("missing-route-repaired", repaired, True),
        ("wrong-next-hop", wrong_gateway, False),
        ("wrong-egress-interface", wrong_egress, False),
    ]
    results = []
    for name, document, reachable in cases:
        validate_document(document, inventory)
        run_document = migrate_v2_to_v3(document, inventory) if args.document_version == 3 else document
        result = _run_case(name, run_document, reachable, engine_root=engine_root,
                           inventory_path=inventory_path, output_root=output_root, timeout=args.timeout,
                           source_v2=document)
        result["staticRouteCount"] = len(document["staticRoutes"])
        result["addressCount"] = len(document["ipv4Addresses"])
        result["documentSchemaVersion"] = run_document["schemaVersion"]
        results.append(result)

    if args.document_version == 3:
        # Ninth real-engine case: versioned v3 PingApp stimulus, not raw INET override.
        from tools.typed_v3_icmp_fixture import typed_traffic_document
        native, source_v2 = typed_traffic_document()
        check = _run_case(
            "native-v3-icmp-traffic", native, True,
            engine_root=engine_root, inventory_path=inventory_path,
            output_root=output_root, timeout=args.timeout, source_v2=source_v2,
        )
        check["trafficBinding"] = "network.traffic.icmp@2"
        check["documentSchemaVersion"] = 3
        check["staticRouteCount"] = len(source_v2["staticRoutes"])
        check["addressCount"] = len(source_v2["ipv4Addresses"])
        results.append(check)

    baseline, no_op, repaired_result = results[3:6]
    if not (baseline["seed"] == no_op["seed"] == repaired_result["seed"] == two["simulation"]["seed"]):
        raise RuntimeError("causal repair control did not retain the same simulation seed")
    if len({baseline["documentId"], no_op["documentId"], repaired_result["documentId"]}) != 1:
        raise RuntimeError("causal repair control changed the scenario document identity")
    if baseline["assertions"][-1]["actual"] != "100" or repaired_result["assertions"][-1]["actual"] != "0":
        raise RuntimeError("causal repair did not change observed ping loss from 100% to 0%")
    from sim.diagnostics import analyze_controlled_intervention
    # The independent test-only historical runner retains native evidence,
    # but the product diagnosis layer sees only canonical v3 graph documents.
    causal_analysis = analyze_controlled_intervention(
        *(migrate_v2_to_v3(doc, inventory) for doc in (missing, irrelevant, repaired)),
        baseline, no_op, repaired_result,
        inventory, "ping loss rate (%)",
    )
    if causal_analysis["classification"] != "CONTROLLED_ASSOCIATION":
        raise RuntimeError("controlled intervention did not satisfy causal evidence guardrails")
    report = {
        "causalAnalysis": causal_analysis,
        "schemaVersion": 1, "suite": f"typed-v{args.document_version}-ipv4-static-routes", "commitSha": results[0]["commitSha"],
        "branch": results[0]["branch"], "evidencePathBase": "output-root",
        "workingTreeClean": results[0]["workingTreeClean"],
        "status": "PASS" if all(item["status"] == "CUSTOM_ASSERTIONS_PASSED" for item in results) else "FAIL",
        "trafficBinding": ("network.traffic.icmp@2: VERIFIED_ON_REAL_ENGINE_FOR_NINTH_CASE" if args.document_version == 3
                           else "NOT_TESTED; traffic injected via INET PingApp overrides"),
        "causalRepair": {
            "baseline": baseline["id"], "irrelevantChange": no_op["id"], "repaired": repaired_result["id"],
            "sameSeed": True, "sameDocumentId": True,
            "documentId": baseline["documentId"],
            "baselineLossPercent": baseline["assertions"][-1]["actual"],
            "irrelevantChangeLossPercent": no_op["assertions"][-1]["actual"],
            "repairedLossPercent": repaired_result["assertions"][-1]["actual"],
            "repairChange": "one explicit router-a route added; topology and typed addresses unchanged",
            "diagnosisProven": False,
        },
        "sourceNegativeChecks": source_checks, "cases": results,
    }
    report_path = output_root / "suite-report.json"
    _write_json(report_path, report)
    print(json.dumps({"status": report["status"], "commitSha": report["commitSha"],
                      "cases": len(results), "report": str(report_path)}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
